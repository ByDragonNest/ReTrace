"""Authentication: proving who is calling (slice P2-S1).

Separated from `identity.py` on purpose. Authorization must be the same code whichever way the
caller authenticated, or the simpler path quietly becomes the weaker one.

Two providers:

* **local** - the workstation profile's single implicit operator. Frictionless, and refused
  outright on any other profile so a misconfigured team deployment fails closed instead of
  handing everyone administrator.
* **oidc_bearer** - validates an `Authorization: Bearer <jwt>` against the issuer's JWKS and maps
  its claims onto roles. This is the enforcement half of OIDC and the half an API needs.

**Not implemented, and it fails closed rather than pretending:** the interactive authorization-code
flow (redirect, PKCE, callback, session establishment). A browser reaching a deployment configured
for `oidc_bearer` with no bearer token is refused, not waved through. Deploy behind an
authenticating proxy that performs the flow and forwards the token, or wait for P2-S1b.
"""
from __future__ import annotations

import contextvars
import logging
import threading
import time
from collections import OrderedDict
from typing import Any, Dict, List, Optional, Tuple

from .identity import ANONYMOUS, LOCAL_OPERATOR, Principal, parse_roles

log = logging.getLogger("reforge.identity")

class AuthenticationError(RuntimeError):
    """The caller presented a credential and it was not valid."""


class IdentityProviderUnavailable(RuntimeError):
    """The identity provider could not be reached, so the caller could not be authenticated.

    Distinct from AuthenticationError on purpose: "your token is invalid" (401, the caller's
    problem) and "we cannot check your token right now" (503, ours) are different answers, and
    collapsing them tells an operator their users' credentials broke when the IdP is simply down.
    """


def _bearer(headers) -> str:
    value = headers.get("authorization") or ""
    scheme, _, token = value.partition(" ")
    return token.strip() if scheme.lower() == "bearer" else ""


# --------------------------------------------------------------------------- OIDC
# Key material is cached per process. A PyJWKClient used to be built per request, so every bearer
# request fetched the issuer's JWKS (and its discovery document) synchronously, on the event loop:
# a request flood became outbound traffic and a blocked loop. Now:
# - each (issuer, jwks_uri) has one client whose JWK set is trusted for `oidc_jwks_ttl_s`
#   (JWKS_LIFESPAN_S by default, `jwks_lifespan`);
# - an unknown `kid` (key rotation) refreshes the set at most once per JWKS_REFRESH_INTERVAL_S;
# - after a failed fetch (any failure: unreachable, non-JSON, reset) the provider is not contacted
#   for JWKS_FAILURE_BACKOFF_S, but a set still within its lifespan keeps answering, so a failed
#   refresh never locks out tokens signed with a key already known;
# - the API middleware calls `resolve_async`: it first runs `resolve` on the event loop with
#   fetching disabled (it answers from the cache or raises FetchRequired), and runs only a real
#   cache miss in a worker thread of a small pool of its own, so OIDC fetches cannot hold the
#   loop or starve anyio's shared thread pool.

#: Seconds a fetched JWK set (and a discovered jwks_uri) is trusted before it is fetched again, by
#: default. A key the identity provider withdraws stops being accepted at most this long after the
#: fetch that last saw it. The key set's lifetime is the `oidc_jwks_ttl_s` setting (bounded to
#: JWKS_LIFESPAN_BOUNDS_S, `jwks_lifespan`); the discovered jwks_uri keeps this one.
JWKS_LIFESPAN_S = 300.0
#: The bounds of `oidc_jwks_ttl_s` (settings.py), checked again where the value is used.
JWKS_LIFESPAN_BOUNDS_S = (30.0, 3600.0)
#: What an out-of-range or non-numeric lifetime becomes here, however it reached the config: the
#: shortest, as the settings' fail-closed value (FAIL_CLOSED_VALUES["oidc_jwks_ttl_s"]).
JWKS_LIFESPAN_FALLBACK_S = 30.0
#: At most one refresh per this many seconds per issuer for a token whose `kid` is not in the
#: cached set (a rotated key). Tokens signed with a key published less than this long after the
#: last refresh are refused until the next one is allowed.
JWKS_REFRESH_INTERVAL_S = 30.0
#: After a failed fetch the provider is not contacted again for this long. Only requests that
#: need the network are refused meanwhile (503); a cached set within its lifespan still answers.
JWKS_FAILURE_BACKOFF_S = 5.0
#: Timeout of one JWKS or discovery fetch.
JWKS_FETCH_TIMEOUT_S = 10.0
#: How long a request waits for another request's fetch of the same key set before it is
#: answered 503 instead of queueing behind it.
JWKS_LOCK_WAIT_S = 2.0
#: Worker threads that may fetch key material at once (a thread pool of its own, not anyio's
#: shared one); a cache miss that finds them all busy is answered 503.
JWKS_FETCH_THREADS = 4
#: Distinct (issuer, jwks_uri) pairs kept; the least recently used is dropped beyond it.
JWKS_CACHE_MAX = 8

_cache_lock = threading.Lock()
_discovery_lock = threading.Lock()
_key_sets: "OrderedDict[Tuple[str, str], _IssuerKeys]" = OrderedDict()
_discovered: Dict[str, Tuple[float, str, str]] = {}     # issuer -> (monotonic, url, error)


def _now() -> float:
    return time.monotonic()


class FetchRequired(Exception):
    """Answering needs a network fetch, and the caller asked for none (`allow_fetch=False`).
    Not a verdict on the token: call again with `allow_fetch=True` off the event loop."""


class _UnknownKey(Exception):
    """No key in the issuer's JWK set has the token's `kid` (after the refresh, if one was
    allowed)."""


_BUSY = "the identity provider is busy; try again"


class _IssuerKeys:
    """One issuer's signing keys: a PyJWKClient whose JWK-set cache (`lifespan`) is the key
    cache, plus the refresh rate limit and the failure backoff.

    Keys are looked up through `get_signing_keys()`, never `get_signing_key()`: the latter
    refreshes the set on every unknown `kid`, with no limit, and its `cache_keys` LRU never
    expires, so a key the provider withdrew would stay trusted for the life of the process.
    """

    def __init__(self, url: str, lifespan: float = JWKS_LIFESPAN_S) -> None:
        from jwt import PyJWKClient

        self.lifespan = float(lifespan)
        self.client = PyJWKClient(url, cache_jwk_set=True, lifespan=self.lifespan,
                                  timeout=JWKS_FETCH_TIMEOUT_S)
        self._lock = threading.Lock()
        self._last_refresh = float("-inf")
        self._failed_at = float("-inf")

    def _cached(self):
        """The signing keys of the set within its lifespan, or None. Never fetches. PyJWT
        caches a body before parsing it, so a cached set that does not parse (no keys, not an
        object) counts as none."""
        if self.client.jwk_set_cache.get() is None:
            return None
        try:
            return self.client.get_signing_keys()    # served from the cache just checked
        except Exception:
            return None

    def _backing_off(self) -> bool:
        return _now() - self._failed_at < JWKS_FAILURE_BACKOFF_S

    def _fetch(self):
        """Fetch the set (the backoff applies here, and only here). Any failure starts the
        backoff: a non-JSON 200, a truncated body or a reset is as much an outage as a refused
        connection, and must not turn every request into another fetch."""
        if self._backing_off():
            raise IdentityProviderUnavailable("the JWKS endpoint failed recently; not retried yet")
        try:
            return self.client.get_signing_keys(refresh=True)
        except Exception as exc:
            self._failed_at = _now()
            log.warning("JWKS fetch from %s failed: %s: %s", self.client.uri,
                        type(exc).__name__, exc)
            raise IdentityProviderUnavailable("the JWKS endpoint could not be fetched") from exc

    def _refresh_allowed(self) -> bool:
        return (_now() - self._last_refresh >= JWKS_REFRESH_INTERVAL_S
                and not self._backing_off())

    def signing_key(self, kid: Any, allow_fetch: bool = True):
        keys = self._cached()
        if keys is not None:
            key = self.client.match_kid(keys, kid)
            if key is not None:
                return key                                    # the common case: no lock
            if not self._refresh_allowed():
                raise _UnknownKey(f"no signing key matches kid {str(kid)[:64]!r}")
        elif self._backing_off():
            raise IdentityProviderUnavailable("the JWKS endpoint failed recently; not retried yet")
        if not allow_fetch:
            raise FetchRequired()
        # One fetch at a time per key set; a request that cannot get the lock soon is answered
        # 503 rather than queueing a thread behind a slow provider.
        if not self._lock.acquire(timeout=JWKS_LOCK_WAIT_S):
            raise IdentityProviderUnavailable(_BUSY)
        try:
            keys = self._cached()
            key = self.client.match_kid(keys, kid) if keys is not None else None
            if key is None:
                if keys is None:
                    keys = self._fetch()                       # empty or expired set
                elif self._refresh_allowed():
                    self._last_refresh = _now()
                    try:
                        keys = self._fetch()                   # unknown kid: rotation?
                    except IdentityProviderUnavailable:
                        keys = []                              # the kid stays unknown
                key = self.client.match_kid(keys, kid)
        finally:
            self._lock.release()
        if key is None:
            raise _UnknownKey(f"no signing key matches kid {str(kid)[:64]!r}")
        return key


def jwks_lifespan(value: Any = None) -> float:
    """The key-set lifetime in seconds for a configured `oidc_jwks_ttl_s` (`value`): the default
    when unset, the value when it is a number within JWKS_LIFESPAN_BOUNDS_S, else
    JWKS_LIFESPAN_FALLBACK_S (the settings model refuses such a value; this covers a config
    patched another way)."""
    if value is None:
        return JWKS_LIFESPAN_S
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        return JWKS_LIFESPAN_FALLBACK_S
    if isinstance(value, bool) or not (JWKS_LIFESPAN_BOUNDS_S[0] <= seconds
                                       <= JWKS_LIFESPAN_BOUNDS_S[1]):
        return JWKS_LIFESPAN_FALLBACK_S
    return seconds


def _issuer_keys(issuer: str, url: str, lifespan: float = JWKS_LIFESPAN_S) -> _IssuerKeys:
    """The cached key set of (issuer, url). An entry made under another lifetime is replaced
    (its keys are fetched again): a shortened lifetime must hold for keys already cached."""
    with _cache_lock:
        entry = _key_sets.get((issuer, url))
        if entry is not None and entry.lifespan != float(lifespan):
            del _key_sets[(issuer, url)]
            entry = None
        if entry is None:
            entry = _key_sets[(issuer, url)] = _IssuerKeys(url, lifespan)
            while len(_key_sets) > JWKS_CACHE_MAX:
                _key_sets.popitem(last=False)
        else:
            _key_sets.move_to_end((issuer, url))
        return entry


def _reset_caches() -> None:
    """Forget every cached key set and discovered jwks_uri. The cache is keyed by (issuer,
    jwks_uri), so a changed issuer or JWKS URL never reuses old keys; `config._export` calls
    this whenever the OIDC settings in force change, so the old entries (and a discovery
    failure remembered for the old issuer) are dropped at once instead of aging out."""
    with _cache_lock:
        _key_sets.clear()
        _discovered.clear()


def _check_jwks_url(issuer: str, url: str) -> None:
    """On a shared install the discovery document must not send key fetches elsewhere: the
    issuer and its jwks_uri are https, on the same host. (A JWKS URL the operator configured
    explicitly is checked by `_check_explicit_jwks_url` instead: https, any host.)"""
    from urllib.parse import urlsplit

    iss, jw = urlsplit(issuer), urlsplit(url)
    if iss.scheme != "https" or jw.scheme != "https":
        raise IdentityProviderUnavailable(
            "the issuer and its jwks_uri must be https on a shared install")
    if (jw.hostname or "").lower() != (iss.hostname or "").lower():
        raise IdentityProviderUnavailable(
            "the discovered jwks_uri is not on the issuer's host; set oidc_jwks_url explicitly")


def _check_explicit_jwks_url(url: str) -> None:
    """On a shared install an explicitly configured `oidc_jwks_url` must be https with a host.
    Its host is NOT required to be the issuer's: providers often publish keys on a separate
    host, and the operator chose this URL deliberately. The settings refuse such a value when it
    is saved or loaded (`Settings._jwks_url_is_https_off_workstation`); this is the same rule
    at use, for a value that reached the running process another way."""
    from .settings import jwks_url_problem

    problem = jwks_url_problem(url)
    if problem:
        raise IdentityProviderUnavailable(f"oidc_jwks_url {problem} on a shared install")


def _cached_discovery(issuer: str) -> Optional[str]:
    with _cache_lock:
        hit = _discovered.get(issuer)
    if hit:
        at, url, error = hit
        age = _now() - at
        if url and age < JWKS_LIFESPAN_S:
            return url
        if error and age < JWKS_FAILURE_BACKOFF_S:
            raise IdentityProviderUnavailable(error)
    return None


def _jwks_url_for(issuer: str, *, strict: bool = True, allow_fetch: bool = True) -> str:
    """`_discover_jwks_url`, cached per issuer for JWKS_LIFESPAN_S and single-flight; a failure
    is remembered for JWKS_FAILURE_BACKOFF_S so an unreachable provider is not contacted on
    every request. `strict` (any profile but workstation): `_check_jwks_url`."""
    if strict:
        _check_jwks_url(issuer, issuer)                  # https issuer before any fetch
    url = _cached_discovery(issuer)
    if url is None:
        if not allow_fetch:
            raise FetchRequired()
        if not _discovery_lock.acquire(timeout=JWKS_LOCK_WAIT_S):
            raise IdentityProviderUnavailable(_BUSY)
        try:
            url = _cached_discovery(issuer)              # another request may have just done it
            if url is None:
                try:
                    url = _discover_jwks_url(issuer)
                except IdentityProviderUnavailable as exc:
                    with _cache_lock:
                        _discovered[issuer] = (_now(), "", str(exc))
                    raise
                with _cache_lock:
                    _discovered[issuer] = (_now(), url, "")
                    while len(_discovered) > JWKS_CACHE_MAX:
                        _discovered.pop(next(iter(_discovered)))
        finally:
            _discovery_lock.release()
    if strict:
        _check_jwks_url(issuer, url)
    return url


def _discover_jwks_url(issuer: str) -> str:
    import httpx

    well_known = issuer.rstrip("/") + "/.well-known/openid-configuration"
    try:
        response = httpx.get(well_known, timeout=JWKS_FETCH_TIMEOUT_S)
        response.raise_for_status()
        url = response.json().get("jwks_uri")
    except Exception as exc:
        raise IdentityProviderUnavailable(
            f"could not reach the identity provider at {well_known}: {exc}") from exc
    if not url:
        raise IdentityProviderUnavailable(f"{well_known} does not advertise a jwks_uri")
    return url


def _looks_like_a_jwt(token: str) -> bool:
    """Three dot-separated non-empty segments. Checked before any network call.

    A malformed token is the caller's problem and needs no key set to establish. Going to the
    identity provider first would make every junk request a round trip, and would turn a
    typo into an outage-shaped error.
    """
    parts = token.split(".")
    return len(parts) == 3 and all(parts)


def validate_bearer(token: str, *, issuer: str, audience: str,
                    jwks_url: str = "", require_audience: bool = True,
                    strict: bool = True,
                    allow_fetch: Optional[bool] = None,
                    jwks_ttl_s: Any = None) -> Dict[str, Any]:
    """Verify a JWT's signature, issuer, audience and expiry. Returns its claims.

    Everything here is a hard failure. A token that cannot be verified is not a token with fewer
    privileges, it is an unauthenticated request.

    `require_audience` (always, on every profile, from `resolve`): with no audience configured,
    any token the issuer signed for ANY application would be accepted (`verify_aud` off). An
    empty or unreadable `oidc_audience` (the settings fall back to "") refuses every token instead
    (W25-3 M3). Only a direct caller that verifies the audience itself may pass False.

    `strict` (from `resolve`: every profile but workstation) checks a discovered jwks_uri
    (`_check_jwks_url`: https, the issuer's host) or an explicit `jwks_url`
    (`_check_explicit_jwks_url`: https, any host). `allow_fetch=False` never contacts the provider: a verdict that needs a
    fetch raises FetchRequired instead. Unset, it is read from `_fetch_allowed`, which
    `resolve_async` clears for its first, on-the-loop attempt. The provider being unreachable is
    IdentityProviderUnavailable (503), not a bad credential. `jwks_ttl_s` is the configured
    `oidc_jwks_ttl_s` (`jwks_lifespan`; unset, JWKS_LIFESPAN_S): how long a fetched key set, and
    so a key the provider has since withdrawn, is trusted.
    """
    try:
        import jwt
    except ImportError as exc:                 # pragma: no cover - dependency is declared
        raise AuthenticationError(
            "OIDC is configured but PyJWT is not installed; install retrace[oidc]") from exc

    if not token:
        raise AuthenticationError("no bearer token")
    if not _looks_like_a_jwt(token):
        raise AuthenticationError("the bearer token is not valid")
    if not issuer:
        raise IdentityProviderUnavailable("oidc_issuer is not configured")
    if not isinstance(audience, str):
        audience = ""
    audience = audience.strip()
    if require_audience and not audience:
        log.error("oidc_audience is empty; every bearer token is refused until it is set to "
                  "this API's audience")
        raise IdentityProviderUnavailable(
            "oidc_audience is not configured; bearer tokens are refused until it is")

    if allow_fetch is None:
        allow_fetch = _fetch_allowed.get()
    if jwks_url and strict:
        _check_explicit_jwks_url(jwks_url)
    url = jwks_url or _jwks_url_for(issuer, strict=strict, allow_fetch=allow_fetch)
    try:
        kid = jwt.get_unverified_header(token).get("kid")
        signing_key = _issuer_keys(issuer, url, jwks_lifespan(jwks_ttl_s)).signing_key(
            kid, allow_fetch=allow_fetch)
        claims = jwt.decode(
            token, signing_key.key,
            algorithms=["RS256", "RS384", "RS512", "ES256", "ES384"],
            audience=audience or None,
            issuer=issuer,
            options={"require": ["exp", "iss", "sub"], "verify_aud": bool(audience)},
        )
    except (FetchRequired, IdentityProviderUnavailable):
        raise
    except Exception as exc:
        # The reason is logged, never returned: telling an unauthenticated caller *why* their
        # token failed helps them craft a better one.
        log.warning("bearer token rejected: %s: %s", type(exc).__name__, exc)
        raise AuthenticationError("the bearer token is not valid") from exc
    return claims


def principal_from_claims(claims: Dict[str, Any], *, roles_claim: str = "roles",
                          role_map: Optional[Dict[str, str]] = None,
                          default_role: str = "") -> Principal:
    """Map verified claims onto a Principal.

    Unmapped group names are ignored rather than guessed: an identity provider that sends
    `security-team` must be told what that means here, because inferring it is how someone ends up
    with permissions nobody granted.
    """
    raw = claims.get(roles_claim)
    if raw is None and "." in roles_claim:               # nested, e.g. "realm_access.roles"
        node: Any = claims
        for part in roles_claim.split("."):
            node = (node or {}).get(part) if isinstance(node, dict) else None
        raw = node

    values: List[str] = []
    if isinstance(raw, str):
        values = [raw]
    elif isinstance(raw, (list, tuple)):
        values = [str(v) for v in raw]

    # Only a mapped group grants anything. Unmapped values used to pass through unchanged, so a
    # group the identity provider happened to call "Administrator" became ReTrace's
    # administrator with an empty `oidc_role_map` (W25-3 N1). `{}` means no roles from groups;
    # a deployment whose provider already emits ReTrace's role names maps them explicitly,
    # e.g. {"analyst": "analyst"}.
    mapping = {str(k).lower(): v for k, v in (role_map or {}).items()}
    mapped = [mapping[str(v).lower()] for v in values if str(v).lower() in mapping]
    roles = parse_roles(mapped)
    if not roles and default_role:
        roles = parse_roles([default_role])

    return Principal(
        subject=str(claims.get("sub") or ""),
        display_name=str(claims.get("name") or claims.get("preferred_username") or ""),
        email=str(claims.get("email") or ""),
        roles=roles,
        auth_method="oidc_bearer",
    )


# --------------------------------------------------------------------------- resolution
def resolve(request, cfg) -> Principal:
    """Who is calling. Returns ANONYMOUS when nobody proved anything.

    `cfg` is the config facade, passed in so this module stays importable and testable without
    pulling the whole application in behind it. Inside `resolve_async`'s first attempt it
    answers from cached key material only, or raises FetchRequired.
    """
    profile = getattr(cfg, "DEPLOYMENT_PROFILE", "workstation")
    mode = getattr(cfg, "IDENTITY_PROVIDER", "local")

    if mode == "oidc_bearer":
        token = _bearer(request.headers)
        if not token:
            return ANONYMOUS
        claims = validate_bearer(
            token,
            issuer=getattr(cfg, "OIDC_ISSUER", ""),
            audience=getattr(cfg, "OIDC_AUDIENCE", ""),
            jwks_url=getattr(cfg, "OIDC_JWKS_URL", ""),
            jwks_ttl_s=getattr(cfg, "OIDC_JWKS_TTL_S", None),
            require_audience=True,
            strict=profile != "workstation",
        )
        return principal_from_claims(
            claims,
            roles_claim=getattr(cfg, "OIDC_ROLES_CLAIM", "roles"),
            role_map=getattr(cfg, "OIDC_ROLE_MAP", None),
            default_role=getattr(cfg, "OIDC_DEFAULT_ROLE", ""),
        )

    # Local operator. Only the workstation profile may have one: on any other profile this would
    # mean "whoever holds the shared token is an administrator", which is the model being replaced.
    if profile == "workstation":
        return LOCAL_OPERATOR
    log.error("identity_provider=local is not allowed on profile %r; refusing the request. "
              "Configure identity_provider=oidc_bearer.", profile)
    return ANONYMOUS


# --------------------------------------------------------------------------- off the event loop
#: False while `resolve_async` tries the cache on the event loop (a context variable, so the
#: signature of `resolve` stays `(request, cfg)` and concurrent requests do not share it).
_fetch_allowed: "contextvars.ContextVar[bool]" = contextvars.ContextVar(
    "reforge_oidc_fetch_allowed", default=True)


class _FetchSlots:
    """The threads key fetches run in: a small pool of OIDC's own (JWKS_FETCH_THREADS), not
    anyio's shared one (40 threads lent to every sync route), so a slow identity provider cannot
    starve the rest of the API; and an admission count taken before awaiting, so a request that
    finds every thread busy is refused at once instead of queueing behind them."""

    def __init__(self, size: int) -> None:
        from concurrent.futures import ThreadPoolExecutor

        self.size = size
        self.pool = ThreadPoolExecutor(max_workers=size, thread_name_prefix="reforge-oidc")
        self.in_use = 0
        self.lock = threading.Lock()

    def take(self) -> bool:
        with self.lock:
            if self.in_use >= self.size:
                return False
            self.in_use += 1
            return True

    def give_back(self) -> None:
        with self.lock:
            self.in_use -= 1


_slots: Optional[_FetchSlots] = None


def _fetch_limiter() -> _FetchSlots:
    global _slots
    with _cache_lock:
        if _slots is None or _slots.size != JWKS_FETCH_THREADS:
            _slots = _FetchSlots(JWKS_FETCH_THREADS)
        return _slots


async def resolve_async(request, cfg) -> Principal:
    """`resolve` for async callers. Answered on the event loop when the cache can answer (the
    common case, and every forged `kid` within the refresh limit); only a real cache miss runs
    in a worker thread of `_fetch_limiter`. When every fetch thread is busy the request is
    answered 503 (IdentityProviderUnavailable) rather than queued."""
    import asyncio
    import functools

    marker = _fetch_allowed.set(False)
    try:
        return resolve(request, cfg)
    except FetchRequired:
        pass
    finally:
        _fetch_allowed.reset(marker)
    slots = _fetch_limiter()
    if not slots.take():
        raise IdentityProviderUnavailable(_BUSY)
    try:
        return await asyncio.get_running_loop().run_in_executor(
            slots.pool, functools.partial(_resolve_fetching, request, cfg))
    finally:
        slots.give_back()


def _resolve_fetching(request, cfg) -> Principal:
    """`resolve` with fetching allowed, whatever context the worker thread inherited."""
    marker = _fetch_allowed.set(True)
    try:
        return resolve(request, cfg)
    finally:
        _fetch_allowed.reset(marker)
