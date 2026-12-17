"""Run the agentic evaluation and compare it with a baseline.

    python -m evals.run                                   # scripted model, every seed scenario
    python -m evals.run --baseline evals/baseline.scripted.json --gate          # the CI gate
    python -m evals.run --model replay --baseline evals/baseline.replay.json --gate
    python -m evals.run --model scripted --record-cassettes evals/cassettes/scripted
    python -m evals.run --model local:qwen3:8b --repeats 5 --json out.json \\
        --baseline evals/baseline.local-qwen3-8b.json     # live, on demand, advisory
    python -m evals.run --model anthropic:<model-id> --allow-cloud --max-usd 5

State: a fresh temporary REFORGE_STATE_DIR is set BEFORE ReTrace is imported, whatever the
environment says, so no run touches the operator's projects or reforge.db. A live model goes
through `reforge.llm` and `model_gateway` like any model call, under the operating profile given
with --profile (local default: local_only), and through W2-13's `MeteredCall` under the ceiling.

Cloud is decided by the endpoint, not the provider's name: an `anthropic:` model, or a `local:`
model whose endpoint is neither this machine nor a host declared with --local-model-host, needs
--allow-cloud and a finite --max-usd, and must be priced. A `local:` model under
`--profile frontier` needs --allow-cloud too. An engagement scenario (not synthetic) goes to a
cloud model only with an explicit --profile and --engagement-to-cloud.

Writes: results, baselines and cassettes of an engagement scenario are refused anywhere inside a
git work tree (any repository, not only this one).
"""
from __future__ import annotations

import argparse
import atexit
import json
import math
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from . import HARNESS_VERSION
from .scenario import EVALS_DIR, REPO_ROOT

DEFAULT_CASSETTES = EVALS_DIR / "cassettes" / "scripted"


def _slug(text: str) -> str:
    return "".join(ch if ch.isalnum() or ch in "-._" else "-" for ch in text).strip("-")


def cassette_path(directory: Path, scenario_id: str, repeat: int) -> Path:
    return Path(directory) / f"{scenario_id.replace('/', '__')}.r{repeat}.json"


def _inside_repo(path: Path) -> bool:
    """True when `path` lies inside ANY git work tree: it or an ancestor holds `.git` (a
    directory, or the file a worktree has). The check walks the filesystem, so it follows the
    filesystem's case rules (macOS is case-insensitive: `/USERS/x/repo` is the same tree)."""
    try:
        p = Path(os.path.abspath(os.path.expanduser(str(path))))
    except (OSError, ValueError):
        return True                          # cannot tell: refuse
    for ancestor in (p, *p.parents):
        if os.path.lexists(os.path.join(str(ancestor), ".git")):
            return True
    return os.path.normcase(str(p)).startswith(os.path.normcase(str(REPO_ROOT)))


STATE_PREFIX = "retrace-evals-state-"
STALE_AFTER_S = 24 * 3600


def clean_stale_state(root: Path | None = None, *, now: float | None = None) -> int:
    """Remove state directories earlier runs left behind (a killed run skips its atexit
    cleanup) once they are a day old. Returns how many were removed."""
    root = Path(root or tempfile.gettempdir())
    now = time.time() if now is None else now
    removed = 0
    try:
        entries = list(root.iterdir())
    except OSError:
        return 0
    for d in entries:
        if not d.name.startswith(STATE_PREFIX) or d.is_symlink() or not d.is_dir():
            continue
        try:
            age = now - d.stat().st_mtime
        except OSError:
            age = 0.0                        # vanished meanwhile: nothing to remove
        if age > STALE_AFTER_S:
            shutil.rmtree(d, ignore_errors=True)
            removed += 1
    return removed


def _real_settings() -> dict[str, Any]:
    """The operator's settings file, read only (never written), from the config directory
    ReTrace would use outside the harness. {} when there is none or it cannot be read."""
    from reforge import state_root     # the standard library only: imports no settings

    root = state_root.default_config_dir(os.environ.get(state_root.CONFIG_ENV),
                                         os.environ.get(state_root.STATE_ENV))
    try:
        data = json.loads((Path(root) / "settings.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def parse(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(prog="python -m evals.run",
                                 description="Run the ReTrace agentic evaluation.")
    ap.add_argument("--model", default="scripted",
                    help="scripted[:policy] | replay[:DIR] | local:<tag> | anthropic:<model-id>")
    ap.add_argument("--scenarios", action="append", type=Path,
                    help="scenario directory or a directory of scenarios (repeatable); default: "
                         "the in-repo seed scenarios. Engagement scenarios live outside the repo.")
    ap.add_argument("--only", action="append", help="scenario id or id prefix (repeatable)")
    ap.add_argument("--mode", choices=("single", "team"), help="override the scenario's mode")
    ap.add_argument("--repeats", type=int, help="default 1 (scripted, replay) or 5 (live)")
    ap.add_argument("--authority", choices=("llm", "deterministic"), default="llm")
    ap.add_argument("--provider-path", choices=("cloud", "local"), default=None,
                    help="product path a scripted/replayed model runs on (default: cloud for "
                         "scripted, the recorded one for replay)")
    ap.add_argument("--role-models", metavar="JSON",
                    help="model per role for a scripted run (ADR 0009): a JSON object "
                         "{\"lead\": \"anthropic:<id>\", \"*\": \"local:<tag>\", ...}, or "
                         "{\"role_models\": {...}, \"role_fallbacks\": {...}}; @FILE reads it "
                         "from a file. Checked like the settings; scripted only, never live")
    ap.add_argument("--max-steps", type=int)
    ap.add_argument("--replay-mode", choices=("strict", "sequence"), default="sequence")
    ap.add_argument("--json", type=Path, help="write the results here")
    ap.add_argument("--baseline", type=Path, help="compare with this results file")
    ap.add_argument("--gate", action="store_true", help="exit 1 when a gated metric got worse")
    ap.add_argument("--write-baseline", type=Path, help="write the results as a baseline")
    ap.add_argument("--record-cassettes", type=Path, help="write one cassette per run here")
    ap.add_argument("--allow-cloud", action="store_true",
                    help="permit a model whose endpoint is a third party")
    ap.add_argument("--max-usd", type=float, help="spend ceiling for the whole invocation; each "
                    "run gets the remainder as its per-request ceiling")
    ap.add_argument("--local-model-host", action="append", default=[],
                    help="declare a lab machine you control as own compute (repeatable); "
                         "otherwise REFORGE_LOCAL_MODEL_HOSTS")
    ap.add_argument("--engagement-to-cloud", action="store_true",
                    help="permit an engagement (non-synthetic) scenario to reach a cloud model; "
                         "needs an explicit --profile")
    ap.add_argument("--profile", choices=("local_only", "hybrid", "frontier"),
                    help="operating profile for a live model")
    ap.add_argument("--base-url", help="local model endpoint (default: settings default)")
    ap.add_argument("--num-ctx", type=int, help="local context window (num_ctx)")
    ap.add_argument("--build-dir", type=Path,
                    help="corpus targets (evals/targets): analyse the binaries build.sh left here "
                         "(<dir>/<target>/<variant>/<binary>), refused unless each one's sha256 "
                         "is the one its tape was recorded from. Default: a header-and-data "
                         "stand-in. Nothing is executed either way.")
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--verbose", action="store_true", help="show ReTrace's own log lines")
    return ap.parse_args(argv)


def _prepare_environment(a: argparse.Namespace, *, engagement: bool = False) -> dict[str, Any]:
    """Environment for ReTrace, set before it is imported. Returns the model description.

    `engagement`: a selected scenario is not synthetic (client data)."""
    kind, _, rest = a.model.partition(":")
    if kind not in ("local", "anthropic", "scripted", "replay"):
        raise SystemExit(f"unknown --model {a.model!r}")
    if a.max_usd is not None and not (math.isfinite(a.max_usd) and a.max_usd > 0):
        raise SystemExit(f"--max-usd must be a finite number above 0, not {a.max_usd!r}")
    live = kind in ("local", "anthropic")
    if live and not rest:
        raise SystemExit(f"--model {kind}:<model> needs a model name")
    if kind == "local" and a.profile == "frontier" and not a.allow_cloud:
        raise SystemExit("--profile frontier lets a local: model's requests reach a third-party "
                         "endpoint: it needs --allow-cloud and --max-usd")
    if kind == "anthropic":
        if not a.allow_cloud or a.max_usd is None:
            raise SystemExit("a cloud model needs --allow-cloud and a --max-usd ceiling")
        if engagement and not (a.profile and a.engagement_to_cloud):
            raise SystemExit("an engagement scenario (not synthetic) goes to a cloud model only "
                             "with an explicit --profile and --engagement-to-cloud")
    real = _real_settings() if engagement else {}
    if a.role_models is not None:
        if kind != "scripted":
            raise SystemExit("--role-models runs only with a scripted model (never live, and a "
                             "cassette records one binding)")
        a.role_models = _role_models_arg(a.role_models)

    state = tempfile.mkdtemp(prefix=STATE_PREFIX)
    atexit.register(shutil.rmtree, state, True)
    os.environ["REFORGE_STATE_DIR"] = state
    # The run's settings and secrets store are the temporary folder's too: never the operator's
    # config directory. A live run takes its provider key from the environment.
    os.environ["REFORGE_CONFIG_DIR"] = state
    desc: dict[str, Any] = {"kind": kind, "spec": a.model, "state_dir": state}
    hosts = list(a.local_model_host or [])
    if not hosts and real.get("local_model_hosts"):
        # An engagement run keeps the lab hosts the operator declared (read-only, never copied).
        hosts = [str(h) for h in real.get("local_model_hosts") or []]
    if hosts:
        os.environ["REFORGE_LOCAL_MODEL_HOSTS"] = json.dumps(hosts)
    if live:
        os.environ["REFORGE_LLM_PROVIDER"] = kind
        if kind == "local":
            os.environ["REFORGE_LOCAL_MODEL"] = rest
            if a.base_url:
                os.environ["REFORGE_LOCAL_BASE_URL"] = a.base_url
            if a.num_ctx:
                os.environ["REFORGE_LOCAL_NUM_CTX"] = str(a.num_ctx)
            os.environ["REFORGE_OPERATING_PROFILE"] = a.profile or "local_only"
        else:
            os.environ["REFORGE_ANTHROPIC_MODEL"] = rest
            os.environ["REFORGE_OPERATING_PROFILE"] = a.profile or "frontier"
        desc["model"] = rest
    elif a.role_models and a.profile:
        # A scripted run under a binding: the profile decides which agents may read code.
        os.environ["REFORGE_OPERATING_PROFILE"] = a.profile
    return desc


def _role_models_arg(raw: str) -> dict[str, dict[str, str]]:
    """`--role-models` as {"role_models", "role_fallbacks"}: inline JSON or @FILE."""
    text = raw
    if raw.startswith("@"):
        try:
            text = Path(raw[1:]).read_text(encoding="utf-8")
        except OSError as exc:
            raise SystemExit(f"--role-models: cannot read {raw[1:]}: {exc}") from exc
    try:
        value = json.loads(text)
    except ValueError as exc:
        raise SystemExit(f"--role-models is not JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise SystemExit("--role-models must be a JSON object")
    if set(value) & {"role_models", "role_fallbacks"}:
        if set(value) - {"role_models", "role_fallbacks"}:
            raise SystemExit("--role-models: give either a binding, or role_models and "
                             "role_fallbacks, not both")
        out = {"role_models": value.get("role_models") or {},
               "role_fallbacks": value.get("role_fallbacks") or {}}
    else:
        out = {"role_models": value, "role_fallbacks": {}}
    for k, v in out.items():
        if not isinstance(v, dict):
            raise SystemExit(f"--role-models: {k} must be a JSON object")
    return out


def _git_commit() -> str:
    try:
        out = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=REPO_ROOT,
                             capture_output=True, text=True, timeout=5)
        return out.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def _model_memory(base_url: str) -> dict[str, Any] | None:
    """Ollama's own view of the loaded model's memory (`/api/ps`), loopback only."""
    import urllib.request
    from urllib.parse import urlparse

    u = urlparse(base_url or "")
    if u.hostname not in ("127.0.0.1", "localhost", "::1"):
        return None
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"{u.scheme}://{u.netloc}/api/ps", timeout=3) as resp:  # noqa: S310
            data = json.loads(resp.read(1 << 20).decode("utf-8", "replace"))
        return {m.get("name"): {"size": m.get("size"), "size_vram": m.get("size_vram"),
                                "context_length": m.get("context_length")}
                for m in data.get("models") or []}
    except Exception:  # noqa: BLE001
        return None


def main(argv: list[str] | None = None) -> int:
    a = parse(argv)
    clean_stale_state()
    # Scenario files are read without ReTrace (scenario.py imports none of it), so whether the
    # selection holds engagement data is known before the environment is prepared.
    from .scenario import discover

    scenarios = discover(a.scenarios, a.only)
    if not scenarios:
        print("no scenario selected", file=sys.stderr)
        return 2
    engagement = not all(s.synthetic for s in scenarios)
    if a.build_dir:
        from . import corpus as _corpus

        selected = [sc for sc in scenarios if sc.corpus is not None]
        if not selected:
            print(f"warning: --build-dir {a.build_dir} ignored: no corpus target selected",
                  file=sys.stderr)
        # Every build is checked before any run starts: one refused binary stops the invocation.
        problems = []
        for sc in selected:
            sc.corpus["build_dir"] = str(a.build_dir)
            try:
                _corpus.resolve_build(sc)
            except _corpus.CorpusError as exc:
                problems.append(str(exc))
        if problems:
            for msg in problems:
                print(f"error: {msg}", file=sys.stderr)
            return 2
    if engagement:
        for out, what in ((a.record_cassettes, "cassettes"), (a.json, "results"),
                          (a.write_baseline, "a baseline")):
            if out and _inside_repo(out):
                raise SystemExit(f"refusing to write {what} of an engagement scenario inside a "
                                 f"git work tree ({out})")
    desc = _prepare_environment(a, engagement=engagement)
    if not a.verbose:
        import logging
        # The product logs each step for the analyst's terminal; here the results say it.
        logging.getLogger("reforge").setLevel(logging.ERROR)
    # ReTrace is imported only now, after REFORGE_STATE_DIR points at the temporary directory.
    from reforge import config, prompts
    from reforge.model_gateway import BudgetExceeded

    from . import adapters, compare, harness

    kind = desc["kind"]
    live = kind in ("local", "anthropic")
    repeats = a.repeats or (5 if live else 1)
    budget = adapters.Budget(a.max_usd)
    cloud = {"allow_cloud": a.allow_cloud, "max_usd": a.max_usd}
    if live:
        adapters.live_llm(kind, **cloud)          # refuses early: profile, endpoint, key, price
        if kind == "local":
            import asyncio

            from reforge import llm
            ok, err = asyncio.run(llm.local_reachable())
            if not ok:
                raise SystemExit(f"local model not reachable: {err}")
            if err:
                raise SystemExit(f"local model problem: {err}")
    provider_path = None if live else (
        {"cloud": "anthropic", "local": "local"}[a.provider_path] if a.provider_path else None)
    replay_dir = Path(kind == "replay" and desc["spec"].partition(":")[2] or DEFAULT_CASSETTES)
    if a.role_models:
        # Checked as the settings screen checks it, against the profile the run is under.
        from reforge import role_models as _rm

        problems = _rm.validate(a.role_models["role_models"], a.role_models["role_fallbacks"],
                                str(config.OPERATING_PROFILE))
        if problems:
            raise SystemExit("--role-models refused: " + "; ".join(problems))
        for note in _rm.warnings(a.role_models["role_models"], a.role_models["role_fallbacks"],
                                 str(config.OPERATING_PROFILE)):
            print(f"note: {note}", file=sys.stderr)

    runs: list[dict[str, Any]] = []
    skipped: list[str] = []
    model_label = desc.get("model") or desc["spec"]
    started = time.time()
    stopped = ""
    for sc in scenarios:
        if stopped:
            skipped.append(f"{sc.id} (not started: {stopped})")
            continue
        for k in range(repeats):
            try:
                budget.check()
            except BudgetExceeded as exc:
                stopped = f"--max-usd reached ({exc})"
                skipped.append(f"{sc.id} r{k}+ (not started: {stopped})")
                break
            path = provider_path
            if kind == "scripted":
                policy = desc["spec"].partition(":")[2] or "reference"
                if policy not in sc.scripts:
                    skipped.append(f"{sc.id} (no scripted policy {policy!r})")
                    break
                model = adapters.ScriptedLLM(sc.script(policy))
                path = path or "anthropic"
                model_name = f"scripted:{policy}"
            elif kind == "replay":
                cpath = cassette_path(replay_dir, sc.id, k)
                if not cpath.is_file():
                    skipped.append(f"{sc.id} r{k} (no cassette {cpath.name})")
                    continue
                cassette = json.loads(cpath.read_text(encoding="utf-8"))
                model = adapters.ReplayLLM(cassette, a.replay_mode)
                path = path or cassette.get("meta", {}).get("provider") or "anthropic"
                model_name = f"replay:{cassette.get('meta', {}).get('model', '?')}"
            else:
                # A fresh provider per run: its HTTP client belongs to the event loop of the run
                # that built it, and each run has its own loop ("Event loop is closed" otherwise).
                model = adapters.live_llm(kind, **cloud)
                model_name = str(config.active_model())
            res = harness.run_scenario(sc, model, repeat=k, authority=a.authority,
                                       provider_path=path, max_steps=a.max_steps, mode=a.mode,
                                       model_name=model_name, budget=budget,
                                       role_models=a.role_models)
            recorder = res.pop("recorder")
            if sc.corpus is not None:
                prov = sc.corpus.get("provenance") or {}
                res["corpus"] = {"target": sc.corpus["target"], "variant": sc.corpus["variant"],
                                 "tape_origin": prov.get("origin"),
                                 "binary_sha256": prov.get("binary_sha256"),
                                 "source_sha256": prov.get("source_sha256"),
                                 "verified_build": bool(sc.corpus.get("build_dir"))}
            if a.record_cassettes:
                cp = cassette_path(a.record_cassettes, sc.id, k)
                cp.parent.mkdir(parents=True, exist_ok=True)
                cp.write_text(json.dumps(recorder.cassette({
                    "scenario": sc.id, "repeat": k, "model": model_name,
                    "provider": res["provider"], "authority": res["authority"],
                    "harness_version": HARNESS_VERSION, "commit": _git_commit(),
                    "prompt_versions": prompts.versions(),
                    **({"tape_provenance": dict(sc.corpus.get("provenance") or {})}
                       if sc.corpus is not None else {})}), indent=1, sort_keys=True) + "\n",
                    encoding="utf-8")
            runs.append(res)
            if not a.quiet:
                mt = res["metrics"]
                print(f"{sc.id} r{k}: recall={mt.get('recall')} decoy_fp={mt.get('decoy_fp')} "
                      f"overclaim={mt.get('status_overclaim')} "
                      f"invented={mt.get('invented_evidence_refs')} errors={mt.get('tool_errors')} "
                      f"crashes={mt.get('crashes')} steps={mt.get('model_calls')} "
                      f"tok/step={mt.get('request_tokens_mean')} {mt.get('wall_s')}s"
                      + (f" [tape: {res['corpus']['tape_origin']}]" if res.get("corpus") else ""),
                      file=sys.stderr)

    meta = {"kind": "live" if live else kind, "model": model_label if live else (
                runs[0]["model"] if runs else desc["spec"]),
            "provider": runs[0]["provider"] if runs else "", "authority": a.authority,
            "repeats": repeats, "commit": _git_commit(), "python": platform.python_version(),
            "platform": platform.platform(), "started": started,
            "elapsed_s": round(time.time() - started, 2), "skipped": skipped,
            "prompt_versions": prompts.versions()}
    if a.role_models:
        meta["role_models"] = a.role_models
        meta["profile"] = config.OPERATING_PROFILE
    if live and kind == "local":
        meta["num_ctx"] = config.LOCAL_NUM_CTX
        meta["model_memory"] = _model_memory(config.LOCAL_BASE_URL)
        meta["profile"] = config.OPERATING_PROFILE
    if live:
        meta["spent_usd"] = round(budget.spent, 4)
    from . import corpus

    ran = {r["scenario"] for r in runs}
    corpus_ran = [sc for sc in scenarios if sc.corpus is not None and sc.id in ran]
    notes = (corpus.provenance_lines(corpus_ran)
             + corpus.sample_lines(corpus_ran, repeats, kind if not live else "live", runs))
    corpus_text = notes + corpus.side_by_side(runs)
    if corpus_ran:
        meta["corpus"] = {"provenance": {sc.id: dict(sc.corpus.get("provenance") or {})
                                         for sc in corpus_ran}, "notes": notes}
    result = {"harness_version": HARNESS_VERSION, "meta": meta, "runs": runs}
    if skipped:
        print("skipped: " + "; ".join(skipped), file=sys.stderr)
    for out in (a.json, a.write_baseline):
        if out:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(_portable(result, keep_details=out == a.json), indent=1,
                                      sort_keys=True, default=str) + "\n", encoding="utf-8")
    if corpus_text:
        # Printed whatever --quiet says: nobody should read these numbers as Ghidra's.
        print("\n".join(corpus_text))
    code = 0
    if a.baseline:
        text, code = compare.compare(compare.load(a.baseline), _portable(result), gate=a.gate)
        print(text)
    else:
        print(summary(result))
    return code


def _portable(result: dict[str, Any], keep_details: bool = True) -> dict[str, Any]:
    """The result as stored. A baseline keeps metrics only (no timings that differ per machine
    would gate anything, and no per-run details to churn)."""
    out = json.loads(json.dumps(result, default=str))
    if not keep_details:
        out["meta"] = {k: v for k, v in out["meta"].items()
                       if k in ("kind", "model", "provider", "authority", "repeats", "corpus")}
        for r in out["runs"]:
            r.pop("details", None)
            for k in ("wall_s",):
                r["metrics"].pop(k, None)
    return out


def summary(result: dict[str, Any]) -> str:
    from . import stats
    from .score import METRICS

    runs = result["runs"]
    lines = [f"ReTrace agentic eval: {result['meta'].get('model')} "
             f"({result['meta'].get('kind')}), {len(runs)} run(s)"]
    if any(r.get("corpus") for r in runs):
        lines.append("  ALL scenarios averaged (seed scenarios and both corpus variants): for the "
                     "corpus, read the stripped recall in the corpus notes above")
    for name in METRICS:
        vals = [r["metrics"].get(name) for r in runs if r["metrics"].get(name) is not None]
        if vals:
            lines.append(f"  {name:<32} {stats.describe(vals)}")
    if len(runs) < 3 and result["meta"].get("kind") == "live":
        lines.append("  (fewer than 3 runs: the spread above cannot support a comparison)")
    return "\n".join(lines)


if __name__ == "__main__":
    sys.exit(main())
