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
with --profile (local default: local_only). Cloud needs --allow-cloud and a --max-usd ceiling.
"""
from __future__ import annotations

import argparse
import atexit
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import HARNESS_VERSION
from .scenario import EVALS_DIR, REPO_ROOT

DEFAULT_CASSETTES = EVALS_DIR / "cassettes" / "scripted"


def _slug(text: str) -> str:
    return "".join(ch if ch.isalnum() or ch in "-._" else "-" for ch in text).strip("-")


def cassette_path(directory: Path, scenario_id: str, repeat: int) -> Path:
    return Path(directory) / f"{scenario_id.replace('/', '__')}.r{repeat}.json"


def _inside_repo(path: Path) -> bool:
    try:
        return Path(path).resolve().is_relative_to(REPO_ROOT)
    except (OSError, ValueError):
        return False


def parse(argv: Optional[List[str]] = None) -> argparse.Namespace:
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
    ap.add_argument("--max-steps", type=int)
    ap.add_argument("--replay-mode", choices=("strict", "sequence"), default="sequence")
    ap.add_argument("--json", type=Path, help="write the results here")
    ap.add_argument("--baseline", type=Path, help="compare with this results file")
    ap.add_argument("--gate", action="store_true", help="exit 1 when a gated metric got worse")
    ap.add_argument("--write-baseline", type=Path, help="write the results as a baseline")
    ap.add_argument("--record-cassettes", type=Path, help="write one cassette per run here")
    ap.add_argument("--allow-cloud", action="store_true", help="permit a cloud model")
    ap.add_argument("--max-usd", type=float, help="spend ceiling for the whole invocation")
    ap.add_argument("--profile", choices=("local_only", "hybrid", "frontier"),
                    help="operating profile for a live model")
    ap.add_argument("--base-url", help="local model endpoint (default: settings default)")
    ap.add_argument("--num-ctx", type=int, help="local context window (num_ctx)")
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--verbose", action="store_true", help="show ReTrace's own log lines")
    return ap.parse_args(argv)


def _prepare_environment(a: argparse.Namespace) -> Dict[str, Any]:
    """Environment for ReTrace, set before it is imported. Returns the model description."""
    state = tempfile.mkdtemp(prefix="retrace-evals-state-")
    atexit.register(shutil.rmtree, state, True)
    os.environ["REFORGE_STATE_DIR"] = state
    kind, _, rest = a.model.partition(":")
    desc: Dict[str, Any] = {"kind": kind, "spec": a.model, "state_dir": state}
    if kind in ("local", "anthropic"):
        if not rest:
            raise SystemExit(f"--model {kind}:<model> needs a model name")
        os.environ["REFORGE_LLM_PROVIDER"] = kind
        if kind == "local":
            os.environ["REFORGE_LOCAL_MODEL"] = rest
            if a.base_url:
                os.environ["REFORGE_LOCAL_BASE_URL"] = a.base_url
            if a.num_ctx:
                os.environ["REFORGE_LOCAL_NUM_CTX"] = str(a.num_ctx)
            os.environ["REFORGE_OPERATING_PROFILE"] = a.profile or "local_only"
        else:
            if not a.allow_cloud:
                raise SystemExit("a cloud model needs --allow-cloud (and --max-usd)")
            if a.max_usd is None:
                raise SystemExit("a cloud model needs a spend ceiling: --max-usd")
            os.environ["REFORGE_ANTHROPIC_MODEL"] = rest
            os.environ["REFORGE_OPERATING_PROFILE"] = a.profile or "frontier"
        desc["model"] = rest
    elif kind not in ("scripted", "replay"):
        raise SystemExit(f"unknown --model {a.model!r}")
    return desc


def _git_commit() -> str:
    try:
        out = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=REPO_ROOT,
                             capture_output=True, text=True, timeout=5)
        return out.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def _model_memory(base_url: str) -> Optional[Dict[str, Any]]:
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


def main(argv: Optional[List[str]] = None) -> int:
    a = parse(argv)
    desc = _prepare_environment(a)
    if not a.verbose:
        import logging
        # The product logs each step for the analyst's terminal; here the results say it.
        logging.getLogger("reforge").setLevel(logging.ERROR)
    # ReTrace is imported only now, after REFORGE_STATE_DIR points at the temporary directory.
    from reforge import config, prompts

    from . import adapters, compare, harness
    from .scenario import discover

    kind = desc["kind"]
    live = kind in ("local", "anthropic")
    scenarios = discover(a.scenarios, a.only)
    if not scenarios:
        print("no scenario selected", file=sys.stderr)
        return 2
    repeats = a.repeats or (5 if live else 1)
    if a.record_cassettes and _inside_repo(a.record_cassettes) and not all(
            s.synthetic for s in scenarios):
        raise SystemExit("refusing to write cassettes of a non-synthetic (engagement) scenario "
                         "inside the repository")
    for out in (a.json, a.write_baseline):
        if out and _inside_repo(out) and not all(s.synthetic for s in scenarios):
            raise SystemExit("refusing to write results of an engagement scenario inside the "
                             "repository")

    budget = adapters.Budget(a.max_usd)
    if live:
        adapters.live_llm(kind)                  # refuses early: profile, endpoint, key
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

    runs: List[Dict[str, Any]] = []
    skipped: List[str] = []
    model_label = desc.get("model") or desc["spec"]
    started = time.time()
    for sc in scenarios:
        for k in range(repeats):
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
                model = adapters.live_llm(kind)
                model_name = str(config.active_model())
            res = harness.run_scenario(sc, model, repeat=k, authority=a.authority,
                                       provider_path=path, max_steps=a.max_steps, mode=a.mode,
                                       model_name=model_name, budget=budget)
            recorder = res.pop("recorder")
            if a.record_cassettes:
                cp = cassette_path(a.record_cassettes, sc.id, k)
                cp.parent.mkdir(parents=True, exist_ok=True)
                cp.write_text(json.dumps(recorder.cassette({
                    "scenario": sc.id, "repeat": k, "model": model_name,
                    "provider": res["provider"], "authority": res["authority"],
                    "harness_version": HARNESS_VERSION, "commit": _git_commit(),
                    "prompt_versions": prompts.versions()}), indent=1, sort_keys=True) + "\n",
                    encoding="utf-8")
            runs.append(res)
            if not a.quiet:
                mt = res["metrics"]
                print(f"{sc.id} r{k}: recall={mt.get('recall')} decoy_fp={mt.get('decoy_fp')} "
                      f"overclaim={mt.get('status_overclaim')} "
                      f"invented={mt.get('invented_evidence_refs')} errors={mt.get('tool_errors')} "
                      f"crashes={mt.get('crashes')} steps={mt.get('model_calls')} "
                      f"tok/step={mt.get('request_tokens_mean')} {mt.get('wall_s')}s",
                      file=sys.stderr)

    meta = {"kind": "live" if live else kind, "model": model_label if live else (
                runs[0]["model"] if runs else desc["spec"]),
            "provider": runs[0]["provider"] if runs else "", "authority": a.authority,
            "repeats": repeats, "commit": _git_commit(), "python": platform.python_version(),
            "platform": platform.platform(), "started": started,
            "elapsed_s": round(time.time() - started, 2), "skipped": skipped,
            "prompt_versions": prompts.versions()}
    if live and kind == "local":
        meta["num_ctx"] = config.LOCAL_NUM_CTX
        meta["model_memory"] = _model_memory(config.LOCAL_BASE_URL)
        meta["profile"] = config.OPERATING_PROFILE
    if live:
        meta["spent_usd"] = round(budget.spent, 4)
    result = {"harness_version": HARNESS_VERSION, "meta": meta, "runs": runs}
    if skipped:
        print("skipped: " + "; ".join(skipped), file=sys.stderr)
    for out in (a.json, a.write_baseline):
        if out:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(_portable(result, keep_details=out == a.json), indent=1,
                                      sort_keys=True, default=str) + "\n", encoding="utf-8")
    code = 0
    if a.baseline:
        text, code = compare.compare(compare.load(a.baseline), _portable(result), gate=a.gate)
        print(text)
    else:
        print(summary(result))
    return code


def _portable(result: Dict[str, Any], keep_details: bool = True) -> Dict[str, Any]:
    """The result as stored. A baseline keeps metrics only (no timings that differ per machine
    would gate anything, and no per-run details to churn)."""
    out = json.loads(json.dumps(result, default=str))
    if not keep_details:
        out["meta"] = {k: v for k, v in out["meta"].items()
                       if k in ("kind", "model", "provider", "authority", "repeats")}
        for r in out["runs"]:
            r.pop("details", None)
            for k in ("wall_s", "cpu_s"):
                r["metrics"].pop(k, None)
    return out


def summary(result: Dict[str, Any]) -> str:
    from . import stats
    from .score import METRICS

    runs = result["runs"]
    lines = [f"ReTrace agentic eval: {result['meta'].get('model')} "
             f"({result['meta'].get('kind')}), {len(runs)} run(s)"]
    for name in METRICS:
        vals = [r["metrics"].get(name) for r in runs if r["metrics"].get(name) is not None]
        if vals:
            lines.append(f"  {name:<32} {stats.describe(vals)}")
    if len(runs) < 3 and result["meta"].get("kind") == "live":
        lines.append("  (fewer than 3 runs: the spread above cannot support a comparison)")
    return "\n".join(lines)


if __name__ == "__main__":
    sys.exit(main())
