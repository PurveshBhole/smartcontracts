"""patchwarden command-line interface.

Commands:
    patchwarden ingest   --dataset <name> [--output DIR] [--limit N]
    patchwarden tasks    [--dataset <name>] [--show-ground-truth]
    patchwarden analyze  --task TASK [--mode blind|guided] [--file PATH]
    patchwarden detect   --task TASK [--property FILE] [--mode ...] [--replay]
    patchwarden replay   --task TASK --witness FILE [--no-anvil]
    patchwarden exploit-tests --task TASK
    patchwarden doctor
    patchwarden sdg      --task TASK                      Semantic Dependency Graph (Phase 2)
    patchwarden discover --task TASK [--strategy semantic|baseline|random] [--seed N] [--budget N]
                     [--time-limit S] [--reviews FILE]
    patchwarden review   --discovery FILE --reviews FILE  re-classify with validation reviews
    patchwarden evaluate-discovery --discovery FILE       confusion cells vs hidden annotations (evaluation-only)
    patchwarden discovery-demo [--quick]                  controlled-set evaluation + prioritization comparison
    patchwarden external-eval [--time-limit S] [--limit N]  external validation set (frozen rules, benchmark labels)
    patchwarden compare-prioritization --external FILE    strategy comparison on the external set's exhaustive runs
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from patchwarden import __version__
from patchwarden.config import load_config
from patchwarden.errors import PatchWardenError
from patchwarden.logging_utils import setup_logging


def _print_json(obj: dict, compact_keys: list[str] | None = None) -> None:
    clean = {k: v for k, v in obj.items() if not k.startswith("_")}
    print(json.dumps(clean, indent=2, default=str))


def cmd_ingest(cfg, args) -> int:
    from patchwarden.datasets.registry import get_adapter

    out = Path(args.output) if args.output else cfg.tasks_dir
    from patchwarden.datasets.registry import ADAPTERS

    names = [args.dataset] if args.dataset != "all" else list(ADAPTERS)
    reports = []
    for name in names:
        adapter = get_adapter(name, cfg, root=Path(args.dataset_dir) if args.dataset_dir else None)
        rep = adapter.ingest(out, limit=args.limit)
        reports.append(rep.__dict__)
        print(f"[{name}] wrote {rep.tasks_written} task(s), skipped {len(rep.tasks_skipped)} "
              f"-> {out / name}", file=sys.stderr)
    print(json.dumps({"datasets": names, "output": str(out), "reports": reports}, indent=2, default=str))
    return 0


def cmd_tasks(cfg, args) -> int:
    root = cfg.tasks_dir
    datasets = [args.dataset] if args.dataset else [p.name for p in sorted(root.iterdir()) if p.is_dir()] if root.is_dir() else []
    out = {}
    for ds in datasets:
        tl = root / ds / "tasks.json"
        if not tl.is_file():
            continue
        data = json.loads(tl.read_text())
        entry = {"count": len(data["task_ids"]), "task_ids": data["task_ids"][: args.limit]}
        if args.show_ground_truth:
            gi = root / ds / "ground_truth_index.json"
            if gi.is_file():
                entry["ground_truth_index"] = json.loads(gi.read_text())["tasks"]
        out[ds] = entry
    print(json.dumps(out, indent=2, default=str))
    return 0


def cmd_analyze(cfg, args) -> int:
    from patchwarden.pipeline import run_analyze

    res = run_analyze(cfg, args.task, mode=args.mode, file=args.file, out_dir=_out(args))
    status = res["analysis"].get("status")
    print(f"analysis status={status}; written to {res['_path']}", file=sys.stderr)
    _print_json(res)
    return 0 if status == "OK" else 2


def cmd_detect(cfg, args) -> int:
    from patchwarden.pipeline import run_detect

    res = run_detect(cfg, args.task, mode=args.mode, property_file=args.property, file=args.file,
                     contract_name=args.contract, out_dir=_out(args), run_replay=args.replay, depth=args.depth)
    summary = res.get("summary", {})
    print(f"detect: {summary}; results in {res.get('_run_dir')}", file=sys.stderr)
    _print_json(res)
    return 0


def cmd_replay(cfg, args) -> int:
    from patchwarden.pipeline import run_replay

    res = run_replay(cfg, args.task, args.witness, out_dir=_out(args),
                     with_anvil=(False if args.no_anvil else None))
    print(f"replay: {res.get('confirmation')}; written to {res['_path']}", file=sys.stderr)
    _print_json(res)
    return 0 if res.get("confirmation", {}).get("status") == "CONFIRMED" else 3


def cmd_exploit_tests(cfg, args) -> int:
    from patchwarden.pipeline import run_exploit_tests

    res = run_exploit_tests(cfg, args.task, out_dir=_out(args))
    r = res["result"]
    print(f"exploit-tests: status={r['status']} passed={r['passed']} failed={r['failed']}", file=sys.stderr)
    _print_json(res)
    return 0


def cmd_doctor(cfg, args) -> int:
    from patchwarden.toolchain.tools import collect_tool_versions

    info = collect_tool_versions(cfg)
    required = {"forge", "anvil", "cast", "halmos", "z3"}
    missing = [t for t in required if not info["tools"].get(t, {}).get("available")]
    info["required_missing"] = missing
    info["ok"] = not missing
    print(json.dumps(info, indent=2, default=str))
    if missing:
        print(f"MISSING required tools: {missing}. See README 'Installation'.", file=sys.stderr)
    return 0 if not missing else 1


def cmd_demo(cfg, args) -> int:
    from patchwarden.demo import run_demo

    res = run_demo(cfg, out_dir=_out(args), quick=args.quick)
    print(f"demo complete -> {res['_path']}", file=sys.stderr)
    _print_json({k: v for k, v in res.items() if k != "experiments"})
    return 0 if res.get("ok") else 1


def cmd_sdg(cfg, args) -> int:
    from patchwarden.discovery.cli_support import run_sdg

    res = run_sdg(cfg, args.task, mode=args.mode, file=args.file, contract_name=args.contract, out_dir=_out(args))
    print(f"sdg: {len(res['nodes'])} nodes, {len(res['edges'])} edges -> {res['_path']}", file=sys.stderr)
    _print_json(res)
    return 0


def cmd_discover(cfg, args) -> int:
    from patchwarden.discovery.run import run_discovery

    res = run_discovery(cfg, args.task, mode=args.mode, strategy=args.strategy, budget=args.budget, file=args.file,
                        contract_name=args.contract, out_dir=_out(args), replay=not args.no_replay,
                        reviews_file=args.reviews, seed=args.seed, time_limit_s=args.time_limit,
                        time_limit_mode=args.time_limit_mode, exploration=args.explore,
                        exploration_depth=args.explore_depth)
    print(f"discover: {res['summary']['by_conclusion']}; results in {res['_run_dir']}", file=sys.stderr)
    _print_json({k: res[k] for k in ("run_id", "task_id", "contract", "strategy", "seed", "time_limit_s",
                                     "rules_hash", "summary", "artifacts")})
    return 0


def cmd_review(cfg, args) -> int:
    from patchwarden.discovery.run import apply_reviews, load_reviews
    from patchwarden.util.jsonio import read_json, write_json

    res = apply_reviews(read_json(args.discovery), load_reviews(args.reviews))
    out = Path(args.output) if args.output else Path(args.discovery).with_name("discovery_reviewed.json")
    write_json(out, res)
    print(f"review: {res['reviews_applied']} review(s) applied -> {out}", file=sys.stderr)
    _print_json(res["summary"])
    return 0


def cmd_evaluate_discovery(cfg, args) -> int:
    from patchwarden.discovery.evaluate import evaluate_discovery
    from patchwarden.util.jsonio import read_json, write_json

    res = evaluate_discovery(cfg, read_json(args.discovery))
    if args.output:
        write_json(Path(args.output), res)
    _print_json(res)
    print(f"evaluate-discovery: confusion {res['confusion']}; validated {res['validated_confusion']}",
          file=sys.stderr)
    # FP/FN cells are measurements, not tool failures; the exit code reports result integrity only
    return 0 if all(res["global_checks"].values()) else 1


def cmd_discovery_demo(cfg, args) -> int:
    from patchwarden.discovery.demo import run_discovery_demo

    if args.reevaluate:
        from patchwarden.discovery.demo import reevaluate_demo

        res = reevaluate_demo(cfg, Path(args.reevaluate), args.note or "evaluation re-run on saved discovery results")
        print(f"discovery-demo: re-evaluated, {len(res['reevaluation']['changed'])} case(s) changed -> {res['_path']}",
              file=sys.stderr)
        _print_json({k: v for k, v in res.items() if k not in ("examples",)})
        return 0 if res.get("ok") else 1
    res = run_discovery_demo(cfg, out_dir=_out(args), quick=args.quick)
    print(f"discovery demo complete -> {res['_path']}", file=sys.stderr)
    _print_json({k: v for k, v in res.items() if k not in ("examples",)})
    return 0 if res.get("ok") else 1


def cmd_external_eval(cfg, args) -> int:
    from patchwarden.discovery.external import run_external_set

    out = Path(args.output) if args.output else cfg.runs_dir.parent / "phase2_1" / "external"
    if args.reevaluate:
        from patchwarden.discovery.external import reevaluate_external
        from patchwarden.util.jsonio import read_json

        src = read_json(args.reevaluate)
        src["_path"] = args.reevaluate
        res = reevaluate_external(cfg, src, args.note or "evaluation re-run on saved discovery results",
                                  Path(args.reevaluate).with_name("external_reevaluated.json"))
        print(f"external-eval: re-evaluated {res['contracts']} contract(s), {len(res['reevaluation']['changed'])} "
              f"changed -> {res['_path']}", file=sys.stderr)
        _print_json({k: v for k, v in res.items() if k != "rows"})
        return 0
    if args.complete_nonexhaustive:
        from patchwarden.discovery.external import complete_nonexhaustive
        from patchwarden.util.jsonio import read_json

        res = complete_nonexhaustive(cfg, read_json(args.complete_nonexhaustive),
                                     Path(args.complete_nonexhaustive).parent.parent / "external_exhaustive"
                                     if not args.output else out)
        print(f"external-eval: supplement -> {res['_path']}", file=sys.stderr)
        _print_json({k: v for k, v in res.items() if k != "rows"})
        return 0
    res = run_external_set(cfg, out, time_limit_s=args.time_limit, halmos_timeout_s=args.halmos_timeout,
                           limit=args.limit)
    print(f"external-eval: {res['contracts']} contract(s), confusion {res['confusion']} -> {res['_path']}",
          file=sys.stderr)
    _print_json({k: v for k, v in res.items() if k != "rows"})
    return 0


def cmd_compare_prioritization(cfg, args) -> int:
    from patchwarden.discovery.prioritization_eval import compare_external
    from patchwarden.util.jsonio import read_json, write_json

    res = compare_external(read_json(args.external), seeds=range(args.seeds))
    out = Path(args.output) if args.output else Path(args.external).with_name("prioritization_external.json")
    write_json(out, res)
    print(f"compare-prioritization: {len(res['included'])} contract(s) included, {len(res['excluded'])} excluded "
          f"-> {out}", file=sys.stderr)
    _print_json(res)
    return 0


def cmd_bench_build(cfg, args) -> int:
    from patchwarden.bench.build import build

    out = Path(args.output) if args.output else cfg.runs_dir.parent / "phase3" / "benchmark"
    res = build(cfg, out)
    print(f"bench-build: {res['cases']} cases ({res['test_cases']} test) -> {res['manifest']}", file=sys.stderr)
    _print_json(res)
    return 0


def cmd_bench_eval(cfg, args) -> int:
    import sys as _sys

    from patchwarden.bench.evaluate_phase3 import evaluate

    out = Path(args.output) if args.output else cfg.runs_dir.parent / "phase3"
    bench = Path(args.benchmark) if args.benchmark else out / "benchmark"
    res = evaluate(cfg, args.config or "patchwarden.toml", bench, out, old_src=args.old_src,
                   venv_python=args.python or _sys.executable, time_limit_s=args.time_limit,
                   only=args.only.split(",") if args.only else None, resume=not args.no_resume)
    print(f"bench-eval: {res['cases']} cases; new {res['confusion_new']['cells']}; "
          f"old {res['confusion_old']['cells']} -> {res['_path']}", file=_sys.stderr)
    _print_json({k: v for k, v in res.items() if k != "rows"})
    return 0


def cmd_bench31(cfg, args) -> int:
    """Phase 3.1 held-out evaluation: build | freeze | eval | ablation | summarize."""
    import sys as _sys

    from patchwarden.bench import evaluate_phase31 as E
    from patchwarden.util.jsonio import read_json

    repo = Path(__file__).resolve().parent.parent.parent
    out = Path(args.output) if args.output else cfg.runs_dir.parent / "phase3_1"
    bench = Path(args.benchmark) if args.benchmark else out / "benchmark"
    py = args.python or _sys.executable
    if args.action == "build":
        res = E.build31(cfg, bench, repo)
    elif args.action == "freeze":
        if not args.old_src:
            raise SystemExit("bench31 freeze needs --old-src (extracted Phase 3 src/)")
        res = E.freeze(cfg, args.config or "patchwarden.toml", repo, out, Path(args.old_src), bench,
                       {"time_limit_s": args.time_limit, "time_limit_mode": "hard", "exploration": args.explore,
                        "ablation_budget_s": args.ablation_budget, "ablation_strategies": args.strategies.split(","),
                        "random_seeds": [int(x) for x in args.seeds.split(",")], "workers": args.workers}, py)
        res = {k: v for k, v in res.items() if k != "pip_freeze"}
    elif args.action == "eval":
        fr = read_json(out / "freeze_record.json")
        res = E.evaluate31(cfg, args.config or "patchwarden.toml", repo, bench, out, Path(fr["old"]["src"]), py,
                           time_limit_s=fr["settings"]["time_limit_s"], exploration=fr["settings"]["exploration"],
                           workers=fr["settings"]["workers"], resume=not args.no_resume,
                           only=args.only.split(",") if args.only else None)
        res = {k: v for k, v in res.items() if k != "rows"}
    elif args.action == "ablation":
        fr = read_json(out / "freeze_record.json")
        st = fr["settings"]
        manifest = read_json(bench / "manifest.json")
        cases = [c["case_id"] for c in manifest["cases"] if c["subset"] != "natural_out_of_scope"]
        if args.only:
            cases = [c for c in cases if c in args.only.split(",")]
        res = E.ablation31(cfg, out, bench, py, st["ablation_strategies"], st["ablation_budget_s"], cases,
                           random_seeds=tuple(st["random_seeds"]), workers=st["workers"], resume=not args.no_resume,
                           cfg_path=args.config or "patchwarden.toml")
        res = {k: v for k, v in res.items() if k != "runs"}
    elif args.action == "audit":
        from patchwarden.bench import audit31 as A

        dec = Path(args.decisions) if args.decisions else (out / "adjudication_decisions.json"
                                                           if (out / "adjudication_decisions.json").is_file() else None)
        comp = A.completeness31(out, bench)
        E.summarize31(cfg, out, bench)
        if dec:
            E.summarize31(cfg, out, bench, dec)
        A.metrics31(out, bench, dec)
        exp = A.export31(out)
        res = {"completeness": {"evaluation": comp["evaluation"]["by_status"], "ablation": comp["ablation"]["by_status"],
                                "complete": comp["complete"]},
               "decisions": str(dec) if dec else None, "export": exp, "export_verification": A.verify_export(out)}
    else:
        res = E.summarize31(cfg, out, bench, Path(args.decisions) if args.decisions else None)
        res = {k: v for k, v in res.items() if k != "rows"}
    _print_json(res)
    return 0


def _out(args) -> Path | None:
    return Path(args.output) if getattr(args, "output", None) else None


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="patchwarden", description="patchwarden Phase 1 — evidence-guided "
                                "smart-contract vulnerability detection and counterexample confirmation.")
    p.add_argument("--version", action="version", version=f"patchwarden {__version__}")
    p.add_argument("--config", help="path to patchwarden.toml")
    p.add_argument("--log-level", default="INFO")
    sub = p.add_subparsers(dest="command", required=True)

    pi = sub.add_parser("ingest", help="build task manifests from a dataset")
    from patchwarden.datasets.registry import ADAPTERS

    pi.add_argument("--dataset", required=True, choices=[*ADAPTERS, "all"])
    pi.add_argument("--dataset-dir", help="override the dataset clone directory")
    pi.add_argument("--output", help="tasks output directory (default: config paths.tasks_dir)")
    pi.add_argument("--limit", type=int, help="max tasks to ingest")
    pi.set_defaults(func=cmd_ingest)

    pt = sub.add_parser("tasks", help="list ingested tasks")
    pt.add_argument("--dataset")
    pt.add_argument("--limit", type=int, default=50)
    pt.add_argument("--show-ground-truth", action="store_true",
                    help="include dataset labels (evaluation only; never a blind-mode detector input)")
    pt.set_defaults(func=cmd_tasks)

    pa = sub.add_parser("analyze", help="run Slither static/semantic analysis")
    pa.add_argument("--task", required=True)
    pa.add_argument("--mode", default="blind", choices=["blind", "guided"])
    pa.add_argument("--file", help="source file (relative to the task source root) for multi-file tasks")
    pa.add_argument("--output")
    pa.set_defaults(func=cmd_analyze)

    pd = sub.add_parser("detect", help="symbolic property detection (+ optional replay)")
    pd.add_argument("--task", required=True)
    pd.add_argument("--property", help="property JSON file (default: synthesize from analysis)")
    pd.add_argument("--mode", default="blind", choices=["blind", "guided"])
    pd.add_argument("--file", help="source file for multi-file tasks")
    pd.add_argument("--contract", help="contract to analyse (default: the deployable contract)")
    pd.add_argument("--replay", action="store_true", help="replay every counterexample (Foundry + Anvil)")
    pd.add_argument("--depth", type=int, help="override the property's sequence_depth (1-4): all call "
                    "sequences of length 1..depth are checked")
    pd.add_argument("--output")
    pd.set_defaults(func=cmd_detect)

    pr = sub.add_parser("replay", help="confirm a counterexample against the original compiled contract")
    pr.add_argument("--task", help="task reference (default: taken from the witness)")
    pr.add_argument("--witness", required=True, help="witness JSON file produced by detect")
    pr.add_argument("--no-anvil", action="store_true", help="skip the independent Anvil cross-check")
    pr.add_argument("--output")
    pr.set_defaults(func=cmd_replay)

    pe = sub.add_parser("exploit-tests", help="reproduce a dataset's own exploit tests (known-exploit "
                        "reproduction; NOT blind discovery)")
    pe.add_argument("--task", required=True)
    pe.add_argument("--output")
    pe.set_defaults(func=cmd_exploit_tests)

    pdoc = sub.add_parser("doctor", help="check that required external tools are available")
    pdoc.set_defaults(func=cmd_doctor)

    pdm = sub.add_parser("demo", help="run the end-to-end demonstration (Phase 1 cases + Phase 1.1 multi-transaction example)")
    pdm.add_argument("--quick", action="store_true", help="fewer tasks (faster)")
    pdm.add_argument("--output")
    pdm.set_defaults(func=cmd_demo)

    ps = sub.add_parser("sdg", help="build the Semantic Dependency Graph (Phase 2)")
    ps.add_argument("--task", required=True)
    ps.add_argument("--mode", default="blind", choices=["blind", "guided"])
    ps.add_argument("--file")
    ps.add_argument("--contract")
    ps.add_argument("--output")
    ps.set_defaults(func=cmd_sdg)

    pdisc = sub.add_parser("discover", help="infer, prioritize, verify and classify property hypotheses (Phase 2)")
    pdisc.add_argument("--task", required=True)
    pdisc.add_argument("--mode", default="blind", choices=["blind", "guided"])
    pdisc.add_argument("--strategy", default="semantic", choices=["semantic", "cost_aware", "baseline", "random"])
    pdisc.add_argument("--seed", type=int, default=0, help="seed of the random ordering (strategy random)")
    pdisc.add_argument("--budget", type=int, help="check only the top-N ranked candidates")
    pdisc.add_argument("--time-limit", type=float,
                       help="per-contract wall-clock limit in seconds (hard by default, see --time-limit-mode)")
    pdisc.add_argument("--time-limit-mode", choices=["hard", "soft"], default="hard",
                       help="hard: every subprocess is capped at the time remaining and nothing starts after the "
                            "limit (Phase 3.1); soft: only new candidates are refused (Phase 2.1-3 behaviour)")
    pdisc.add_argument("--explore", choices=["semantic", "semantic_cost", "semantic_no_sdg", "deterministic",
                                             "random", "coverage"],
                       help="sequence-level exploration engine with this strategy (Phase 3.1)")
    pdisc.add_argument("--explore-depth", type=int, help="maximum sequence length for --explore (default 3)")
    pdisc.add_argument("--reviews", help="validation reviews file (patchwarden.reviews/1)")
    pdisc.add_argument("--no-replay", action="store_true")
    pdisc.add_argument("--file")
    pdisc.add_argument("--contract")
    pdisc.add_argument("--output")
    pdisc.set_defaults(func=cmd_discover)

    prev = sub.add_parser("review", help="re-classify a discovery result with validation reviews")
    prev.add_argument("--discovery", required=True)
    prev.add_argument("--reviews", required=True)
    prev.add_argument("--output")
    prev.set_defaults(func=cmd_review)

    pev = sub.add_parser("evaluate-discovery", help="compare a discovery result with the task's hidden expectations "
                         "(evaluation-only; reads ground truth)")
    pev.add_argument("--discovery", required=True)
    pev.add_argument("--output")
    pev.set_defaults(func=cmd_evaluate_discovery)

    pdd = sub.add_parser("discovery-demo", help="run the Phase 2.1 discovery evaluation on the controlled examples")
    pdd.add_argument("--quick", action="store_true", help="fewer examples (faster)")
    pdd.add_argument("--reevaluate", metavar="DEMO_JSON", help="re-run only the evaluation of a finished demo "
                     "(no rediscovery); writes discovery_demo_reevaluated.json next to it")
    pdd.add_argument("--note", help="reason recorded with --reevaluate")
    pdd.add_argument("--output")
    pdd.set_defaults(func=cmd_discovery_demo)

    pbb = sub.add_parser("bench-build", help="build the Phase 3 external benchmark (manifest + separate labels)")
    pbb.add_argument("--output", help="output directory (default results/phase3/benchmark)")
    pbb.set_defaults(func=cmd_bench_build)

    pbe = sub.add_parser("bench-eval", help="Phase 3 controlled evaluation: run the new and the old (Phase 2.1) "
                         "framework on identical TEST cases, score with root-cause matching, compare")
    pbe.add_argument("--benchmark", help="benchmark dir (default <output>/benchmark)")
    pbe.add_argument("--old-src", required=True, help="path to the extracted Phase 2.1 src/ (old framework)")
    pbe.add_argument("--python", help="python interpreter for the old framework subprocess (default this one)")
    pbe.add_argument("--time-limit", type=float, default=150, help="per-contract verification time limit (s)")
    pbe.add_argument("--only", help="comma-separated case ids to run (default all TEST cases)")
    pbe.add_argument("--no-resume", action="store_true", help="re-run every case even if an adjudication "
                     "record already exists (default: reuse successful records and re-run only failed/missing)")
    pbe.add_argument("--output", help="output directory (default results/phase3)")
    pbe.set_defaults(func=cmd_bench_eval)

    from patchwarden.repair.cli import add_repair_parser

    add_repair_parser(sub)

    p31 = sub.add_parser("bench31", help="Phase 3.1 held-out evaluation: build the benchmark, freeze the "
                         "implementation, run old vs new, run the live exploration ablation, summarize")
    p31.add_argument("action", choices=["build", "freeze", "eval", "ablation", "summarize", "audit"])
    p31.add_argument("--output", help="output directory (default results/phase3_1)")
    p31.add_argument("--benchmark", help="benchmark dir (default <output>/benchmark)")
    p31.add_argument("--old-src", help="extracted Phase 3 src/ (prior implementation), recorded at freeze")
    p31.add_argument("--python", help="python interpreter for framework subprocesses (default this one)")
    p31.add_argument("--time-limit", type=float, default=240, help="hard per-contract limit for eval (s)")
    p31.add_argument("--explore", default="semantic", help="exploration strategy of the new framework")
    p31.add_argument("--ablation-budget", type=float, default=90, help="hard per-contract budget for the ablation")
    p31.add_argument("--strategies", default="semantic,semantic_cost,semantic_no_sdg,deterministic,random,coverage")
    p31.add_argument("--seeds", default="0,1", help="random-strategy seeds for the ablation")
    p31.add_argument("--workers", type=int, default=2, help="parallel framework runs")
    p31.add_argument("--only", help="comma-separated case ids")
    p31.add_argument("--no-resume", action="store_true")
    p31.add_argument("--decisions", help="author/independent decisions file for summarize")
    p31.set_defaults(func=cmd_bench31)

    pxe = sub.add_parser("external-eval", help="blind discovery on the external validation set (frozen rules), "
                         "then evaluation against the benchmark labels")
    pxe.add_argument("--time-limit", type=float, default=120, help="per-contract verification time limit (s)")
    pxe.add_argument("--halmos-timeout", type=int, default=60, help="per-property Halmos timeout (s)")
    pxe.add_argument("--limit", type=int, help="only the first N selected contracts")
    pxe.add_argument("--output", help="output directory (default results/phase2_1/external)")
    pxe.add_argument("--reevaluate", metavar="EXTERNAL_JSON", help="re-run only the evaluation on a saved "
                     "external.json (no rediscovery); writes external_reevaluated.json next to it")
    pxe.add_argument("--note", help="reason recorded with --reevaluate")
    pxe.add_argument("--complete-nonexhaustive", metavar="EXTERNAL_JSON", help="prioritization supplement: re-run "
                     "without a time limit the contracts whose run left candidates unverified")
    pxe.set_defaults(func=cmd_external_eval)

    pcp = sub.add_parser("compare-prioritization", help="compare semantic, baseline and random orderings on the "
                         "external set's exhaustive runs (benchmark labels)")
    pcp.add_argument("--external", required=True, help="external.json written by external-eval")
    pcp.add_argument("--seeds", type=int, default=20, help="number of random-order seeds")
    pcp.add_argument("--output")
    pcp.set_defaults(func=cmd_compare_prioritization)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    setup_logging(args.log_level)
    try:
        cfg = load_config(args.config)
    except PatchWardenError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2
    try:
        return args.func(cfg, args)
    except PatchWardenError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
