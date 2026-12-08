"""``patchwarden repair`` command group (Phase 4, Tasks 1 and 7).

    patchwarden repair models     [--base-url URL] [--settings FILE] [--json]
    patchwarden repair configure  [--settings FILE] [--base-url URL] [--default-model TAG | --select | --clear-default]
                              [--temperature F] [--num-ctx N] [--seed N] [--num-predict N] [--timeout S]
                              [--for-model TAG] [--show]
    patchwarden repair status     [--settings FILE] [--base-url URL]
    patchwarden repair task       --discovery FILE --candidate ID --output FILE [--research-unreviewed] [--tests FILE ...]
    patchwarden repair localize   --task FILE [--mode MODE] [--output FILE]
    patchwarden repair run        --task FILE --provider ollama --model TAG | --provider scripted --script FILE
                              [--localization MODE] [--max-attempts N] [--inference-budget S] [--validation-budget S]
                              [--total-budget S] [--no-symbolic] [--output DIR] [--non-interactive]
    patchwarden repair inspect    RUN_DIR [--attempt N] [--diff] [--feedback] [--prompt]
    patchwarden repair ablation   --tasks FILE [FILE ...] --provider ... [--model TAG] [--configs a,b,...] --output DIR
    patchwarden repair demo       [--provider scripted|ollama] [--model TAG] [--output DIR] [--cases a,b]

A model is always established explicitly (``--model``, ``--model default`` or an interactive choice) before
any patch generation; nothing is ever downloaded.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from patchwarden.errors import PatchWardenError


def _settings(args, must_exist: bool = True):
    from patchwarden.repair.llm.settings import load_settings

    s = load_settings(getattr(args, "settings", None), must_exist=must_exist)
    if getattr(args, "base_url", None):
        s.base_url = args.base_url
    return s


def _out(obj) -> None:
    print(json.dumps(obj, indent=2, default=str))


def _apply_option_flags(opts, args) -> dict:
    over = {}
    for k in ("temperature", "num_ctx", "seed", "num_predict"):
        v = getattr(args, k, None)
        if v is not None:
            over[k] = v
    if getattr(args, "timeout", None) is not None:
        over["timeout_s"] = args.timeout
    return over


# ------------------------------------------------------------------------------------------- models/status
def cmd_models(cfg, args) -> int:
    from patchwarden.repair.llm.select import describe

    s = _settings(args)
    c = s.client()
    chk = c.check()
    if not chk["reachable"]:
        print(f"Ollama server not reachable at {s.base_url}: {chk['error']}", file=sys.stderr)
        return 3
    models = c.list_models()
    if args.json:
        _out({"base_url": s.base_url, "server_version": chk["version"], "default_model": s.default_model,
              "models": [m.as_dict() for m in models]})
        return 0
    print(f"Ollama {chk['version']} at {s.base_url}: {len(models)} installed model(s)")
    for m in models:
        mark = "  (saved default)" if m.name == s.default_model else ""
        print(f"  {describe(m)}{mark}")
    if not models:
        print("  (none) - install one yourself, e.g. `ollama pull qwen2.5-coder:7b`; patchwarden never downloads models")
    return 0


def cmd_status(cfg, args) -> int:
    s = _settings(args)
    chk = s.client().check()
    _out({"settings": s.as_dict(), "connectivity": chk})
    return 0 if chk["reachable"] else 3


def cmd_configure(cfg, args) -> int:
    from patchwarden.repair.llm.select import choose_interactively
    from patchwarden.repair.llm.settings import default_settings_path, save_settings

    s = _settings(args, must_exist=False)
    changed = bool(args.base_url)
    if args.clear_default:
        s.default_model, changed = None, True
    if args.default_model or args.select:
        c = s.client()
        chk = c.check()
        if not chk["reachable"]:
            raise PatchWardenError(f"cannot verify the model: Ollama server not reachable at {s.base_url} ({chk['error']})")
        models = c.list_models()
        if args.select:
            if not sys.stdin.isatty():
                raise PatchWardenError("--select needs an interactive terminal; use --default-model TAG instead")
            m = choose_interactively(models, s.default_model, input, print)
        else:
            m = c.find_model(args.default_model, models)
            if m is None:
                raise PatchWardenError(f"model {args.default_model!r} is not installed on {s.base_url}; installed: "
                                 f"{', '.join(x.name for x in models) or '(none)'}. patchwarden never downloads models")
        s.default_model, changed = m.name, True
    over = _apply_option_flags(s.options, args)
    if over:
        if args.for_model:
            s.models[args.for_model] = {**s.models.get(args.for_model, {}), **over}
        else:
            s.options = s.options.merged(over)
        changed = True
    if changed:
        path = save_settings(s, args.settings or s.path or default_settings_path())
        print(f"saved {path}")
    if args.show or not changed:
        _out(s.as_dict())
    return 0


# ------------------------------------------------------------------------------------------- task / localize
def cmd_task(cfg, args) -> int:
    from patchwarden.repair.task import build_repair_task, save_repair_task

    t = build_repair_task(cfg, args.discovery, args.candidate, research_unreviewed=args.research_unreviewed,
                          regression_tests=args.tests or [], require_eligible=not args.record_ineligible)
    save_repair_task(t, args.output)
    _out({"repair_task": args.output, "eligibility": t.eligibility.model_dump(mode="json"),
          "requirement": t.requirement, "contract": t.contract, "compiler": t.compiler})
    return 0 if t.eligibility.eligible else 4


def _establish(args, interactive: bool):
    from patchwarden.repair.llm.select import establish_model

    s = _settings(args)
    sel = establish_model(s, args.model, interactive=interactive)
    over = _apply_option_flags(sel.inference_options(), args)
    if over:
        sel.options = sel.inference_options().merged(over).as_dict()
    return s, sel


def cmd_localize(cfg, args) -> int:
    from patchwarden.repair.localize import FaultLocalizer
    from patchwarden.repair.task import load_repair_task
    from patchwarden.repair.workspace import analyze_text
    from patchwarden.util.jsonio import write_json

    t = load_repair_task(args.task)
    base = Path(args.output).resolve().parent / (Path(args.output).stem + "_ws") if args.output else \
        cfg.runs_dir / "repair_localize"
    contract, sdg, *_ = analyze_text(cfg, base, t.task_id, t.source_file, t.source_text, t.contract)
    reranker, records = None, []
    if args.mode == "combined_rerank":
        from patchwarden.repair.patch import make_reranker

        s, sel = _establish(args, interactive=sys.stdin.isatty() and not args.non_interactive)
        reranker = make_reranker(s.client(), sel, records)
    loc = FaultLocalizer(contract, sdg, t.source_text, t.source_file, args.mode).localize(t, reranker)
    d = {**loc.as_dict(), "rerank_records": records}
    if args.output:
        write_json(args.output, d)
    print(f"localization ({loc.mode}, heuristic ranking) for {t.requirement.get('id')}: violated "
          f"{loc.violated_variables}, relevant {loc.relevant_variables}")
    for c in loc.candidates:
        r = c.function_region
        print(f"  {c.id}  {c.score:.3f}  {c.fault_class:28} {c.function} lines {r.start_line}-{r.end_line} "
              f"focus {c.focus_lines} steps {c.cex_steps}")
        for why in c.rationale[:3]:
            print(f"        - {why}")
    return 0


# ------------------------------------------------------------------------------------------- run
def _generator(cfg, args, records_sink: list | None = None):
    from patchwarden.repair.patch import OllamaPatchGenerator, ScriptedPatchGenerator, make_reranker

    if args.provider == "scripted":
        if not args.script:
            raise PatchWardenError("--provider scripted needs --script FILE")
        return ScriptedPatchGenerator.from_file(args.script), None
    if args.provider != "ollama":
        raise PatchWardenError(f"unknown provider {args.provider!r} (ollama | scripted)")
    interactive = sys.stdin.isatty() and not args.non_interactive
    s, sel = _establish(args, interactive)
    client = s.client()
    gen = OllamaPatchGenerator(client, sel, structured_retries=s.structured_retries)
    print(f"model established: {sel.name} ({(sel.digest or '')[:12]}) selected by {sel.selected_by}; options "
          f"{json.dumps(sel.options)}", file=sys.stderr)
    return gen, (lambda recs, deadline=None: make_reranker(client, sel, recs, deadline=deadline))


def _budget(args):
    from patchwarden.repair.loop import RepairBudget

    return RepairBudget(max_attempts=args.max_attempts, inference_s=args.inference_budget,
                        validation_s=args.validation_budget, total_s=args.total_budget)


def cmd_run(cfg, args) -> int:
    from patchwarden.repair.loop import RepairLoop
    from patchwarden.repair.task import load_repair_task

    t = load_repair_task(args.task)
    if not t.eligibility.eligible:
        raise PatchWardenError("the repair task is not eligible: " + "; ".join(t.eligibility.reasons))
    gen, rerank_factory = _generator(cfg, args)  # the model is established BEFORE any generation
    out = Path(args.output) if args.output else cfg.runs_dir.parent / "repair_runs"
    verifier = None
    if getattr(args, "verify", False):
        from patchwarden.verification.cli import verifier_from

        v = verifier_from(cfg, t, args, out / "verification")
        prov = "patchwarden:" + str(gen.describe().get("provider")) + (
            f":{gen.describe().get('model')}" if gen.describe().get("model") else "")
        verifier = lambda text, label: v.verify(text, provenance=prov, label=label)  # noqa: E731
    res = RepairLoop(cfg, t, gen, out, localization_mode=args.localization, budget=_budget(args),
                     symbolic=not args.no_symbolic, reranker_factory=rerank_factory, verifier=verifier).run()
    _print_run(res)
    return 0 if res.get("final_status") in ("provisionally_repaired", "inconclusive", "not_repaired") else 5


def _print_run(res: dict) -> None:
    print(f"repair run {res['run_id']}: {res.get('final_status')} (provisional); classification "
          f"{res.get('final_classification')}  [{res.get('wall_s')} s]")
    print(f"  generator: {json.dumps(res.get('generator'))[:200]}")
    for a in res.get("attempts") or []:
        print(f"  attempt {a['attempt']}: {a.get('status')}" + (f" at {a['failed_stage']}" if a.get("failed_stage") else "")
              + (f" (duplicate of {a['duplicate_of']})" if a.get("duplicate_of") else "")
              + (f" - {a.get('error')}" if a.get("error") else ""))
    if res.get("best_candidate"):
        print(f"  best candidate: attempt {res['best_candidate']['attempt']} ({res['best_candidate']['status']}); diff "
              f"{Path(res['run_dir']) / res['best_candidate']['diff_file']}")
    print(f"  result: {res.get('_path')}")


# ------------------------------------------------------------------------------------------- inspect
def cmd_inspect(cfg, args) -> int:
    from patchwarden.util.jsonio import read_json

    rd = Path(args.run_dir)
    res = read_json(rd / "repair_result.json")
    if args.attempt is None:
        _print_run({**res, "_path": str(rd / "repair_result.json")})
        loc = res.get("localization") or {}
        print(f"  localization ({loc.get('mode')}): " + ", ".join(f"{c['id']} {c['function']} {c['class']} {c['score']}"
                                                                for c in loc.get("candidates") or []))
        return 0
    ad = rd / "attempts" / f"{args.attempt:02d}"
    att = read_json(ad / "attempt.json")
    _out(att)
    if args.diff and (ad / "patch.diff").is_file():
        print((ad / "patch.diff").read_text())
    if args.feedback and (ad / "feedback.json").is_file():
        _out(read_json(ad / "feedback.json"))
    if args.prompt and (ad / "prompt.json").is_file():
        for m in read_json(ad / "prompt.json").get("messages") or []:
            print(f"--- {m['role']} ---\n{m['content']}")
    if (ad / "validation.json").is_file():
        v = read_json(ad / "validation.json")
        for s in v["stages"]:
            print(f"  {s['name']:22} {s['status']:8} {s['summary'][:160]}")
    return 0


# ------------------------------------------------------------------------------------------- ablation / demo
def cmd_ablation(cfg, args) -> int:
    from patchwarden.repair.ablation import run_ablation

    gen, rerank_factory = _generator(cfg, args)
    res = run_ablation(cfg, args.tasks, gen, Path(args.output), configs=args.configs.split(","), budget=_budget(args),
                       symbolic=not args.no_symbolic, reranker_factory=rerank_factory,
                       labels_file=args.labels)
    _out({k: v for k, v in res.items() if k != "runs"})
    return 0


def cmd_demo(cfg, args) -> int:
    from patchwarden.repair.demo import run_demo

    gen_factory = None
    if args.provider == "ollama":
        def gen_factory():
            return _generator(cfg, args)
    res = run_demo(cfg, Path(args.output), provider=args.provider, generator_factory=gen_factory,
                   cases=args.cases.split(",") if args.cases else None, budget=_budget(args),
                   symbolic=not args.no_symbolic)
    _out({k: v for k, v in res.items() if k != "cases"})
    for c in res.get("cases") or []:
        print(f"  {c['case']:28} {c.get('outcome')}")
    return 0


# ------------------------------------------------------------------------------------------- parser
def _model_flags(p) -> None:
    p.add_argument("--settings", help="repair settings TOML (default: $patchwarden_REPAIR_CONFIG or "
                                      "~/.config/patchwarden/repair.toml)")
    p.add_argument("--base-url", help="Ollama server URL (default from settings, else http://127.0.0.1:11434)")


def _infer_flags(p) -> None:
    p.add_argument("--temperature", type=float)
    p.add_argument("--num-ctx", type=int, dest="num_ctx", help="context length (tokens)")
    p.add_argument("--seed", type=int, help="sampling seed (where the model supports it)")
    p.add_argument("--num-predict", type=int, dest="num_predict", help="output token limit")
    p.add_argument("--timeout", type=float, help="inference timeout per request (s)")


def _run_flags(p) -> None:
    _model_flags(p)
    _infer_flags(p)
    p.add_argument("--provider", default="ollama", choices=["ollama", "scripted"])
    p.add_argument("--model", help="installed Ollama model tag, or 'default' for the saved default; omitted: "
                                   "interactive choice (terminal only)")
    p.add_argument("--script", help="scripted proposals (JSON) for --provider scripted")
    p.add_argument("--non-interactive", action="store_true", help="never prompt (benchmark runs)")
    p.add_argument("--max-attempts", type=int, default=4)
    p.add_argument("--inference-budget", type=float, default=1800.0, help="total model time (s)")
    p.add_argument("--validation-budget", type=float, default=2400.0, help="total compile/test/symbolic time (s)")
    p.add_argument("--total-budget", type=float, default=3600.0, help="total repair time (s)")
    p.add_argument("--no-symbolic", action="store_true", help="skip the symbolic stages (results stay inconclusive)")


def add_repair_parser(sub) -> None:
    from patchwarden.repair.localize import MODES

    pr = sub.add_parser("repair", help="Phase 4: fault localization and SLM patch generation with a local Ollama "
                                       "model (provisional repairs)")
    rs = pr.add_subparsers(dest="repair_command", required=True)

    p = rs.add_parser("models", help="list the models installed on the Ollama server")
    _model_flags(p)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_models)

    p = rs.add_parser("status", help="show the effective settings and check connectivity")
    _model_flags(p)
    p.set_defaults(func=cmd_status)

    p = rs.add_parser("configure", help="save the base URL, a default model and inference options")
    _model_flags(p)
    _infer_flags(p)
    p.add_argument("--default-model", help="installed model to save as the default (verified on the server)")
    p.add_argument("--select", action="store_true", help="choose the default model interactively")
    p.add_argument("--clear-default", action="store_true")
    p.add_argument("--for-model", help="apply the inference options to this model only")
    p.add_argument("--show", action="store_true")
    p.set_defaults(func=cmd_configure)

    p = rs.add_parser("task", help="build a repair task from a discovery record (checks eligibility)")
    p.add_argument("--discovery", required=True, help="discovery.json of a blind discovery run")
    p.add_argument("--candidate", required=True, help="candidate id of the confirmed violation")
    p.add_argument("--output", required=True)
    p.add_argument("--research-unreviewed", action="store_true",
                   help="RESEARCH ONLY: admit replay-confirmed violations of unreviewed hypotheses (provisional)")
    p.add_argument("--tests", nargs="*", help="Foundry regression / legitimate-functionality test files")
    p.add_argument("--record-ineligible", action="store_true", help="write the task even if it is not eligible")
    p.set_defaults(func=cmd_task)

    p = rs.add_parser("localize", help="rank suspicious source regions for a repair task")
    p.add_argument("--task", required=True)
    p.add_argument("--mode", default="combined", choices=list(MODES))
    p.add_argument("--output")
    _run_flags(p)
    p.set_defaults(func=cmd_localize)

    p = rs.add_parser("run", help="generate and preliminarily validate patches (bounded feedback loop)")
    p.add_argument("--task", required=True)
    p.add_argument("--localization", default="combined", choices=list(MODES))
    p.add_argument("--output", help="runs directory (default results/repair_runs)")
    _run_flags(p)
    p.add_argument("--verify", action="store_true", help="Phase 5: accept a candidate only if the INDEPENDENT "
                   "verifier finds every configured bounded obligation satisfied; its feedback guides the next attempt")
    from patchwarden.verification.cli import add_verify_flags

    add_verify_flags(p)
    p.set_defaults(func=cmd_run)

    p = rs.add_parser("inspect", help="show a repair run, or one attempt's validation/feedback/diff/prompt")
    p.add_argument("run_dir")
    p.add_argument("--attempt", type=int)
    p.add_argument("--diff", action="store_true")
    p.add_argument("--feedback", action="store_true")
    p.add_argument("--prompt", action="store_true")
    p.set_defaults(func=cmd_inspect)

    p = rs.add_parser("ablation", help="run the localization configurations under identical budgets")
    p.add_argument("--tasks", nargs="+", required=True)
    p.add_argument("--configs", default="none,static,counterexample,combined,combined_rerank")
    p.add_argument("--labels", help="evaluation-only labels (JSON) for localization accuracy; never shown to the "
                                    "localizer or the model")
    p.add_argument("--output", required=True)
    _run_flags(p)
    p.set_defaults(func=cmd_ablation)

    p = rs.add_parser("demo", help="Phase 4 demonstrations on local examples")
    p.add_argument("--output", required=True)
    p.add_argument("--cases", help="comma-separated subset of the demo cases")
    _run_flags(p)
    p.set_defaults(func=cmd_demo)

    from patchwarden.verification.cli import register as _register_verify  # Phase 5: independent verification

    _register_verify(rs)
