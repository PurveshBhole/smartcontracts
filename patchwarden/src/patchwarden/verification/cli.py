"""``patchwarden repair verify*``: the independent repair verifier on the command line (Phase 5)."""

from __future__ import annotations

import json
import sys
from pathlib import Path


def options_from(args):
    from patchwarden.verification.verifier import VerifierOptions

    return VerifierOptions(depth=args.depth, relational_depth=args.relational_depth,
                           symbolic_relational=not args.no_symbolic_relational, concrete_cases=args.concrete_cases,
                           preservation=not args.no_preservation, relational_timeout_s=args.relational_timeout,
                           solver_timeout=args.solver_timeout, workers=args.workers,
                           keep_workspaces=args.keep_workspaces, seed=args.verify_seed,
                           property_solver_timeout=args.property_solver_timeout,
                           property_timeout_s=args.property_timeout,
                           relational_max_sequences=args.relational_max_sequences or None,
                           test_timeout_s=args.test_timeout)


def verifier_from(cfg, task, args, out_dir: Path, obligation_manifest: str | None = None):
    from patchwarden.discovery.run import load_reviews
    from patchwarden.verification import entry_points as EP
    from patchwarden.verification import manifest as MF
    from patchwarden.verification.verifier import IndependentVerifier

    reviews = load_reviews(args.reviews) if getattr(args, "reviews", None) else []
    epf = getattr(args, "entry_point_reviews", None)
    mpath = obligation_manifest or getattr(args, "obligation_manifest", None)
    return IndependentVerifier(cfg, task, out_dir, options_from(args), reviews=reviews, reviews_file=args.reviews,
                               entry_point_reviews=EP.load_reviews(epf), entry_point_reviews_file=epf,
                               obligation_manifest=MF.load(mpath, task) if mpath else None)


def print_record(rec: dict) -> None:
    c = rec.get("classification") or {}
    print(f"verification {rec['candidate']['id']} ({rec['candidate'].get('provenance')}): {c.get('label')} - "
          f"{c.get('title')}  [{rec.get('runtime_s')} s]")
    print(f"  reason: {c.get('reason')}")
    if c.get("acceptance"):
        cre = c.get("correct_repair_evaluation") or {}
        print(f"  requirement: {(c.get('requirement_validation') or {}).get('status')}; acceptance: {c.get('acceptance')}"
              f"; verified correct repair: {cre.get('verified_correct_repair')}")
    for o in rec.get("obligations") or []:
        print(f"  {o['status']:<11} {o['id']:<44} {o['outcome']}")
    for f in rec.get("feedback") or []:
        print(f"  feedback: {f['text'][:240]}")
    print(f"  record: {rec.get('_path')}")


def cmd_verify(cfg, args) -> int:
    from patchwarden.repair.task import load_repair_task

    task = load_repair_task(args.task)
    out = Path(args.output) if args.output else cfg.runs_dir.parent / "repair_verification"
    v = verifier_from(cfg, task, args, out)
    rc = 0
    for f in args.patched:
        rec = v.verify(Path(f).read_text(encoding="utf-8"), provenance=args.provenance, label=args.label or Path(f).name)
        print_record(rec)
        if args.json:
            print(json.dumps({k: rec[k] for k in ("candidate", "classification", "obligations")}, indent=1, default=str))
        rc = max(rc, 0 if rec["classification"]["label"] == "bounded_verified" else 3)
    return rc if args.strict else 0


def cmd_export(cfg, args) -> int:
    from patchwarden.verification.protocol import export_blinded, load_records

    res = export_blinded(load_records(args.records), args.output, args.key, include_automated=args.include_automated,
                         seed=args.seed, evaluators=args.evaluators)
    print(json.dumps(res, indent=1))
    return 0


def cmd_import(cfg, args) -> int:
    from patchwarden.verification.protocol import import_reviews

    print(json.dumps(import_reviews(args.form, args.key), indent=1))
    return 0


def cmd_adjudication_form(cfg, args) -> int:
    from patchwarden.verification.protocol import adjudication_form, load_records

    print(json.dumps(adjudication_form(load_records(args.records), args.key, args.output), indent=1))
    return 0


BATCH_SCHEMA = "patchwarden.verification_batch/1"


def cmd_batch(cfg, args) -> int:
    """Verify a manifest of candidate patches (patchwarden or external research baselines) with identical options. The
    manifest (``patchwarden.verification_batch/1``) lists ``{"task", "patched", "provenance", "label"}`` entries; the
    provenance is an opaque label (e.g. ``external:<tool>``) that the verifier never interprets."""
    from patchwarden.repair.task import load_repair_task
    from patchwarden.util.jsonio import read_json, write_json

    man = read_json(args.manifest)
    if man.get("schema") != BATCH_SCHEMA:
        raise SystemExit(f"not a {BATCH_SCHEMA} manifest")
    base = Path(args.manifest).resolve().parent
    out = Path(args.output)
    tasks, rows = {}, []
    for i, c in enumerate(man.get("candidates") or []):
        tp = (base / c["task"]).resolve() if not Path(c["task"]).is_absolute() else Path(c["task"])
        pp = (base / c["patched"]).resolve() if not Path(c["patched"]).is_absolute() else Path(c["patched"])
        if str(tp) not in tasks:
            tasks[str(tp)] = load_repair_task(tp)
        task = tasks[str(tp)]
        om = c.get("obligation_manifest")
        om = str((base / om).resolve()) if om and not Path(om).is_absolute() else om
        v = verifier_from(cfg, task, args, out / task.task_id, obligation_manifest=om)
        rec = v.verify(pp.read_text(encoding="utf-8"), provenance=c.get("provenance") or "unspecified",
                       label=c.get("label") or pp.name)
        print_record(rec)
        cl = rec.get("classification") or {}
        rows.append({"index": i, "task": str(tp), "patched": str(pp), "provenance": c.get("provenance"),
                     "candidate_id": rec["candidate"]["id"], "label": cl.get("label"),
                     "acceptance": cl.get("acceptance"), "record": rec.get("_path")})
    write_json(out / "batch_summary.json", {"schema": BATCH_SCHEMA + "#summary", "manifest": str(args.manifest),
                                            "candidates": rows})
    return 0


def cmd_manifest(cfg, args) -> int:
    """Write the explicit obligation manifest of a repair task (before any candidate is verified)."""
    from patchwarden.discovery.run import load_reviews
    from patchwarden.repair.task import load_repair_task
    from patchwarden.util.jsonio import write_json
    from patchwarden.verification import manifest as MF
    from patchwarden.verification.verifier import load_discovery

    task = load_repair_task(args.task)
    m = MF.derive(task, load_discovery(task), load_reviews(args.reviews) if args.reviews else [])
    m["source"] = "explicit"
    write_json(args.output, m)
    print(json.dumps({"manifest": args.output, "required": [r["id"] for r in m["required"]],
                      "regression_candidates": len(m["regression"]["candidates"]),
                      "manifest_sha256": m["manifest_sha256"]}, indent=1))
    return 0


def cmd_score(cfg, args) -> int:
    from patchwarden.util.jsonio import write_json
    from patchwarden.verification.protocol import load_records, score

    s = score(load_records(args.records))
    if args.output:
        write_json(args.output, s)
    print(json.dumps(s, indent=1))
    return 0


def add_verify_flags(p) -> None:
    g = p.add_argument_group("independent verification (Phase 5)")
    g.add_argument("--reviews", help="additional requirement reviews (patchwarden.reviews/1)")
    g.add_argument("--depth", type=int, help="property sequence-depth bound (default: each property's own)")
    g.add_argument("--relational-depth", type=int, default=2)
    g.add_argument("--no-symbolic-relational", action="store_true", help="concrete differential vectors only")
    g.add_argument("--concrete-cases", type=int, default=160)
    g.add_argument("--no-preservation", action="store_true",
                   help="do not run preservation checks (the result can then never be bounded_verified)")
    g.add_argument("--relational-timeout", type=float, default=300.0, help="wall-clock limit per relational sequence")
    g.add_argument("--relational-max-sequences", type=int, default=40,
                   help="cap on symbolically checked relational sequences (0: no cap); sequences beyond the cap are "
                        "recorded as omitted and keep the relational obligation UNKNOWN")
    g.add_argument("--test-timeout", type=float, default=600.0, help="wall-clock limit per regression-test run (s)")
    g.add_argument("--entry-point-reviews", help="patchwarden.entry_point_reviews/1: approvals/rejections of externally "
                                                 "callable functions a patch adds (bound to the patched sha256)")
    g.add_argument("--obligation-manifest", help="explicit patchwarden.obligation_manifest/1 of the task (default: "
                                                 "derived from the task and recorded before verification)")
    g.add_argument("--solver-timeout", default="10s")
    g.add_argument("--workers", type=int, default=3)
    g.add_argument("--keep-workspaces", action="store_true")
    g.add_argument("--verify-seed", type=int, default=0, help="seed of the concrete differential vectors")
    g.add_argument("--property-solver-timeout", help="override every property's solver timeout (e.g. to show that a "
                                                     "timeout is never a proof)")
    g.add_argument("--property-timeout", type=int, help="override every property's per-sequence wall-clock limit (s)")


def register(rs) -> None:
    p = rs.add_parser("verify", help="Phase 5: independently verify patched source(s) against a repair task")
    p.add_argument("--task", required=True, help="repair task (patchwarden.repair_task/1)")
    p.add_argument("--patched", nargs="+", required=True, help="patched source file(s) of the task's contract")
    p.add_argument("--provenance", default="unspecified",
                   help="opaque label of the candidate source, e.g. patchwarden:scripted, external:<tool>, reference")
    p.add_argument("--label")
    p.add_argument("--output", help="records directory (default results/repair_verification)")
    p.add_argument("--json", action="store_true")
    p.add_argument("--strict", action="store_true", help="exit 3 unless every candidate is bounded_verified")
    add_verify_flags(p)
    p.set_defaults(func=cmd_verify)

    p = rs.add_parser("verify-export-blind", help="export verification records for blinded human adjudication")
    p.add_argument("--records", nargs="+", required=True, help="verification.json files or directories")
    p.add_argument("--output", required=True, help="package directory given to reviewers")
    p.add_argument("--key", required=True, help="key file (blinded id -> record); keep it away from reviewers")
    p.add_argument("--include-automated", action="store_true", help="show the automated verdicts (unblinded verdicts)")
    p.add_argument("--seed", type=int)
    p.add_argument("--evaluators", type=int, default=2, help="number of separate evaluator forms (at least 2)")
    p.set_defaults(func=cmd_export)

    p = rs.add_parser("verify-adjudication-form", help="write the adjudicator's form for disagreeing reviews")
    p.add_argument("--records", nargs="+", required=True)
    p.add_argument("--key", required=True)
    p.add_argument("--output", required=True)
    p.set_defaults(func=cmd_adjudication_form)

    p = rs.add_parser("obligation-manifest", help="write the explicit obligation manifest of a repair task")
    p.add_argument("--task", required=True)
    p.add_argument("--reviews")
    p.add_argument("--output", required=True)
    p.set_defaults(func=cmd_manifest)

    p = rs.add_parser("verify-batch", help="verify a manifest of candidate patches (patchwarden or external baselines)")
    p.add_argument("--manifest", required=True, help="patchwarden.verification_batch/1 manifest")
    p.add_argument("--output", required=True)
    add_verify_flags(p)
    p.set_defaults(func=cmd_batch)

    p = rs.add_parser("verify-import-reviews", help="merge ONE evaluator's completed blinded review form into the "
                                                     "records (a separate entry per evaluator)")
    p.add_argument("--form", required=True)
    p.add_argument("--key", required=True)
    p.set_defaults(func=cmd_import)

    p = rs.add_parser("verify-score", help="score records: automated verification, independently adjudicated "
                                            "correctness and unresolved cases, kept apart")
    p.add_argument("--records", nargs="+", required=True)
    p.add_argument("--output")
    p.set_defaults(func=cmd_score)


if __name__ == "__main__":  # pragma: no cover
    sys.exit("use: patchwarden repair verify ...")
