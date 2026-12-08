"""Conservative classification of Halmos outcomes into patchwarden result categories.

    VIOLATED        a violating execution was established (a validated counterexample model on
                    the main property check).
    PROVED_BOUNDED  the bounded model was completely explored and no violation exists, AND every
                    required non-vacuity cover is reachable, AND nothing in the run, the outcome,
                    or the modelled behaviour signals incompleteness.
    UNKNOWN         everything else.

``PROVED_BOUNDED`` is never produced when any of the following holds (Phase 1.1 hardening):

* the Halmos process timed out, was interrupted (signal / abnormal exit code), crashed
  (Python traceback) or reported a run-level error;
* a *global* warning (e.g. a ``setUp()`` loop bound, an internal error) or a per-test warning
  signals incomplete or unfaithful exploration — including code-less warnings such as
  ``incomplete execution due to the specified limit: --width/--depth``. Any warning that is not
  on a short allowlist of known-benign Halmos 0.3.3 messages counts as incompleteness;
* the outcome reports bounded loops or stuck/blocked paths, or its exit code is missing;
* a required cover result is missing, unreachable or inconclusive;
* the checked sequence exercises behaviour the model does not represent faithfully
  (unmodeled external code) or depends on environment fields not pinned across backends;
* at property level: a required sequence produced no result, entry points were excluded
  automatically, or the sequence enumeration was truncated.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from patchwarden.toolchain.halmos import HALMOS_EXITCODES, HalmosRun, HalmosTestOutcome, HalmosWarning

VIOLATED = "VIOLATED"
PROVED_BOUNDED = "PROVED_BOUNDED"
UNKNOWN = "UNKNOWN"

# Halmos warning codes (halmos.logs.ErrorCode) that invalidate a bounded-safety claim.
INCOMPLETE_WARNING_CODES = {
    "loop-bound", "unsupported-opcode", "counterexample-invalid", "counterexample-unknown",
    "revert-all", "internal-error", "library-placeholder", "parsing-error",
}
# Code-less warning texts that signal incomplete or unfaithful exploration.
INCOMPLETE_WARNING_PATTERNS = [
    re.compile(r"incomplete execution", re.I),
    re.compile(r"not been fully explored", re.I),
    re.compile(r"assumed to have empty bytecode", re.I),
    re.compile(r"\bEncountered\b", re.I),
    re.compile(r"Traceback \(most recent call last\)"),
]
# Halmos 0.3.3 warnings that are known NOT to affect exploration or the verdict (each checked in
# the Halmos 0.3.3 source): "unknown deployed bytecode" is emitted by
# SEVM.try_resolve_contract_info when a deployed contract cannot be *named* for traces/source
# maps -- the bytecode itself is still executed symbolically; flamegraph rendering;
# console.log decoding; counterexample pretty-printing; redundant CLI options.
# Every other warning -- including codes and texts introduced by other Halmos versions -- is
# treated as a sign of incomplete or unfaithful exploration.
BENIGN_WARNING_PATTERNS = [
    re.compile(r"unknown deployed bytecode", re.I),
    re.compile(r"Failed to generate flamegraph", re.I),
    re.compile(r"--solver-command and --solver are both provided", re.I),
    re.compile(r"console\.handle:", re.I),
    re.compile(r"is not a bitvector value", re.I),
    re.compile(r"Failed to infer type for symbol", re.I),
    re.compile(r"Failed to stringify", re.I),
]
# Halmos' own exit codes when a run completes normally: 0 (all passed) or 1 (some test failed,
# which is expected because covers are designed to fail when reachable).
NORMAL_RETURN_CODES = {0, 1}


def warning_incompleteness(w: HalmosWarning) -> str | None:
    """Why the warning invalidates a bounded-safety claim, or None if it is known to be benign."""
    if w.code in INCOMPLETE_WARNING_CODES:
        return f"warning:{w.code}"
    text = w.text or ""
    for pat in INCOMPLETE_WARNING_PATTERNS:
        if pat.search(text):
            return f"warning:'{pat.pattern}'"
    if w.code is None and any(pat.search(text) for pat in BENIGN_WARNING_PATTERNS):
        return None
    return f"unrecognized halmos warning{f' ({w.code})' if w.code else ''} treated as incomplete"


def run_signals(run: HalmosRun | None) -> list[str]:
    """Run-level reasons the run cannot support a bounded-safety claim."""
    if run is None:
        return []
    sig: list[str] = []
    if run.timed_out:
        sig.append("halmos run exceeded its wall-clock timeout (interrupted)")
    if run.returncode is None and not run.timed_out:
        sig.append("halmos run has no exit code (interrupted)")
    elif run.returncode is not None and run.returncode not in NORMAL_RETURN_CODES:
        sig.append(f"halmos exited abnormally with code {run.returncode} (interrupted or crashed)")
    if run.error:
        sig.append(f"halmos run error: {run.error}")
    if "Traceback (most recent call last)" in (run.stdout or "") + (run.stderr or ""):
        sig.append("halmos raised a Python exception during the run")
    for w in run.global_warnings:
        r = warning_incompleteness(w)
        if r:
            sig.append(f"global {r}: {w.text[:160]}")
    return sig


def outcome_signals(oc: HalmosTestOutcome) -> list[str]:
    sig = []
    if oc.num_bounded_loops:
        sig.append(f"loop unrolling bound hit ({oc.num_bounded_loops} incomplete loop(s))")
    for w in oc.warnings:
        r = warning_incompleteness(w)
        if r:
            sig.append(r)
    if oc.num_paths and len(oc.num_paths) >= 3 and oc.num_paths[2]:
        sig.append(f"{oc.num_paths[2]} blocked/stuck path(s)")
    if oc.exitcode is None:
        sig.append("no exit code for this test (result incomplete)")
    return sig


@dataclass
class CoverResult:
    id: str
    required: bool
    status: str  # REACHABLE | UNREACHABLE | UNKNOWN
    reason: str
    exitcode_name: str | None = None

    def as_dict(self) -> dict:
        return dict(self.__dict__)


@dataclass
class Classification:
    status: str
    reason: str
    main_exitcode: int | None
    main_exitcode_name: str | None
    covers: list[CoverResult] = field(default_factory=list)
    incomplete_signals: list[str] = field(default_factory=list)
    run_signals: list[str] = field(default_factory=list)
    modelling_blockers: list[str] = field(default_factory=list)
    num_paths: list[int] | None = None
    num_bounded_loops: int | None = None

    def as_dict(self) -> dict:
        d = dict(self.__dict__)
        d["covers"] = [c.as_dict() for c in self.covers]
        return d


def classify_cover(oc: HalmosTestOutcome | None, required: bool, cover_meta: dict,
                   run_level: list[str] | None = None) -> CoverResult:
    cid = cover_meta["id"]
    if oc is None:
        return CoverResult(cid, required, UNKNOWN, "cover check produced no result")
    name = HALMOS_EXITCODES.get(oc.exitcode)
    if oc.exitcode == 1 and any(m.get("is_valid") for m in oc.models):
        return CoverResult(cid, required, "REACHABLE", "a satisfying execution was found", name)
    if oc.exitcode == 0:
        incomplete = list(run_level or []) + outcome_signals(oc)
        if incomplete:
            return CoverResult(cid, required, UNKNOWN,
                               "no satisfying execution found, but exploration was incomplete: "
                               + "; ".join(incomplete), name)
        return CoverResult(cid, required, "UNREACHABLE",
                           "no execution satisfies the cover condition within the bounds", name)
    if oc.exitcode == 1:
        return CoverResult(cid, required, UNKNOWN, "only potentially-invalid counterexamples", name)
    return CoverResult(cid, required, UNKNOWN, f"inconclusive cover outcome ({name})", name)


def classify(main: HalmosTestOutcome | None, covers: list[tuple[dict, HalmosTestOutcome | None]],
             run: HalmosRun | None = None, unmodeled: list[str] | None = None,
             uncontrolled_env: list[str] | None = None) -> Classification:
    rsig = run_signals(run)
    cover_results = [classify_cover(oc, bool(meta.get("required", True)), meta, rsig) for meta, oc in covers]
    blockers = [f"unmodeled behaviour: {u}" for u in (unmodeled or [])]
    blockers += [f"environment field not pinned across backends: {e}" for e in (uncontrolled_env or [])]

    if main is None:
        reason = "no result for the property check"
        if rsig:
            reason += " (" + "; ".join(rsig) + ")"
        return Classification(UNKNOWN, reason, None, None, cover_results, [], rsig, blockers)

    name = HALMOS_EXITCODES.get(main.exitcode)
    incomplete = outcome_signals(main)
    base = dict(main_exitcode=main.exitcode, main_exitcode_name=name, covers=cover_results,
                incomplete_signals=incomplete, run_signals=rsig, modelling_blockers=blockers,
                num_paths=main.num_paths, num_bounded_loops=main.num_bounded_loops)

    if main.exitcode == 1:
        if any(m.get("is_valid") for m in main.models):
            note = (" (note: the run also reported " + "; ".join(rsig) + ")") if rsig else ""
            return Classification(VIOLATED, "a validated violating execution was found for the property" + note, **base)
        return Classification(UNKNOWN, "counterexample(s) could not be validated (potentially invalid); "
                                       "not asserting a violation", **base)
    if main.exitcode == 2:
        return Classification(UNKNOWN, "solver timeout/unknown; exploration incomplete", **base)
    if main.exitcode == 4:
        return Classification(UNKNOWN, "all paths reverted; the setup or assumptions may be too restrictive, "
                                       "so the property was never evaluated on a live path", **base)
    if main.exitcode in (3, 5):
        return Classification(UNKNOWN, f"halmos reported {name}; result inconclusive", **base)
    if main.exitcode != 0:
        return Classification(UNKNOWN, f"no clean pass (exit code {main.exitcode!r})", **base)

    # PASS: only PROVED_BOUNDED if nothing signals incompleteness or unfaithful modelling.
    problems = rsig + incomplete + blockers
    if problems:
        return Classification(UNKNOWN, "property held on explored paths but a bounded-safety claim is not "
                                       "justified: " + "; ".join(problems), **base)
    failed_required = [c for c in cover_results if c.required and c.status != "REACHABLE"]
    if failed_required:
        detail = ", ".join(f"{c.id}={c.status}" for c in failed_required)
        return Classification(UNKNOWN, f"property held but required non-vacuity cover(s) not satisfied ({detail}); "
                                       "the proof may be vacuous", **base)
    return Classification(PROVED_BOUNDED, "no violation exists within the completely explored bounded model and "
                                          "all required non-vacuity covers are reachable", **base)


def aggregate(check_statuses: list[tuple[str, str]], expected: int, blockers: list[str]) -> tuple[str, str]:
    """Property-level status from per-sequence results.

    ``check_statuses``: (label, status) for every sequence check that ran (or was recorded as
    skipped/UNKNOWN). ``expected``: number of sequence checks the bounded model requires.
    ``blockers``: property-level coverage gaps (excluded entry points, truncated enumeration,
    unsupported constructs)."""
    violated = [lbl for lbl, st in check_statuses if st == VIOLATED]
    if violated:
        return VIOLATED, f"{len(violated)} sequence(s) admit a violating execution: " + ", ".join(violated[:6])
    reasons = list(blockers)
    if expected <= 0:
        reasons.append("no sequence was checked")
    if len(check_statuses) < expected:
        reasons.append(f"only {len(check_statuses)} of {expected} required sequence checks produced a result")
    open_checks = [lbl for lbl, st in check_statuses if st != PROVED_BOUNDED]
    if open_checks:
        reasons.append(f"{len(open_checks)} sequence check(s) inconclusive: " + ", ".join(open_checks[:6]))
    if reasons:
        return UNKNOWN, "; ".join(reasons)
    return PROVED_BOUNDED, (f"all {expected} sequence check(s) proved within the bounded model "
                            "with required covers reachable")
