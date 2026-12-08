"""Rules v2: per-property checking with sequence pruning, ordering, batched builds and early stop.

Replaces ``Detector.detect_property`` at run time (see ``install``); everything else in the frozen detector is
reused (harness generation, Halmos runs, classification, witness extraction, the hard time limit).

Pruning (T6). For a property checked over every call sequence of length 1..d, a sequence whose LAST call cannot
change what the property observes is skipped: its violation, if any, already shows on the shorter prefix, which
is checked too (sequences always start from the same deployed state). "Cannot change" is decided from the static
write set (Slither's transitive ``all_state_variables_written``):

  authority_integrity, step_transitions, terminal_absorbing   last call writes params.variable
  account_isolation                                           last call writes params.ledger
  ether_outflow_bounded                                       last call sends ether or self-destructs

A last call that delegatecalls / callcodes a non-constant address, or calls the contract itself, is never pruned.
Other templates are not pruned. The number of skipped sequences is recorded, and the sequences that remain are
the ones a PROVED_BOUNDED result is counted against.

Order and early stop. Remaining sequences run shortest first; among equal lengths, sequences whose last call is a
focus function of the property (``params.focus_functions``) and then sequences whose last call has no
authorization predicate run first. Harnesses are built in batches of ``BATCH`` and run one at a time; at the first
violation with a witness the property stops (its status is VIOLATED either way) and the skipped sequences are
recorded. In every replay record available before v2 (25 confirmed violations), the first witness replayed was the
one that confirmed, so stopping there loses no confirmation in that data.
"""

from __future__ import annotations

from pathlib import Path

from patchwarden.errors import PropertyError
from patchwarden.logging_utils import get_logger
from patchwarden.properties.harness import HarnessWriter, generate_harness
from patchwarden.properties.model import Property, dump_property
from patchwarden.properties.templates import _facts_for, compile_property, enumerate_sequences
from patchwarden.symbolic import classify as C
from patchwarden.symbolic.detect import PropertyResult, SequenceCheck, _bounds_record

log = get_logger("detect")
BATCH = 16
_VAR_TEMPLATES = {"authority_integrity", "step_transitions", "terminal_absorbing"}


def _may_change(contract, prop: Property, af) -> bool | None:
    """Can the last call ``af`` change what ``prop`` observes? None: no pruning rule for this template."""
    t = prop.template
    if t not in _VAR_TEMPLATES | {"account_isolation", "ether_outflow_bounded"}:
        return None
    f = _facts_for(contract, af)
    if f is None:
        return True
    for ec in f.external_calls:
        if ec.kind in ("delegatecall", "callcode") and ec.destination_kind != "constant":
            return True
        if ec.destination_kind == "this":
            return True
    writes = set(f.state_writes or [])
    if t in _VAR_TEMPLATES:
        return prop.params.get("variable") in writes
    if t == "account_isolation":
        return prop.params.get("ledger") in writes
    return bool(f.sends_eth or f.selfdestruct or any(ec.sends_value for ec in f.external_calls))


def detect_property(self, contract, prop: Property, witness_dir: Path, depth_override: int | None = None):
    from patchwarden.util import budget as _budget

    spec = dump_property(prop)
    self._current_spec = spec
    res = PropertyResult(property_id=prop.id, title=prop.title, kind=prop.kind.value, template=prop.template,
                         contract=contract.name, status=C.UNKNOWN, reason="",
                         requirement=prop.evidence.provenance_record(), property_spec=spec)
    try:
        enum = enumerate_sequences(self.cfg, contract, prop, depth_override)
        base_plan = compile_property(self.cfg, contract, prop, depth_override=depth_override)
    except PropertyError as exc:
        res.unsupported = [str(exc)]
        res.reason = f"property cannot be checked: {exc}"
        return res
    res.bounds = _bounds_record(base_plan, enum.depth)
    res.assumptions = {"environment": base_plan.env_assumptions_sol, "property": base_plan.assumptions_sol,
                       "post_sequence": base_plan.post_assumptions_sol,
                       "caller_unauthorized": prop.assumptions.caller_unauthorized,
                       "authorization_from_analysis": prop.assumptions.authorization_from_analysis}
    res.coverage = {
        "entry_points": [e.signature for e in enum.entry_points],
        "excluded_entry_points": enum.excluded_entry_points,
        "restricted_to": enum.restricted_to,
        "sequences_required": enum.total_possible,
        "sequences_enumerated": len(enum.sequences),
        "truncated": enum.truncated,
    }
    if not base_plan.supported:
        res.unsupported = base_plan.unsupported
        res.reason = "property not supported in Phase 1: " + "; ".join(base_plan.unsupported)
        return res

    blockers: list[str] = []
    if enum.excluded_entry_points:
        blockers.append("entry points not modeled: " + ", ".join(
            f"{e['signature']} ({e['reason']})" for e in enum.excluded_entry_points))
    if enum.truncated:
        blockers.append(f"sequence enumeration truncated at {enum.max_sequences} of {enum.total_possible}")

    # --- T6: prune, then order ---------------------------------------------------------------------
    indexed = list(enumerate(enum.sequences))
    pruned = 0
    if not prop.target.sequence and len(indexed) > 1:
        keep = []
        for k, seq in indexed:
            r = _may_change(contract, prop, seq[-1])
            if r is None:
                keep = indexed
                break
            if r:
                keep.append((k, seq))
        pruned = len(indexed) - len(keep)
        indexed = keep
    focus = set(prop.params.get("focus_functions") or [])

    def guarded(af) -> bool:
        f = _facts_for(contract, af)
        return bool(f is not None and f.guarded)

    indexed.sort(key=lambda ks: (len(ks[1]), ks[1][-1].signature not in focus, guarded(ks[1][-1]), ks[0]))
    expected = enum.total_possible - pruned
    v2 = {"pruned_sequences": pruned,
          "pruning_rule": "last call cannot change the observed state (static write set); its prefix is checked"
          if pruned else None,
          "order": "shortest first; focus functions, then unguarded last calls first",
          "batch": BATCH, "early_stop": None}
    res.coverage["rules_v2"] = v2

    checks: list[SequenceCheck] = []
    pos = 0
    while pos < len(indexed):
        if self._build_budget_event or _budget.exhausted():
            for k, seq in indexed[pos:]:
                sc = SequenceCheck(f"{prop.id}__q{k}", [f.signature for f in seq], None, C.Classification(
                    C.UNKNOWN, "not run: hard per-contract time limit reached", None, None).as_dict())
                sc.budget = "not_run"
                checks.append(sc)
            break
        batch = indexed[pos:pos + BATCH]
        pos += len(batch)
        plans: dict = {}
        new_files: dict[str, str] = {}
        for k, seq in batch:
            sig = [f.signature for f in seq]
            check_id = f"{prop.id}__q{k}"
            try:
                plan = compile_property(self.cfg, contract, prop, sequence=seq)
                plan.property_id = check_id
                src = generate_harness(plan, self.harness_solc, self.target_file)
            except PropertyError as exc:
                checks.append(SequenceCheck(check_id, sig, None, C.Classification(
                    C.UNKNOWN, f"harness could not be generated: {exc}", None, None).as_dict()))
                continue
            name = HarnessWriter(plan, self.harness_solc, self.target_file).contract_name()
            new_files[f"test/{name}.t.sol"] = src
            plans[name] = (plan, sig)
        mode = "stack"
        if new_files:
            self._build(new_files)
            if not self._built_ok and "Stack too deep" in self._build_error:
                log.warning("property %s: harness hit 'Stack too deep'; rebuilding in storage mode", prop.id)
                new_files = {f"test/{name}.t.sol": generate_harness(plan, self.harness_solc, self.target_file,
                                                                     storage_mode=True)
                             for name, (plan, _sig) in plans.items()}
                self._build(new_files)
                mode = "storage"
        items = list(plans.items())
        stop_at = None
        for j, (name, (plan, sig)) in enumerate(items):
            sc = self._run_one(name, plan, sig, witness_dir)
            sc.harness_mode = mode
            checks.append(sc)
            if sc.status == C.VIOLATED and sc.witness:
                stop_at = j
                break
        if stop_at is not None:
            left = (len(items) - stop_at - 1) + (len(indexed) - pos)
            if left:
                v2["early_stop"] = {"after_checks": len(checks), "skipped_sequences": left,
                                    "reason": "a violation with a witness was found; the property is VIOLATED "
                                              "whatever the remaining sequences give"}
            break

    res.sequence_checks = checks
    skipped = (v2["early_stop"] or {}).get("skipped_sequences", 0)
    res.status, res.reason = C.aggregate([(" -> ".join(c.sequence), c.status) for c in checks],
                                         expected=expected - skipped if skipped else expected, blockers=blockers)
    if pruned and not indexed:
        res.reason = ("rules v2: no entry point can change the observed state (static write set), so no sequence "
                      f"was checked ({pruned} pruned); not counted as a bounded proof")
    elif pruned and res.status != C.VIOLATED:
        res.reason += f"; rules v2: {pruned} sequence(s) pruned (last call cannot change the observed state)"
    return res
