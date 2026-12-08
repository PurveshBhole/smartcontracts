"""Counterexample-guided verification feedback (Phase 5, Task 5).

For every failed (or unresolved security) obligation the verifier emits a structured feedback object:
the obligation and its category, the relevant function and its source location (in the patched and the original
contract), the concrete or symbolic counterexample, the original-versus-patched execution differences, and the
verification bounds and tool status. ``as_prompt_items`` renders the same objects as short text items in the form the
existing repair loop already passes to a patch generator (``feedback[i]["items"]``), so the SAME user-selected SLM
can be asked for another candidate. The verifier never sees the generator: feedback is data it returns.
"""

from __future__ import annotations

import json

FEEDBACK_SCHEMA = "patchwarden.verification_feedback/1"


def locate(facts, signature: str | None, file: str) -> dict | None:
    if facts is None or not signature:
        return None
    for f in facts.functions:
        if (f.signature or "") == signature or (signature == "receive()" and f.is_receive):
            if f.lines:
                return {"file": file, "function": signature, "lines": [min(f.lines), max(f.lines)]}
    return None


def _role(addr, roles: dict) -> str:
    if not isinstance(addr, str):
        return str(addr)
    a = addr.lower()
    for name, v in roles.items():
        if v and v.lower() == a:
            return f"{name} ({addr})"
    return addr


def _steps_text(steps: list[dict], roles: dict) -> str:
    out = []
    for i, s in enumerate(steps or []):
        args = s.get("args") or []
        if args and isinstance(args[0], dict):
            args = [a.get("value") for a in args]
        out.append(f"{i}: {_role(s.get('caller'), roles)} calls {s.get('function')}"
                   f"({', '.join(str(_role(a, roles)) for a in args)})" + (f" value={s.get('value')}" if s.get("value")
                                                                           not in (0, "0", None) else ""))
    return "; ".join(out)


def build(obligations: list[dict], patched_facts, original_facts, file: str, roles: dict) -> list[dict]:
    """Feedback objects for the FAILED obligations, and for security obligations without a verdict."""
    fb = []
    for o in obligations:
        st = o.get("status")
        if o.get("category") == "hypothesis" or o.get("blocking") is False:
            continue  # an unreviewed hypothesis never decides correctness, so it never steers the generator
        if not (st == "FAIL" or (st in ("UNKNOWN",) and o.get("category") == "security")):
            continue
        cex = o.get("counterexample") or {}
        diffs = o.get("differences") or []
        fn = None
        if diffs:
            fn = next((d.get("function") for d in diffs if d.get("function")), None)
        if fn is None and cex.get("steps"):
            fn = cex["steps"][-1].get("function")
        ev = o.get("evidence") or {}
        item = {"schema": FEEDBACK_SCHEMA, "obligation": o.get("id"), "category": o.get("category"),
                "status": st, "outcome": o.get("outcome"), "description": o.get("description"),
                "function": fn, "location_patched": locate(patched_facts, fn, file),
                "location_original": locate(original_facts, fn, file),
                "counterexample": cex or None, "differences": diffs,
                "bounds": o.get("bounds") or {}, "tool": {**(o.get("tool") or {}), "reason": ev.get("reason")},
                "notes": list(o.get("notes") or [])}
        if o.get("id") == "security.new_entry_points":
            item["new_entry_points"] = ev.get("state_changing") or []
        item["text"] = _text(item, roles)
        fb.append(item)
    return fb


def _diff_text(d: dict, roles: dict) -> str:
    a = d.get("aspect")
    if a == "success":
        return (f"step {d.get('step')} ({d.get('function')}) {'succeeds' if d.get('original') else 'reverts'} on the "
                f"original but {'succeeds' if d.get('patched') else 'reverts'} after your patch")
    if a == "storage":
        vs = d.get("variables") or {}
        return (f"step {d.get('step')} ({d.get('function')}) leaves different storage: " +
                ", ".join(f"{k} original={v.get('original')} patched={v.get('patched')}" for k, v in list(vs.items())[:3]))
    if a == "authorization":
        return f"step {d.get('step')} ({d.get('function')}): {d.get('detail')}"
    if a == "balances":
        return f"step {d.get('step')} ({d.get('function')}) moves ether differently: {json.dumps(d.get('original'))} vs " \
               f"{json.dumps(d.get('patched'))}"
    if a == "return_data":
        return f"step {d.get('step')} ({d.get('function')}) returns different data"
    if a == "events":
        return f"step {d.get('step')} ({d.get('function')}) emits different events ({d.get('original')} vs {d.get('patched')})"
    if a == "views":
        return f"after step {d.get('step')} the views {', '.join(d.get('functions') or [])} return different values"
    if a == "setup":
        return "the patched contract cannot be deployed/set up like the original"
    if a == "test":
        return (f"regression test {str(d.get('test')).split('::')[-1]} passes on the original but "
                f"{d.get('patched')} after your patch ({str(d.get('reason') or '')[:120]})")
    return json.dumps(d)[:200]


def _text(item: dict, roles: dict) -> str:
    cat, st = item["category"], item["status"]
    loc = item.get("location_patched") or item.get("location_original")
    where = f" in {item['function']} (lines {loc['lines'][0]}-{loc['lines'][1]})" if loc else \
        (f" in {item['function']}" if item.get("function") else "")
    cex = item.get("counterexample") or {}
    steps = _steps_text(cex.get("steps") or [], roles)
    if item["obligation"] == "security.new_entry_points":
        return (f"your patch adds externally callable state-changing function(s) "
                f"{', '.join(item.get('new_entry_points') or []) or '?'} ({item['outcome']}: "
                f"{'; '.join(item.get('notes') or [])[:200]}). Do not add public/external entry points to fix the "
                "requirement; change the existing functions instead.")
    if cat == "security" and st == "FAIL":
        return (f"verification failed: the requirement is still violated on your patched contract{where}; fresh "
                f"counterexample: {steps}. Fix the root cause for every caller and input.")
    if cat == "security":
        return (f"verification inconclusive for the requirement{where}: {(item['tool'].get('reason') or '')[:200]}. "
                "Prefer a simple explicit check at the root cause.")
    if cat == "regression":
        return (f"your patch breaks a property that held on the original{where} ({item['description'][:120]}); "
                f"counterexample: {steps}")
    if cat == "preservation":
        diffs = "; ".join(_diff_text(d, roles) for d in (item.get("differences") or [])[:3])
        return (f"legitimate behaviour changed{where}: {diffs or item['description'][:160]}"
                + (f" (execution: {steps})" if steps else "")
                + ". Keep every authorized/legitimate use working; only block the unauthorized or violating behaviour.")
    if cat == "sanity":
        return f"{item['obligation']}: {(item['tool'].get('reason') or item['description'] or '')[:300]}"
    return f"{item['obligation']}: {st}"


def as_prompt_items(feedback: list[dict], limit: int = 6) -> list[str]:
    return [f["text"] for f in feedback[:limit]]
