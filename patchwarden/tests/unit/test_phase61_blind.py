"""Phase 6.1, Task 4: the detector-input projection is strictly blind, and detection adapters cannot reach hidden
information through their input objects.

The audit test runs each real detection adapter on a blind input with only the external tool process stubbed, while
a Python audit hook records every file the adapter opens or lists; nothing outside the input and the adapter's own
working directory may be touched (no labels, repair information, evaluation index, oracles, dataset tasks, dataset
clones or earlier results)."""

from __future__ import annotations

import dataclasses
import json
import sys
from pathlib import Path

import pytest

from patchwarden.bench.phase6 import adapters as A
from patchwarden.bench.phase61 import blind as B
from patchwarden.bench.phase61 import materialize as M

ROOT = Path(__file__).resolve().parents[2]
P61 = ROOT / "bench" / "phase6_1"
FORBIDDEN_ROOTS = [ROOT / "bench" / "phase6" / "ground_truth", ROOT / "bench" / "phase6" / "repair_only",
                   ROOT / "bench" / "phase6" / "manifest.json", ROOT / "bench" / "phase6_1" / "oracles",
                   ROOT / "data" / "tasks", ROOT / "data" / "datasets", ROOT / "results"]
SOURCE = "pragma solidity 0.8.28;\ncontract Vault {\n    uint256 public total;\n    function add(uint256 x) public {\n" \
         "        total += x;\n    }\n}\n"


def _rj(p):
    return json.loads(Path(p).read_text())


def _materialized(tmp_path, source=SOURCE):
    rec = {"case_id": "sbh-0123456789", "blind_id": M.blind_id("sbh-0123456789"), "kind": "single_file",
           "files": [{"path": "Target.sol", "sha256": M.sha256_text(source)}], "entry_file": "Target.sol",
           "compiler": {"version": "0.8.28", "optimizer": False, "optimizer_runs": 200, "evm_version": "shanghai"},
           "contract_candidates": ["Vault"], "status": "VERIFIED"}
    out = tmp_path / "materialized"
    out.mkdir()
    M.write_case(out, rec, {"Target.sol": source.encode()})
    proj = B.project({"cases": {"sbh-0123456789": rec}})
    return out, proj, rec


# ----------------------------------------------------------------------------------------------- the projection
@pytest.mark.skipif(not (P61 / "detector_inputs.v1.json").is_file(), reason="projection not built")
def test_the_versioned_projection_is_blind_and_eligibility_stays_evaluation_side():
    proj = _rj(P61 / "detector_inputs.v1.json")
    idx = _rj(P61 / "evaluation_index.v1.json")
    manifest = _rj(ROOT / "bench" / "phase6" / "manifest.json")
    ids = [c["case_id"] for c in manifest["cases"]] + [c["task_id"] for c in manifest["cases"] if c.get("task_id")]
    B.check_blind(proj, case_ids=ids)
    # the input fields themselves (file paths and contract identifiers are part of the frozen code, which every
    # tool reads anyway; label-suggestive identifiers are reported by scan_identifiers, not hidden)
    text = json.dumps([{k: v for k, v in i.items() if k not in ("files", "contract_candidates")}
                       for i in proj["inputs"].values()])
    for word in ("repair", "eligib", "label", "split", "subset", '"dataset"', "category", "vulnerab", "ground"):
        assert word not in text.lower(), word
    assert all(set(v) == set(B.ALLOWED_INPUT_FIELDS) for v in proj["inputs"].values())
    assert list(proj["inputs"]) == sorted(proj["inputs"])  # id order: no grouping by dataset or split
    mapped = {v["blind_id"] for v in idx["cases"].values() if v["materialized"]}
    assert mapped == set(proj["inputs"]) and all("repair_eligible" in v for v in idx["cases"].values())
    arts = _rj(P61 / "ARTIFACTS.json")["artifacts"]
    assert arts["bench/phase6_1/detector_inputs.v1.json"]["sha256"] == M.sha_json(proj)  # the versioned artifact


def test_check_blind_refuses_every_kind_of_leak():
    good = {"inputs": {"in-aaaaaaaaaaaa": {"blind_id": "in-aaaaaaaaaaaa", "kind": "single_file",
                                           "files": [{"path": "Target.sol", "sha256": "0" * 64}],
                                           "entry_file": "Target.sol", "compiler": {"version": "0.8.28"},
                                           "contract_candidates": ["BenignOwnedVault"]}}}
    B.check_blind(good, case_ids=["sbh-0123456789"])  # identifiers of the source itself are allowed
    for mutate in (lambda i: i.update(repair_eligible=True), lambda i: i.update(split="final_heldout"),
                   lambda i: i["compiler"].update(category="arithmetic"),
                   lambda i: i["files"].append({"path": "sb-heists/x.sol", "sha256": "1" * 64}),
                   lambda i: i.update(entry_file="sbh-0123456789"),
                   lambda i: i["contract_candidates"].append("sbh-0123456789")):
        bad = json.loads(json.dumps(good))
        mutate(bad["inputs"]["in-aaaaaaaaaaaa"])
        with pytest.raises(B.LeakageError):
            B.check_blind(bad, case_ids=["sbh-0123456789"])
    with pytest.raises(B.LeakageError):  # a non-opaque id
        B.check_blind({"inputs": {"sbh-0123456789": dict(good["inputs"]["in-aaaaaaaaaaaa"],
                                                         blind_id="sbh-0123456789")}})


# ----------------------------------------------------------------------------------------------- the input object
def test_blind_input_is_immutable_closed_and_carries_only_allowed_fields(tmp_path):
    out, proj, rec = _materialized(tmp_path)
    bi = B.BlindInput.from_projection(proj, rec["blind_id"], out)
    assert B.BLIND_INPUT_FIELDS == ("blind_id", "kind", "task_dir", "entry_file", "files", "compiler",
                                    "contract_candidates")
    with pytest.raises(dataclasses.FrozenInstanceError):
        bi.blind_id = "x"
    with pytest.raises((AttributeError, TypeError)):
        bi.repair_eligible = True  # __slots__: no new attribute can exist
    assert not hasattr(bi, "__dict__")
    ti = bi.tool_inputs()
    assert tuple(ti) == B.TOOL_INPUT_KEYS and ti["case_id"] == rec["blind_id"]
    assert "sbh-0123456789" not in json.dumps(ti)
    task = _rj(Path(bi.task_dir) / "task.json")
    assert task["dataset"]["name"] == "blind" and task["task_id"] == rec["blind_id"]
    assert sorted(p.name for p in Path(bi.task_dir).iterdir()) == ["original.json", "src", "task.json"]
    orig = _rj(Path(bi.task_dir) / "original.json")  # replay uses the sanitized input itself, never the original
    assert orig["root"] == "src" and orig["files"] == rec["files"]


def test_blind_input_fails_closed_on_tampering_or_extra_files(tmp_path):
    out, proj, rec = _materialized(tmp_path)
    tdir = out / rec["blind_id"]
    (tdir / "src" / "Target.sol").write_text(SOURCE + "// changed\n")
    with pytest.raises(B.LeakageError):
        B.BlindInput.from_projection(proj, rec["blind_id"], out)
    (tdir / "src" / "Target.sol").write_text(SOURCE)
    (tdir / "src" / "labels.json").write_text("{}")
    with pytest.raises(B.LeakageError):
        B.BlindInput.from_projection(proj, rec["blind_id"], out)
    (tdir / "src" / "labels.json").unlink()
    (tdir / "ground_truth.json").write_text("{}")
    with pytest.raises(B.LeakageError):
        B.BlindInput.from_projection(proj, rec["blind_id"], out)
    (tdir / "ground_truth.json").unlink()
    (tdir / "original.json").write_text(json.dumps({"root": "../../data/tasks"}))  # a pointer to real originals
    with pytest.raises(B.LeakageError):
        B.BlindInput.from_projection(proj, rec["blind_id"], out)


# ----------------------------------------------------------------------------------------------- file-access audit
_REC = {"on": False, "paths": []}


def _hook(event, args):
    if _REC["on"] and event in ("open", "os.listdir", "os.scandir", "glob.glob") and args:
        a0 = args[0]
        if isinstance(a0, (str, bytes, Path)):
            _REC["paths"].append(str(a0 if not isinstance(a0, bytes) else a0.decode(errors="replace")))


sys.addaudithook(_hook)


def _forbidden(paths, allowed):
    out = []
    for p in paths:
        try:
            rp = Path(p).resolve()
        except (OSError, ValueError):
            continue
        if any(rp == a or a in rp.parents for a in allowed):
            continue
        if any(rp == f or f in rp.parents for f in FORBIDDEN_ROOTS):
            out.append(str(rp))
    return out


def _fake_run_cmd(outputs):
    def run(argv, *, cwd, timeout, env=None):
        for path, content in outputs(argv, Path(cwd)).items():
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            Path(path).write_text(content)
        return {"argv": [str(a) for a in argv], "returncode": 0, "timed_out": False, "stdout": "", "stderr": "",
                "wall_s": 0.01, "cpu_s": 0.0, "max_rss_kb_children": 1}
    return run


@pytest.mark.parametrize("tool", ["slither", "ityfuzz", "symgpt", "patchwarden"])
def test_detection_adapters_read_nothing_outside_their_blind_input(tool, tmp_path, monkeypatch):
    out, proj, rec = _materialized(tmp_path)
    bi = B.BlindInput.from_projection(proj, rec["blind_id"], out)
    work = tmp_path / "work"
    monkeypatch.setattr(A, "solc_path", lambda v: tmp_path / "solc")
    monkeypatch.setenv("patchwarden_P6_TOOLS", str(tmp_path / "tools"))

    def outputs(argv, cwd):
        a = [str(x) for x in argv]
        if tool == "slither" and "--json" in a:
            return {a[a.index("--json") + 1]: json.dumps({"success": True, "results": {"detectors": []}})}
        if tool == "ityfuzz" and "--bin" in a:
            return {str(cwd / "build" / "Vault.bin"): "00", str(cwd / "build" / "Vault.abi"): "[]"}
        if tool == "symgpt" and "--out-dir" in a:
            return {str(Path(a[a.index("--out-dir") + 1]) / "Target.json"): json.dumps({"contract": {}})}
        return {}
    monkeypatch.setattr(A, "run_cmd", _fake_run_cmd(outputs))
    seen_refs = []
    if tool == "patchwarden":
        import patchwarden.bench.codemap as CM
        import patchwarden.discovery.run as DR
        from patchwarden.datasets.manifest import load_detector_view

        def fake_discovery(cfg, task_ref, mode, **kw):
            seen_refs.append((task_ref, mode))
            view = load_detector_view(Path(task_ref), mode)  # the real detector view loader
            for f in view.source_files():
                f.read_text()
            return {"records": [], "mode": mode, "task_id": view.task_id}
        monkeypatch.setattr(DR, "run_discovery", fake_discovery)
        monkeypatch.setattr(CM, "build_codemap", lambda cfg, task_id, cache=None: {"contracts": {}})
    ad = {"slither": A.SlitherAdapter(), "ityfuzz": A.ItyFuzzAdapter(binary=tmp_path / "ityfuzz"),
          "symgpt": A.SymGPTAdapter(), "patchwarden": A.patchwardenDetector()}[tool]
    _REC.update(on=True, paths=[])
    try:
        kw = {"cfg": None} if tool == "patchwarden" else {}
        rec_out = ad.detect(bi.tool_inputs(), ROOT, work, 10, **kw)
    finally:
        _REC["on"] = False
    allowed = [Path(bi.task_dir).resolve(), work.resolve(), (tmp_path / "tools").resolve()]
    assert _forbidden(_REC["paths"], allowed) == [], tool
    assert rec_out["case_id"] == rec["blind_id"]
    if tool == "patchwarden":  # patchwarden runs on the blind task directory, in blind mode, never on a dataset task
        assert seen_refs == [(bi.task_dir, "blind")]


def test_patchwarden_adapter_writes_nothing_beside_the_blind_input(tmp_path, monkeypatch):
    """Regression (Phase 6.1 pilot): with an absolute task id, the code-map cache path resolved beside the blind
    directory. The adapter must write only inside its own work directory; the real code-map builder runs here, with
    only Slither and discovery stubbed."""
    out, proj, rec = _materialized(tmp_path)
    bi = B.BlindInput.from_projection(proj, rec["blind_id"], out)
    work = tmp_path / "work"
    import patchwarden.datasets.registry as RG
    import patchwarden.discovery.run as DR
    import patchwarden.pipeline as PL

    monkeypatch.setattr(DR, "run_discovery", lambda cfg, task_ref, mode, **kw: {"records": [], "mode": mode,
                                                                                 "task_id": str(task_ref)})
    built = []
    monkeypatch.setattr(RG, "resolve_task", lambda cfg, t: built.append(t) or Path(t))
    monkeypatch.setattr(PL, "_open_view", lambda cfg, d, mode: None)
    monkeypatch.setattr(PL, "slither_analyze", lambda cfg, view, x: ({"status": "ok"}, []))
    before = {p for p in tmp_path.rglob("*") if p != work and work not in p.parents}
    A.patchwardenDetector().detect(bi.tool_inputs(), ROOT, work, 10, cfg=None)
    after = {p for p in tmp_path.rglob("*") if p != work and work not in p.parents}
    assert built == [bi.task_dir], "the code map is built from the blind input"
    assert after == before, sorted(str(p) for p in after - before)


def test_detection_adapter_sources_never_name_evaluation_files():
    import inspect

    for cls in (A.SlitherAdapter, A.ItyFuzzAdapter, A.SymGPTAdapter, A.patchwardenDetector):
        src = inspect.getsource(cls)
        for word in ("ground_truth", "labels.json", "repair_info", "evaluation_index", "phase6_1/oracles",
                     "oracle.json", "guidance.json"):
            assert word not in src, (cls.__name__, word)
