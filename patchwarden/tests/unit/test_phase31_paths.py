"""Phase 3.1 audit: portable result references (raw evidence is never rewritten)."""

from __future__ import annotations

from patchwarden.util.paths import portable, portable_json, resolve


def test_portable_makes_repository_paths_relative():
    assert portable("/home/user/patchwarden/results/phase3_1/new_runs/r/discovery.json") == \
        "results/phase3_1/new_runs/r/discovery.json"
    assert portable("results/x.json") == "results/x.json"
    assert portable(None) is None
    # another machine's checkout: re-anchored on the results/ component
    assert portable("/srv/elsewhere/patchwarden/results/phase3_1/a.json") == "results/phase3_1/a.json"


def test_resolve_reroots_missing_absolute_paths(tmp_path):
    target = tmp_path / "results" / "phase3_1" / "a.json"
    target.parent.mkdir(parents=True)
    target.write_text("{}")
    assert resolve("results/phase3_1/a.json", tmp_path) == target
    assert resolve("/home/user/patchwarden/results/phase3_1/a.json", tmp_path,
                   original_root="/nonexistent/patchwarden") == target
    assert resolve(str(target), tmp_path) == target  # an existing absolute path is kept


def test_portable_json_rewrites_only_repository_paths():
    v = {"discovery": "/home/user/patchwarden/results/p/d.json", "note": "kept /home/user/patchwarden mentioned inline",
         "nested": [{"file": "/home/user/patchwarden/data/tasks/x/task.json"}], "n": 3, "other": "/tmp/x"}
    out = portable_json(v)
    assert out["discovery"] == "results/p/d.json" and out["nested"][0]["file"] == "data/tasks/x/task.json"
    assert out["note"] == v["note"] and out["n"] == 3 and out["other"] == "/tmp/x"
    assert v["discovery"].startswith("/home/user/patchwarden")  # the input is not modified


def test_forced_root_never_reads_outside_the_checkout(tmp_path, monkeypatch):
    elsewhere = tmp_path / "orig" / "results" / "x.json"
    elsewhere.parent.mkdir(parents=True)
    elsewhere.write_text("{}")
    copy = tmp_path / "copy"
    monkeypatch.setenv("patchwarden_RESOLVE_ROOT", str(copy))
    # the original exists, but a forced root re-roots it into the copy
    assert resolve(str(elsewhere), original_root=str(tmp_path / "orig")) == copy / "results" / "x.json"


def test_annotation_replay_reference_is_re_rooted(tmp_path, monkeypatch):
    import json

    from patchwarden.bench.annotations import _effect

    copy = tmp_path / "copy"
    rep = copy / "results" / "phase3_1" / "new_runs" / "r" / "replays" / "x.json"
    rep.parent.mkdir(parents=True)
    rep.write_text(json.dumps([{"confirmation": {"status": "CONFIRMED"},
                                "anvil_replay": {"status": "reproduced", "property_holds": False}}]))
    monkeypatch.setenv("patchwarden_RESOLVE_ROOT", str(copy))
    out = _effect({"replay": {"file": "/home/user/patchwarden/results/phase3_1/new_runs/r/replays/x.json"}})
    # the recorded reference is exported repository-relative and read from the copy
    assert out["replay_file"] == "results/phase3_1/new_runs/r/replays/x.json"
    assert out["foundry"] == "CONFIRMED" and out["anvil"] == "reproduced" and out["property_holds_on_replay"] is False
