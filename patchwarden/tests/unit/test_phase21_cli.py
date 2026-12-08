"""Phase 2.1 command-line options (parsing only; the commands are exercised by integration runs)."""

from patchwarden.cli import build_parser


def test_discover_accepts_random_strategy_seed_and_time_limit():
    a = build_parser().parse_args(["discover", "--task", "t", "--strategy", "random", "--seed", "7",
                                   "--time-limit", "30", "--budget", "2"])
    assert (a.strategy, a.seed, a.time_limit, a.budget) == ("random", 7, 30.0, 2)
    d = build_parser().parse_args(["discover", "--task", "t"])
    assert (d.strategy, d.seed, d.time_limit, d.budget) == ("semantic", 0, None, None)


def test_external_and_prioritization_commands():
    a = build_parser().parse_args(["external-eval", "--limit", "3"])
    assert (a.time_limit, a.halmos_timeout, a.limit) == (120, 60, 3)
    c = build_parser().parse_args(["compare-prioritization", "--external", "e.json", "--seeds", "5"])
    assert (c.external, c.seeds) == ("e.json", 5)


def test_evaluate_discovery_exit_code_reports_integrity_only(monkeypatch, tmp_path, capsys):
    import patchwarden.discovery.evaluate as ev
    from patchwarden import cli

    fake = {"confusion": {"FP": 1}, "validated_confusion": {}, "global_checks": {"a": True}}
    monkeypatch.setattr(ev, "evaluate_discovery", lambda cfg, d: fake)
    (tmp_path / "d.json").write_text("{}")
    args = build_parser().parse_args(["evaluate-discovery", "--discovery", str(tmp_path / "d.json")])
    assert cli.cmd_evaluate_discovery(None, args) == 0  # an FP is a measurement, not a tool failure
    fake["global_checks"] = {"a": False}
    assert cli.cmd_evaluate_discovery(None, args) == 1
