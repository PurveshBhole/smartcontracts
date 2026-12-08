"""Parsing of Halmos textual + JSON output into typed outcomes."""

from patchwarden.toolchain.halmos import merge, parse_json, parse_stdout, strip_ansi


JSON_OUTPUT = {
    "exitcode": 1,
    "test_results": {
        "test/H.t.sol:H": [
            {"name": "check_prop()", "exitcode": 1, "num_models": 1,
             "models": [{"model": {"p_caller_address_x_00": {"variable_name": "caller", "value": 42}},
                         "is_valid": True}],
             "num_paths": [5, 3, 0], "num_bounded_loops": 0},
            {"name": "check_cover_assumptions_satisfiable()", "exitcode": 1, "num_models": 1,
             "models": [{"model": {}, "is_valid": True}], "num_paths": [4, 0, 0], "num_bounded_loops": 0},
        ]
    },
}

STDOUT = (
    "[FAIL] check_prop() (paths: 5, time: 0.1s, bounds: [])\n"
    "[FAIL] check_cover_assumptions_satisfiable() (paths: 4, time: 0.0s, bounds: [])\n"
    "WARNING check_prop(): paths have not been fully explored due to the loop unrolling bound: 3\n"
    "(see https://github.com/a16z/halmos/wiki/warnings#loop-bound)\n"
)


def test_parse_json():
    out = parse_json(JSON_OUTPUT)
    assert set(out) == {"check_prop", "check_cover_assumptions_satisfiable"}
    assert out["check_prop"]["exitcode"] == 1


def test_parse_stdout_results_and_warnings():
    results, warnings = parse_stdout(STDOUT)
    assert results["check_prop"]["tag"] == "FAIL"
    codes = [w.code for w in warnings]
    assert "loop-bound" in codes
    assert any(w.function == "check_prop" for w in warnings)


def test_merge_attaches_warning_to_function():
    jr = parse_json(JSON_OUTPUT)
    sr, warnings = parse_stdout(STDOUT)
    outcomes, global_warnings = merge(jr, sr, warnings)
    assert outcomes["check_prop"].exitcode == 1
    assert any(w.code == "loop-bound" for w in outcomes["check_prop"].warnings)
    assert outcomes["check_prop"].num_paths == [5, 3, 0]


def test_strip_ansi():
    assert strip_ansi("\x1b[31mred\x1b[0m") == "red"
