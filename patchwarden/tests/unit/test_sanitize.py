from patchwarden.datasets.sanitize import leakage_scan, sanitize_for_blind, strip_comments


def test_strip_line_comment_preserves_line_numbers():
    src = "pragma solidity ^0.4.0;\n// <yes> <report> ACCESS_CONTROL\nfunction f() {}\n"
    out = strip_comments(src)
    assert "<yes>" not in out.text
    assert "ACCESS_CONTROL" not in out.text
    assert out.text.count("\n") == src.count("\n")  # line numbers preserved
    assert out.comments_removed == 1


def test_strip_block_comment_preserves_lines():
    src = "a\n/* secret\n vulnerable_at_lines: 5\n*/\nb\n"
    out = strip_comments(src)
    assert "secret" not in out.text
    assert out.text.split("\n")[4] == "b"  # line index unchanged


def test_string_literals_not_stripped():
    src = 'string x = "http://not-a-comment // keep"; // drop this\n'
    out = strip_comments(src)
    assert "http://not-a-comment // keep" in out.text
    assert "drop this" not in out.text


def test_sanitize_removes_markers_and_header():
    src = ('/*\n * @vulnerable_at_lines: 25\n */\npragma solidity ^0.4.15;\n'
           'contract C { // <yes> <report> ACCESS_CONTROL\n uint x; }\n')
    out = sanitize_for_blind(src)
    assert leakage_scan(out.text) == []
    assert "@vulnerable_at_lines" not in out.text


def test_leakage_scan_detects_terms():
    assert "ACCESS_CONTROL" in leakage_scan("x ACCESS_CONTROL y", extra_terms=["ACCESS_CONTROL"])
    assert leakage_scan("accesscontrol", extra_terms=["ACCESS_CONTROL"]) == []  # whole-word only
