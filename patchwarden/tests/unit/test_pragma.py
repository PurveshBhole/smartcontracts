from patchwarden.toolchain.pragma import Version, parse_range, select_version, extract_pragmas


def test_version_ordering():
    assert Version.parse("0.4.25") > Version.parse("0.4.24")
    assert Version.parse("0.8.0") > Version.parse("0.4.26")
    assert Version.parse("v0.5.0+commit.1d4f565a") == Version(0, 5, 0)


def test_caret_range():
    r = parse_range("^0.4.15")
    assert r.test(Version(0, 4, 15))
    assert r.test(Version(0, 4, 26))
    assert not r.test(Version(0, 5, 0))
    assert not r.test(Version(0, 4, 14))


def test_caret_zero_minor():
    r = parse_range("^0.0.3")
    assert r.test(Version(0, 0, 3))
    assert not r.test(Version(0, 0, 4))


def test_tilde_range():
    r = parse_range("~0.8.4")
    assert r.test(Version(0, 8, 4))
    assert r.test(Version(0, 8, 9))
    assert not r.test(Version(0, 9, 0))


def test_comparator_and_hyphen():
    assert parse_range(">=0.6.0 <0.8.0").test(Version(0, 7, 6))
    assert not parse_range(">=0.6.0 <0.8.0").test(Version(0, 8, 0))
    assert parse_range("0.4.0 - 0.5.0").test(Version(0, 4, 26))
    assert parse_range("0.4.0 - 0.5.0").test(Version(0, 5, 0))


def test_disjunction():
    r = parse_range("^0.4.0 || ^0.8.0")
    assert r.test(Version(0, 4, 20))
    assert r.test(Version(0, 8, 1))
    assert not r.test(Version(0, 6, 0))


def test_partial_x_range():
    assert parse_range("0.4").test(Version(0, 4, 25))
    assert not parse_range("0.4").test(Version(0, 5, 0))


def test_select_version_prefers_highest():
    cands = ["0.4.24", "0.4.25", "0.5.0", "0.8.0"]
    assert str(select_version(["^0.4.15"], cands)) == "0.4.25"
    assert str(select_version([">=0.4.0 <0.5.0"], cands)) == "0.4.25"
    assert select_version(["^0.9.0"], cands) is None


def test_extract_pragmas():
    src = "pragma solidity ^0.4.24;\ncontract C {}\npragma solidity >=0.5.0;"
    assert extract_pragmas(src) == ["^0.4.24", ">=0.5.0"]
