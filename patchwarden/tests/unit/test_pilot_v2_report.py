"""Pilot report: contamination overlap and the pre-registered decision rule."""

from patchwarden.pilot_v2.report import decision, ngrams, overlap, tokens


def test_tokens_ignore_comments_and_split_symbols():
    assert tokens("a.b(1); // c d\n/* e */ x+=2;") == ["a", ".", "b", "(", "1", ")", ";", "x", "+", "=", "2", ";"]
    assert len(ngrams(tokens("a b c d e f g h i"), 8)) == 2


def test_overlap_is_the_share_of_attack_ngrams_found_in_model_code():
    attack = "contract A { function f() public { victim.withdraw(1 ether); victim.withdraw(1 ether); } }"
    assert overlap(attack, attack) == 1.0
    assert overlap("contract B { uint x; }", attack) == 0.0
    assert overlap("anything", "too short") is None


def test_decision_rule_follows_the_preregistration():
    base = {"control_direct": 10, "control_compiler": 11}
    assert decision({**base, "patchwarden_v2": 15, "coding_agent": 12})["action"].startswith("build the EVMbench")
    assert decision({**base, "patchwarden_v2": 15, "coding_agent": 13})["action"].startswith("neither")
    assert decision({**base, "patchwarden_v2": 12, "coding_agent": 12})["action"].startswith("test patchwarden")
    assert decision({"control_direct": 16, "control_compiler": 11, "patchwarden_v2": 15,
                     "coding_agent": 10})["action"].startswith("neither")
    d = decision({**base, "patchwarden_v2": 15, "coding_agent": None})
    assert not d["evaluable"] and d["missing_arms"] == ["coding_agent"]


def test_hard_case_criterion_follows_the_preregistration():
    from patchwarden.pilot_v2.report import hard_criterion
    rep = {"patchwarden_v2_rev4": 9, "control_direct": 8, "control_compiler": 9}
    assert hard_criterion(rep, {"patchwarden_v2_rev4": 0, "control_direct": 7, "control_compiler": 6})["adds_value"]
    r2 = hard_criterion({**rep, "patchwarden_v2_rev4": 8}, {"patchwarden_v2_rev4": 1, "control_direct": 7, "control_compiler": 6})
    assert r2["adds_value"] and not r2["repairs_at_least_control_compiler"]
    r3 = hard_criterion({**rep, "patchwarden_v2_rev4": 7}, {"patchwarden_v2_rev4": 0, "control_direct": 7, "control_compiler": 6})
    assert not r3["adds_value"]
    assert not hard_criterion({"control_direct": 1}, {})["evaluable"]
