"""Independent neuro-symbolic repair verification (Phase 5).

The verifier decides, for a candidate patched contract, whether it (1) eliminates the original independently
established violation, (2) eliminates relevant alternative violations within the supported verification model,
(3) preserves independently justified legitimate behaviour, and (4) introduces no verified regression.

Independence: the verifier receives only the ORIGINAL repair task (source, compiler, established requirement and
its evidence, property specification, witness, replay evidence, discovery records, regression tests) and the
PATCHED source text. It computes its own diff, never reads a proposal, its explanations, anchors or the
localization, and never imports the patch generator, the localizer, the repair loop or the LLM client
(``tests/unit/test_phase5_independence.py`` enforces this). Every result is bounded and stated with its bounds;
no check here establishes complete functional equivalence.
"""
