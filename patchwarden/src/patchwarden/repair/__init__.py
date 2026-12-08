"""Phase 4: fault-localization-first, counterexample-guided repair with a user-selected local SLM.

Sub-packages and modules:

* :mod:`patchwarden.repair.llm` -- Ollama client, settings and explicit model selection (independent of repair);
* :mod:`patchwarden.repair.task` -- repair tasks built from discovery records, and repair eligibility;
* :mod:`patchwarden.repair.localize` -- counterexample-guided fault localization;
* :mod:`patchwarden.repair.patch` -- the structured patch schema and patch generators;
* :mod:`patchwarden.repair.apply` -- anchored patch application in an isolated workspace;
* :mod:`patchwarden.repair.validate` -- staged preliminary validation of a patched contract;
* :mod:`patchwarden.repair.loop` -- the bounded, feedback-driven repair loop;
* :mod:`patchwarden.repair.ablation` -- localization ablation runs.

Every repair outcome produced here is *provisional*: compilation, counterexample replay, bounded symbolic
re-checks and tests are evidence, not a proof that a repair is correct.
"""
