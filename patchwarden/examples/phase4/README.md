# Phase 4 demonstration inputs

Authorized, local, authored fixtures only (the contracts are the Phase 2 examples in `examples/phase2/`).

| file | purpose |
| --- | --- |
| `demo_cases.json` | the six demonstration cases: task, how the confirmed violation is selected (template/variables), regression tests, scripted proposals |
| `reviews.json` | requirement reviews (`patchwarden.reviews/1`): the Phase 2 reviews plus the accounting and arithmetic demo requirements, each citing the example's documented intended requirement; the reviewer is the fixture author (not independent) |
| `tests/*.t.sol` | Foundry legitimate-functionality tests a repair must keep passing; each passes on both the vulnerable and the corrected example |
| `scripts/*.json` | pre-written patch proposals for deterministic demos (`--provider scripted`); NOT language-model output |
| `localization_labels.json` | EVALUATION-ONLY defect lines for ablation scoring; never read by the localizer, the prompt or the model |
| `repair.toml` | sample Ollama settings (base URL, inference options, per-model overrides) |

```bash
patchwarden repair demo --provider scripted --output results/phase4/demo
patchwarden repair demo --provider ollama --model <installed tag> --non-interactive --output results/phase4/demo_ollama
```
