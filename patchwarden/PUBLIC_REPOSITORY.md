# What the public copy of PatchWarden contains

The `patchwarden/` folder of the public repository is the PatchWarden project as of 8 December 2026: the detection pipeline
up to rules v6, the repair code, the tests, the pre-registrations and the scored results of the detection tracks.
It was copied from the private working archive. This note lists what was left out or changed, and why.

## Left out

| What | Why | Where it is |
|---|---|---|
| Replay bundles, `results/**/raw/` (about 1.3 GB) | the scorers do not need them | private archive |
| Benchmark sources: PropertyGPT's contracts and knowledge base, the CGT contracts, and the sb-heists and FORGE-Curated datasets of the earlier phases | third-party code; PropertyGPT's repository has no license | rebuilt from the public repositories at pinned commits by `scripts/pgpt_build.py`, `scripts/cgt_build.py`, the `build` step of `scripts/cgt2_track.py` and `scripts/cgt3_track.py`, and `scripts/setup_env.sh` |
| Results of the repair tracks (ACFix, pilot v2, business benchmarks, Phase 6.1) | not part of the detection pipeline; the ACFix records hold third-party code in prompts and patches | pilot v2, business benchmarks and Phase 6.1: already in `../patchwarden-business.zip`, byte-identical; ACFix: private archive |
| `docs/report/` (course progress report and slides) | it carries names and student IDs | private archive |
| `vendor/`, `data/`, `.venv/`, caches | `scripts/setup_env.sh` fetches or rebuilds them | – |

## Redacted

In the model arms' proposal records (`results/propertygpt_v3/llm/proposals/`,
`results/propertygpt_v4/llm/*/proposals/`, including `superseded/`), each prompt message's text was replaced by:

```
[redacted for the public repository: sha256 <hash>, <n> characters; ...]
```

There are 1,000 messages in 148 files. The prompts held the benchmark contract's source and, in the retrieval arms,
Certora rules from PropertyGPT's knowledge base. The hash and length of each original message stay, and so does
everything else:

* the model's replies;
* the accepted and rejected properties with the reasons;
* the retrieval shortlists and selections;
* the call records, which already carry `messages_sha256`.

The prompt templates are in the code (`src/patchwarden/llmprops/`, `src/patchwarden/llmprops_v4/`).

## Checked before publishing (8 December 2026)

* **Pre-registration.** The 205 files the CGT test-set protocol hashes (`bench/cgt3/protocol.json`) and the v6
  development record are byte-identical to the archive's: `RESULT: unchanged: the pre-registration carries over`.
* **Scores.** Every committed score re-computes identically from this folder's records, apart from the scoring time:
  * `cgt_track.py`, `cgt2_track.py` and `cgt3_track.py score`;
  * `pgpt_native.py`, `pgpt_v2.py`, `pgpt_v3.py` and `pgpt_v4.py score --mat <inputs rebuilt by pgpt_build.py>`.
* **Third-party source.** No contract source or Certora rule outside our own synthetic test contracts
  (`tests/fixtures/`) and the files already published in `../patchwarden-business.zip`.
* **Credentials and personal data.** No credentials or personal contact details. The only credential strings are the
  test placeholders `Bearer proxy-injected` and `test-key-not-real`.

The run records keep absolute paths of the machine they ran on (scratch folders under `/tmp`). Those paths are not
needed to read or score the records.
