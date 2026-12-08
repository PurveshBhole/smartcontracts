Scored 2026-12-05T15:24:47Z (protocol a5b13e0e9f1ddd18); complete.

**All sample units (300).**

| Arm | Analysis | TP | FP | FN | TN | Precision | Recall | F1 | Specificity | Precision at pool prevalence |
|---|---|---|---|---|---|---|---|---|---|---|
| Slither 0.11.6 | primary | 33 | 3 | 117 | 147 | 91.7% [78.2, 97.1] | 22.0% [16.1, 29.3] | 0.355 [0.264, 0.441] | 98.0% [94.3, 99.3] | 95.9% [90.5, 100.0] |
| Slither 0.11.6 | category | 55 | 15 | 95 | 135 | 78.6% [67.6, 86.6] | 36.7% [29.4, 44.6] | 0.500 [0.415, 0.577] | 90.0% [84.2, 93.8] | 88.6% [82.8, 93.5] |
| Slither 0.11.6 | any | 110 | 40 | 40 | 110 | 73.3% [65.7, 79.8] | 73.3% [65.7, 79.8] | 0.733 [0.681, 0.784] | 73.3% [65.7, 79.8] | 85.3% [81.8, 88.8] |
| AegisNS rules v4 | primary | 29 | 1 | 121 | 149 | 96.7% [83.3, 99.4] | 19.3% [13.8, 26.4] | 0.322 [0.233, 0.410] | 99.3% [96.3, 99.9] | 98.4% [94.4, 100.0] |
| AegisNS rules v4 | category | 53 | 6 | 97 | 144 | 89.8% [79.5, 95.3] | 35.3% [28.1, 43.3] | 0.507 [0.418, 0.586] | 96.0% [91.5, 98.2] | 94.9% [90.4, 98.4] |
| AegisNS rules v4 | any | 62 | 10 | 88 | 140 | 86.1% [76.3, 92.3] | 41.3% [33.8, 49.3] | 0.559 [0.478, 0.632] | 93.3% [88.2, 96.3] | 92.9% [88.4, 96.8] |

**Units on which both arms ran (300).**

| Arm | Analysis | TP | FP | FN | TN | Precision | Recall | F1 | Specificity | Precision at pool prevalence |
|---|---|---|---|---|---|---|---|---|---|---|
| Slither 0.11.6 | primary | 33 | 3 | 117 | 147 | 91.7% [78.2, 97.1] | 22.0% [16.1, 29.3] | 0.355 [0.264, 0.441] | 98.0% [94.3, 99.3] | 95.9% [90.5, 100.0] |
| Slither 0.11.6 | category | 55 | 15 | 95 | 135 | 78.6% [67.6, 86.6] | 36.7% [29.4, 44.6] | 0.500 [0.415, 0.577] | 90.0% [84.2, 93.8] | 88.6% [82.8, 93.5] |
| Slither 0.11.6 | any | 110 | 40 | 40 | 110 | 73.3% [65.7, 79.8] | 73.3% [65.7, 79.8] | 0.733 [0.681, 0.784] | 73.3% [65.7, 79.8] | 85.3% [81.8, 88.8] |
| AegisNS rules v4 | primary | 29 | 1 | 121 | 149 | 96.7% [83.3, 99.4] | 19.3% [13.8, 26.4] | 0.322 [0.233, 0.410] | 99.3% [96.3, 99.9] | 98.4% [94.4, 100.0] |
| AegisNS rules v4 | category | 53 | 6 | 97 | 144 | 89.8% [79.5, 95.3] | 35.3% [28.1, 43.3] | 0.507 [0.418, 0.586] | 96.0% [91.5, 98.2] | 94.9% [90.4, 98.4] |
| AegisNS rules v4 | any | 62 | 10 | 88 | 140 | 86.1% [76.3, 92.3] | 41.3% [33.8, 49.3] | 0.559 [0.478, 0.632] | 93.3% [88.2, 96.3] | 92.9% [88.4, 96.8] |

**Per CGT dataset (primary analysis).**

| Dataset | Vulnerable | Slither 0.11.6 detected | AegisNS rules v4 detected | Not vulnerable | Slither 0.11.6 flagged | AegisNS rules v4 flagged |
|---|---|---|---|---|---|---|
| EverEvolvingG | 5 | 3 | 0 | 0 | 0 | 0 |
| JiuZhou | 0 | 0 | 0 | 3 | 0 | 0 |
| NotSoSmartC | 0 | 0 | 0 | 1 | 0 | 0 |
| SWCregistry | 0 | 0 | 0 | 5 | 0 | 0 |
| SolidiFI | 17 | 17 | 17 | 0 | 0 | 0 |
| Zeus | 128 | 13 | 12 | 141 | 3 | 1 |

**Run status.** Slither 0.11.6: completed 300; AegisNS rules v4: completed 202, time_limited 98
**Compile failures.** Slither 0.11.6: 0; AegisNS rules v4: 0
**Wall time.** Slither 0.11.6: 0.06 h over 300 runs (median 0.68 s, max 1.55 s); AegisNS rules v4: 6.87 h over 300 runs (median 20.31 s, max 361.55 s)
