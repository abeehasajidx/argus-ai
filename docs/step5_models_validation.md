# Step 5: Models: rule vs Random Forest vs XGBoost, the 2017 test, and three training versions

Owner: Kinza Waqar. Data: CIC-IDS-2017 (improved, KU Leuven), splits from step 4.

## In one paragraph

We compared a one-line rule, Random Forest and XGBoost for two jobs: **stage 1**, "is this flow
an attack?", and **stage 2**, "which attack is it?". All choices (model, settings, inputs, alert
limit) were made on the **validation** set. The chosen model was then run **once** on the test
set (version 1, the official score). It caught 99.1% of attacks but gave 117 false alarms per
10,000 normal flows, far above our limit of 10. An error analysis found two causes in the
**data**, not the model. We fixed them and retrained from scratch twice with the same settings
(versions 2 and 3). Version 3 gives 2.3 false alarms per 10,000 and catches 99.4% of attacks.
Because versions 2 and 3 were made after seeing the test, their test numbers are development
checks; the independent check is the untouched 2018 test set (step 6).

## Rules we follow

- **Alert limit:** every stage-1 model alerts when its score is above a limit chosen on
  validation so that at most **10 false alarms per 10,000 normal flows** happen there.
- **Scores reported:** precision, recall and F1 per attack type, PR-AUC, false alarms per
  10,000 normal flows. Never accuracy alone (84% of flows are normal, so "always normal" already
  scores 84% accuracy).
- **Rare types** (fewer than 30 flows in a split) get counts ("2 of 3"), not percentages.
- **Any score above 99% is checked for leakage** before it is reported.
- **Inputs:** without destination port (version "without_dst_port", 82 columns). With the port
  the scores were the same, and the model cannot learn "port 21 means FTP attack".

## 1. Choosing the model (validation only, version 1 data)

Validation: 306,073 flows (49,730 attacks, 256,343 normal).

### Stage 1: attack or normal?

| Model | Attacks caught | False alarms / 10k | PR-AUC | Mean recall over types* | Train time |
|---|---|---|---|---|---|
| One-line rule (`rst_flag_count > 5`) | 7 of 49,730 | 7.6 | 0.654 | n/a | - |
| Random Forest, 100 trees | 99.99% | 4.9 | 1.000 | 0.928 | 176 s |
| Random Forest, 300 trees | 99.98% | 4.1 | 1.000 | 0.928 | 522 s |
| Random Forest, type-balanced | 99.98% | 3.4 | 1.000 | 0.893 | - |
| XGBoost, depth 8 | 99.71% | 2.3 | 1.000 | 0.732 | 35 s |
| XGBoost, depth 12 | 98.83% | 2.5 | 1.000 | 0.544 | - |
| **XGBoost, depth 8, type-balanced (chosen)** | **99.98%** | **9.2** | **1.000** | **0.950** | **36 s** |

\*Each attack type counted equally, so rare types matter. "Type-balanced" = in training, every
attack type gets the same total weight; without it XGBoost ignored the rare web attacks.

The rule only looks bad at the strict limit: with 907 false alarms per 10,000 it catches 96.9%.
A single column cannot be both strict and useful.

### Stage 2: which attack?

XGBoost: macro F1 0.997 on the common types, all rare-type flows named correctly. Random
Forest: 0.898, it confused DoS Slowhttptest with Slowloris (F1 0.26).

### Stability

Retrained on 3 bootstrap resamples of the training data: overall recall 99.85-99.98% and stage 2
F1 0.996-0.997 stayed stable; mean recall over types (0.85-0.96) and false alarms (1.2-8.3 per
10k) moved, because they depend on a handful of rare flows. So Random Forest and the chosen
XGBoost are effectively tied on detection. (Three random seeds gave identical results: XGBoost
without subsampling is deterministic, so a seed check shows nothing; we used resampling instead.)

### Why XGBoost was chosen

Equal detection within the noise, inside the false-alarm limit, **exact per-flow explanations**
built in (for "why flagged"), 5x faster to train and faster to score (matters for streaming),
and clearly better at naming the attack.

### Leakage check (scores above 99%)

| Check | PR-AUC | Meaning |
|---|---|---|
| Labels shuffled at random | 0.18 (= share of attacks) | nothing leaks through the code |
| All columns | 0.9999 | - |
| Without the 5 most important columns | 1.000 | no small shortcut set |
| Without the TCP window columns | 0.9997 | not just the attacker machine's fingerprint |

What it cannot rule out: 2017 attacks being easy because of how one lab produced them. Step 6
(train on 2018, test on 2017) tests that.

## 2. The official test (version 1, run once)

Test: 300,705 flows (49,904 attacks, 250,801 normal, all normal flows from Friday).

| | Chosen XGBoost | Random Forest (reference) | Rule (reference) |
|---|---|---|---|
| Attacks caught | 99.10% | 98.93% | 0.03% |
| Precision | 0.944 | 0.923 | 0.028 |
| False alarms / 10k | **117.0** (2,934) | 164.3 | 22.2 |
| PR-AUC | 0.9992 | 0.9985 | 0.621 |

Stage 2 macro F1: 0.885. **This is the official, independent 2017 test score.**

## 3. Error analysis and three training versions

**Finding 1.** 2,593 of the 2,934 false alarms (88%) were flows labelled "Botnet - Attempted":
the five infected lab PCs contacting the botnet's command server (205.174.165.73:8080). Step 2
had turned every "Attempted" label into BENIGN. A PC talking to a botnet server is malicious
even without a payload, so the model was right and the label was wrong for this type.
**Fix (version 2):** "Botnet - Attempted" counts as Botnet (4,067 flows; other "Attempted"
types unchanged).

**Finding 2.** Without those flows, false alarms were still 13.8 per 10,000. Step 4 cut normal
traffic over the whole week, so the alert limit was set on Wednesday-Thursday normal traffic
and tested on Friday's, which looks different. **Fix (version 3):** normal traffic is cut by
time inside each day, so train, validation and test contain every day (attacks unchanged).

Each version was **retrained from scratch with the same settings** (this is retraining after
error analysis, not fine-tuning, which would continue training an existing model). The alert
limit was set again on validation each time.

| Chosen model, 2017 test | **v1** (official) | v2 | v3 (current) |
|---|---|---|---|
| What changed | - | bot check-ins = attacks | + normal traffic cut per day |
| False alarms / 10k normal | 117.0 (2,934) | 14.1 (351) | **2.3 (58)** |
| Attacks caught | 99.10% (448 missed) | 99.10% (450 missed) | **99.36% (318 missed)** |
| Precision | 0.944 | 0.993 | **0.999** |
| PR-AUC | 0.9992 | 0.9991 | **0.9993** |
| Mean recall over types | 0.850 | 0.912 | **0.919** |
| Stage 2 macro F1 | **0.885** | 0.837 | 0.837 |
| Validation false alarms / 10k | 9.2 | 4.5 | 9.5 |

v2 and v3 test numbers are **development checks** (the test had been seen), and their test sets
differ slightly from v1's because labels and splits changed.

v3 per attack type, test (caught / flows): Botnet 76/244, DDoS 17,120/17,125, GoldenEye
1,362/1,362, Hulk 28,524/28,524, Slowhttptest 299/313, Slowloris 650/694, FTP-Patator 714/714,
SSH-Patator 513/532, Portscan 416/483; rare: Heartbleed 1/1, Infiltration 5/6, Web Brute Force
13/13, SQL Injection 2/2, XSS 3/3. Flows identical to training ones (kept aside, option B):
41,686/41,686 caught; 3 of 36,999 normal duplicates flagged.

## 4. Remaining weaknesses (found by us, reported as limits)

- **Failed botnet connections are invisible.** 168 of 244 missed Botnet test flows are 3
  connection attempts in ~9 s with no reply and no data. Without the destination address they
  look exactly like normal failed connections; only a known-bad-address list could catch them.
  The model also names many of them "Portscan" (Botnet naming F1 0.51).
- **Slowloris vs Slowhttptest** are confused (both slow-HTTP DoS; almost identical per flow).
  Same severity, so alert ranking is unaffected.
- **Validation is too optimistic for naming**: 0.998 on validation, 0.84 on test.
- **Rare types prove nothing** (1 Heartbleed, 2 SQL Injection, 3 XSS, 6 Infiltration in test).
- **Possible lab fingerprints**: explanations often use `fwd_seg_size_min` and
  `bwd_init_win_bytes` (operating-system settings). Step 6 checks this.
- **One flow at a time, judged after it ends**; alerts, does not block.

## 5. "Why flagged" and severity

`src/argus/ml/explain.py`. XGBoost splits each flow's score exactly into one contribution per
column (TreeSHAP); the contributions add up to the model's score (largest difference on
validation: 0.00002). The dashboard shows the top 3 columns pushing towards "attack" whose
value differs from the median of normal training flows **of the same protocol**, e.g.
"SSH-Patator, severity 80 High. Flagged mainly because: fwd_psh_flags = 16 (normal TCP flows: 3)".
This explains what the model used, not proof of what the attacker did.

Severity (0-100) = 100 × impact of the attack type × model confidence; full definition and
reasons in `docs/severity_score.md`. On validation, false alarms mostly scored Low (197 of 244).

## How to run

Inside the Jupyter container, from `work/argus-ai`:

```
export PYTHONPATH=src:/usr/local/spark/python:/usr/local/spark/python/lib/py4j-0.10.9.7-src.zip
python -m pytest -q tests
python -m argus.ml.validate outputs/step5_2017/validation.json     # model comparison (v1 data)
python -m argus.ml.tune outputs/step5_2017/tuning.json             # tuning + chosen models
python -m argus.ml.leakage_check
python -m argus.ml.test_eval outputs/step5_2017/test.json          # the one-time test (v1)
python -m argus.ml.retrain validate v3                             # retrain on fixed data
python -m argus.ml.retrain test v3
```

Models are saved under `models/` and results under `outputs/` (both git-ignored).

## What the teacher may ask

- **Why not accuracy?** 84% of flows are normal; accuracy hides missed attacks and false alarms.
- **Why ≤ 10 false alarms per 10,000?** Even that is ~1 per 1,000 flows on a busy network; more
  would flood an analyst. The limit is chosen on validation, never on test.
- **Your scores are above 99%. Isn't that leakage?** We checked: shuffled labels give 0.18,
  removing the top columns or TCP window columns keeps ~1.0, identifiers and timestamps are not
  inputs, and the split is by time with duplicates removed. The remaining risk (lab-specific
  traffic) is tested in step 6.
- **Didn't you keep changing things until the test looked good?** We changed the data twice,
  each time for a reason we can show (mislabelled bot traffic; normal traffic split by week
  instead of by day), never the model settings. We report v1 as the official 2017 score and
  keep a 2018 test set untouched for an independent score.
- **Is this fine-tuning?** No. Each version was trained from scratch; fine-tuning would continue
  training an already trained model.
- **Why XGBoost and not Random Forest?** Tied on detection; XGBoost gives exact per-flow
  explanations, trains 5x faster and names attacks much better.
- **Why does it miss most new botnet flows?** They are empty failed connections; a flow-only
  model cannot tell them from normal ones without the destination address.
