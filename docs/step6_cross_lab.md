# Step 6: does the detector work on a network it was not trained on?

## In one paragraph

We loaded the corrected 2018 dataset (KU Leuven version of CSE-CIC-IDS2018, 63 million
flows, recorded in a different lab one year later), cleaned and split it with the same rules
as 2017, and tested our detector across the two labs. **It does not transfer.** The 2017
model finds only 2 % of 2018's attack flows, and the 2018 model finds 53 % of 2017's with
12 times our false-alarm limit. A model trained on **both** labs works well on both. So the
honest conclusion is: this detector must be trained (or at least retrained) on traffic from
the network it protects; it is not a plug-in product for an unknown network.

## What we did, and why

| Step | What | Why |
|---|---|---|
| Download | `CSECICIDS2018_improved.zip`, 10,426,851,729 bytes, zip test passed | corrected labels (the original 2018 release has known labelling errors) |
| Into HDFS | each day streamed from the zip straight into HDFS (`unzip -p` to `hdfs dfs -put -`), one day at a time, size checked against the zip | 36 GB unzipped; nothing was unzipped to the laptop's disk |
| Cleaning | same code as 2017, one day per Spark job | 63,195,145 rows in, 57 dropped (infinite values), 63,195,088 out |
| Names | 2018 names mapped to the 2017 types, original name kept in `label` | one shared list of types; e.g. `DDoS-HOIC` stays visible as a different DDoS tool |
| Split | same per-type time split with gaps, normal traffic per day, cross-split duplicates removed | 54,083,265 flows kept, 6,584,014 duplicates set aside, time order OK for every type |
| Sample | 2018 train: 2 M normal + at most 300 k flows per attack type; validation/test: 3 M normal + all attacks | 60 M normal flows do not fit in memory. Each row carries a weight (1 / its sampling fraction) so precision and PR-AUC are estimated for the full test set |

Columns: 2018 has exactly the same 91 columns as 2017 (same corrected flow tool), so no
column mapping was needed.

Types in both years: Botnet, DDoS, DoS GoldenEye, DoS Hulk, DoS Slowloris, Infiltration,
Portscan, SSH-Patator, Web Brute Force, XSS, SQL Injection. Only in 2017: FTP-Patator,
DoS Slowhttptest, Heartbleed (every 2018 FTP flow is a failed attempt, so it counts as
normal under our rule). Nothing is only in 2018.

## The experiments

Model: the step 5 choice (XGBoost, depth 8, type-balanced weights) for "attack or not", and
the step 5 XGBoost for "which attack". Alert limit: at most 10 false alarms per 10,000
normal flows, set on validation, never on test.

For tests on the other lab, two alert limits:
- **source**: the limit from the training lab, as if the model were installed unchanged.
- **learned**: the limit re-set on the new network's own normal traffic (a "learning period";
  needs no attack labels from the new network).

| Experiment | Trained on | Tested on | Precision | Recall | False alarms / 10k | PR-AUC |
|---|---|---|---|---|---|---|
| A (source limit) | 2017 (v3 model) | 2018 | 0.047 | 0.020 | 324.7 | 0.074 |
| A (learned limit) | 2017 | 2018 | 0.223 | 0.004 | 10.6 | 0.074 |
| B same lab | 2018 | 2018 | 0.983 | 0.999 | 13.9 | 1.000 |
| B (source limit) | 2018 | 2017 | 0.898 | 0.533 | 121.9 | 0.848 |
| B (learned limit) | 2018 | 2017 | 0.822 | 0.021 | 9.1 | 0.848 |
| D, like A, no TCP window columns | 2017 | 2018 | 0.140 | 0.005 | 25.2 | 0.102 |
| D, like B, no TCP window columns | 2018 | 2017 | 0.588 | 0.188 | 265.0 | 0.665 |
| C | 2017 + 2018 | 2017 | 0.997 | 0.996 | 5.5 | 0.9997 |
| C | 2017 + 2018 | 2018 | 0.989 | 0.9998 | 9.5 | 1.000 |

Per type, 2017 model on 2018 (A, source limit), detected / flows: DDoS 0 / 247,346,
DoS Hulk 84 / 324,568, SSH-Patator 0 / 16,955, Botnet 9,076 / 25,772, Portscan 541 / 2,377,
GoldenEye 1,312 / 4,060, Slowloris 1,194 / 1,528, web attacks 42 / 50.

Model C per type (detected / flows):
- 2017 test: all of DDoS, Hulk, GoldenEye, Slowhttptest, FTP-Patator, Heartbleed (1),
  Infiltration (6) and the web attacks; Slowloris 693 / 694; SSH-Patator 508 / 532;
  Portscan 451 / 483; **Botnet 74 / 244** (the same failed-connection flows as in step 5).
- 2018 test: Botnet, GoldenEye, SSH-Patator and the web attacks all found; DDoS
  247,323 / 247,346; Hulk 324,516 / 324,568; Portscan 2,355 / 2,377; Slowloris 1,489 / 1,528;
  Infiltration 49 / 52.
- Naming (macro F1): 0.844 on 2017, 0.894 on 2018; the weak types are still Botnet (2017),
  Portscan and Slowloris.

All result files: `outputs/step6/results.json`, checks in `outputs/step6/checks.json`.

## Why the transfer fails (checked, not guessed)

1. **It is not a bug in our code.** Run through the new step 6 code, the v3 model gives
   exactly its step 5 result on the 2017 test (recall 0.9936, 2.33 false alarms per 10k,
   58 false alarms, 318 missed).
2. **The model learned the victim's replies, not the attack.** For 2017 Hulk and DDoS flows,
   the strongest "attack" evidence is the size of the victim web server's replies
   (`bwd_packet_length_mean`: 2017 median 1,932 bytes for Hulk, 2,319 for DDoS). The 2018
   victim answers with much smaller replies (median 187 bytes), so the same evidence now
   points to "normal". The median attack score of 2018 Hulk flows under the 2017 model is
   0.0000008, against 0.999998 for 2017 Hulk flows.
3. **Lab fingerprints.** The TCP window sizes at connection start (`fwd_init_win_bytes`,
   `bwd_init_win_bytes`) are operating-system defaults of the lab machines: for Hulk
   29,200 / 235 in 2017 and 26,883 / 219 in 2018. Inside 2018, `fwd_init_win_bytes` alone
   separates Hulk and GoldenEye from normal traffic with AUC 0.986. Removing these two
   columns (experiment D) did **not** fix the transfer: the two labs differ in many columns
   at once (replies, timing, tools).
4. **Different attack set-ups.** 2018 DDoS is mostly HOIC (another tool than 2017's LOIC);
   2018 SSH connections last about 0.4 s against about 12 s in 2017.

## What this means for Argus

- Inside one lab the detector is very good; across labs it is not. This is the most
  important limit of the project, and we report it instead of hiding it.
- The model we will use for the live demo is **C** (trained on both labs), with the alert
  limit set per network from its own normal traffic.
- C working on both labs does **not** prove it works on a third network. Its tests are from
  the same two labs it learned from.
- Same-lab results above 99 % are partly explained by lab artefacts (point 3), so they are
  an upper bound, not what a new network would see.

## Weak points to state in the report

- 2018 normal traffic is a random sample (2 M for training, 3 M for validation and test).
  Precision and PR-AUC use sampling weights; false alarms per 10k and recall need none.
- In 2018 the same-lab false-alarm limit did not hold on test (13.9 per 10k for a limit of
  10 set on validation): normal traffic changes between validation and test days.
- Web attacks and Infiltration have 7 to 52 test flows per type in 2018: their scores are
  noisy.
- Cross-lab naming of attacks is poor (macro F1 about 0.33 to 0.62).

## Questions the teacher may ask

**Why test on another dataset at all?** A score on the same lab's data only shows the model
learned that lab. A real network is always "another lab". This is the closest test we have
to deployment.

**Is 2 % recall a mistake?** We checked: the same code reproduces the step 5 result exactly,
and the reason is measured (the 2017 model relies on the victim server's reply sizes, which
differ between labs).

**Why not just remove the lab-specific columns?** We tried (experiment D) with the two TCP
window columns. It did not help, because the labs differ in many columns at once.

**Why is the combined model (C) not proof of generalisation?** Its test sets come from the
same two labs it trained on. It shows the model can learn two networks at once without
losing quality on either, not that it works on an unseen third one.

**Why sample 2018 normal traffic, and does it bias the scores?** 60 million normal flows do
not fit in memory. The sample is uniform and random (fixed seed), so the false-alarm rate is
unbiased; precision and PR-AUC are computed with weights that scale the sample back to the
full test set (checked by a unit test).

**What is a "learning period"?** Before alerting, the system watches a new network's normal
traffic and sets its alert limit there. Here it fixes the false-alarm rate but, because the
model's scores do not separate the new network's attacks from its normal traffic, recall
collapses. A learning period helps only when the model already ranks flows well.

## How to run

    python -m argus.pipeline.clean cicids2018 outputs/step2_2018/summary.json
    ARGUS_SHUFFLE_PARTITIONS=128 python -m argus.pipeline.split cicids2018 outputs/step4_2018/summary.json
    python -m argus.ml.compare_years outputs/step6/compare_years.json
    python -m argus.ml.cross_lab sample
    python -m argus.ml.cross_lab run       # A, B, D
    python -m argus.ml.cross_lab run_c     # C (separately, to stay within memory)

---

# Step 6b: fixing the flaws found in step 6

Rule we kept: every fix was chosen on **validation** data only (for the new network, its
validation split). The test sets were then used **once** for the chosen fixes
(`python -m argus.ml.cross_lab final_fixes`, refuses to run twice). The test sets had been
seen once before, in step 6 A-D; no decision was taken on them since.

## Fixes that did NOT work (tried and measured, so we know, not guess)

| Idea | How | Result on the new network's validation data |
|---|---|---|
| Rescale each network by its own normal traffic | every column replaced by its position among that network's normal flows | no use. 2017 to 2018: PR-AUC 0.09 to 0.12 but recall at the alert limit 0.019 to 0.000; 2018 to 2017: PR-AUC 0.84 down to 0.74, recall 0.53 down to 0.006 |
| Same, without the TCP window columns | as above, 80 columns | 2017 to 2018 PR-AUC rises to 0.50, but recall at the alert limit stays 0.000 (the attacks it ranks high are still below the normal flows it ranks highest) |
| Anomaly detector per network | Isolation Forest fitted only on the new network's normal flows | at 10 false alarms per 10k it finds 44 of 622k attack flows (2018) and 2 Heartbleed flows (2017) |

Why the anomaly detector fails: normal traffic contains many flows that are stranger than
attack flows. One Hulk request or one DDoS flow looks ordinary on its own; it is the
*kind* of flow, learned from labelled examples, that gives it away.

Files: `outputs/step6/transfer_dev.json`, `outputs/step6/dev_anomaly.json`.

## Fixes that worked

### Fix A: a small labelled sample from the new network

Train on 2017 plus a small random part of 2018's training split (earlier in time than its
validation and test). Validation (development) results:

| 2018 flows added | attacks among them | recall | false alarms / 10k | mean recall per type |
|---|---|---|---|---|
| none (experiment A) | 0 | 0.004 | 10.6 | 0.28 |
| 0.1 % | 815 | 0.998 | 9.9 | 0.82 |
| 1 % | 8,150 | 0.9997 | 9.5 | 0.89 |
| 10 % | 81,449 | 0.9999 | 9.9 | 0.998 |

Final test (once), strict per-day limit set on 2018 validation:

| Model | Test | Precision | Recall (95 % interval) | False alarms / 10k (95 % interval) | Mean recall per type |
|---|---|---|---|---|---|
| 2017 + 0.1 % of 2018 | 2018 | 0.993 | 0.995 (0.995-0.995) | 5.4 (5.1-5.6) | 0.81 |
| 2017 + 1 % of 2018 | 2018 | 0.994 | 0.999 (0.999-0.999) | 4.9 (4.7-5.2) | 0.89 |
| 2017 + 0.1 % of 2018 | 2017 | 0.9995 | 0.993 (0.992-0.994) | 1.0 (0.7-1.5) | 0.91 |
| 2017 + 1 % of 2018 | 2017 | 0.9999 | 0.990 (0.989-0.991) | 0.2 (0.1-0.5) | 0.89 |

Honest limit: the added examples come from the **same attack runs**, only earlier in time.
This shows "label a few hundred flows of the attacks you care about on your own network,
then retrain". It does not show that a brand-new attack would be caught. Rare types stay
weak with few examples (2018 Infiltration 10 / 52, Portscan 421 / 2,377 with 0.1 %).

### Fix B: an alert limit that holds on every day

Step 6 showed that a limit set on validation (10 false alarms per 10k) can be exceeded on
test days: normal traffic changes from day to day. New rule: compute the limit separately
on each validation day's normal flows and use the **strictest** one.

Development check (leave one validation day out, model C):

| | days above 10 per 10k: pooled / strict | worst day: pooled / strict | recall: pooled / strict |
|---|---|---|---|
| 2017 (5 days) | 2 / 1 | 18.1 / 12.2 | 1.000 / 1.000 |
| 2018 (10 days) | 3 / 1 | 11.9 / 10.5 | 0.99997 / 0.99997 |

Final test (once), model C:

| Test | Limit | Precision | Recall (95 %) | False alarms / 10k (95 %) | Worst test day | Mean recall per type |
|---|---|---|---|---|---|---|
| 2017 | pooled | 0.997 | 0.996 (0.995-0.996) | 5.5 (4.7-6.5) | 7.0 | 0.942 |
| 2017 | **strict** | 0.998 | 0.995 (0.994-0.996) | 3.1 (2.5-3.9) | 4.4 | 0.926 |
| 2018 | pooled | 0.989 | 0.9998 | 9.5 (9.1-9.8) | 13.4 (3 days above 10) | 0.992 |
| 2018 | **strict** | 0.991 | 0.9997 | 7.7 (7.3-8.0) | 10.3 (1 day above 10) | 0.991 |

Cost: slightly fewer slow attacks found in 2017 (Slowhttptest 293 / 313 instead of
313 / 313). The limit still is not guaranteed: one 2018 test day is at 10.3.

### Fix C: error bars

Every final result now has a 95 % interval (Wilson). It treats flows as independent; flows
of one attack session are not, so the real uncertainty is somewhat larger.

## What we use from now on

`models/step6/deploy.json`: model **C** (trained on 2017 + 2018) with the **strict per-day
limit** per network. This is the model the live demo (step 7) will load.

## More questions the teacher may ask

**You tried things that failed. Why report them?** Because they answer the obvious
question "did you try to make it generalise?" with measurements. A fix that was only
imagined proves nothing.

**Isn't 0.1 % of 2018 cheating?** No: those flows are from 2018's training part, which comes
before validation and test in time, and duplicates across parts were already removed. But
it is the same attack campaign, so it shows adaptation to known attacks, not detection of
new ones. We say so.

**Why not train on validation too (more data)?** The limit must be set on data the model
has not learned from, and the strict limit needs several days of it. Folding validation into
training would leave no honest place to set it.
