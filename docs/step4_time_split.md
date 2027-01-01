# Step 4: Time split inside every class, with gaps; cross-split duplicates removed (CIC-IDS-2017)

> **Update from step 6 (memory-safe version; same rules).** The 2018 split (63 M rows) ran out
> of memory twice: sorting by time held a whole day of normal traffic (6 M full rows) in one
> task, and the duplicate check did the same for large groups of identical flows. Now the
> split and the duplicate check run on a slim table (row key, type, time, hash of the inputs),
> and full rows are joined to it one day at a time. Re-run on 2017 into a temporary folder,
> the result was identical to the old split row for row (1,865,013 kept, 150,954 duplicates,
> same columns and types). 2018 result: 54,083,265 rows kept, 2,527,809 in gaps, 6,584,014
> cross-split duplicates set aside, time order correct for all 12 types.

> **Update from step 5: normal traffic is now cut inside each DAY.** Attacks are still cut by
> their own time order over the whole week, as described below. Normal (BENIGN) flows are cut
> separately for each day (each day gives 60% train, 18% validation, 18% test, with gaps).
> Why: cut over the whole week, train had only Monday-Wednesday normal traffic and test only
> Friday's. The alert limit set on validation (Wednesday-Thursday) did not hold on Friday's
> normal traffic. A deployed system learns from recent traffic of every day, so every split
> now contains every day. Together with step 2's Botnet relabelling, test false alarms fell from
> 117 to 2.3 per 10,000 normal flows (see docs/step5_models_validation.md).
> Side effect to state openly: each day's normal TEST traffic is that day's last ~1.5 hours.
>
> New totals (version 3): written 1,865,013 (train 1,259,989 / validation 305,724 / test
> 299,300); gaps 84,004; cross-split duplicates removed 150,954 (validation 72,269, test 78,685).
> BENIGN 954,285 / 256,001 / 249,284; Botnet 2,882 / 125 / 244 (plus 740 validation and 620
> test bot check-ins identical to training flows, kept aside). Time order: OK for every class
> and every day. The tables below are the original version; it is archived in HDFS under
> `/argus/archive/v1_attempted_all_benign/` and `/argus/archive/v2_botnet_attempted_attack/`.

Owner: Insha Nadeem. Code: `src/argus/pipeline/split.py`. Tests: `tests/test_split.py`.
Input: clean Parquet from step 2 (2,099,971 rows).

## Why not a random split?

Flows of one attack come in bursts of near-identical copies. A random split puts copies of the
same burst in train and in test, so the test only measures memory and scores look far better
than they would be in real use. A time split tests the model on flows that happened **later**
than everything it learned from, as in real use.

## How the split works

Every class (BENIGN and each attack type) is cut **separately**, by its own time order:

```
| train 60% | gap 2% | validation 18% | gap 2% | test 18% |
```

- **Why per class?** Each attack ran at a different time (FTP-Patator on Tuesday, DDoS on Friday
  afternoon). One global cut by date would put whole attack types only in test.
- **Why gaps?** Flows right at a boundary are usually part of the same burst as their
  neighbours on the other side. Gap flows are left out entirely: **84,003 flows**.
- Flows with exactly the same start time are ordered by `id`, so the split is the same every run.

## Cross-split duplicates (team decision: option B)

If the same input values appear in more than one split, only the copy in the **earliest** split
is kept (train, then validation, then test). Otherwise the test would contain flows the model
has literally seen. Duplicates are compared on the inputs **without** `dst_port`: identical
without the port means identical with it too, so one split serves both input versions.

**149,202 flows removed** from validation and test:

| Class | Validation removed | Test removed |
|---|---|---|
| BENIGN | 30,674 of 287,017 (10.7%) | 36,216 of 287,017 (12.6%) |
| Portscan | 41,246 of 41,550 (99.3%) | 41,066 of 41,549 (98.8%) |

**Why Portscan loses almost everything:** a port-scan flow is 1 or 2 tiny packets. Its 138,500
training flows contain only **6,927 different input patterns**, and a scan of port 80 looks the
same as a scan of port 443 once the port is left out. So almost every later scan is an exact copy
of a training scan. This is the nature of port scans, not a bug.

**Decision (option B):**
- **Main results use the strict split.** Portscan is judged on its 483 test flows that differ
  from everything in training. This answers "can the model recognise scans it has not seen?".
- **The removed copies are kept separately** in `hdfs://namenode:8020/argus/splits_duplicates/cicids2017`
  (Portscan 41,246 validation / 41,066 test; BENIGN 30,674 / 36,216). Step 5 reports a **second,
  clearly labelled score** on them: "flows identical to training ones". This shows whether the
  model catches ordinary scans. It is never mixed into the main numbers.
- Rejected: removing duplicates separately per input version. The two versions would be tested
  on different flows, which makes the step 5 comparison unfair.

## Result

Written to `hdfs://namenode:8020/argus/splits/cicids2017` (partitioned by split, 377 MB):
**1,866,766 flows** = 2,099,971 − 84,003 in gaps − 149,202 duplicates.

| Class | Train | Validation | Test |
|---|---:|---:|---:|
| BENIGN | 956,724 | 256,343 | 250,801 |
| Portscan | 138,500 | 304 | 483 |
| DoS Hulk | 95,081 | 28,524 | 28,524 |
| DDoS | 57,087 | 17,126 | 17,125 |
| DoS GoldenEye | 4,541 | 1,362 | 1,362 |
| FTP-Patator | 2,384 | 715 | 714 |
| DoS Slowloris | 2,316 | 695 | 694 |
| SSH-Patator | 1,777 | 533 | 532 |
| DoS Slowhttptest | 1,044 | 313 | 313 |
| Botnet | 442 | 132 | 132 |
| Web Attack - Brute Force | 44 | 13 | 13 |
| Infiltration | 22 | 6 | 6 |
| Web Attack - XSS | 11 | 3 | 3 |
| Web Attack - SQL Injection | 8 | 2 | 2 |
| Heartbleed | 7 | 2 | 1 |
| **Total** | **1,259,988** | **306,073** | **300,705** |

**Time order check: passed for all 15 classes.** In every class, the latest train flow starts no
later than the earliest validation flow, and the same for validation and test.

## Rare attack types

Too few test flows for reliable percentages:

| Type | Test flows |
|---|---:|
| Heartbleed | 1 |
| Web Attack - SQL Injection | 2 |
| Web Attack - XSS | 3 |
| Infiltration | 6 |
| Web Attack - Brute Force | 13 |

For these, step 5 reports raw counts ("caught 2 of 3"), not percentages, and says plainly that
they are too rare to judge. (Heartbleed's 11 flows: 7 train, 2 validation, 1 gap, 1 test.)

## Limits

- Only **exact** copies are removed. Near-identical flows (for example, one microsecond longer)
  remain. The 2018 → 2017 test in step 6 is the real check against memorising.
- A flow is placed by its **start** time; a long flow that starts in train can end after the
  first validation flow starts. The 2% gaps reduce this.

## How to run

Inside the Jupyter container, from `work/argus-ai`:

```
export PYTHONPATH=src:/usr/local/spark/python:/usr/local/spark/python/lib/py4j-0.10.9.7-src.zip
python -m pytest -q tests
python -m argus.pipeline.split cicids2017 outputs/step4_2017/summary.json
```

## What the teacher may ask

- **Why not a random split?** Attack flows come in bursts of copies; a random split tests memory.
- **Why split each class separately?** Attacks ran at different times; one date cut would leave
  some attacks only in test.
- **Why is normal traffic cut per day but attacks are not?** Each attack ran on one day only, so
  a per-day cut changes nothing for them. Normal traffic exists every day and changes from day
  to day; cutting it per day makes train, validation and test all contain every day.
- **Why remove duplicates, and why did Portscan lose 99%?** Scans are tiny and repetitive; the
  test would otherwise be mostly flows the model has seen. We keep them aside and report them
  as a separate, labelled score.
- **Can you trust a score on 1 Heartbleed flow?** No, and we say so; we report counts instead.
