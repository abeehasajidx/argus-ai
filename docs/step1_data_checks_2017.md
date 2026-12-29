# Step 1: Data checks, CIC-IDS-2017 (improved)

Owner: Arooba Asim. Code: `src/argus/data/checks.py`, tests: `tests/test_checks.py`.
Full machine-readable output: `outputs/step1_2017/report.json` (not committed; re-create with
`python -m argus.data.checks data/raw/cicids2017/CICIDS2017_improved.zip outputs/step1_2017`).

## Source file

| Item | Value |
|---|---|
| File | `CICIDS2017_improved.zip`, 343,549,013 bytes, last modified on server 2023-04-27 |
| SHA-256 | `97fdb91d339e2d8cf5627f981b831e5e7e400b981c58181c451a38fd03c48883` |
| Integrity | `unzip -t`: no errors |
| Contents | `monday.csv`, `tuesday.csv`, `wednesday.csv`, `thursday.csv`, `friday.csv`; 1,152,270,765 bytes unzipped |

The CSVs are read straight from the zip; nothing is unzipped to disk.

## Rows and columns

- **2,099,976 flows**, **91 columns**, the same columns in the same order in all 5 files.
- Rows per day: Monday 371,624; Tuesday 322,078; Wednesday 496,641; Thursday 362,076; Friday 547,557.
- Columns: 6 identifiers (`id`, `Flow ID`, `Src IP`, `Src Port`, `Dst IP`, `Timestamp`),
  `Dst Port`, 82 flow features (including `Protocol`), `Label`, `Attempted Category`.

## Labels

"Attempted" flows: the authors use this label when a flow was meant to be part of an attack
but shows no malicious behaviour. Their download page recommends relabelling them as Benign
when in doubt (rows where `Attempted Category` is not -1), and says they must never be a
separate class. **We relabel them as BENIGN.** Check: the label text ("- Attempted") and the
`Attempted Category` column agree on every row (0 mismatches).

| Label after cleaning | Flows | Of which were "Attempted" before cleaning |
|---|---:|---:|
| BENIGN | 1,594,545 | 11,979 relabelled from Attempted |
| Portscan | 159,066 | |
| DoS Hulk | 158,468 | 581 |
| DDoS | 95,144 | |
| Infiltration - Portscan | 71,767 | |
| DoS GoldenEye | 7,567 | 80 |
| FTP-Patator | 3,972 | 12 |
| DoS Slowloris | 3,859 | 1,847 |
| SSH-Patator | 2,961 | 27 |
| DoS Slowhttptest | 1,740 | 3,368 |
| Botnet | 736 | 4,067 |
| Web Attack - Brute Force | 73 | 1,292 |
| Infiltration | 36 | 45 |
| Web Attack - XSS | 18 | 655 |
| Web Attack - SQL Injection | 13 | 5 |
| Heartbleed | 11 | |

Attack types with very few flows (under 100): Web Attack - Brute Force (73), Infiltration (36),
XSS (18), SQL Injection (13), Heartbleed (11). After a time split into train / validation /
test these will have only a handful of flows in each part; per-type scores for them will not
be reliable.

## Comparison with the authors' numbers: NOT DONE YET

The authors' website and code repository do not publish a table of label counts. The counts
are presumably in the IEEE CNS 2022 paper, which is behind a paywall and was not read. So the
required comparison could not be made.

One number on the authors' 2017 page does not line up with our file: in the DoS Hulk section
they write that only 8 "from 545,438 flows" fall outside their filter, while our file has
159,049 DoS Hulk flows (158,468 + 581 Attempted). The page does not say exactly which flows
the 545,438 counts, so this may not be a contradiction, but it is unexplained.

## Quick label check against the authors' published rules (option B)

Instead of the paper's counts, we checked our labels against the authors' own labelling rules
(attacker IP, victim IP, port, time window) from their documentation page. Code:
`src/argus/data/label_rules.py`, tests: `tests/test_label_rules.py`.

| Attack | Flows matching the rule | Flows with the label | Rule but not label | Label but not rule |
|---|---:|---:|---:|---:|
| FTP-Patator | 3,978 | 3,984 | 0 | 6 |
| SSH-Patator | 2,988 | 2,988 | 0 | 0 |
| DoS GoldenEye | 7,647 | 7,647 | 0 | 0 |
| Heartbleed | 11 | 11 | 0 | 0 |
| DDoS | 95,144 | 95,144 | 0 | 0 |

"Labelled" counts include the "- Attempted" variants. Inside every rule window, every flow where
the attacker sent no payload is labelled "Attempted", as the authors' rules say.

The 6 FTP-Patator flows: correct attacker, victim and port, and they start inside the window,
but their end time (computed as start + Flow Duration) is 0.15 to 0.24 s after the window's
last packet. They are attack flows; the difference comes from how we compute the end time, not
from a wrong label.

**Result:** for these 5 attacks (109,774 labelled flows), the labels agree with the authors'
published rules. The other attacks (DoS Hulk, Slowloris, Slowhttptest, web attacks,
Infiltration, port scans, Botnet) have longer rules with many exceptions and were not checked.

## Missing and infinite values

- Missing values: **none** in any column.
- Infinite values: **5 rows** in total, all in `Flow Bytes/s` and `Flow Packets/s`
  (Monday 3, Wednesday 1, Thursday 1). Planned fix in step 2: replace with null and handle
  them in cleaning (decision for Part 2).

## Constant columns

`Fwd URG Flags`, `Bwd URG Flags` and `URG Flag Count` are always 0 on Monday, Tuesday,
Wednesday and Friday, and non-zero only on Thursday. A column that is non-zero on one day only
could let a model recognise the day rather than the attack; check in step 3.

## Duplicates

Duplicates were found by comparing flow behaviour only: identifier columns, `Label` and
`Attempted Category` are ignored.

| | With `Dst Port` | Without `Dst Port` |
|---|---:|---:|
| Distinct flows | 1,836,971 | 1,715,212 |
| Extra copies (repeat an earlier flow) | 263,005 (12.5%) | 384,764 (18.3%) |
| Copies that appear on more than one day (groups) | 52,529 | 48,159 |
| Groups with identical features but different labels | 4,375 | 111 |
| Rows in those conflicting groups | 14,140 | 91,138 |

The extra copies are BENIGN, Portscan and Infiltration - Portscan only.

What the conflicts are: almost all are **"Infiltration - Portscan" vs "Portscan"**: 2-packet
TCP flows that look exactly the same. Both are port scans; the only difference is who ran them
(an outside attacker on Friday, an infected inside machine on Thursday), which is visible only
in IP addresses and time, columns we must remove. Only 22 rows (with `Dst Port`) clash between
BENIGN and Portscan.

Duplicates that cross the train / validation / test boundary will be removed in step 4.

## Decisions

1. **Decided:** "Infiltration - Portscan" is merged into "Portscan" for the attack-type model
   (`LABEL_MERGES` in `checks.py`). Reason: identical flows; the difference is only who ran the
   scan, visible only in removed columns. Portscan becomes 230,833 flows (159,066 + 71,767), and
   the 14,118 conflicting rows between the two disappear. 15 classes remain.
2. **Open:** comparing counts with the paper itself (needs library access to the PDF).
