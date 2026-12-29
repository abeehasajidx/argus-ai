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

## Label check against the authors' own labelling code

The paper's count table was not available, so we checked our labels a different way: we replayed
the authors' own labelling code (`CICIDS2017_labelling_fixed_CICFlowMeter.ipynb` in
<https://github.com/GintsEngelen/CNS2022_Code>) and compared its result with the downloaded file,
row by row, for both `Label` and `Attempted Category`. Code: `src/argus/data/label_rules.py`,
tests: `tests/test_label_rules.py`.

We used the code, not the web page, because the web page has typos in some rules (a unix time
missing its leading 1 for DoS Hulk, a missing comma in a port list, a malformed time for the
port scans), and the Friday Portscan rule appears only in the code. The code also shows that a
flow is matched on its **start** time only.

| Attack | Flows by the authors' rules | Flows in our file | Label mismatches | Attempted-category mismatches |
|---|---:|---:|---:|---:|
| FTP-Patator | 3,984 | 3,984 | 0 | 0 |
| SSH-Patator | 2,988 | 2,988 | 0 | 0 |
| DoS Hulk | 159,049 | 159,049 | 0 | 0 |
| DoS GoldenEye | 7,647 | 7,647 | 0 | 0 |
| Heartbleed | 11 | 11 | 0 | 0 |
| Portscan | 159,066 | 159,066 | 0 | 0 |
| Infiltration - Portscan | 71,767 | 71,767 | 0 | 0 |
| DDoS | 95,144 | 95,144 | 0 | 0 |

Counts include "- Attempted" flows.

**Result:** labels agree exactly with the authors' labelling logic for these attacks, which cover
498,956 of the 505,431 attack flows after cleaning (**98.7%**). Not checked: DoS Slowloris,
DoS Slowhttptest, the three web attacks, Infiltration (non-portscan) and Botnet: 6,475 flows
(1.3%).

An earlier version of this check (web-page rules, start and end time) flagged 6 FTP-Patator
flows ending 0.15-0.24 s after the window. The authors' code checks only the start time, so
these flows are correctly labelled.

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
