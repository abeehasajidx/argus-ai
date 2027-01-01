# Step 2: Load into HDFS as Parquet and clean with Spark (CIC-IDS-2017)

> **Update from step 6 (2018 added; rules unchanged).** The same code cleans 2018
> (63,195,145 rows in, 57 dropped for infinite values, 63,195,088 out). Changes: days come
> from the raw file names (2018 files are named by date, e.g. `2018-02-14`, since it has two
> Wednesdays, two Thursdays and three Fridays); each day is cleaned and written as its own
> Parquet partition, so a failed run restarts from the failed day; folder names are kept as
> text (Spark otherwise reads `day=2018-02-14` as a date); 2018 names are mapped to the 2017
> types in `attack_type` (`NAMES_2018`, original name kept in `label`), and
> "Botnet Ares - Attempted" stays Botnet like 2017's check-ins. 2017 output is unchanged.

> **Update from step 5 (one label rule changed).** "Botnet - Attempted" flows now count as
> **Botnet**, not BENIGN. Every other "Attempted" type still becomes BENIGN.
> Why: step 5's first test showed 2,593 of 2,934 false alarms were these flows: the five
> infected lab PCs contacting the botnet's command server (205.174.165.73:8080). Contacting a
> botnet server is malicious even when no attack payload is sent, so calling it "normal" was
> wrong for this type. Effect: the same 2,099,971 rows; exactly 4,067 flows moved from BENIGN
> to Botnet (BENIGN 1,594,540 -> 1,590,473; Botnet 736 -> 4,803). The counts below are the
> original version. The previous HDFS data is kept in `/argus/archive/v1_attempted_all_benign/`.

Owner: Insha Nadeem. Code: `src/argus/pipeline/clean.py`, `src/argus/pipeline/crosscheck.py`.
Tests: `tests/test_clean.py`, `tests/test_crosscheck.py` (plus a shared Spark fixture in
`tests/conftest.py`).

## What we did

```
zip on the Mac --(stream, no unzip)--> HDFS raw zone --(Spark: clean)--> HDFS clean zone (Parquet)
                                     /argus/raw/cicids2017/*.csv     /argus/clean/cicids2017/day=*/
```

1. **Checked HDFS first:** 3 live DataNodes, status HEALTHY, replication factor 3, safe mode
   off, 640 GB free on the Mac.
2. **Raw zone:** each day's CSV was streamed from the zip straight into HDFS
   (`unzip -p ... | hdfs dfs -put - ...`), so no unzipped copy is left on the Mac. File sizes in
   HDFS equal the sizes listed inside the zip, byte for byte.
3. **Cleaning with Spark** (one job, about 3 minutes):
   - column names to snake_case (`Flow Bytes/s` becomes `flow_bytes_s`)
   - explicit types: identifiers as text, ports/protocol as integers, the 82 flow features as
     doubles, `Timestamp` as a UTC timestamp with microseconds. The job counts values that fail
     to convert and **stops if there is even one**. Result: 0 failures.
   - rows with an infinite feature value are dropped: **5 rows** (Monday 3, Wednesday 1,
     Thursday 1), all BENIGN, all with a zero-length flow (bytes/s and packets/s divide by zero)
   - labels: `label_raw` (original), `label` ("Attempted" becomes BENIGN), `attack_type`
     ("Infiltration - Portscan" merged into "Portscan"), `is_attack` (0/1)
   - identifier columns are kept; they are needed for the split in step 4 and are removed from
     the model's inputs in step 3
4. **Clean zone:** Parquet, partitioned by day: **384 MB**, against 1.1 GB for the CSVs.
5. **Read back and cross-checked** (see below).

## Results

| Day | Rows in | Dropped (infinite) | Rows out |
|---|---:|---:|---:|
| Monday | 371,624 | 3 | 371,621 |
| Tuesday | 322,078 | 0 | 322,078 |
| Wednesday | 496,641 | 1 | 496,640 |
| Thursday | 362,076 | 1 | 362,075 |
| Friday | 547,557 | 0 | 547,557 |
| **Total** | **2,099,976** | **5** | **2,099,971** |

| attack_type | Flows |
|---|---:|
| BENIGN | 1,594,540 |
| Portscan | 230,833 |
| DoS Hulk | 158,468 |
| DDoS | 95,144 |
| DoS GoldenEye | 7,567 |
| FTP-Patator | 3,972 |
| DoS Slowloris | 3,859 |
| SSH-Patator | 2,961 |
| DoS Slowhttptest | 1,740 |
| Botnet | 736 |
| Web Attack - Brute Force | 73 |
| Infiltration | 36 |
| Web Attack - XSS | 18 |
| Web Attack - SQL Injection | 13 |
| Heartbleed | 11 |

Timestamps run from 2017-07-03 11:55:58 to 2017-07-07 20:02:40 (UTC).

## Cross-check with step 1

Step 1 counted the data with **pandas from the zip**; step 2 counted it with **Spark from
HDFS**. `crosscheck.py` compares them for every day and every class: **they match exactly**,
apart from the 5 BENIGN rows dropped on purpose.

## Storage in HDFS

| Path | Size | Size with 3 copies |
|---|---:|---:|
| `/argus/raw/cicids2017` (CSV) | 1.1 GB | 3.2 GB |
| `/argus/clean/cicids2017` (Parquet) | 384 MB | 1.1 GB |

HDFS status after loading: HEALTHY, 0 under-replicated blocks, average replication 3.0. All
three DataNodes run on the same disk, so the 3 copies triple the space used but do not protect
against a disk failure; they do show how replication works.

## How to run

Inside the Jupyter container, from `work/argus-ai`:

```
export PYTHONPATH=src:/usr/local/spark/python:/usr/local/spark/python/lib/py4j-0.10.9.7-src.zip
python -m pytest -q tests
python -m argus.pipeline.clean cicids2017 outputs/step2_2017/summary.json
python -m argus.pipeline.crosscheck outputs/step1_2017/report.json outputs/step2_2017/summary.json
```

Loading the raw CSVs into HDFS (from the Mac, once):

```
for d in monday tuesday wednesday thursday friday; do
  unzip -p data/raw/cicids2017/CICIDS2017_improved.zip $d.csv |
    docker exec -i -e HADOOP_USER_NAME=jovyan course_env-namenode-1 hdfs dfs -put -f - /argus/raw/cicids2017/$d.csv
done
```

## What the teacher may ask

- **Why is "Botnet - Attempted" an attack when other "Attempted" flows are normal?** Other
  "Attempted" flows are attack tools that sent nothing harmful (e.g. a connection that failed
  before the payload). A bot check-in means the PC is already infected and is talking to the
  attacker; that is exactly what an analyst must see. We found it in step 5's error analysis.

- **Why Parquet and not CSV?** Parquet stores columns separately, compressed and with types.
  It is about 3 times smaller here, and Spark reads only the columns a query needs.
- **Why partition by day?** Queries and the time split often work per day; Spark then reads
  only the folders it needs.
- **Why drop the infinite rows instead of filling them in?** Only 5 of 2.1 million rows, all
  normal traffic. Any replacement value would be made up.
- **How do you know nothing was lost?** The job stops on any failed conversion, and an
  independent pandas count (step 1) matches the Spark count (step 2) for every day and class.
- **Why keep IPs and timestamps at all?** They are needed to split by time and find duplicates
  in step 4. They are never given to the model (step 3).
