# Argus AI

A network intrusion detection system for the 5th-semester Big Data Analytics Lab.
It reads network flow records, decides whether each flow is an attack, names the attack
type, gives a severity score, and explains why the flow was flagged.

**What it is and is not**
- The live demo is a **replay** of recorded test flows, not live network traffic.
- A flow is judged **after it ends** (a flow record only exists once the conversation finishes).
- The system **raises alerts; it does not block** anything.

## Data

The corrected datasets from KU Leuven (Liu, Engelen, Lynar, Essam and Joosen, "Error Prevalence
in NIDS datasets: A Case Study on CIC-IDS-2017 and CSE-CIC-IDS-2018", IEEE CNS 2022), not the original CIC releases:
<https://intrusion-detection.distrinet-research.be/CNS2022/Dataset_Download.html>

- `CICIDS2017_improved.zip`: 5 CSV files, one per day
- `CSECICIDS2018_improved.zip`: 10 CSV files (converted one day at a time)

Data lives in `data/` and is never committed.

**"Attempted" labels.** The authors use "Attempted" for flows that were meant to be part of
an attack but show no malicious behaviour. Following their recommendation, we relabel them
as **Benign** and never use them as a separate class.

## Architecture

```
replay (test flows) -> Kafka -> Spark Structured Streaming (model) -> MongoDB (alerts) -> Flask dashboard
                                  ^
        HDFS (Parquet) -> Spark cleaning, features, time split -> training
```

All services run in Docker (`../../docker-compose.yml`, which is not modified by this project).

## Project parts

| Part | Owner | Branch | Scope |
|---|---|---|---|
| 1 | Arooba Asim | `data/acquisition-validation`, later `data/kafka-replay` | Download, data checks, label comparison, Kafka replay |
| 2 | Insha Nadeem | `pipeline/hdfs-spark-features` | HDFS Parquet, Spark cleaning, leaky-column removal, time split |
| 3 | Kinza Waqar | `ml/models-evaluation` | Rule vs. Random Forest vs. XGBoost, thresholds, test set, 2018 to 2017 test |
| 4 | Abeeha Sajid | `streaming/detection-dashboard` | Streaming scoring, MongoDB alerts, Flask dashboard |

## Layout

```
src/argus/data/        part 1: download checks, replay
src/argus/pipeline/    part 2: Spark cleaning, features, splits
src/argus/ml/          part 3: models, evaluation
src/argus/streaming/   part 4: streaming scoring, alerts
src/argus/dashboard/   part 4: Flask app
tests/                 pytest tests
docs/                  definitions (severity, metrics) and the report
```

## How results are reported

Precision, recall and F1 per attack type, PR-AUC, and false alarms per 10,000 normal flows.
Never accuracy alone. Any score above 99% is treated as a possible mistake and checked for
leakage before it is reported.
