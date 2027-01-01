"""Step 2: load the raw CSVs from HDFS, clean them with Spark, write Parquet to HDFS.

Raw zone : hdfs://namenode:8020/argus/raw/cicids2017/<day>.csv   (exact copies of the zip's files)
Clean zone: hdfs://namenode:8020/argus/clean/cicids2017/         (Parquet, partitioned by day)

What cleaning does, and why:
1. Column names -> snake_case. Parquet/Spark dislike spaces and "/" in names, and short
   names are easier to use later ("Flow Bytes/s" -> "flow_bytes_s").
2. Explicit types: identifiers stay text, ports/protocol become integers, every flow feature
   becomes a double, Timestamp becomes a real UTC timestamp. We count values that fail to
   convert; the job stops if there are any, so no value is silently lost.
3. Rows with an infinite feature value are dropped (5 rows in 2017, all with a zero-length
   flow, so bytes/s and packets/s divide by zero). 5 of 2.1 million rows changes nothing,
   and dropping is simpler and more honest than inventing a replacement value.
4. Labels: `label_raw` keeps the original; `label` turns "Attempted" flows into BENIGN (the
   dataset authors' recommendation), with ONE exception: "Botnet - Attempted" becomes Botnet
   (step 5 decision: these are infected PCs contacting the botnet's command server, which is
   malicious even when no payload is sent); `attack_type` additionally merges
   "Infiltration - Portscan" into "Portscan" (team decision, step 1) and maps 2018 names onto
   the 2017 types (NAMES_2018, step 6); `is_attack` is 0/1.
5. Identifier columns (id, Flow ID, IPs, ports, timestamp) are KEPT here. They are needed
   for the time split and duplicate checks in step 4, and are removed from the model's
   inputs in step 3.

Run inside the Jupyter container (see docs/step2_hdfs_spark_cleaning.md).
"""
from __future__ import annotations

import json
import os
import re
import sys

from pyspark.sql import DataFrame, SparkSession
from pyspark.sql import functions as F

from argus.data.checks import LABEL_MERGES

HDFS = "hdfs://namenode:8020"
DAYS = ["monday", "tuesday", "wednesday", "thursday", "friday"]  # 2017 raw file names


def raw_days(spark: SparkSession, dataset: str) -> list[str]:
    """Day names = raw CSV file names in HDFS (2017: monday..friday; 2018: 2018-02-14 ..).

    2018 has two Wednesdays, two Thursdays and three Fridays, so its files are named by date.
    """
    jvm = spark.sparkContext._jvm
    path = jvm.org.apache.hadoop.fs.Path(f"{HDFS}/argus/raw/{dataset}")
    fs = path.getFileSystem(spark.sparkContext._jsc.hadoopConfiguration())
    names = [st.getPath().getName() for st in fs.listStatus(path)]
    days = sorted(n[:-4] for n in names if n.endswith(".csv"))
    if dataset == "cicids2017":
        days = [d for d in DAYS if d in days]  # keep the week order
    if not days:
        raise ValueError(f"no raw CSV files under /argus/raw/{dataset}")
    return days

# Text columns and integer columns; every other column except the labels is a double feature.
STRING_COLS = {"flow_id", "src_ip", "dst_ip", "timestamp", "label"}
INT_COLS = {"src_port", "dst_port", "protocol", "attempted_category"}
LONG_COLS = {"id"}


def snake(name: str) -> str:
    """'Flow Bytes/s' -> 'flow_bytes_s', 'Fwd Packet/Bulk Avg' -> 'fwd_packet_bulk_avg'."""
    return re.sub(r"[^0-9a-z]+", "_", name.strip().lower()).strip("_")


def rename_columns(df: DataFrame) -> DataFrame:
    new = [snake(c) for c in df.columns]
    if len(set(new)) != len(new):
        raise ValueError(f"column names collide after renaming: {new}")
    return df.toDF(*new)


def feature_cols(columns) -> list[str]:
    return [c for c in columns if c not in STRING_COLS | INT_COLS | LONG_COLS]


def cast_types(df: DataFrame) -> tuple[DataFrame, dict]:
    """Cast every column to its type; return the frame and per-column conversion failures."""
    exprs, checks = [], []
    for c in df.columns:
        if c == "timestamp":
            new = F.to_timestamp(F.col(c), "yyyy-MM-dd HH:mm:ss.SSSSSS")
        elif c in STRING_COLS:
            new = F.trim(F.col(c))
        elif c in INT_COLS:
            new = F.col(c).cast("int")
        elif c in LONG_COLS:
            new = F.col(c).cast("long")
        else:
            new = F.col(c).cast("double")
        exprs.append(new.alias(c))
        if c not in STRING_COLS or c == "timestamp":
            # value present in the text but missing after the cast = conversion failure
            checks.append(F.sum((F.col(c).isNotNull() & new.isNull()).cast("int")).alias(c))
    failures = df.agg(*checks).first().asDict()
    return df.select(*exprs), {k: int(v) for k, v in failures.items() if v}


def infinite_mask(columns):
    """True when any feature column is +inf or -inf."""
    cond = F.lit(False)
    for c in feature_cols(columns):
        cond = cond | F.col(c).isin(float("inf"), float("-inf"))
    return cond


# "Attempted" labels that stay attacks instead of becoming BENIGN (step 5 decision;
# 2018's botnet is called "Botnet Ares").
ATTEMPTED_AS_ATTACK = {"Botnet - Attempted": "Botnet", "Botnet Ares - Attempted": "Botnet Ares"}

# Step 6: 2018 names -> the 2017 attack types, so both years share one list of types.
# `label` keeps the dataset's own name (e.g. DDoS-HOIC), only `attack_type` is shared.
# Same tool in both years: LOIC-HTTP, Patator (SSH), Ares/ARES botnet, nmap, Hulk, GoldenEye,
# Slowloris. HOIC and LOIC-UDP are other DDoS tools, kept apart through `label`.
NAMES_2018 = {
    "Botnet Ares": "Botnet",
    "DDoS-LOIC-HTTP": "DDoS", "DDoS-HOIC": "DDoS", "DDoS-LOIC-UDP": "DDoS",
    "SSH-BruteForce": "SSH-Patator", "FTP-BruteForce": "FTP-Patator",
    "Infiltration - NMAP Portscan": "Portscan",
    "Infiltration - Communication Victim Attacker": "Infiltration",
    "Infiltration - Dropbox Download": "Infiltration",
    "Web Attack - SQL": "Web Attack - SQL Injection",
}
ATTACK_TYPE_MAP = {**LABEL_MERGES, **NAMES_2018}


def add_labels(df: DataFrame) -> DataFrame:
    attempted = F.col("attempted_category") != -1
    label = F.when(attempted, F.lit("BENIGN")).otherwise(F.col("label_raw"))
    for old, new in ATTEMPTED_AS_ATTACK.items():
        label = F.when(F.col("label_raw") == old, F.lit(new)).otherwise(label)
    attack_type = label
    for old, new in ATTACK_TYPE_MAP.items():
        attack_type = F.when(attack_type == old, F.lit(new)).otherwise(attack_type)
    return (df.withColumnRenamed("label", "label_raw")
              .withColumn("label", label)
              .withColumn("attack_type", attack_type)
              .withColumn("is_attack", (attack_type != "BENIGN").cast("int")))


def clean_day(raw: DataFrame, day: str) -> tuple[DataFrame, dict]:
    df, failures = cast_types(rename_columns(raw))
    if failures:
        raise ValueError(f"{day}: values that failed to convert: {failures}")
    inf = infinite_mask(df.columns)
    n_in = df.count()
    n_inf = df.filter(inf).count()
    out = add_labels(df.filter(~inf)).withColumn("day", F.lit(day))
    return out, {"rows_in": n_in, "rows_dropped_infinite": n_inf, "rows_out": n_in - n_inf}


def spark_session(app: str = "argus-clean") -> SparkSession:
    return (SparkSession.builder.master("local[*]").appName(app)
            .config("spark.driver.memory", "6g")
            .config("spark.driver.maxResultSize", "4g")  # toPandas of the full 2017 set is ~1.1 GB
            .config("spark.sql.session.timeZone", "UTC")   # the CSV timestamps are UTC
            # 16 suits 2017 (2 M rows); 2018 (63 M rows) runs with ARGUS_SHUFFLE_PARTITIONS=64
            .config("spark.sql.shuffle.partitions", os.environ.get("ARGUS_SHUFFLE_PARTITIONS", "16"))
            # keep day=... folder names as text: 2018 days look like dates (2018-02-14)
            .config("spark.sql.sources.partitionColumnTypeInference.enabled", "false")
            .getOrCreate())


def run(dataset: str = "cicids2017", only_days: list[str] | None = None) -> dict:
    """Clean one day at a time and write it as its own Parquet partition.

    One day per write keeps memory small (a 2018 day is 3-4 GB of CSV) and lets a failed
    run restart from the failed day: `only_days` rewrites just those partitions, the
    others stay as they are (dynamic partition overwrite).
    """
    import time
    spark = spark_session()
    spark.conf.set("spark.sql.sources.partitionOverwriteMode", "dynamic")
    days = raw_days(spark, dataset)
    out = f"{HDFS}/argus/clean/{dataset}"
    summary = {"days": {}}
    for day in (only_days or days):
        t0 = time.time()
        raw = spark.read.option("header", True).csv(f"{HDFS}/argus/raw/{dataset}/{day}.csv")
        cleaned, stats = clean_day(raw, day)
        cleaned.write.mode("overwrite").partitionBy("day").parquet(out)
        stats["seconds"] = round(time.time() - t0)
        summary["days"][day] = stats
        print(day, json.dumps(stats), flush=True)
    summary.update(summarize(spark, dataset, days))
    spark.stop()
    return summary


def summarize(spark: SparkSession, dataset: str, days: list[str]) -> dict:
    out = f"{HDFS}/argus/clean/{dataset}"
    summary = {}
    back = spark.read.parquet(out)  # read back what was written, not what was planned
    written_days = sorted(r["day"] for r in back.select("day").distinct().collect())
    if written_days != sorted(days):
        raise ValueError(f"partitions {written_days} do not match raw days {days}")
    summary["parquet_path"] = out
    summary["rows_written"] = back.count()
    summary["rows_per_day"] = {r["day"]: r["count"] for r in back.groupBy("day").count().collect()}
    summary["columns"] = back.columns
    summary["attack_type_counts"] = {r["attack_type"]: r["count"] for r in
                                     back.groupBy("attack_type").count().collect()}
    summary["label_raw_counts"] = {r["label_raw"]: r["count"] for r in
                                   back.groupBy("label_raw").count().collect()}
    summary["timestamp_range"] = [str(v) for v in
                                  back.agg(F.min("timestamp"), F.max("timestamp")).first()]
    return summary


if __name__ == "__main__" and len(sys.argv) > 3 and sys.argv[3] == "summary":
    # re-check what is already written, without cleaning again
    import pathlib
    _s = spark_session()
    result = summarize(_s, sys.argv[1], raw_days(_s, sys.argv[1]))
    _s.stop()
    pathlib.Path(sys.argv[2]).parent.mkdir(parents=True, exist_ok=True)
    pathlib.Path(sys.argv[2]).write_text(json.dumps(result, indent=2))
    print(json.dumps({k: v for k, v in result.items() if k != "columns"}, indent=2))
elif __name__ == "__main__":
    result = run(sys.argv[1] if len(sys.argv) > 1 else "cicids2017",
                 sys.argv[3].split(",") if len(sys.argv) > 3 else None)
    path = sys.argv[2] if len(sys.argv) > 2 else "outputs/step2_2017/summary.json"
    import pathlib
    pathlib.Path(path).parent.mkdir(parents=True, exist_ok=True)
    pathlib.Path(path).write_text(json.dumps(result, indent=2))
    print(json.dumps({k: v for k, v in result.items() if k != "columns"}, indent=2))
