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
   "Infiltration - Portscan" into "Portscan" (team decision, step 1); `is_attack` is 0/1.
5. Identifier columns (id, Flow ID, IPs, ports, timestamp) are KEPT here. They are needed
   for the time split and duplicate checks in step 4, and are removed from the model's
   inputs in step 3.

Run inside the Jupyter container (see docs/step2_hdfs_spark_cleaning.md).
"""
from __future__ import annotations

import json
import re
import sys

from pyspark.sql import DataFrame, SparkSession
from pyspark.sql import functions as F

from argus.data.checks import LABEL_MERGES

HDFS = "hdfs://namenode:8020"
DAYS = ["monday", "tuesday", "wednesday", "thursday", "friday"]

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


# "Attempted" labels that stay attacks instead of becoming BENIGN (step 5 decision).
ATTEMPTED_AS_ATTACK = {"Botnet - Attempted": "Botnet"}


def add_labels(df: DataFrame) -> DataFrame:
    attempted = F.col("attempted_category") != -1
    label = F.when(attempted, F.lit("BENIGN")).otherwise(F.col("label_raw"))
    for old, new in ATTEMPTED_AS_ATTACK.items():
        label = F.when(F.col("label_raw") == old, F.lit(new)).otherwise(label)
    attack_type = label
    for old, new in LABEL_MERGES.items():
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
            .config("spark.sql.shuffle.partitions", "16")
            .getOrCreate())


def run(dataset: str = "cicids2017") -> dict:
    spark = spark_session()
    summary, parts = {"days": {}}, []
    for day in DAYS:
        raw = spark.read.option("header", True).csv(f"{HDFS}/argus/raw/{dataset}/{day}.csv")
        cleaned, stats = clean_day(raw, day)
        summary["days"][day] = stats
        parts.append(cleaned)
    df = parts[0]
    for p in parts[1:]:
        df = df.unionByName(p)
    out = f"{HDFS}/argus/clean/{dataset}"
    df.write.mode("overwrite").partitionBy("day").parquet(out)

    back = spark.read.parquet(out)  # read back what was written, not what was planned
    summary["parquet_path"] = out
    summary["rows_written"] = back.count()
    summary["columns"] = back.columns
    summary["attack_type_counts"] = {r["attack_type"]: r["count"] for r in
                                     back.groupBy("attack_type").count().collect()}
    summary["timestamp_range"] = [str(v) for v in
                                  back.agg(F.min("timestamp"), F.max("timestamp")).first()]
    spark.stop()
    return summary


if __name__ == "__main__":
    result = run(sys.argv[1] if len(sys.argv) > 1 else "cicids2017")
    path = sys.argv[2] if len(sys.argv) > 2 else "outputs/step2_2017/summary.json"
    import pathlib
    pathlib.Path(path).parent.mkdir(parents=True, exist_ok=True)
    pathlib.Path(path).write_text(json.dumps(result, indent=2))
    print(json.dumps({k: v for k, v in result.items() if k != "columns"}, indent=2))
