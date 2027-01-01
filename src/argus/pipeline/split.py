"""Step 4: split the clean data by time, inside every class, with gaps; remove cross-split duplicates.

Why not a random split? Flows of one attack come in bursts of near-identical copies. A random
split puts copies of the same burst in train and test, so the test only checks memory. With a
time split the model is tested on flows that happened LATER than everything it learned from,
which is what happens in real use.

Why inside every class? Each attack ran at a different time (FTP-Patator on Tuesday morning,
DDoS on Friday afternoon). One global cut by date would put whole attack types only in test.
So every class (BENIGN and each attack type) is cut separately, by its own time order.
NORMAL traffic is cut inside each DAY (step 5 fix): cut over the whole week, train held only
Monday-Wednesday normal traffic and test only Friday's, so the alert limit set on validation
did not hold on test (normal traffic differs from day to day). A deployed system learns from
recent traffic of every day, so now each day's normal flows give train, validation and test:

    | train 60% | gap 2% | validation 18% | gap 2% | test 18% |

Gap rows are left out completely: flows right at a boundary are usually part of the same
burst as their neighbours on the other side.

Cross-split duplicates: if the same input values appear in more than one split, only the
copies in the EARLIEST split are kept (train before validation before test). Otherwise the
test contains flows the model has literally seen. Duplicates are found on the
without-Dst-Port inputs; identical without the port means identical with it too, so one
split serves both input versions.

The removed copies are NOT thrown away: they are saved separately (`splits_duplicates`) so
step 5 can report a SECOND, clearly labelled score on "flows identical to training ones"
(team decision, option B). Main results always use the strict split.

    python -m argus.pipeline.split cicids2017 outputs/step4_2017/summary.json
"""
from __future__ import annotations

import json
import pathlib
import sys

from pyspark.sql import DataFrame, Window
from pyspark.sql import functions as F

from argus.pipeline.clean import HDFS, spark_session
from argus.pipeline.features import feature_columns

# (name, start, end) as fractions of each class's time-ordered rows; anything else is a gap
BOUNDS = [("train", 0.00, 0.60), ("validation", 0.62, 0.80), ("test", 0.82, 1.00)]
ORDER = {"train": 0, "validation": 1, "test": 2}
RARE_TEST_FLOWS = 30   # fewer test flows than this -> per-class scores are not reliable


def split_group(df: DataFrame):
    """The unit that is cut by time: each attack type; for BENIGN, each day separately."""
    if "day" not in df.columns:
        return F.col("attack_type")
    return F.when(F.col("attack_type") == "BENIGN", F.concat_ws("|", "attack_type", "day")) \
            .otherwise(F.col("attack_type"))


def _key(df: DataFrame) -> list[str]:
    """Unique row key: `id` restarts in every raw file, so (day, id) when there is a day."""
    return ["day", "id"] if "day" in df.columns else ["id"]


def split_labels(df: DataFrame) -> DataFrame:
    """Slim table: key, attack_type, split (train / validation / test / gap), by time order
    inside each split group. Only these few columns are sorted, never the full rows: a window
    over full rows holds a whole group (one 2018 day of normal traffic = 6 M rows x 90
    columns) in one task and ran out of memory."""
    key = _key(df)
    slim = df.select(*key, "attack_type", "timestamp", split_group(df).alias("_group"))
    sizes = slim.groupBy("_group").agg(F.count(F.lit(1)).alias("_n"))
    w = Window.partitionBy("_group").orderBy("timestamp", *[k for k in key if k != "day"],
                                             *[k for k in key if k == "day"])
    pos = (F.row_number().over(w) - 1) / F.col("_n")   # 0 <= pos < 1, the row's place in time
    split = F.lit("gap")
    for name, lo, hi in reversed(BOUNDS):
        split = F.when((pos >= lo) & (pos < hi), F.lit(name)).otherwise(split)
    return slim.join(F.broadcast(sizes), "_group").select(*key, "attack_type", split.alias("split"))


def assign_split(df: DataFrame) -> DataFrame:
    """Add `split` (train / validation / test / gap) to every row."""
    return df.join(split_labels(df).drop("attack_type"), _key(df))


def feature_hash(df: DataFrame) -> DataFrame:
    cols = feature_columns(df.columns, "without_dst_port")
    return df.withColumn("fhash", F.sha2(F.concat_ws("|", *[F.col(c).cast("string") for c in cols]), 256))


def keep_flags(slim: DataFrame, key) -> DataFrame:
    """slim: key, split, fhash. Adds `keep` = this row's split is the earliest split in which
    its input values occur. groupBy + join, not a window: 2018 has groups of identical flows
    with millions of rows, which a window must hold at once."""
    order = F.create_map(*[x for k, v in ORDER.items() for x in (F.lit(k), F.lit(v))])
    slim = slim.withColumn("split_order", order[F.col("split")])
    first = slim.groupBy("fhash").agg(F.min("split_order").alias("first_split_order"))
    return (slim.join(first, "fhash")
                .select(*key, "split", (F.col("split_order") == F.col("first_split_order")).alias("keep")))


def drop_cross_split_duplicates(df: DataFrame) -> tuple[DataFrame, DataFrame]:
    """Keep each input-value group only in its earliest split. Returns (kept, removed)."""
    key = _key(df)
    flags = keep_flags(feature_hash(df).select(*key, "split", "fhash"), key)
    j = df.join(flags.drop("split"), key)
    return j.filter("keep").drop("keep"), j.filter(~F.col("keep")).drop("keep")


def counts(df: DataFrame) -> dict:
    out: dict = {}
    for r in df.groupBy("attack_type", "split").count().collect():
        out.setdefault(r["attack_type"], {})[r["split"]] = r["count"]
    return out


def time_order_ok(df: DataFrame) -> dict:
    """Per split group (BENIGN: per day): does every train flow start before every validation
    flow, and so on? `ok` is reported per class (a class is OK if all its groups are)."""
    agg = (df.withColumn("_group", split_group(df)).groupBy("attack_type", "_group", "split")
             .agg(F.min("timestamp").alias("lo"), F.max("timestamp").alias("hi")))
    rng: dict = {}
    cls_of: dict = {}
    for r in agg.collect():
        rng.setdefault(r["_group"], {})[r["split"]] = (r["lo"], r["hi"])
        cls_of[r["_group"]] = r["attack_type"]
    ok: dict = {}
    pairs = [("train", "validation"), ("validation", "test")]
    for g, s in rng.items():
        good = all(a not in s or b not in s or s[a][1] <= s[b][0] for a, b in pairs)
        ok[cls_of[g]] = ok.get(cls_of[g], True) and good
    return {"ok": ok, "ranges": {c: {k: [str(v[0]), str(v[1])] for k, v in s.items()} for c, s in rng.items()}}


def run(dataset: str = "cicids2017", root: str = "/argus") -> dict:
    """root: HDFS folder for the outputs (a temporary root is used to re-check 2017).

    Memory plan for 2018 (63 M rows): the split and the duplicate check are computed on a
    slim table (key, type, split, hash) and saved; full rows are only joined to it one day
    at a time (about 6 M rows), so no task ever holds a large set of full rows.
    """
    spark = spark_session("argus-split")
    df = spark.read.parquet(f"{HDFS}/argus/clean/{dataset}")
    key = _key(df)
    rows_clean = df.count()
    tmp = f"{HDFS}{root}/tmp/split/{dataset}"
    # 1. time split on the slim table
    split_labels(df).filter(F.col("split") != "gap").write.mode("overwrite").parquet(f"{tmp}/labels")
    labels = spark.read.parquet(f"{tmp}/labels")
    before = counts(labels)
    rows_split = sum(sum(v.values()) for v in before.values())
    # 2. duplicate flags on the slim table (hash of the inputs + split)
    hashed = feature_hash(df).select(*key, "fhash").join(labels.select(*key, "split"), key)
    keep_flags(hashed, key).write.mode("overwrite").parquet(f"{tmp}/flags")
    flags = spark.read.parquet(f"{tmp}/flags")
    # 3. full rows, one day at a time
    out = f"{HDFS}{root}/splits/{dataset}"
    dup_out = f"{HDFS}{root}/splits_duplicates/{dataset}"
    days = [r["day"] for r in df.select("day").distinct().collect()] if "day" in df.columns else [None]
    for i, day in enumerate(sorted(days, key=str)):
        part = df if day is None else df.filter(F.col("day") == day)
        fl = flags if day is None else flags.filter(F.col("day") == day)
        j = part.join(fl, key)
        mode = "overwrite" if i == 0 else "append"
        j.filter("keep").drop("keep").write.mode(mode).partitionBy("split").parquet(out)
        j.filter(~F.col("keep")).drop("keep").write.mode(mode).partitionBy("split").parquet(dup_out)
        print("written", day, flush=True)

    back, dups = spark.read.parquet(out), spark.read.parquet(dup_out)   # report what was written
    after = counts(back)
    dup_counts = counts(dups)
    order = time_order_ok(back)
    test_counts = {c: s.get("test", 0) for c, s in after.items()}
    summary = {
        "parquet_path": out,
        "bounds": BOUNDS,
        "rows_clean": rows_clean,
        "rows_in_gaps": rows_clean - rows_split,
        "rows_removed_cross_split_duplicates": sum(sum(v.values()) for v in dup_counts.values()),
        "removed_by_split": {r["split"]: r["count"] for r in dups.groupBy("split").count().collect()},
        "rows_written": sum(sum(v.values()) for v in after.values()),
        "duplicates_path": dup_out,
        "duplicates_by_class": dup_counts,
        "counts_before_dedup": before,
        "counts": after,
        "time_order_ok": order["ok"],
        "time_ranges": order["ranges"],
        "rare_in_test": {c: n for c, n in sorted(test_counts.items(), key=lambda x: x[1]) if n < RARE_TEST_FLOWS},
    }
    spark.stop()
    return summary


if __name__ == "__main__":
    res = run(sys.argv[1] if len(sys.argv) > 1 else "cicids2017", sys.argv[3] if len(sys.argv) > 3 else "/argus")
    path = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else "outputs/step4_2017/summary.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(res, indent=2, default=str))
    print(json.dumps({k: v for k, v in res.items() if k != "time_ranges"}, indent=2, default=str))
