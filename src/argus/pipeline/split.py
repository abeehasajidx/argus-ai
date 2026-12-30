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


def assign_split(df: DataFrame) -> DataFrame:
    """Add `split` (train / validation / test / gap) by time order inside each split group."""
    df = df.withColumn("_group", split_group(df))
    w = Window.partitionBy("_group").orderBy("timestamp", "id")
    n = F.count(F.lit(1)).over(Window.partitionBy("_group"))
    pos = (F.row_number().over(w) - 1) / n            # 0 <= pos < 1, the row's place in time
    split = F.lit("gap")
    for name, lo, hi in reversed(BOUNDS):
        split = F.when((pos >= lo) & (pos < hi), F.lit(name)).otherwise(split)
    return df.withColumn("split", split).drop("_group")


def feature_hash(df: DataFrame) -> DataFrame:
    cols = feature_columns(df.columns, "without_dst_port")
    return df.withColumn("fhash", F.sha2(F.concat_ws("|", *[F.col(c).cast("string") for c in cols]), 256))


def drop_cross_split_duplicates(df: DataFrame) -> tuple[DataFrame, DataFrame]:
    """Keep each input-value group only in its earliest split. Returns (kept, removed)."""
    order = F.create_map(*[x for k, v in ORDER.items() for x in (F.lit(k), F.lit(v))])
    df = feature_hash(df).withColumn("split_order", order[F.col("split")])
    first = F.min("split_order").over(Window.partitionBy("fhash"))
    df = df.withColumn("first_split_order", first)
    keep = F.col("split_order") == F.col("first_split_order")
    extra = ["fhash", "split_order", "first_split_order"]
    return df.filter(keep).drop(*extra), df.filter(~keep).drop(*extra)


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


def run(dataset: str = "cicids2017") -> dict:
    spark = spark_session("argus-split")
    df = spark.read.parquet(f"{HDFS}/argus/clean/{dataset}")
    split = assign_split(df).filter(F.col("split") != "gap").cache()
    before = counts(split)
    kept, removed = drop_cross_split_duplicates(split)
    out = f"{HDFS}/argus/splits/{dataset}"
    kept.write.mode("overwrite").partitionBy("split").parquet(out)
    dup_out = f"{HDFS}/argus/splits_duplicates/{dataset}"
    removed.write.mode("overwrite").partitionBy("split").parquet(dup_out)

    back = spark.read.parquet(out)             # report what was written
    after = counts(back)
    order = time_order_ok(back)
    test_counts = {c: s.get("test", 0) for c, s in after.items()}
    summary = {
        "parquet_path": out,
        "bounds": BOUNDS,
        "rows_clean": df.count(),
        "rows_in_gaps": df.count() - split.count(),
        "rows_removed_cross_split_duplicates": removed.count(),
        "removed_by_split": {r["split"]: r["count"] for r in removed.groupBy("split").count().collect()},
        "rows_written": back.count(),
        "duplicates_path": dup_out,
        "duplicates_by_class": counts(spark.read.parquet(dup_out)),
        "counts_before_dedup": before,
        "counts": after,
        "time_order_ok": order["ok"],
        "time_ranges": order["ranges"],
        "rare_in_test": {c: n for c, n in sorted(test_counts.items(), key=lambda x: x[1]) if n < RARE_TEST_FLOWS},
    }
    spark.stop()
    return summary


if __name__ == "__main__":
    res = run(sys.argv[1] if len(sys.argv) > 1 else "cicids2017")
    path = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else "outputs/step4_2017/summary.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(res, indent=2, default=str))
    print(json.dumps({k: v for k, v in res.items() if k != "time_ranges"}, indent=2, default=str))
