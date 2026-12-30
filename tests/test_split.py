import datetime as dt

import pytest

split = pytest.importorskip("argus.pipeline.split")


def _frame(spark, rows):
    """rows: (id, attack_type, minute, flow_duration). Minimal clean-zone frame."""
    base = dt.datetime(2017, 7, 4, 12, 0)
    data = [(i, cls, base + dt.timedelta(minutes=m), float(d), 6, 80, int(cls != "BENIGN"))
            for i, cls, m, d in rows]
    return spark.createDataFrame(
        data, ["id", "attack_type", "timestamp", "flow_duration", "protocol", "dst_port", "is_attack"])


def test_each_class_is_split_by_its_own_time_order(spark):
    rows = [(i, "BENIGN", i, i) for i in range(100)] + [(1000 + i, "DDoS", 500 + i, i) for i in range(50)]
    out = split.assign_split(_frame(spark, rows))
    got = {(r["attack_type"], r["split"]): r["count"] for r in out.groupBy("attack_type", "split").count().collect()}
    assert got[("BENIGN", "train")] == 60 and got[("BENIGN", "gap")] == 4
    assert got[("BENIGN", "validation")] == 18 and got[("BENIGN", "test")] == 18
    assert got[("DDoS", "train")] == 30 and got[("DDoS", "test")] == 9   # DDoS has its own cut
    # the earliest flows are train, the latest are test
    by_id = {r["id"]: r["split"] for r in out.collect()}
    assert by_id[0] == "train" and by_id[99] == "test" and by_id[60] == "gap"


def test_cross_split_duplicates_keep_only_the_earliest_copy(spark):
    df = _frame(spark, [(1, "BENIGN", 0, 7), (2, "BENIGN", 1, 7), (3, "BENIGN", 2, 9)])
    df = df.withColumn("split", split.F.when(split.F.col("id") == 1, "train").otherwise("test"))
    kept, removed = split.drop_cross_split_duplicates(df)
    assert sorted(r["id"] for r in kept.collect()) == [1, 3]   # id 2 = same inputs as id 1, later split
    assert [r["id"] for r in removed.collect()] == [2]


def test_dst_port_does_not_hide_a_duplicate(spark):
    df = _frame(spark, [(1, "BENIGN", 0, 7), (2, "BENIGN", 1, 7)])
    df = df.withColumn("dst_port", split.F.when(split.F.col("id") == 1, 80).otherwise(443))
    df = df.withColumn("split", split.F.when(split.F.col("id") == 1, "train").otherwise("test"))
    _, removed = split.drop_cross_split_duplicates(df)
    assert removed.count() == 1


def test_time_order_check(spark):
    df = _frame(spark, [(i, "BENIGN", i, i) for i in range(100)])
    assert split.time_order_ok(split.assign_split(df).filter("split != 'gap'"))["ok"] == {"BENIGN": True}


def test_normal_traffic_is_cut_inside_each_day(spark):
    rows = [(i, "BENIGN", i, i) for i in range(100)] + [(1000 + i, "BENIGN", 2000 + i, i) for i in range(100)]
    df = _frame(spark, rows).withColumn("day", split.F.when(split.F.col("id") < 1000, "monday").otherwise("friday"))
    out = split.assign_split(df)
    got = {(r["day"], r["split"]): r["count"] for r in out.groupBy("day", "split").count().collect()}
    assert got[("monday", "train")] == 60 and got[("monday", "test")] == 18
    assert got[("friday", "train")] == 60 and got[("friday", "test")] == 18
    assert split.time_order_ok(out.filter("split != 'gap'"))["ok"] == {"BENIGN": True}


def test_attacks_are_still_cut_over_the_whole_period(spark):
    rows = [(i, "DDoS", i, i) for i in range(50)] + [(100 + i, "DDoS", 2000 + i, i) for i in range(50)]
    df = _frame(spark, rows).withColumn("day", split.F.when(split.F.col("id") < 100, "monday").otherwise("friday"))
    got = {(r["day"], r["split"]): r["count"] for r in split.assign_split(df).groupBy("day", "split").count().collect()}
    assert got[("monday", "train")] == 50 and ("monday", "test") not in got
