import pytest

clean = pytest.importorskip("argus.pipeline.clean")

HEADER = ["id", "Flow ID", "Src IP", "Src Port", "Dst IP", "Dst Port", "Protocol", "Timestamp",
          "Flow Duration", "Flow Bytes/s", "Label", "Attempted Category"]


def _raw(spark, rows):
    # raw CSV data arrives as text, exactly like spark.read.csv(header=True)
    return spark.createDataFrame([[str(v) for v in r] for r in rows], HEADER)


ROWS = [
    [1, "a", "1.1.1.1", 1000, "2.2.2.2", 80, 6, "2017-07-04 12:00:00.123456", 10, 5.5, "BENIGN", -1],
    [2, "b", "1.1.1.1", 1001, "2.2.2.2", 80, 6, "2017-07-04 12:00:01.000000", 0, "inf", "BENIGN", -1],
    [3, "c", "1.1.1.1", 1002, "2.2.2.2", 22, 6, "2017-07-04 12:00:02.000000", 7, 1.0,
     "SSH-Patator - Attempted", 3],
    [4, "d", "1.1.1.1", 1003, "2.2.2.2", 22, 6, "2017-07-04 12:00:03.000000", 7, 1.0,
     "Infiltration - Portscan", -1],
    [5, "e", "192.168.10.5", 1004, "205.174.165.73", 8080, 6, "2017-07-04 12:00:04.000000", 7, 1.0,
     "Botnet - Attempted", 0],
]


def test_snake_case_names():
    assert clean.snake("Flow Bytes/s") == "flow_bytes_s"
    assert clean.snake(" Fwd Packet/Bulk Avg ") == "fwd_packet_bulk_avg"
    assert clean.snake("Attempted Category") == "attempted_category"


def test_clean_day_drops_infinite_and_fixes_labels(spark):
    out, stats = clean.clean_day(_raw(spark, ROWS), "tuesday")
    assert stats == {"rows_in": 5, "rows_dropped_infinite": 1, "rows_out": 4}
    rows = {r["id"]: r for r in out.collect()}
    assert set(rows) == {1, 3, 4, 5}                    # row 2 (inf) is gone
    assert rows[3]["label"] == "BENIGN"                 # Attempted -> BENIGN
    assert rows[3]["label_raw"] == "SSH-Patator - Attempted"
    assert rows[4]["attack_type"] == "Portscan"         # merged
    assert rows[4]["label"] == "Infiltration - Portscan"
    assert rows[5]["label"] == "Botnet"                 # exception: bot check-ins stay attacks
    assert rows[5]["label_raw"] == "Botnet - Attempted"
    assert [rows[i]["is_attack"] for i in (1, 3, 4, 5)] == [0, 0, 1, 1]
    assert rows[1]["day"] == "tuesday"


def test_types_and_utc_timestamp(spark):
    out, _ = clean.clean_day(_raw(spark, ROWS[:1]), "tuesday")
    types = dict(out.dtypes)
    assert types["dst_port"] == "int" and types["flow_bytes_s"] == "double"
    assert types["timestamp"] == "timestamp" and types["id"] == "bigint"
    ts = out.first()["timestamp"]
    assert (ts.hour, ts.microsecond) == (12, 123456)    # kept in UTC, microseconds intact


def test_conversion_failure_stops_the_job(spark):
    bad = [r[:] for r in ROWS[:1]]
    bad[0][8] = "not-a-number"
    with pytest.raises(ValueError, match="failed to convert"):
        clean.clean_day(_raw(spark, bad), "tuesday")


ROWS_2018 = [
    [6, "f", "172.31.69.25", 1000, "18.219.211.138", 8080, 6, "2018-03-02 10:11:00.000000", 7, 1.0,
     "Botnet Ares - Attempted", 0],
    [7, "g", "18.218.115.60", 1001, "172.31.69.28", 80, 6, "2018-02-21 14:00:00.000000", 7, 1.0,
     "DDoS-HOIC", -1],
    [8, "h", "13.58.98.64", 1002, "172.31.69.25", 22, 6, "2018-02-14 14:00:00.000000", 7, 1.0,
     "SSH-BruteForce", -1],
    [9, "i", "13.58.98.64", 1003, "172.31.69.25", 21, 6, "2018-02-14 10:00:00.000000", 7, 1.0,
     "FTP-BruteForce - Attempted", 1],
    [10, "j", "172.31.69.24", 1004, "172.31.69.1", 443, 6, "2018-03-01 10:00:00.000000", 7, 1.0,
     "Infiltration - NMAP Portscan", -1],
]


def test_2018_names_map_to_2017_types(spark):
    out, _ = clean.clean_day(_raw(spark, ROWS_2018), "2018-02-14")
    r = {x["id"]: x for x in out.collect()}
    assert (r[6]["label"], r[6]["attack_type"]) == ("Botnet Ares", "Botnet")
    assert (r[7]["label"], r[7]["attack_type"]) == ("DDoS-HOIC", "DDoS")  # tool kept in label
    assert r[8]["attack_type"] == "SSH-Patator"
    assert (r[9]["label"], r[9]["is_attack"]) == ("BENIGN", 0)              # attempted FTP
    assert r[10]["attack_type"] == "Portscan"
