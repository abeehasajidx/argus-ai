import numpy as np
import pandas as pd

from argus.data.checks import (attack_type, clean_label, duplicate_report, feature_columns,
                               summarize_frame)


def test_infiltration_portscan_merged_into_portscan():
    s = pd.Series(["Infiltration - Portscan", "Portscan", "Infiltration", "BENIGN"])
    assert list(attack_type(s)) == ["Portscan", "Portscan", "Infiltration", "BENIGN"]


def _frame():
    return pd.DataFrame({
        "id": [1, 2, 3, 4],
        "Flow ID": ["a", "b", "c", "d"],
        "Src IP": ["1.1.1.1"] * 4,
        "Dst IP": ["2.2.2.2"] * 4,
        "Src Port": [1000, 1001, 1002, 1003],
        "Dst Port": [80, 80, 22, 80],
        "Timestamp": ["t1", "t2", "t3", "t4"],
        "Flow Duration": [10.0, 10.0, np.inf, np.nan],
        "Fwd Pkts": [1, 1, 5, 7],
        "Label": ["BENIGN", "DoS Hulk", "SSH-Patator - Attempted", "BENIGN"],
        "Attempted Category": [-1, -1, 3, -1],
    })


def test_attempted_becomes_benign():
    df = _frame()
    out = clean_label(df["Label"], df["Attempted Category"])
    assert list(out) == ["BENIGN", "DoS Hulk", "BENIGN", "BENIGN"]


def test_feature_columns_drop_identifiers_and_labels():
    cols = feature_columns(_frame().columns)
    assert cols == ["Dst Port", "Flow Duration", "Fwd Pkts"]
    assert "Dst Port" not in feature_columns(_frame().columns, include_dst_port=False)


def test_summary_counts_missing_infinite_and_attempted():
    s = summarize_frame(_frame())
    assert s["rows"] == 4
    assert s["infinite_by_column"] == {"Flow Duration": 1}
    assert s["missing_by_column"] == {"Flow Duration": 1}
    assert s["attempted_rows"] == 1
    assert s["attempted_text_vs_category_mismatch"] == 0
    assert s["labels_clean"] == {"BENIGN": 3, "DoS Hulk": 1}


def test_duplicates_detect_conflicts_and_cross_day():
    # rows 0 and 1 have identical features but different labels, on different days
    h = np.array([7, 7, 8, 9, 9], dtype=np.uint64)
    labels = np.array(["BENIGN", "DoS Hulk", "BENIGN", "BENIGN", "BENIGN"])
    days = np.array(["mon", "tue", "mon", "wed", "wed"])
    r = duplicate_report(h, labels, days)
    assert r["unique_feature_rows"] == 3
    assert r["extra_copies"] == 2
    assert r["conflicting_groups"] == 1
    assert r["cross_day_groups"] == 1
