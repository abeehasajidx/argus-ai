import pandas as pd

from argus.data.label_rules import Rule, add_times, check_rule

RULE = Rule("FTP-Patator", "tuesday.csv", "172.16.0.1", "192.168.10.50", 21,
            start=1499170672.0, end=1499174416.0)


def _frame():
    return add_times(pd.DataFrame({
        "Src IP": ["172.16.0.1", "172.16.0.1", "172.16.0.1", "10.0.0.1"],
        "Src Port": [5000, 5001, 5002, 5003],
        "Dst IP": ["192.168.10.50"] * 4,
        "Dst Port": [21, 21, 21, 21],
        # inside window, inside window, after window, inside window
        "Timestamp": ["2017-07-04 12:20:00.000000", "2017-07-04 12:30:00.000000",
                      "2017-07-04 14:00:00.000000", "2017-07-04 12:20:00.000000"],
        "Flow Duration": [1_000_000, 0, 0, 0],
        "Total Length of Fwd Packet": [10, 0, 10, 10],
        "Label": ["FTP-Patator", "FTP-Patator - Attempted", "BENIGN", "BENIGN"],
    }))


def test_times_are_utc_unix_seconds():
    df = _frame()
    assert df.loc[0, "t_start"] == 1499170800.0  # 2017-07-04 12:20:00 UTC
    assert df.loc[0, "t_end"] == 1499170801.0    # + 1 second duration


def test_rule_and_labels_agree():
    r = check_rule(_frame(), RULE)
    assert r["rule_matches"] == 2
    assert r["labelled"] == 2
    assert r["rule_but_not_label"] == 0
    assert r["label_but_not_rule"] == 0
    assert r["no_payload_not_attempted"] == 0


def test_mismatch_is_reported():
    df = _frame()
    df.loc[0, "Label"] = "BENIGN"  # attacker flow inside the window, wrongly benign
    r = check_rule(df, RULE)
    assert r["rule_but_not_label"] == 1
    assert r["other_labels_in_rule"] == {"BENIGN": 1}
