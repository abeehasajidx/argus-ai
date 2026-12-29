import pandas as pd

from argus.data.label_rules import Step, apply_steps, compare, family

WINDOW = dict(start_ns=1499170800_000000000, end_ns=1499174400_000000000)  # 12:20-13:20 UTC
STEPS = [
    Step("FTP-Patator", src_ips=("172.16.0.1",), dst_ips=("192.168.10.50",), dst_ports=(21,), **WINDOW),
    Step("FTP-Patator - Attempted", src_ips=("172.16.0.1",), dst_ips=("192.168.10.50",),
         dst_ports=(21,), payload_filter=True, attempted_category=0, **WINDOW),
]


def _frame():
    return pd.DataFrame({
        "Src IP": ["172.16.0.1", "172.16.0.1", "172.16.0.1", "10.0.0.1"],
        "Src Port": [5000, 5001, 5002, 5003],
        "Dst IP": ["192.168.10.50"] * 4,
        "Dst Port": [21, 21, 21, 21],
        # inside, inside, after the window, inside (but not the attacker)
        "Timestamp": ["2017-07-04 12:30:00.000000", "2017-07-04 13:19:59.900000",
                      "2017-07-04 14:00:00.000000", "2017-07-04 12:30:00.000000"],
        "Total Length of Fwd Packet": [10, 0, 10, 10],
        "Label": ["FTP-Patator", "FTP-Patator - Attempted", "BENIGN", "BENIGN"],
        "Attempted Category": [-1, 0, -1, -1],
    })


def test_later_step_overwrites_earlier_one():
    exp = apply_steps(_frame(), STEPS)
    assert list(exp["expected_label"]) == ["FTP-Patator", "FTP-Patator - Attempted", "BENIGN", "BENIGN"]
    assert list(exp["expected_cat"]) == [-1, 0, -1, -1]


def test_only_start_time_is_checked():
    # flow 2 starts 0.1 s before the window ends; a long duration must not matter
    assert apply_steps(_frame(), STEPS)["expected_label"][1] == "FTP-Patator - Attempted"


def test_agreement_gives_zero_mismatches():
    [r] = compare(_frame(), STEPS)
    assert r["attack"] == "FTP-Patator"
    assert (r["rows_by_rules"], r["rows_in_file"]) == (2, 2)
    assert r["label_mismatches"] == 0 and r["attempted_category_mismatches"] == 0


def test_mismatch_is_reported():
    df = _frame()
    df.loc[0, "Label"] = "BENIGN"  # attacker flow inside the window, wrongly benign
    [r] = compare(df, STEPS)
    assert r["label_mismatches"] == 1
    assert r["mismatch_examples"] == {("BENIGN", "FTP-Patator"): 1}


def test_family_strips_attempted():
    assert list(family(pd.Series(["DoS Hulk - Attempted", "DoS Hulk"]))) == ["DoS Hulk", "DoS Hulk"]
