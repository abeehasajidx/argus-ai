"""Quick check of our labels against the dataset authors' published labelling rules.

Source of the rules: https://intrusion-detection.distrinet-research.be/CNS2022/CICIDS2017.html
(Liu et al., IEEE CNS 2022). Only attacks with simple rules are included; the times are the
"unix" values printed on that page.

For each attack we compare two sets of flows:
  - flows that match the rule (attacker IP, victim IP, port, time window)
  - flows that carry the attack's label (with or without "- Attempted")
If the two sets are equal, our labels agree with the authors' rule.

Run inside the Jupyter container:
    python -m argus.data.label_rules data/raw/cicids2017/CICIDS2017_improved.zip
"""
from __future__ import annotations

import sys
import zipfile
from dataclasses import dataclass

import pandas as pd


@dataclass(frozen=True)
class Rule:
    label: str          # label name in the CSV, without " - Attempted"
    day_file: str       # CSV inside the zip
    src_ip: str
    dst_ip: str
    dst_port: int
    start: float        # unix seconds, first packet of the window
    end: float          # unix seconds, last packet of the window
    src_port: int | None = None


RULES = [
    Rule("FTP-Patator", "tuesday.csv", "172.16.0.1", "192.168.10.50", 21,
         1499170672.838272, 1499174416.931403),
    Rule("SSH-Patator", "tuesday.csv", "172.16.0.1", "192.168.10.50", 22,
         1499188141.049616, 1499195059.018486),
    Rule("DoS GoldenEye", "wednesday.csv", "172.16.0.1", "192.168.10.50", 80,
         1499263803.231753, 1499264408.915718),
    Rule("Heartbleed", "wednesday.csv", "172.16.0.1", "192.168.10.51", 444,
         1499278335.650811, 1499279563.294455, src_port=45022),
    Rule("DDoS", "friday.csv", "172.16.0.1", "192.168.10.50", 80,
         1499453791.796937, 1499454972.216560),
]

COLS = ["Src IP", "Src Port", "Dst IP", "Dst Port", "Timestamp", "Flow Duration",
        "Total Length of Fwd Packet", "Label"]


def add_times(df: pd.DataFrame) -> pd.DataFrame:
    """Flow start and end in unix seconds. Timestamp is UTC; Flow Duration is microseconds."""
    start = pd.to_datetime(df["Timestamp"], format="mixed", utc=True)
    out = df.copy()
    out["t_start"] = (start - pd.Timestamp("1970-01-01", tz="UTC")).dt.total_seconds()
    out["t_end"] = out["t_start"] + df["Flow Duration"] / 1e6
    return out


def check_rule(df: pd.DataFrame, rule: Rule, tolerance_s: float = 1e-3) -> dict:
    """Compare flows matching the rule with flows carrying the label."""
    m = ((df["Src IP"] == rule.src_ip) & (df["Dst IP"] == rule.dst_ip)
         & (df["Dst Port"] == rule.dst_port)
         & (df["t_start"] >= rule.start - tolerance_s)
         & (df["t_end"] <= rule.end + tolerance_s))
    if rule.src_port is not None:
        m &= df["Src Port"] == rule.src_port
    label = df["Label"].astype(str).str.strip()
    labelled = label.isin([rule.label, f"{rule.label} - Attempted"])
    attempted = label == f"{rule.label} - Attempted"
    no_payload = df["Total Length of Fwd Packet"] == 0
    return {
        "attack": rule.label,
        "rule_matches": int(m.sum()),
        "labelled": int(labelled.sum()),
        "both": int((m & labelled).sum()),
        "rule_but_not_label": int((m & ~labelled).sum()),
        "label_but_not_rule": int((labelled & ~m).sum()),
        # authors: inside the window, no payload from the attacker => "Attempted"
        "no_payload_not_attempted": int((m & no_payload & ~attempted).sum()),
        "other_labels_in_rule": {k: int(v) for k, v in label[m & ~labelled].value_counts().items()},
    }


def run(zip_path: str) -> list[dict]:
    results, cache = [], {}
    with zipfile.ZipFile(zip_path) as zf:
        for rule in RULES:
            if rule.day_file not in cache:
                with zf.open(rule.day_file) as fh:
                    df = pd.read_csv(fh, usecols=lambda c: c.strip() in COLS, low_memory=False)
                df.columns = [c.strip() for c in df.columns]
                cache[rule.day_file] = add_times(df)
            results.append(check_rule(cache[rule.day_file], rule))
    return results


if __name__ == "__main__":
    for r in run(sys.argv[1]):
        print(r)
