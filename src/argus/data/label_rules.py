"""Check our labels against the dataset authors' own labelling code.

Source: https://github.com/GintsEngelen/CNS2022_Code/blob/main/Labelling/
        CICIDS2017_labelling_fixed_CICFlowMeter.ipynb  (Liu et al., IEEE CNS 2022)

The authors label flows with `label_flows(...)` calls applied in order; a later call overwrites
an earlier one. A flow matches when its START timestamp lies inside the window (they do not
check the end time), and its IPs / ports / extra filters match. Everything not matched is
BENIGN. We replay their calls exactly, for the attacks we check, and compare the result with
the Label and Attempted Category columns in the downloaded file, row by row.

Checked attacks: FTP-Patator, SSH-Patator, DoS Hulk, DoS GoldenEye, Heartbleed, Portscan,
Infiltration - Portscan, DDoS. Not checked: Slowloris, Slowhttptest, web attacks,
Infiltration (non-portscan), Botnet.

Run inside the Jupyter container:
    python -m argus.data.label_rules data/raw/cicids2017/CICIDS2017_improved.zip
"""
from __future__ import annotations

import sys
import zipfile
from dataclasses import dataclass, field
from typing import Callable

import pandas as pd

Filter = Callable[[pd.DataFrame], pd.Series]


@dataclass(frozen=True)
class Step:
    """One `label_flows` call from the authors' notebook."""
    label: str
    start_ns: int
    end_ns: int
    src_ips: tuple = ()
    dst_ips: tuple = ()
    src_ports: tuple = ()
    dst_ports: tuple = ()
    payload_filter: bool = False
    attempted_category: int = -1
    extra: tuple = field(default_factory=tuple)  # functions df -> boolean Series


ATTACKER, VICTIM = ("172.16.0.1",), ("192.168.10.50",)
HULK_EXCLUDED = (48678, 43664)


def _src_port_in(ports):
    return lambda df: df["Src Port"].isin(ports)


def _src_port_not_in(ports):
    return lambda df: ~df["Src Port"].isin(ports)


STEPS: dict[str, list[Step]] = {
    "tuesday.csv": [
        Step("FTP-Patator", 1499170672838272000, 1499174416931403000, ATTACKER, VICTIM, dst_ports=(21,)),
        Step("FTP-Patator - Attempted", 1499170672838272000, 1499174416931403000, ATTACKER, VICTIM,
             dst_ports=(21,), payload_filter=True, attempted_category=0),
        Step("FTP-Patator - Attempted", 1499170672838272000, 1499174416931403000, ATTACKER, VICTIM,
             dst_ports=(21,), attempted_category=2, extra=(lambda df: df["Src Port"] == 52108,)),
        Step("SSH-Patator", 1499188141049616000, 1499195059018486000, ATTACKER, VICTIM, dst_ports=(22,)),
        Step("SSH-Patator - Attempted", 1499188141049616000, 1499195059018486000, ATTACKER, VICTIM,
             dst_ports=(22,), payload_filter=True, attempted_category=0),
        Step("SSH-Patator - Attempted", 1499188141049616000, 1499195059018486000, ATTACKER, VICTIM,
             dst_ports=(22,), attempted_category=3,
             extra=(lambda df: (df["Total Length of Fwd Packet"] <= 32)
                    & (df["Total Length of Bwd Packet"] == 0),)),
    ],
    "wednesday.csv": [
        # DoS Hulk
        Step("DoS Hulk", 1499262203194704000, 1499262299999999999, ATTACKER, VICTIM, dst_ports=(80,),
             extra=(_src_port_not_in(HULK_EXCLUDED),)),
        Step("DoS Hulk - Attempted", 1499262203194704000, 1499262299999999999, ATTACKER, VICTIM,
             src_ports=HULK_EXCLUDED, dst_ports=(80,), attempted_category=4),
        Step("DoS Hulk", 1499262300000000000, 1499263641326171000, ATTACKER, VICTIM, dst_ports=(80,)),
        Step("DoS Hulk - Attempted", 1499262203194704000, 1499263641326171000, ATTACKER, VICTIM,
             dst_ports=(80,), payload_filter=True, attempted_category=0,
             extra=(_src_port_not_in(HULK_EXCLUDED),)),
        Step("DoS Hulk - Attempted", 1499262203194704000, 1499263641326171000, ATTACKER, VICTIM,
             dst_ports=(80,), attempted_category=3,
             extra=(lambda df: ~df["Src Port"].isin(HULK_EXCLUDED)
                    & (df["Total Length of Fwd Packet"] > 0)
                    & (df["Total Length of Fwd Packet"] < 282),)),
        # DoS GoldenEye
        Step("DoS GoldenEye", 1499263803231753000, 1499264408915718000, ATTACKER, VICTIM, dst_ports=(80,)),
        Step("DoS GoldenEye - Attempted", 1499263803231753000, 1499264408915718000, ATTACKER, VICTIM,
             dst_ports=(80,), payload_filter=True, attempted_category=0),
        # Heartbleed
        Step("Heartbleed", 1499278335650811000, 1499279563294455000, ATTACKER, ("192.168.10.51",),
             dst_ports=(444,), extra=(lambda df: df["Src Port"] == 45022,)),
        Step("Heartbleed - Attempted", 1499278335650811000, 1499279563294455000, ATTACKER,
             ("192.168.10.51",), dst_ports=(444,), payload_filter=True, attempted_category=0,
             extra=(lambda df: df["Src Port"] == 45022,)),
    ],
    "thursday.csv": [
        # Infiltration - Portscan, rounds 1-3
        Step("Infiltration - Portscan", 1499360431706755000, 1499360445728887000, ATTACKER,
             ("192.168.10.51",), extra=(_src_port_in((50122, 50133)),)),
        Step("Infiltration - Portscan", 1499362410884008000, 1499362444285175000, ("192.168.10.8",),
             ("192.168.10.5",)),
        Step("Infiltration - Portscan", 1499364314425162000, 1499366764331875000, ("192.168.10.8",),
             ("192.168.10.5", "192.168.10.9", "192.168.10.12", "192.168.10.14", "192.168.10.15",
              "192.168.10.16", "192.168.10.17", "192.168.10.19", "192.168.10.25", "192.168.10.50",
              "192.168.10.51"),
             extra=(lambda df: ~((df["Fwd Packet Length Max"] == 408) & (df["Dst IP"] == "192.168.10.50"))
                    & ~(df["Total Length of Fwd Packet"].isin([176, 20514])
                        & (df["Dst IP"] == "192.168.10.50")),)),
    ],
    "friday.csv": [
        Step("Portscan", 1499446532117090000, 1499447948582083000, ATTACKER, VICTIM),
        Step("Portscan", 1499449905450532000, 1499451841699238000, ATTACKER, VICTIM),
        Step("DDoS", 1499453791796937000, 1499454972216560000, ATTACKER, VICTIM),
        Step("DDoS - Attempted", 1499453791796937000, 1499454972216560000, ATTACKER, VICTIM,
             attempted_category=0, payload_filter=True),
    ],
}

COLS = ["Src IP", "Src Port", "Dst IP", "Dst Port", "Timestamp", "Total Length of Fwd Packet",
        "Total Length of Bwd Packet", "Fwd Packet Length Max", "Label", "Attempted Category"]


def family(label: pd.Series) -> pd.Series:
    """Attack name without the ' - Attempted' suffix."""
    return label.astype(str).str.strip().str.replace(r" - Attempted$", "", regex=True)


def apply_steps(df: pd.DataFrame, steps: list[Step]) -> pd.DataFrame:
    """Replay the authors' label_flows calls; returns expected Label and Attempted Category."""
    ts = pd.to_datetime(df["Timestamp"], format="mixed")
    exp_label = pd.Series("BENIGN", index=df.index)
    exp_cat = pd.Series(-1, index=df.index)
    for s in steps:
        m = (ts >= pd.to_datetime(s.start_ns, unit="ns")) & (ts <= pd.to_datetime(s.end_ns, unit="ns"))
        if s.src_ips:
            m &= df["Src IP"].isin(s.src_ips)
        if s.dst_ips:
            m &= df["Dst IP"].isin(s.dst_ips)
        if s.src_ports:
            m &= df["Src Port"].isin(s.src_ports)
        if s.dst_ports:
            m &= df["Dst Port"].isin(s.dst_ports)
        if s.payload_filter:
            m &= df["Total Length of Fwd Packet"] == 0
        for f in s.extra:
            m &= f(df)
        exp_label = exp_label.mask(m, s.label)
        exp_cat = exp_cat.mask(m, s.attempted_category)
    return pd.DataFrame({"expected_label": exp_label, "expected_cat": exp_cat})


def compare(df: pd.DataFrame, steps: list[Step]) -> list[dict]:
    """Per checked attack: rows where our file and the authors' rules disagree."""
    exp = apply_steps(df, steps)
    actual_label = df["Label"].astype(str).str.strip()
    actual_fam, exp_fam = family(actual_label), family(exp["expected_label"])
    out = []
    for fam in sorted({family(pd.Series([s.label])).iloc[0] for s in steps}):
        rows = (actual_fam == fam) | (exp_fam == fam)
        label_diff = rows & (actual_label != exp["expected_label"])
        cat_diff = rows & (df["Attempted Category"] != exp["expected_cat"])
        out.append({
            "attack": fam,
            "rows_by_rules": int((exp_fam == fam).sum()),
            "rows_in_file": int((actual_fam == fam).sum()),
            "label_mismatches": int(label_diff.sum()),
            "attempted_category_mismatches": int(cat_diff.sum()),
            "mismatch_examples": (pd.DataFrame({"file": actual_label[label_diff],
                                                "rules": exp["expected_label"][label_diff]})
                                  .value_counts().head(5).to_dict()),
        })
    return out


def run(zip_path: str) -> list[dict]:
    results = []
    with zipfile.ZipFile(zip_path) as zf:
        for day, steps in STEPS.items():
            with zf.open(day) as fh:
                df = pd.read_csv(fh, usecols=lambda c: c.strip() in COLS, low_memory=False)
            df.columns = [c.strip() for c in df.columns]
            results.extend(compare(df, steps))
    return results


if __name__ == "__main__":
    for r in run(sys.argv[1]):
        print(r)
