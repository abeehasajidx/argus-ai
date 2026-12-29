"""Step 1: data quality checks for the KU Leuven improved CIC-IDS datasets.

Reads each CSV straight from the downloaded zip (no unzipping), and reports:
rows, labels, "Attempted" flows, missing and infinite values, constant columns,
duplicates (within and across days) and the column list.

Run inside the Jupyter container:
    python -m argus.data.checks data/raw/cicids2017/CICIDS2017_improved.zip outputs/step1_2017
"""
from __future__ import annotations

import json
import sys
import zipfile
from pathlib import Path

import numpy as np
import pandas as pd

LABEL_COL = "Label"
ATTEMPTED_COL = "Attempted Category"

# Columns that identify a flow rather than describe its behaviour. They are
# left out when we look for duplicate flows (and later removed from training).
IDENTIFIER_COLS = ["id", "Flow ID", "Src IP", "Dst IP", "Src Port", "Timestamp"]


def clean_label(label: pd.Series, attempted: pd.Series) -> pd.Series:
    """Relabel every "Attempted" flow as BENIGN, as the dataset authors recommend.

    The authors mark a flow as Attempted when "Attempted Category" is not -1.
    """
    out = label.astype(str).str.strip()
    is_attempted = pd.to_numeric(attempted, errors="coerce").fillna(-1) != -1
    return out.mask(is_attempted, "BENIGN")


# Labels that describe the same behaviour and are merged for the attack-type model.
# "Infiltration - Portscan" (scan run from an infected inside machine) and "Portscan"
# (scan run by the outside attacker) produce identical flows; the only difference is who
# ran them, which lives in IP addresses we remove. Decided by the team on 2026-12-29.
LABEL_MERGES = {"Infiltration - Portscan": "Portscan"}


def attack_type(clean: pd.Series) -> pd.Series:
    """Final class used for training: clean label with LABEL_MERGES applied."""
    return clean.replace(LABEL_MERGES)


def feature_columns(columns, include_dst_port: bool = True) -> list[str]:
    """Columns that describe flow behaviour: everything except ids and labels."""
    drop = set(IDENTIFIER_COLS) | {LABEL_COL, ATTEMPTED_COL}
    if not include_dst_port:
        drop.add("Dst Port")
    return [c for c in columns if c not in drop]


def row_hashes(df: pd.DataFrame, cols: list[str]) -> np.ndarray:
    """One 64-bit hash per row over the given columns, used to find duplicates."""
    return pd.util.hash_pandas_object(df[cols], index=False).to_numpy()


def summarize_frame(df: pd.DataFrame) -> dict:
    """Quality summary of one day's flows."""
    numeric = df.select_dtypes(include="number")
    inf_counts = np.isinf(numeric).sum()
    na_counts = df.isna().sum()
    attempted = pd.to_numeric(df[ATTEMPTED_COL], errors="coerce").fillna(-1) != -1
    label_txt = df[LABEL_COL].astype(str).str.strip()
    return {
        "rows": int(len(df)),
        "columns": int(df.shape[1]),
        "labels_raw": {k: int(v) for k, v in label_txt.value_counts().items()},
        "labels_clean": {
            k: int(v)
            for k, v in clean_label(df[LABEL_COL], df[ATTEMPTED_COL]).value_counts().items()
        },
        "attempted_rows": int(attempted.sum()),
        # The two ways of spotting "Attempted" should agree; this checks they do.
        "attempted_text_vs_category_mismatch": int(
            (label_txt.str.contains("Attempted", case=False) != attempted).sum()
        ),
        "missing_by_column": {k: int(v) for k, v in na_counts[na_counts > 0].items()},
        "infinite_by_column": {k: int(v) for k, v in inf_counts[inf_counts > 0].items()},
        "constant_columns": [c for c in df.columns if df[c].nunique(dropna=False) <= 1],
        "exact_duplicate_rows": int(df.duplicated().sum()),
    }


def duplicate_report(hashes: np.ndarray, labels: np.ndarray, days: np.ndarray) -> dict:
    """Duplicates of flow behaviour (identifier columns ignored).

    - extra_copies: rows that repeat an earlier row's features
    - conflicting_groups: identical features but more than one clean label
    - cross_day_groups: identical features that appear on more than one day
    """
    d = pd.DataFrame({"h": hashes, "label": labels, "day": days})
    g = d.groupby("h").agg(n=("label", "size"), n_labels=("label", "nunique"),
                           n_days=("day", "nunique"))
    dup = g[g["n"] > 1]
    dup_rows = d[d["h"].isin(dup.index)]
    return {
        "unique_feature_rows": int(len(g)),
        "extra_copies": int((g["n"] - 1).sum()),
        "duplicate_groups": int(len(dup)),
        "conflicting_groups": int((dup["n_labels"] > 1).sum()),
        "conflicting_rows": int(d["h"].isin(dup.index[dup["n_labels"] > 1]).sum()),
        "cross_day_groups": int((dup["n_days"] > 1).sum()),
        "extra_copies_by_label": {
            k: int(v)
            for k, v in (dup_rows.groupby("label").size()
                         - dup_rows.groupby("label")["h"].nunique()).items() if v > 0
        },
    }


def check_zip(zip_path: Path) -> dict:
    report: dict = {"source": zip_path.name, "files": {}}
    all_hash, all_hash_np, all_label, all_day, columns_by_file = [], [], [], [], {}
    with zipfile.ZipFile(zip_path) as zf:
        names = sorted(n for n in zf.namelist() if n.lower().endswith(".csv"))
        for name in names:
            print(f"reading {name} ...", flush=True)
            with zf.open(name) as fh:
                df = pd.read_csv(fh, low_memory=False)
            df.columns = [c.strip() for c in df.columns]
            day = Path(name).stem
            columns_by_file[day] = list(df.columns)
            report["files"][day] = summarize_frame(df)
            # Infinite values would break hashing comparisons only cosmetically,
            # so hash as-is: two rows with the same inf are the same flow.
            all_hash.append(row_hashes(df, feature_columns(df.columns, True)))
            all_hash_np.append(row_hashes(df, feature_columns(df.columns, False)))
            all_label.append(clean_label(df[LABEL_COL], df[ATTEMPTED_COL]).to_numpy())
            all_day.append(np.full(len(df), day))
            del df

    labels, days = np.concatenate(all_label), np.concatenate(all_day)
    report["duplicates_with_dst_port"] = duplicate_report(np.concatenate(all_hash), labels, days)
    report["duplicates_without_dst_port"] = duplicate_report(
        np.concatenate(all_hash_np), labels, days)

    first = next(iter(columns_by_file.values()))
    report["columns"] = first
    report["same_columns_in_every_file"] = all(c == first for c in columns_by_file.values())
    totals: dict[str, int] = {}
    for f in report["files"].values():
        for k, v in f["labels_clean"].items():
            totals[k] = totals.get(k, 0) + v
    report["total_rows"] = int(sum(f["rows"] for f in report["files"].values()))
    report["labels_clean_total"] = dict(sorted(totals.items(), key=lambda kv: -kv[1]))
    raw: dict[str, int] = {}
    for f in report["files"].values():
        for k, v in f["labels_raw"].items():
            raw[k] = raw.get(k, 0) + v
    report["labels_raw_total"] = dict(sorted(raw.items(), key=lambda kv: -kv[1]))
    return report


def main(argv: list[str]) -> None:
    zip_path, out_dir = Path(argv[0]), Path(argv[1])
    out_dir.mkdir(parents=True, exist_ok=True)
    report = check_zip(zip_path)
    (out_dir / "report.json").write_text(json.dumps(report, indent=2))
    print(f"wrote {out_dir / 'report.json'}")


if __name__ == "__main__":
    main(sys.argv[1:])
