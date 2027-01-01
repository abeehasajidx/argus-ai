"""Step 6a: how different do the same attacks look in 2017 and in 2018?

The model will be trained on one lab and tested on the other. Before that we measure, for
every attack type found in both years (and for normal traffic), how far apart the two years
are, feature by feature:

- year AUC of one feature: how well that single column tells a 2017 flow from a 2018 flow
  of the SAME type (0.5 = no difference, 1.0 = the column alone gives the year away).
  A column that gives the year away for almost every type is a "lab fingerprint" (it shows
  how the lab was built, e.g. operating system defaults), not how the attack behaves.
- medians per year, so the report can show what changed.

Samples of at most SAMPLE rows per type and year keep it small; with 20 000 rows the AUC's
own noise is about +-0.005, far below the differences that matter here.

Run: python -m argus.ml.compare_years outputs/step6/compare_years.json
"""
from __future__ import annotations

import json
import sys

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score

from argus.pipeline.clean import HDFS, spark_session
from argus.pipeline.features import feature_columns

SAMPLE = 20_000
SEED = 7
FINGERPRINT_AUC = 0.9      # one column alone separates the years this well ...
FINGERPRINT_SHARE = 0.75   # ... for at least this share of the shared types


def year_auc(a: np.ndarray, b: np.ndarray) -> float:
    """Separation of two samples by one column, direction ignored (0.5 .. 1.0)."""
    if np.nanstd(np.concatenate([a, b])) == 0:
        return 0.5
    y = np.r_[np.zeros(len(a)), np.ones(len(b))]
    auc = roc_auc_score(y, np.r_[a, b])
    return float(max(auc, 1 - auc))


def sample_by_type(df, types, n=SAMPLE):
    counts = {r["attack_type"]: r["count"] for r in df.groupBy("attack_type").count().collect()}
    frac = {t: min(1.0, n / counts[t]) for t in types if t in counts}
    return df.sampleBy("attack_type", frac, seed=SEED).toPandas(), counts


def compare(p17: pd.DataFrame, p18: pd.DataFrame, types, cols) -> dict:
    out = {}
    for t in types:
        a, b = p17[p17.attack_type == t], p18[p18.attack_type == t]
        out[t] = {"n_2017": len(a), "n_2018": len(b), "features": {
            c: {"auc": round(year_auc(a[c].to_numpy(float), b[c].to_numpy(float)), 4),
                "median_2017": float(a[c].median()), "median_2018": float(b[c].median())}
            for c in cols}}
    return out


def fingerprints(per_type: dict, cols) -> list[dict]:
    attacks = [t for t in per_type if t != "BENIGN"]
    rows = []
    for c in cols:
        aucs = [per_type[t]["features"][c]["auc"] for t in attacks]
        share = float(np.mean([x >= FINGERPRINT_AUC for x in aucs]))
        rows.append({"feature": c, "share_of_types_auc_ge_0.9": round(share, 3),
                     "median_auc": round(float(np.median(aucs)), 4),
                     "benign_auc": per_type.get("BENIGN", {}).get("features", {}).get(c, {}).get("auc"),
                     "fingerprint": share >= FINGERPRINT_SHARE})
    return sorted(rows, key=lambda r: (-r["share_of_types_auc_ge_0.9"], -r["median_auc"]))


def run() -> dict:
    spark = spark_session("argus-compare-years")
    d17 = spark.read.parquet(f"{HDFS}/argus/clean/cicids2017")
    d18 = spark.read.parquet(f"{HDFS}/argus/clean/cicids2018")
    cols = feature_columns(d17.columns, "without_dst_port")
    assert cols == feature_columns(d18.columns, "without_dst_port")
    t17 = {r[0] for r in d17.select("attack_type").distinct().collect()}
    t18 = {r[0] for r in d18.select("attack_type").distinct().collect()}
    shared = sorted(t17 & t18)
    p17, c17 = sample_by_type(d17, shared)
    p18, c18 = sample_by_type(d18, shared)
    spark.stop()
    per_type = compare(p17, p18, shared, cols)
    return {"shared_types": shared, "only_2017": sorted(t17 - t18), "only_2018": sorted(t18 - t17),
            "counts_2017": c17, "counts_2018": c18, "features": cols,
            "fingerprints": fingerprints(per_type, cols), "per_type": per_type}


if __name__ == "__main__":
    res = run()
    path = sys.argv[1] if len(sys.argv) > 1 else "outputs/step6/compare_years.json"
    import pathlib
    pathlib.Path(path).parent.mkdir(parents=True, exist_ok=True)
    pathlib.Path(path).write_text(json.dumps(res, indent=1))
    print("shared:", res["shared_types"], "\nonly 2017:", res["only_2017"], "\nonly 2018:", res["only_2018"])
    for r in res["fingerprints"][:15]:
        print(r)
