"""Step 3 leakage probe: how well does each input column ALONE separate attacks from normal?

For each feature we compute the ROC-AUC of the raw value against is_attack (direction-free:
max(AUC, 1 - AUC)). 0.5 = useless, 1.0 = perfect. A single column near 1.0 is a warning sign:
either it is a genuine, very strong signal, or it leaks the answer. Each such column is then
explained, not silently kept or dropped.

This uses all rows and no model, so it is NOT a performance result; it only screens columns.
Model performance is measured later on a proper time split (steps 4-5).

    python -m argus.pipeline.leakage_probe outputs/step3_2017/leakage_probe.json
"""
from __future__ import annotations

import json
import pathlib
import sys

import numpy as np
from sklearn.metrics import roc_auc_score

from argus.pipeline.clean import HDFS, spark_session
from argus.pipeline.features import REMOVED, feature_columns


def single_column_auc(values: np.ndarray, y: np.ndarray) -> float:
    auc = roc_auc_score(y, values)
    return float(max(auc, 1 - auc))


def probe(pdf, columns, y) -> list[dict]:
    rows = [{"column": c, "auc_alone": round(single_column_auc(pdf[c].to_numpy(), y), 4)}
            for c in columns]
    return sorted(rows, key=lambda r: -r["auc_alone"])


def main(out_path: str) -> None:
    spark = spark_session("leakage-probe")
    spark.conf.set("spark.sql.execution.arrow.pyspark.enabled", "true")
    df = spark.read.parquet(f"{HDFS}/argus/clean/cicids2017")
    feats = feature_columns(df.columns, "with_dst_port")
    removed_numeric = [c for c in REMOVED if c in ("src_port", "attempted_category", "id")]
    pdf = df.select(*feats, *removed_numeric, "is_attack").toPandas()
    spark.stop()
    y = pdf["is_attack"].to_numpy()
    result = {
        "rows": int(len(pdf)),
        "n_features_with_dst_port": len(feats),
        "n_features_without_dst_port": len(feats) - 1,
        "features": probe(pdf, feats, y),
        # for comparison: what the removed columns would have given away
        "removed_columns": probe(pdf, removed_numeric, y),
    }
    pathlib.Path(out_path).parent.mkdir(parents=True, exist_ok=True)
    pathlib.Path(out_path).write_text(json.dumps(result, indent=2))
    print(json.dumps({**result, "features": result["features"][:15]}, indent=2))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "outputs/step3_2017/leakage_probe.json")
