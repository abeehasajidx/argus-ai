"""Load the step 4 splits from HDFS into pandas, with a local cache.

The first call reads Parquet from HDFS with Spark; later calls read the cached copy in
data/processed/ (git-ignored), which is much faster. Only model inputs and the two targets
are loaded: identifiers and timestamps never reach the model code.
"""
from __future__ import annotations

from pathlib import Path

import pandas as pd

from argus.pipeline.features import feature_columns

CACHE = Path("data/processed")


def _cache_path(dataset: str, split: str, duplicates: bool) -> Path:
    return CACHE / dataset / f"{'dup_' if duplicates else ''}{split}.parquet"


def load_splits(names, dataset: str = "cicids2017") -> dict[str, pd.DataFrame]:
    """names: e.g. ["train", "validation", "dup_validation"]. Returns {name: DataFrame}."""
    out, missing = {}, []
    for name in names:
        dup = name.startswith("dup_")
        p = _cache_path(dataset, name.removeprefix("dup_"), dup)
        if p.exists():
            out[name] = pd.read_parquet(p)
        else:
            missing.append(name)
    if missing:
        from pyspark.sql import functions as F
        from argus.pipeline.clean import HDFS, spark_session
        spark = spark_session("argus-load")
        spark.conf.set("spark.sql.execution.arrow.pyspark.enabled", "true")
        for name in missing:
            dup = name.startswith("dup_")
            split = name.removeprefix("dup_")
            src = f"{HDFS}/argus/{'splits_duplicates' if dup else 'splits'}/{dataset}"
            df = spark.read.parquet(src).filter(F.col("split") == split)
            # `day` is bookkeeping (never a model input, see features.NOT_FEATURES); it lets the
            # alert limit be checked day by day (step 6)
            cols = feature_columns(df.columns, "with_dst_port") + ["attack_type", "is_attack", "day"]
            pdf = df.select(*cols).toPandas()
            p = _cache_path(dataset, split, dup)
            p.parent.mkdir(parents=True, exist_ok=True)
            pdf.to_parquet(p, index=False)
            out[name] = pdf
        spark.stop()
    return out
