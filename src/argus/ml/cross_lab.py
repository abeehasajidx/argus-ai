"""Step 6: does the detector work on a network it was not trained on?

2017 and 2018 were recorded in two different labs (different machines, operating systems,
attack tools and years). Each has its own time split (step 4 rules). Experiments:

  A   2017 model (the step 5 v3 model, unchanged)  ->  2018 test
  B   model trained on 2018                        ->  2017 test   (B0: -> 2018 test, same lab)
  C   model trained on 2017 + 2018                 ->  each year's test
  D   A and B again without the two TCP window columns (lab fingerprints, step 6a)

Two alert limits for every cross-lab test:
  source   the limit set on the TRAINING lab's validation normal traffic (what you get if you
           install the model unchanged)
  learned  the limit set on the NEW network's validation normal traffic ("learning period":
           a deployed system watches some days of normal traffic first; this needs no attack
           labels from the new network)

2018 is 63 M flows, too big for memory. Sampling (fixed seed):
  train       normal: 2 M random flows; each attack type: at most 300 k flows
  validation  normal: 3 M random flows; attacks: all
  test        normal: 3 M random flows; attacks: all
Every row carries `weight` = 1 / its sampling fraction, so precision and PR-AUC are estimated
for the FULL test set, not for the sample (a sample with fewer normal flows would otherwise
make precision look better than it is). False alarms per 10 000 and recall need no weights:
the normal sample is uniform and attacks in validation/test are complete.

    python -m argus.ml.cross_lab sample      # build the 2018 sample (once)
    python -m argus.ml.cross_lab run         # A, B, D -> outputs/step6/results.json
    python -m argus.ml.cross_lab run_c       # C, separately (one data set in memory at a time)
"""
from __future__ import annotations

import json
import pathlib
import sys
import time

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score
from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier

from argus.ml import metrics as M
from argus.ml.data import load_splits
from argus.ml.tune import CANDIDATES, SEEDS, type_balanced_weights
from argus.pipeline.features import feature_columns

VARIANT = "without_dst_port"
FINGERPRINT_COLS = ["fwd_init_win_bytes", "bwd_init_win_bytes"]   # step 6a: TCP window defaults
SAMPLE_DIR = pathlib.Path("data/processed/cicids2018_sampled")
MODELS = pathlib.Path("models/step6")
OUT = pathlib.Path("outputs/step6")
V3_MODEL = pathlib.Path("models/step5_v3/stage1_xgb_d8_balanced.joblib")
V3_STAGE2 = pathlib.Path("models/step5_v3/stage2_xgb_d8.joblib")
V3_VALIDATION = pathlib.Path("outputs/step5_2017_v3/validation.json")

CAPS = {"train": (2_000_000, 300_000), "validation": (3_000_000, None), "test": (3_000_000, None)}
SEED = 42


# ----------------------------------------------------------------------------- sampling
def fractions(counts: dict, normal_cap: int, attack_cap: int | None) -> dict:
    """Sampling fraction per attack type (1.0 = keep all)."""
    out = {}
    for t, n in counts.items():
        cap = normal_cap if t == "BENIGN" else attack_cap
        out[t] = 1.0 if cap is None or n <= cap else cap / n
    return out


def build_sample(dataset: str = "cicids2018") -> dict:
    from pyspark.sql import functions as F
    from argus.pipeline.clean import HDFS, spark_session
    spark = spark_session("argus-sample18")
    info = {}
    for split, (ncap, acap) in CAPS.items():
        df = spark.read.parquet(f"{HDFS}/argus/splits/{dataset}").filter(F.col("split") == split)
        counts = {r["attack_type"]: r["count"] for r in df.groupBy("attack_type").count().collect()}
        frac = fractions(counts, ncap, acap)
        cols = feature_columns(df.columns, "with_dst_port") + ["attack_type", "is_attack", "day"]
        w = F.create_map(*[x for t, f in frac.items() for x in (F.lit(t), F.lit(1.0 / f))])
        out = (df.sampleBy("attack_type", frac, seed=SEED).select(*cols)
                 .withColumn("weight", w[F.col("attack_type")]))
        path = (SAMPLE_DIR / f"{split}.parquet").resolve()
        out.coalesce(8).write.mode("overwrite").parquet(f"file://{path}")
        info[split] = {"population": counts, "fraction": frac}
    spark.stop()
    SAMPLE_DIR.mkdir(parents=True, exist_ok=True)
    (SAMPLE_DIR / "sampling.json").write_text(json.dumps(info, indent=2))
    return info


def model_columns(columns) -> list[str]:
    """Model inputs: the step 3 list without Dst Port, and never the sampling weight."""
    return [c for c in feature_columns(columns, VARIANT) if c != "weight"]


def _float32(df: pd.DataFrame) -> pd.DataFrame:
    # XGBoost works in float32 internally, so this halves memory without changing predictions
    num = [c for c in df.columns if c not in ("attack_type", "is_attack", "weight", "day")]
    df[num] = df[num].astype(np.float32)
    return df


def load(dataset: str, split: str) -> pd.DataFrame:
    if dataset == "cicids2017":
        df = load_splits([split])[split]
        df["weight"] = 1.0
    else:
        df = pd.read_parquet(SAMPLE_DIR / f"{split}.parquet")
    return _float32(df)


# ----------------------------------------------------------------------------- scoring
def weighted_report(y, types, score, t, w, source_types=None) -> dict:
    """Detection report. Weights estimate precision / PR-AUC for the full population."""
    y, types, score, w = map(np.asarray, (y, types, score, w))
    flag = score > t
    tp, fp = float(w[flag & (y == 1)].sum()), float(w[flag & (y == 0)].sum())
    fn = float(w[~flag & (y == 1)].sum())
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    per = M.per_type_detection(types, flag)
    r = {"threshold": float(t), "precision": prec, "recall": rec,
         "f1": 2 * prec * rec / (prec + rec) if prec + rec else 0.0,
         "pr_auc": float(average_precision_score(y, score, sample_weight=w)),
         "false_alarms_per_10k": M.false_alarms_per_10k(y, flag),
         "false_alarms_in_sample": int((flag & (y == 0)).sum()), "normal_in_sample": int((y == 0).sum()),
         "attacks": int((y == 1).sum()), "missed_attacks": int((~flag & (y == 1)).sum()),
         "mean_type_recall": float(np.mean([v["detected"] / v["flows"] for v in per.values()])),
         "per_type": per}
    if source_types is not None:   # attack types the model never saw in training
        unseen = sorted(set(per) - set(source_types))
        r["types_not_in_training"] = unseen
        seen = [v["detected"] / v["flows"] for k, v in per.items() if k not in unseen]
        r["mean_type_recall_seen_types"] = float(np.mean(seen)) if seen else None
    return r


def naming_report(m2, enc, test, cols, flagged) -> dict:
    """Stage 2 on the target's true attacks, plus end-to-end (detected AND named right)."""
    y = test["is_attack"].to_numpy() == 1
    atk = test[y]
    pred = enc.inverse_transform(m2.predict(atk[cols]))
    caught = y & flagged
    pred_c = enc.inverse_transform(m2.predict(test.loc[caught, cols])) if caught.any() else np.array([])
    types = test["attack_type"].to_numpy()
    return {"stage2_true_attacks": M.multiclass_report(atk["attack_type"].to_numpy(), pred),
            "end_to_end": {"attacks": int(y.sum()), "detected": int(caught.sum()),
                           "detected_and_named_correctly": int((pred_c == types[caught]).sum())}}


def _stage1(seed=SEEDS[0]):
    make, _ = CANDIDATES["xgb_d8_balanced"]
    return make(seed)


def _stage2(n):
    return XGBClassifier(n_estimators=300, max_depth=8, learning_rate=0.1, tree_method="hist", n_jobs=-1,
                         random_state=SEEDS[0], objective="multi:softprob", num_class=n)


def train(name: str, tr: pd.DataFrame, cols) -> tuple:
    """Stage 1 (attack or not, type-balanced) and stage 2 (which attack) on one training set."""
    t0 = time.time()
    # training uses the step 5 type-balanced weights only; the sampling weights are NOT used
    # here (they only correct the test scores). The alert limit is set on validation anyway.
    m1 = _stage1().fit(tr[cols], tr["is_attack"], sample_weight=type_balanced_weights(tr["attack_type"]))
    atk = tr[tr["is_attack"] == 1]
    enc = LabelEncoder().fit(atk["attack_type"])
    m2 = _stage2(len(enc.classes_)).fit(atk[cols], enc.transform(atk["attack_type"]))
    MODELS.mkdir(parents=True, exist_ok=True)
    joblib.dump({"stage1": m1, "stage2": (m2, enc), "cols": cols}, MODELS / f"{name}.joblib")
    return m1, m2, enc, round(time.time() - t0)


def limit(m1, val, cols) -> float:
    s = m1.predict_proba(val[cols])[:, 1]
    return M.threshold_for_budget(s[val["is_attack"].to_numpy() == 0])


MIN_DAY_NORMAL = 20_000   # a day needs this many normal flows for its own limit (10 per 10k = 20 alarms)


def per_day_limits(score, is_attack, day) -> dict:
    """Alert limit computed separately on each day's normal flows."""
    score, normal, day = np.asarray(score), np.asarray(is_attack) == 0, np.asarray(day)
    return {d: M.threshold_for_budget(score[normal & (day == d)])
            for d in sorted(set(day[normal])) if (normal & (day == d)).sum() >= MIN_DAY_NORMAL}


def strict_limit(score, is_attack, day) -> float:
    """Fix 2: the strictest of the per-day limits, so the limit holds on every validation day,
    not only on the days pooled together (normal traffic changes from day to day)."""
    lim = per_day_limits(score, is_attack, day)
    return max(lim.values()) if lim else M.threshold_for_budget(np.asarray(score)[np.asarray(is_attack) == 0])


def evaluate(m1, m2, enc, test, cols, limits: dict, source_types) -> dict:
    s = m1.predict_proba(test[cols])[:, 1]
    y, types, w = test["is_attack"].to_numpy(), test["attack_type"].to_numpy(), test["weight"].to_numpy()
    out = {}
    for lname, t in limits.items():
        r = weighted_report(y, types, s, t, w, source_types)
        r.update(naming_report(m2, enc, test, cols, s > t))
        out[lname] = r
    return out


# ----------------------------------------------------------------------------- experiments
def run() -> dict:
    d = {(ds, sp): load(ds, sp) for ds in ("cicids2017", "cicids2018")
         for sp in ("train", "validation", "test")}
    all_cols = model_columns(d["cicids2017", "train"].columns)
    assert all_cols == model_columns(d["cicids2018", "train"].columns)
    no_fp = [c for c in all_cols if c not in FINGERPRINT_COLS]
    types = {ds: sorted(set(d[ds, "train"]["attack_type"]) - {"BENIGN"}) for ds in ("cicids2017", "cicids2018")}
    res = {"rows": {f"{k[0]}/{k[1]}": len(v) for k, v in d.items()}, "types_in_training": types,
           "fingerprint_columns_removed_in_D": FINGERPRINT_COLS, "experiments": {}}
    E = res["experiments"]

    def save():
        OUT.mkdir(parents=True, exist_ok=True)
        (OUT / "results.json").write_text(json.dumps(res, indent=2, default=float))

    # A: the step 5 v3 model, unchanged
    m1 = joblib.load(V3_MODEL)
    assert list(m1.get_booster().feature_names) == all_cols, "v3 model was trained on other columns"
    m2, enc = joblib.load(V3_STAGE2)
    t_src = json.loads(V3_VALIDATION.read_text())["thresholds"]["xgb_d8_balanced"]
    E["A_2017_model_on_2018"] = evaluate(m1, m2, enc, d["cicids2018", "test"], all_cols,
                                         {"source": t_src, "learned": limit(m1, d["cicids2018", "validation"], all_cols)},
                                         types["cicids2017"])
    save(); print("A done", flush=True)

    def pair(tag, src, dst, cols):
        m1, m2, enc, secs = train(f"{tag}_train_{src[-4:]}", d[src, "train"], cols)
        t_src = limit(m1, d[src, "validation"], cols)
        own = evaluate(m1, m2, enc, d[src, "test"], cols, {"source": t_src}, types[src])["source"]
        cross = evaluate(m1, m2, enc, d[dst, "test"], cols,
                         {"source": t_src, "learned": limit(m1, d[dst, "validation"], cols)}, types[src])
        return {"train_seconds": secs, "same_lab_test": own, **cross}

    # B (and B0 = same-lab 2018 result)
    E["B_2018_model_on_2017"] = pair("B", "cicids2018", "cicids2017", all_cols)
    save(); print("B done", flush=True)

    # D: A and B without the TCP window columns (A is retrained, because v3 used them)
    E["D_2017_model_on_2018_no_window_cols"] = pair("D17", "cicids2017", "cicids2018", no_fp)
    save(); print("D17 done", flush=True)
    E["D_2018_model_on_2017_no_window_cols"] = pair("D18", "cicids2018", "cicids2017", no_fp)
    save(); print("D18 done", flush=True)

    res["above_99_percent"] = M.suspicious(E)
    save()
    return res   # C runs separately: python -m argus.ml.cross_lab run_c


def run_c() -> dict:
    """Experiment C alone, loading one data set at a time (running it after A, B and D with all
    six data sets in memory was killed by Docker for using too much memory)."""
    import gc
    res = json.loads((OUT / "results.json").read_text())
    tr17, tr18 = load("cicids2017", "train"), load("cicids2018", "train")
    cols = model_columns(tr17.columns)
    seen = sorted((set(tr17["attack_type"]) | set(tr18["attack_type"])) - {"BENIGN"})
    both = pd.concat([tr17, tr18], ignore_index=True)
    del tr17, tr18
    gc.collect()
    m1, m2, enc, secs = train("C_train_both", both, cols)
    del both
    gc.collect()
    C = {"train_seconds": secs}
    for ds in ("cicids2017", "cicids2018"):
        t = limit(m1, load(ds, "validation"), cols)
        gc.collect()
        C[f"test_{ds[-4:]}"] = evaluate(m1, m2, enc, load(ds, "test"), cols, {"own_limit": t}, seen)["own_limit"]
        gc.collect()
    res["experiments"]["C_both_labs"] = C
    res["above_99_percent"] = M.suspicious(res["experiments"])
    (OUT / "results.json").write_text(json.dumps(res, indent=2, default=float))
    print("C done", flush=True)
    return res


def final_fixes() -> dict:
    """ONE test run for the fixes chosen on validation (step 6b). Refuses to run twice.

    - C (both labs) with the pooled limit and with the strict per-day limit (fix 2)
    - the 2017 data + 0.1 % / 1 % of labelled 2018 training flows (fix 1c), limit set on the
      2018 validation split (the learning period), strict per-day
    Every report gets 95 % Wilson intervals (fix 3).
    """
    import gc
    p = OUT / "final_fixes_test.json"
    if p.exists():
        sys.exit(f"{p} exists: the test was already used for these fixes. Not running again.")
    res = {"NOTE": "Fixes were chosen on validation only. The test sets were seen once before in "
                   "step 6 A-D (no decisions were taken on them since).", "runs": {}}

    def one(name, bundle, dataset, val, lim_kind):
        m1, (m2, enc), cols = bundle["stage1"], bundle["stage2"], bundle["cols"]
        sv = m1.predict_proba(val[cols])[:, 1]
        t = strict_limit(sv, val["is_attack"], val["day"]) if lim_kind == "strict" else \
            M.threshold_for_budget(sv[val["is_attack"].to_numpy() == 0])
        test = load(dataset, "test")
        r = evaluate(m1, m2, enc, test, cols, {lim_kind: t}, None)[lim_kind]
        r["intervals_95"] = M.intervals(r)
        sv_t = m1.predict_proba(test[cols])[:, 1]
        r["false_alarms_per_10k_by_test_day"] = {
            d: round(1e4 * float((sv_t[(test["day"] == d).to_numpy() & (test["is_attack"] == 0).to_numpy()] > t).mean()), 2)
            for d in sorted(set(test["day"]))}
        res["runs"][name] = r
        print(name, {k: round(r[k], 4) for k in ("precision", "recall", "false_alarms_per_10k", "mean_type_recall")},
              r["intervals_95"], flush=True)
        p.write_text(json.dumps(res, indent=2, default=float))
        del test; gc.collect()

    C = joblib.load(MODELS / "C_train_both.joblib")
    for ds in ("cicids2017", "cicids2018"):
        val = load(ds, "validation")
        for kind in ("pooled", "strict"):
            one(f"C_both_labs/{ds[-4:]}/{kind}", C, ds, val, kind)
        del val; gc.collect()
    val18 = load("cicids2018", "validation")
    for frac in ("0.001", "0.01"):
        one(f"2017_plus_{frac}_of_2018/2018/strict", joblib.load(MODELS / f"fewshot_{float(frac)}.joblib"),
            "cicids2018", val18, "strict")
    del val18; gc.collect()
    val17 = load("cicids2017", "validation")
    for frac in ("0.001", "0.01"):
        one(f"2017_plus_{frac}_of_2018/2017/strict", joblib.load(MODELS / f"fewshot_{float(frac)}.joblib"),
            "cicids2017", val17, "strict")
    res["above_99_percent"] = M.suspicious(res["runs"])
    p.write_text(json.dumps(res, indent=2, default=float))
    return res


if __name__ == "__main__":
    {"sample": build_sample, "run": run, "run_c": run_c, "final_fixes": final_fixes}[sys.argv[1]]()
