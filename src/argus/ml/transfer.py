"""Step 6b: can the detector be made to work on a new network?

Idea ("rescale against local normal traffic"): replace every column value by its position
among THAT network's normal flows (0.9 = larger than 90 % of this network's normal flows).
A reply of 1,932 bytes is "huge" in one lab and the same reply pattern may be 187 bytes in
another; what carries over between networks may be "much bigger than normal HERE", not the
byte count. This needs only normal traffic from the new network (the learning period), never
its attack labels.

Reference normal traffic per network:
  training lab   its train split's normal flows
  new network    its validation split's normal flows (the learning period; comes before test)

Development is done on the NEW network's validation split; the test splits are used once,
at the end (`final`). Step 6 A-D already used the tests once: those stay the official
"no fix" numbers.

    python -m argus.ml.transfer dev     -> outputs/step6/transfer_dev.json
    python -m argus.ml.transfer final   -> outputs/step6/transfer_test.json (refuses to rerun)
"""
from __future__ import annotations

import gc
import json
import sys

import numpy as np
import pandas as pd

from argus.ml import cross_lab as cl
from argus.ml import metrics as M

REF_SIZE = 200_000   # normal flows kept as the reference per network (random, fixed seed)


class NormalRank:
    """Maps each column to its rank among a network's normal flows (0..1, ties get the mid rank).

    Monotone inside one network, so a tree model trained on it can still split anywhere it
    could split before; what changes is that values from different networks become comparable.
    """

    def __init__(self, ref_size: int = REF_SIZE, seed: int = 0):
        self.ref_size, self.seed = ref_size, seed

    def fit(self, normal: pd.DataFrame, cols) -> "NormalRank":
        ref = normal[cols]
        if len(ref) > self.ref_size:
            ref = ref.sample(self.ref_size, random_state=self.seed)
        self.cols = list(cols)
        self.sorted = {c: np.sort(ref[c].to_numpy(np.float64)) for c in self.cols}
        return self

    def transform(self, df: pd.DataFrame) -> pd.DataFrame:
        out = {}
        for c in self.cols:
            s, x = self.sorted[c], df[c].to_numpy(np.float64)
            lo, hi = np.searchsorted(s, x, "left"), np.searchsorted(s, x, "right")
            out[c] = ((lo + hi) / (2 * len(s))).astype(np.float32)
        res = pd.DataFrame(out, index=df.index)
        for c in ("attack_type", "is_attack", "weight"):
            res[c] = df[c].to_numpy()
        return res


def _fit_rank(df, cols):
    return NormalRank().fit(df[df["is_attack"] == 0], cols)


def experiment(src: str, dst: str, cols, eval_split: str, rank: bool) -> dict:
    """Train on src, score dst's eval_split. rank=True: rescale each network by its normal traffic."""
    tr = cl.load(src, "train")
    seen = sorted(set(tr["attack_type"]) - {"BENIGN"})
    src_rank = _fit_rank(tr, cols) if rank else None
    if rank:
        tr = src_rank.transform(tr)
    m1, m2, enc, secs = cl.train(f"transfer_{'rank' if rank else 'raw'}_{src[-4:]}_{len(cols)}", tr, cols)
    del tr; gc.collect()
    src_val = cl.load(src, "validation")
    learn = cl.load(dst, "validation")                  # the new network's learning period
    dst_rank = _fit_rank(learn, cols) if rank else None
    if rank:
        src_val, learn = src_rank.transform(src_val), dst_rank.transform(learn)
    t_src = cl.limit(m1, src_val, cols)
    del src_val; gc.collect()
    t_learn = cl.limit(m1, learn, cols)
    if eval_split == "validation":
        target = learn   # dev only: the learned limit is set on these same normal flows
    else:
        del learn; gc.collect()
        target = cl.load(dst, "test")
        if rank:
            target = dst_rank.transform(target)
    r = cl.evaluate(m1, m2, enc, target, cols, {"source": t_src, "learned": t_learn}, seen)
    r["train_seconds"] = secs
    return r


def _short(r):
    return {k: {m: (round(v[m], 4) if isinstance(v[m], float) else v[m])
                for m in ("precision", "recall", "false_alarms_per_10k", "pr_auc", "mean_type_recall")}
            for k, v in r.items() if isinstance(v, dict)}


def run(eval_split: str) -> dict:
    out_path = cl.OUT / f"transfer_{'dev' if eval_split == 'validation' else 'test'}.json"
    if eval_split == "test" and out_path.exists():
        sys.exit(f"{out_path} exists: the test was already used. Not running again.")
    cols_all = cl.model_columns(cl.load("cicids2017", "validation").columns)
    no_win = [c for c in cols_all if c not in cl.FINGERPRINT_COLS]
    res = {"eval_split": eval_split, "runs": {}}
    plan = [("2017_to_2018", "cicids2017", "cicids2018"), ("2018_to_2017", "cicids2018", "cicids2017")]
    variants = [("raw", cols_all, False), ("rank", cols_all, True), ("rank_no_window", no_win, True)]
    for name, src, dst in plan:
        for vname, cols, rank in variants:
            r = experiment(src, dst, cols, eval_split, rank)
            res["runs"][f"{name}/{vname}"] = r
            print(name, vname, json.dumps(_short(r)), flush=True)
            out_path.write_text(json.dumps(res, indent=2, default=float))
            gc.collect()
    res["above_99_percent"] = M.suspicious(res["runs"])
    out_path.write_text(json.dumps(res, indent=2, default=float))
    return res


if __name__ == "__main__":
    run({"dev": "validation", "final": "test"}[sys.argv[1]])
