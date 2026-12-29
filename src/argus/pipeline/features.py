"""Step 3: choose the model's input columns and remove columns that give away the answer.

Removed, and why:
  id, flow_id          row number / flow key: identify a row, say nothing about behaviour
  src_ip, dst_ip       the attacker always had the same IP in this lab (172.16.0.1); a model
                       would learn "this IP = attack", which is useless on any other network
  src_port             chosen randomly by the operating system; in this data it can still
                       separate attack runs, so it is a shortcut, not behaviour
  timestamp            attacks happened at known times; the model would learn the clock.
                       Kept in the data ONLY for the time split (step 4)
  attempted_category   produced by the labelling itself, so it contains the answer
  label_raw, label, attack_type, is_attack   the answers themselves
  day                  storage partition and part of the time; same reason as timestamp

Tested both ways (decided on validation data in step 5):
  dst_port             the service being attacked (80 = web, 22 = SSH). Real-world
                       meaningful, but it can let a model shortcut "port 21 => FTP-Patator".

Kept on purpose:
  URG flag columns     non-zero in 94 flows, all on Thursday, 93 of them port scans: some nmap
                       scan types set URG. A real attack signal, not a day marker.
"""
from __future__ import annotations

REMOVED = ["id", "flow_id", "src_ip", "dst_ip", "src_port", "timestamp", "attempted_category"]
TARGETS = ["label_raw", "label", "attack_type", "is_attack"]
NOT_FEATURES = set(REMOVED) | set(TARGETS) | {"day", "split"}  # split: step 4 bookkeeping

VARIANTS = ("with_dst_port", "without_dst_port")


def feature_columns(columns, variant: str = "with_dst_port") -> list[str]:
    """Model input columns, in the data's own order."""
    if variant not in VARIANTS:
        raise ValueError(f"unknown variant {variant!r}; use one of {VARIANTS}")
    drop = set(NOT_FEATURES)
    if variant == "without_dst_port":
        drop.add("dst_port")
    return [c for c in columns if c not in drop]


def model_frame(df, variant: str = "with_dst_port"):
    """Features plus the two targets. Use for training only; never pass targets as inputs."""
    return df.select(*feature_columns(df.columns, variant), "attack_type", "is_attack")
