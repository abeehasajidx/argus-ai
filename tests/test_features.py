import numpy as np
import pandas as pd
import pytest

from argus.pipeline.features import NOT_FEATURES, REMOVED, TARGETS, feature_columns

COLUMNS = ["id", "flow_id", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "timestamp",
           "flow_duration", "fwd_urg_flags", "label_raw", "attempted_category", "label",
           "attack_type", "is_attack", "day", "split"]


def test_leaky_and_target_columns_never_reach_the_model():
    for variant in ("with_dst_port", "without_dst_port"):
        cols = feature_columns(COLUMNS, variant)
        assert not set(cols) & set(REMOVED), variant
        assert not set(cols) & set(TARGETS), variant
        assert "day" not in cols and "split" not in cols


def test_variants_differ_only_by_dst_port():
    with_port = feature_columns(COLUMNS, "with_dst_port")
    without = feature_columns(COLUMNS, "without_dst_port")
    assert with_port == ["dst_port", "protocol", "flow_duration", "fwd_urg_flags"]
    assert set(with_port) - set(without) == {"dst_port"}


def test_urg_flags_are_kept():
    assert "fwd_urg_flags" in feature_columns(COLUMNS)


def test_unknown_variant_is_rejected():
    with pytest.raises(ValueError):
        feature_columns(COLUMNS, "everything")


def test_required_removals_from_the_brief_are_listed():
    # id, Flow ID, IP addresses, source port, timestamp, Attempted Category
    assert {"id", "flow_id", "src_ip", "dst_ip", "src_port", "timestamp",
            "attempted_category"} <= NOT_FEATURES


def test_single_column_auc_is_direction_free():
    from argus.pipeline.leakage_probe import single_column_auc
    y = np.array([0, 0, 1, 1])
    assert single_column_auc(np.array([1, 2, 3, 4]), y) == 1.0
    assert single_column_auc(np.array([4, 3, 2, 1]), y) == 1.0   # reversed is just as telling
    assert single_column_auc(np.array([1, 1, 1, 1]), y) == 0.5   # constant tells nothing
