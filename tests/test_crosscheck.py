from argus.pipeline.crosscheck import compare

REPORT = {
    "total_rows": 10,
    "files": {"mon": {"rows": 6}, "tue": {"rows": 4}},
    "labels_clean_total": {"BENIGN": 7, "Portscan": 2, "Infiltration - Portscan": 1},
}


def _summary(benign=6, portscan=3, written=9):
    return {
        "days": {"mon": {"rows_in": 6, "rows_dropped_infinite": 1},
                 "tue": {"rows_in": 4, "rows_dropped_infinite": 0}},
        "rows_written": written,
        "attack_type_counts": {"BENIGN": benign, "Portscan": portscan},
    }


def test_match_allows_dropped_benign_rows_and_merge():
    assert compare(REPORT, _summary()) == []


def test_a_lost_attack_row_is_reported():
    problems = compare(REPORT, _summary(portscan=2, written=8))
    assert any("Portscan" in p for p in problems)
    assert any("rows written" in p for p in problems)
