from eval.collect import split_for
from eval.run_eval import score


def row(label, verdict):
    return {"label": label, "verdict": verdict}


def test_score():
    rows = [
        row("real", "true_positive"),
        row("real", "needs_context"),     # surfaced to a human: not a miss
        row("real", "false_positive"),    # hidden real problem
        row("false_alarm", "false_positive"),
        row("false_alarm", "false_positive"),
        row("false_alarm", "true_positive"),
    ]
    s = score(rows)
    assert s["findings"] == 6
    assert s["noise_reduction_pct"] == 50.0          # 3 of 6 suppressed
    assert s["recall_pct"] == 66.7                   # 2 of 3 real ones surfaced
    assert s["false_negatives"] == 1
    assert s["false_alarms_removed_pct"] == 66.7     # 2 of 3 false alarms suppressed
    assert s["precision_pct"] == 50.0                # 1 of 2 "true_positive" verdicts is real
    assert s["scanner_only_precision_pct"] == 50.0
    assert s["needs_context_pct"] == 16.7


def test_score_empty_groups_dont_divide_by_zero():
    s = score([row("false_alarm", "false_positive")])
    assert s["recall_pct"] is None and s["precision_pct"] is None


def test_split_is_stable_and_by_pr():
    assert split_for("a/b#1") == split_for("a/b#1")
    splits = {split_for(f"a/b#{i}") for i in range(50)}
    assert splits == {"dev", "test"}
