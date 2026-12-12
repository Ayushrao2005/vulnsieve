"""The DEV report's operating-point rule and threshold logic (no LLM, no labels from disk)."""

from vulnsieve.agent import report as RP


def test_operating_point_rule_max_removed_with_at_most_one_miss():
    pts = [{"threshold": 0.2, "missed_called": 0, "alerts_removed_share": 0.10},
           {"threshold": 0.5, "missed_called": 1, "alerts_removed_share": 0.30},
           {"threshold": 0.6, "missed_called": 1, "alerts_removed_share": 0.30},
           {"threshold": 0.8, "missed_called": 2, "alerts_removed_share": 0.50},
           {"threshold": float("inf"), "missed_called": 0, "alerts_removed_share": 0.0}]
    assert RP.MAX_MISSED_VIEW_B == 1
    assert RP.operating_point(pts)["threshold"] == 0.6  # most removed with <= 1 miss; tie -> higher t
    assert RP.operating_point([{"threshold": 0.5, "missed_called": 3, "alerts_removed_share": 0.4}]) is None


def test_threshold_only_changes_agent_pairs():
    a = {"repo": "r", "commit_sha": "c", "advisory_id": "A", "module": "m", "prediction": "not_called", "score": 0.3}
    b = {"repo": "r", "commit_sha": "c", "advisory_id": "B", "module": "m", "prediction": "not_called", "score": 0.0}
    out = RP.at_threshold([a, b], {("r", "c", "A", "m")}, 0.25)
    assert out[0]["prediction"] == "called" and out[1]["prediction"] == "not_called"
    assert RP.at_threshold([a], {("r", "c", "A", "m")}, 0.5)[0]["prediction"] == "not_called"
