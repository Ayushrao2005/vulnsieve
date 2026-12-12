"""The DEV report's operating-point rule and threshold logic (no LLM, no labels from disk)."""

from vulnsieve.agent import report as RP


PTS = [{"threshold": 0.0, "missed_called": 0, "alerts_removed_share": 0.00, "f2": 0.886},
       {"threshold": 0.01, "missed_called": 0, "alerts_removed_share": 0.252, "f2": 0.956},
       {"threshold": 0.05, "missed_called": 1, "alerts_removed_share": 0.262, "f2": 0.944},
       {"threshold": 0.06, "missed_called": 1, "alerts_removed_share": 0.262, "f2": 0.944},
       {"threshold": 0.1, "missed_called": 2, "alerts_removed_share": 0.299, "f2": 0.940},
       {"threshold": float("inf"), "missed_called": 65, "alerts_removed_share": 1.0, "f2": None}]


def test_amended_rule_highest_f2_with_at_most_one_miss():
    assert RP.MAX_MISSED_VIEW_B == 1
    assert RP.operating_point(PTS)["threshold"] == 0.01  # the DEV p3 case: no real miss traded for one alert
    tie = [{"threshold": 0.2, "missed_called": 1, "alerts_removed_share": 0.3, "f2": 0.9},
           {"threshold": 0.3, "missed_called": 0, "alerts_removed_share": 0.2, "f2": 0.9},
           {"threshold": 0.4, "missed_called": 0, "alerts_removed_share": 0.1, "f2": 0.9}]
    assert RP.operating_point(tie)["threshold"] == 0.4  # tie on F2 -> fewer missed, then higher t
    assert RP.operating_point([{"threshold": 0.5, "missed_called": 3, "alerts_removed_share": 0.4, "f2": 0.5}]) is None


def test_original_rule_still_reported():
    assert RP.operating_point(PTS, "original")["threshold"] == 0.06  # most removed with <= 1 miss; tie -> higher t


def test_threshold_only_changes_agent_pairs():
    a = {"repo": "r", "commit_sha": "c", "advisory_id": "A", "module": "m", "prediction": "not_called", "score": 0.3}
    b = {"repo": "r", "commit_sha": "c", "advisory_id": "B", "module": "m", "prediction": "not_called", "score": 0.0}
    out = RP.at_threshold([a, b], {("r", "c", "A", "m")}, 0.25)
    assert out[0]["prediction"] == "called" and out[1]["prediction"] == "not_called"
    assert RP.at_threshold([a], {("r", "c", "A", "m")}, 0.5)[0]["prediction"] == "not_called"


def test_suffix_keeps_the_p3_report_names():
    from vulnsieve.agent.report import out_names
    assert out_names() == {"md": "JOB2_AGENT_DEV.md", "json": "job2_agent_dev.json",
                           "errors": "job2_agent_dev_errors.json", "errors_md": "job2_agent_dev_errors.md"}
    assert out_names("p4")["md"] == "JOB2_AGENT_DEV_p4.md" and out_names("p4")["errors"] == "job2_agent_dev_errors_p4.json"
