"""Scorer maths on tiny hand-made cases (Phase 2)."""

import json

import pytest

from vulnsieve.job2 import score as S


def gold_row(repo, adv, label, module="m/x", sha="c1"):
    return {"repo": repo, "commit_sha": sha, "advisory_id": adv, "module": module, "label": label}


def pred_row(g, prediction):
    return {k: g[k] for k in S.KEY_FIELDS} | {"prediction": prediction}


GOLD = [
    gold_row("r1", "A1", "called"),         # TP below
    gold_row("r1", "A2", "called"),         # FN below
    gold_row("r1", "A3", "imported_only"),  # FP below
    gold_row("r2", "A4", "required_only"),  # TN below
    gold_row("r2", "A5", "imported_only"),  # TN below
    gold_row("r2", "A6", "called", module="golang.org/x/net"),  # TP below
]
PRED = ["called", "not_called", "called", "not_called", "not_called", "called"]


def rows(preds=PRED, gold=GOLD):
    p = S.validate([pred_row(g, x) for g, x in zip(gold, preds) if x is not None], gold)
    return S.join(gold, p)


def test_confusion_and_metrics_by_hand():
    m = S.metrics(S.counts(rows()))
    assert (m["tp"], m["fp"], m["fn"], m["tn"], m["n"]) == (2, 1, 1, 2, 6)
    assert m["precision"] == pytest.approx(2 / 3)
    assert m["recall"] == pytest.approx(2 / 3)
    assert m["f1"] == pytest.approx(2 / 3)
    assert m["f2"] == pytest.approx(2 / 3)  # P == R -> every F-beta equals them
    assert m["missed_called"] == 1 and m["called_total"] == 3
    assert m["alerts_removed_share"] == pytest.approx(3 / 6)  # TN + FN predicted not_called
    assert m["coverage"] == 1.0


def test_f2_weights_recall():
    # P=0.5, R=1.0: F1 = 2/3, F2 = 5*0.5*1/(4*0.5+1) = 2.5/3
    assert S.fbeta(0.5, 1.0, 1) == pytest.approx(2 / 3)
    assert S.fbeta(0.5, 1.0, 2) == pytest.approx(2.5 / 3)
    assert S.fbeta(1.0, 0.5, 2) < S.fbeta(0.5, 1.0, 2)  # missing calls hurts F2 more than false alarms
    assert S.fbeta(0.0, 0.0, 2) == 0.0
    assert S.fbeta(None, 1.0, 2) is None


def test_missing_prediction_counts_as_error_not_skipped():
    preds = list(PRED)
    preds[0] = None  # truth called -> counted as FN
    preds[3] = None  # truth required_only -> counted as FP
    m = S.metrics(S.counts(rows(preds)))
    assert m["n"] == 6 and m["missing"] == 2
    assert (m["tp"], m["fp"], m["fn"], m["tn"]) == (1, 2, 2, 1)
    assert m["coverage"] == pytest.approx(4 / 6)


def test_empty_predictions_file_is_all_errors():
    m = S.metrics(S.counts(S.join(GOLD, {})))
    assert m["missing"] == 6 and m["fn"] == 3 and m["fp"] == 3 and m["tp"] == 0
    assert m["precision"] == 0.0 and m["recall"] == 0.0


def test_precision_undefined_when_nothing_predicted_called():
    m = S.metrics(S.counts(rows(["not_called"] * 6)))
    assert m["precision"] is None and m["f1"] is None and m["f2"] is None
    assert m["recall"] == 0.0 and m["alerts_removed_share"] == 1.0


def test_views_and_slices():
    r = rows()
    b = S.view_rows(r, "b")
    assert [x["label"] for x in b] == ["called", "called", "imported_only", "imported_only", "called"]
    assert len(S.slice_rows(r, "excl_xnet_xcrypto")) == 5
    assert len(S.slice_rows(r, "module:golang.org/x/net")) == 1
    with pytest.raises(ValueError):
        S.view_rows(r, "c")


@pytest.mark.parametrize("bad, msg", [
    ([{"repo": "r1"}], "missing field"),
    ([pred_row(GOLD[0], "maybe")], "prediction must be"),
    ([pred_row(GOLD[0], "called"), pred_row(GOLD[0], "called")], "duplicate"),
    ([pred_row(gold_row("r9", "A1", "called"), "called")], "not a scoreable pair"),
    ([pred_row(gold_row("r1", "A1", "called", sha="other"), "called")], "commit"),
])
def test_invalid_predictions_rejected(bad, msg):
    with pytest.raises(ValueError, match=msg):
        S.validate(bad, GOLD)


def test_bootstrap_deterministic_with_seed():
    r = rows()
    a = S.bootstrap(r, n_boot=300, seed=7)
    b = S.bootstrap(r, n_boot=300, seed=7)
    c = S.bootstrap(r, n_boot=300, seed=8)
    assert a == b
    assert a["n_repos"] == 2
    assert a != c


def test_bootstrap_resamples_repos_not_pairs():
    # One repo only: every resample is that same repo, so the interval collapses to the point value.
    one = [g | {"repo": "solo"} for g in GOLD]
    r = rows(gold=one)
    ci = S.bootstrap(r, n_boot=200, seed=1)
    point = S.metrics(S.counts(r))
    assert ci["n_repos"] == 1
    assert ci["recall"]["lo"] == pytest.approx(point["recall"]) == pytest.approx(ci["recall"]["hi"])


def test_paired_bootstrap():
    r_good = rows()
    r_all = rows(["called"] * 6)
    pb = S.paired_bootstrap(r_good, r_all, n_boot=200, seed=3)
    assert pb["missed_called"]["diff"] == 1  # good misses 1, alert-everything misses 0
    assert pb["precision"]["diff"] == pytest.approx(2 / 3 - 3 / 6)
    assert S.paired_bootstrap(r_good, r_all, n_boot=200, seed=3) == pb
    with pytest.raises(ValueError):
        S.paired_bootstrap(r_good, r_good[:-1])


def test_percentile():
    assert S._percentile([1.0, 2.0, 3.0, 4.0, 5.0], 0.5) == 3.0
    assert S._percentile([0.0, 10.0], 0.25) == 2.5


def test_score_file_end_to_end(tmp_path):
    pairs = tmp_path / "pairs.jsonl"
    with pairs.open("w") as f:
        for g in GOLD:
            f.write(json.dumps(g | {"scoreable": True}) + "\n")
        f.write(json.dumps(gold_row("r1", "X", "called") | {"scoreable": False}) + "\n")  # never scored
        f.write(json.dumps(gold_row("r3", "X", "called") | {"scoreable": True}) + "\n")   # other split
    splits = tmp_path / "splits"
    splits.mkdir()
    (splits / "job2_dev_repos.txt").write_text("# dev\nr1\nr2\n")
    (splits / "job2_test_repos.txt").write_text("r3\n")
    pred = tmp_path / "p.jsonl"
    pred.write_text("".join(json.dumps(pred_row(g, x)) + "\n" for g, x in zip(GOLD, PRED)))
    res = S.score_file(pred, "dev", with_ci=True, pairs_path=pairs, splits_dir=splits)
    ov = res["views"]["a"]["overall"]
    assert (ov["tp"], ov["fp"], ov["fn"], ov["tn"]) == (2, 1, 1, 2)
    assert ov["n_repos"] == 2 and "ci" in ov
    assert res["views"]["a"]["excl_xnet_xcrypto"]["n"] == 5
    assert res["views"]["b"]["per_module"]["golang.org/x/net"]["n"] == 1
