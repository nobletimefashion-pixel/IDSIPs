"""Detector input validation and honest failure modes (no model file needed)."""
from __future__ import annotations

from pathlib import Path

import joblib
import pytest
from sklearn.datasets import make_classification
from sklearn.ensemble import RandomForestClassifier

from backend.detector.base import DetectorInputError
from backend.detector.model_meta import ModelMeta
from backend.detector.random_forest import (
    RandomForestDetector,
    UnavailableDetector,
    build_detector,
)

FEATURES = ["Flow Duration", "Total Fwd Packets", "Flow Bytes/s"]


@pytest.fixture(scope="module")
def trained(tmp_path_factory) -> tuple[Path, ModelMeta]:
    """Train a tiny RF so validation runs against a real model, not a mock."""
    tmp = tmp_path_factory.mktemp("model")
    X, y = make_classification(n_samples=80, n_features=3, n_informative=3,
                               n_redundant=0, weights=[0.6, 0.4], random_state=7)
    y = ["BENIGN" if v == 0 else "PortScan" for v in y]
    clf = RandomForestClassifier(n_estimators=10, random_state=7)
    clf.fit(X, y)
    model_path = tmp / "rf.pkl"
    joblib.dump(clf, model_path)
    import sklearn

    meta = ModelMeta(feature_names=list(FEATURES),
                     classes=["BENIGN", "PortScan"],
                     benign_label="BENIGN",
                     trained_with={"sklearn": sklearn.__version__})
    return model_path, meta


def make_features(**over) -> dict[str, float]:
    feats = {"Flow Duration": 1_500_000.0, "Total Fwd Packets": 4.0,
             "Flow Bytes/s": 12_000.0}
    feats.update(over)
    return feats


def test_predict_rejects_missing_features(trained):
    model_path, meta = trained
    det = RandomForestDetector(model_path, meta)
    with pytest.raises(DetectorInputError, match="missing"):
        det.predict({"Flow Duration": 1.0})          # two columns missing


def test_predict_returns_bounded_score(trained):
    model_path, meta = trained
    det = RandomForestDetector(model_path, meta)
    out = det.predict(make_features())
    assert 0.0 <= out.attack_score <= 1.0
    assert out.predicted_class in meta.classes
    assert set(out.probabilities) == set(meta.classes)
    assert out.detector == "random_forest"


def test_non_finite_features_are_zero_filled_not_crashing(trained):
    model_path, meta = trained
    det = RandomForestDetector(model_path, meta)
    out = det.predict(make_features(**{"Flow Bytes/s": float("inf"),
                                       "Total Fwd Packets": float("nan")}))
    assert 0.0 <= out.attack_score <= 1.0


def test_build_detector_missing_model_file_is_down_not_raise(tmp_path):
    det = build_detector(tmp_path / "nope.pkl", tmp_path / "nope.json", "BENIGN")
    assert isinstance(det, UnavailableDetector)
    status, reason = det.status()
    assert status == "down"
    assert "not found" in reason
    with pytest.raises(DetectorInputError):
        det.predict(make_features())


def test_build_detector_bad_meta_is_down(tmp_path):
    model_path = tmp_path / "rf.pkl"
    joblib.dump(object(), model_path)               # loads but is not a model
    det = build_detector(model_path, tmp_path / "missing.json", "BENIGN")
    assert isinstance(det, UnavailableDetector)
    assert det.status()[0] == "down"


def test_meta_rejects_duplicate_or_bad_columns(tmp_path):
    p = tmp_path / "meta.json"
    p.write_text('{"feature_names": ["a", "a"], "classes": ["BENIGN"], '
                 '"benign_label": "BENIGN"}', encoding="utf-8")
    with pytest.raises(Exception, match="duplicate"):
        ModelMeta.load(p, "BENIGN")

    p.write_text('{"feature_names": ["a"], "classes": ["other"], '
                 '"benign_label": "BENIGN"}', encoding="utf-8")
    with pytest.raises(Exception, match="benign_label"):
        ModelMeta.load(p, "BENIGN")
