"""Isolation Forest detector: unsupervised anomaly detection on network flows.

Loads the joblib bundle produced by models/Isolation_forest_model.py
(`{'model', 'scaler', 'features', 'contamination_rate', 'meta'}`) and scores
a flow as `1 - P(normal)`-style anomaly score in [0, 1].

The score is derived from the IsolationForest decision function (higher =
more normal), passed through a sigmoid so 0 = benign, 1 = anomaly, matching
the dashboard's `attack_score` convention and the alert/isolate thresholds.
"""
from __future__ import annotations

import json
import logging
import math
from pathlib import Path
from typing import Any

import numpy as np

from .base import Detection, Detector, DetectorError, DetectorInputError
from .model_meta import ModelMeta

log = logging.getLogger("sentinelnet.detector")
_MODEL_LOGGER_NAME = "sentinelnet.model"


def _load_bundle(path: Path) -> dict[str, Any]:
    try:
        import joblib
    except ImportError as e:  # pragma: no cover
        raise DetectorError(f"missing dependency for the model: {e}") from e
    try:
        obj = joblib.load(path)
    except Exception as e:
        raise DetectorError(f"cannot load model {path}: {e}") from e
    if not isinstance(obj, dict) or "model" not in obj or "scaler" not in obj \
            or "features" not in obj:
        raise DetectorError(
            f"{path}: not an Isolation Forest bundle "
            "(expected keys 'model', 'scaler', 'features')"
        )
    return obj


class IsolationForestDetector(Detector):
    name = "isolation_forest"

    def __init__(
        self,
        model_path: Any = None,
        meta: Any = None,
        benign_label: str = "BENIGN",
        mlog: logging.Logger | None = None,
        bundle: dict[str, Any] | None = None,
        log_path: Path | None = None,
    ):
        if mlog is None:
            mlog = logging.getLogger(_MODEL_LOGGER_NAME)
        self.mlog = mlog
        self.model_path = Path(model_path) if model_path is not None and not isinstance(
            model_path, dict) else None

        if bundle is None:
            if isinstance(model_path, dict):
                bundle = model_path
            elif self.model_path is not None:
                bundle = _load_bundle(self.model_path)
            else:
                raise DetectorError("no model path or bundle provided")
        self.bundle = bundle

        self.model = bundle["model"]
        self.scaler = bundle["scaler"]
        self.feature_names = list(bundle["features"])
        self.contamination_rate = float(bundle.get("contamination_rate", 0.1))
        self.bundle_meta = bundle.get("meta") or {}

        if not hasattr(self.model, "decision_function"):
            raise DetectorError(
                f"{self.model_path}: model has no decision_function; an "
                "IsolationForest (or compatible) model is required"
            )
        if not hasattr(self.scaler, "transform"):
            raise DetectorError(f"{self.model_path}: scaler has no transform()")

        # benign label: prefer explicit, then meta's, then default
        if meta is not None and getattr(meta, "benign_label", None):
            benign_label = meta.benign_label
        self.benign_label = benign_label
        self.anomaly_label = "Anomaly"

        try:
            import sklearn
            self.mlog.info(
                "ISOLATION FOREST: loaded %s | features=%d | contamination=%.4f",
                self.model_path.name if self.model_path else "(bundle)",
                len(self.feature_names), self.contamination_rate,
            )
        except Exception:  # pragma: no cover
            pass

        # Build a ModelMeta-compatible object so `.meta.feature_names` works
        # for callers that expect the RandomForest-style interface.
        try:
            self.meta = ModelMeta(
                feature_names=list(self.feature_names),
                classes=[self.benign_label, self.anomaly_label],
                benign_label=self.benign_label,
                trained_with=self.bundle_meta.get("parameters", {}) or {},
            )
        except Exception:
            self.meta = None

        self._predict_ok = 0
        self._predict_fail = 0

    # ------------------------------------------------------------------ API
    def status(self) -> tuple[str, str]:
        return (
            "ok",
            f"loaded isolation forest ({len(self.feature_names)} features, "
            f"{self._predict_ok} scored, {self._predict_fail} failed)",
        )

    def predict(self, features: dict[str, float]) -> Detection:
        missing = [f for f in self.feature_names if f not in features]
        if missing:
            self._predict_fail += 1
            raise DetectorInputError(
                f"flow is missing {len(missing)} feature(s) the model requires: "
                f"{missing[:8]}{'...' if len(missing) > 8 else ''}"
            )

        values = [features[f] for f in self.feature_names]
        arr = np.asarray([values], dtype=float)
        if not np.isfinite(arr).all():
            arr = np.nan_to_num(arr, nan=0.0, posinf=0.0, neginf=0.0)

        # Use a DataFrame when the scaler/model was fitted with feature names
        # to avoid sklearn's "X does not have valid feature names" warning.
        X_in = arr
        if getattr(self.scaler, "feature_names_in_", None) is not None:
            try:
                import pandas as pd
                X_in = pd.DataFrame(arr, columns=self.feature_names)
            except Exception:
                X_in = arr

        try:
            Xs = self.scaler.transform(X_in)
        except Exception as e:
            self._predict_fail += 1
            raise DetectorInputError(f"scaler transform failed: {e}") from e

        try:
            decision = float(self.model.decision_function(Xs)[0])
        except Exception as e:
            self._predict_fail += 1
            raise DetectorInputError(f"model predict failed: {e}") from e

        # decision: higher = more normal. Sigmoid(-decision) -> 0..1 anomaly.
        try:
            attack_score = 1.0 / (1.0 + math.exp(decision))
        except OverflowError:
            attack_score = 0.0 if decision > 0 else 1.0
        attack_score = max(0.0, min(1.0, attack_score))

        predicted = self.anomaly_label if attack_score >= 0.5 else self.benign_label

        self._predict_ok += 1
        probabilities = {
            self.benign_label: 1.0 - attack_score,
            self.anomaly_label: attack_score,
        }
        return Detection(
            attack_score=attack_score,
            predicted_class=predicted,
            probabilities=probabilities,
            detector=self.name,
        )


# Shared "model missing/unloadable" detector (canonical implementation lives
# in random_forest; both build paths return it so health stays honest).
from .random_forest import UnavailableDetector  # noqa: E402


def build_detector(
    model_path: Any,
    meta_path: Any = None,
    benign_label: str = "BENIGN",
    log_path: Path | None = None,
    model_type: str | None = None,
) -> Detector:
    """Construct an Isolation Forest detector; never raises on load failure."""
    from .random_forest import _ensure_model_log, _model_log_path

    mp = Path(model_path) if not isinstance(model_path, dict) else None
    if log_path is None and mp is not None:
        log_path = _model_log_path(mp.resolve().parent.parent if mp.exists() else None)
    mlog = _ensure_model_log(log_path)

    forced = (model_type or "").lower().replace("-", "_").replace(" ", "_")
    is_if = forced in ("isolation_forest", "isolationforest", "iforest", "if")

    # Auto-detect bundle
    bundle = None
    if isinstance(model_path, dict):
        bundle = model_path
        is_if = True
    elif mp is not None and mp.exists():
        try:
            import joblib

            obj = joblib.load(mp)
            if isinstance(obj, dict) and "model" in obj and "scaler" in obj \
                    and "features" in obj:
                bundle = obj
                is_if = True
        except Exception:
            bundle = None

    if not is_if:
        # Defer to random forest builder for non-IF requests.
        from .random_forest import build_detector as _rf_build

        return _rf_build(model_path, meta_path, benign_label, log_path=log_path)

    if mp is not None and not mp.exists() and bundle is None:
        reason = f"model file not found: {mp}"
        mlog.error("MODEL UNAVAILABLE: %s", reason)
        from .random_forest import UnavailableDetector as UD

        return UD(reason, name="isolation_forest")

    try:
        det = IsolationForestDetector(
            model_path=mp if mp is not None else model_path,
            bundle=bundle,
            benign_label=benign_label,
            mlog=mlog,
            log_path=log_path,
        )
        mlog.info("ISOLATION FOREST CONNECTED: %s", mp.name if mp else "(bundle)")
        return det
    except DetectorError as e:
        mlog.error("MODEL UNAVAILABLE: %s", e)
        from .random_forest import UnavailableDetector as UD

        return UD(str(e), name="isolation_forest")
    except Exception as e:  # pragma: no cover
        mlog.exception("MODEL UNAVAILABLE (unexpected): %s", e)
        from .random_forest import UnavailableDetector as UD

        return UD(f"unexpected model load error: {e}", name="isolation_forest")
