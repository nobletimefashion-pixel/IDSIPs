"""Random Forest detector: load once, score flows as `1 - P(benign)`.

Every load attempt and failure is written to a dedicated model log
(data/model.log by default) so an operator can always tell whether the
model is connected or why it is not.
"""
from __future__ import annotations

import logging
import time
import warnings
from pathlib import Path

import numpy as np

from .base import Detection, Detector, DetectorError, DetectorInputError
from .model_meta import ModelMeta, _normalize_label

log = logging.getLogger("sentinelnet.detector")

# Dedicated operator-facing log (separate from the app log)
_MODEL_LOGGER_NAME = "sentinelnet.model"
_model_file_handler: logging.FileHandler | None = None


def _ensure_model_log(log_path: Path | None) -> logging.Logger:
    """Attach a rotating-free file handler once so model status is always on disk."""
    global _model_file_handler
    mlog = logging.getLogger(_MODEL_LOGGER_NAME)
    mlog.setLevel(logging.INFO)
    mlog.propagate = True  # also show in the console/app log
    if log_path is None:
        return mlog
    if _model_file_handler is None or Path(_model_file_handler.baseFilename) != log_path.resolve():
        if _model_file_handler is not None:
            mlog.removeHandler(_model_file_handler)
            _model_file_handler.close()
        try:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            h = logging.FileHandler(log_path, encoding="utf-8")
            h.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(message)s"))
            mlog.addHandler(h)
            _model_file_handler = h
        except OSError as e:
            mlog.warning("cannot open model log %s: %s", log_path, e)
    return mlog


def _model_log_path(default_base: Path | None) -> Path | None:
    """Prefer <base>/data/model.log next to the sqlite db."""
    if default_base is None:
        return None
    return default_base / "data" / "model.log"


class RandomForestDetector(Detector):
    name = "random_forest"

    def __init__(self, model_path: Path, meta: ModelMeta, mlog: logging.Logger | None = None):
        self.model_path = Path(model_path)
        self.meta = meta
        self.mlog = mlog or logging.getLogger(_MODEL_LOGGER_NAME)
        self._loaded_at = time.time()
        self._predict_ok = 0
        self._predict_fail = 0

        self.mlog.info("=" * 60)
        self.mlog.info("MODEL CONNECT: attempting to load %s", self.model_path)

        try:
            import joblib
            import sklearn
        except ImportError as e:  # pragma: no cover
            self.mlog.error("MODEL CONNECT FAILED: missing dependency: %s", e)
            raise DetectorError(f"missing dependency for the model: {e}") from e

        if meta.trained_with.get("sklearn") and (
            str(meta.trained_with["sklearn"]) != sklearn.__version__
        ):
            msg = (
                f"model was trained with scikit-learn {meta.trained_with['sklearn']} "
                f"but {sklearn.__version__} is installed; predictions may differ"
            )
            warnings.warn(msg, stacklevel=2)
            self.mlog.warning("MODEL CONNECT WARNING: %s", msg)

        if not self.model_path.exists():
            self.mlog.error("MODEL CONNECT FAILED: file not found: %s", self.model_path)
            raise DetectorError(f"model file not found: {self.model_path}")

        size_mb = self.model_path.stat().st_size / 1e6
        self.mlog.info(
            "MODEL CONNECT: loading %s (%.1f MB) with sklearn %s ...",
            self.model_path.name, size_mb, sklearn.__version__,
        )
        t0 = time.time()
        try:
            self.model = joblib.load(self.model_path)
        except Exception as e:
            self.mlog.error("MODEL CONNECT FAILED: cannot unpickle %s: %s", self.model_path, e)
            raise DetectorError(f"cannot load model {self.model_path}: {e}") from e
        load_s = time.time() - t0

        # A Pipeline already carries its scaler - use it as is.
        self._is_pipeline = hasattr(self.model, "steps")
        if not hasattr(self.model, "predict_proba"):
            self.mlog.error(
                "MODEL CONNECT FAILED: %s has no predict_proba; a probability "
                "based detector is required", self.model_path.name,
            )
            raise DetectorError(
                f"{self.model_path}: model has no predict_proba; a probability "
                "based detector is required"
            )

        model_classes = list(getattr(self.model, "classes_", []))
        n_features_model = getattr(self.model, "n_features_in_", None)
        self.mlog.info(
            "MODEL CONNECT: unpickled in %.2fs | type=%s | n_features_in_=%s | "
            "classes_=%s",
            load_s, type(self.model).__name__, n_features_model,
            [str(c) for c in model_classes],
        )

        model_class_strs = [str(c) for c in model_classes]
        # Integer-encoded models legitimately differ from the human-readable
        # labels in model_meta; that is expected and handled by position.
        genuinely_different = (
            bool(model_classes)
            and model_class_strs != self.meta.classes
            and not (
                all(c.lstrip("-").isdigit() for c in model_class_strs)
                and len(model_class_strs) == len(self.meta.classes)
            )
        )
        if genuinely_different:
            self.mlog.warning(
                "MODEL CONNECT WARNING: model.classes_ %s != model_meta.classes %s "
                "- trusting model_meta for display labels and feature order",
                model_class_strs, self.meta.classes,
            )

        # Map integer class ids -> human labels via the meta / label encoder
        self._display_classes = list(self.meta.classes)
        self._class_id_to_label: dict[str, str] = {}
        if model_classes and len(model_classes) == len(self.meta.classes):
            self._class_id_to_label = {
                str(c): lab for c, lab in zip(model_classes, self.meta.classes)
            }

        self._benign_idx: int | None = None
        if model_classes:
            # benign label lives in meta.classes; find which model class index it is
            try:
                if self._class_id_to_label:
                    # model classes are ids; meta has human labels in the same order
                    for i, c in enumerate(model_classes):
                        if self._display_classes[i] == meta.benign_label:
                            self._benign_idx = i
                            break
                else:
                    self._benign_idx = [str(c) for c in model_classes].index(meta.benign_label)
            except ValueError:
                self._benign_idx = None
            if self._benign_idx is None:
                # try mapping through label encoder ids
                if self._class_id_to_label:
                    for i, c in enumerate(model_classes):
                        if self._display_classes[i] == meta.benign_label:
                            self._benign_idx = i
                            break
            if self._benign_idx is None:
                self.mlog.error(
                    "MODEL CONNECT FAILED: benign label %r not found in mapped "
                    "classes %s", meta.benign_label, self._display_classes,
                )
                raise DetectorError(
                    f"benign label '{meta.benign_label}' not in model classes "
                    f"{[str(c) for c in model_classes]}"
                )

        if n_features_model is not None and n_features_model != len(self.meta.feature_names):
            self.mlog.warning(
                "MODEL CONNECT WARNING: model expects %s features but model_meta "
                "lists %s - predict will fail until they match",
                n_features_model, len(self.meta.feature_names),
            )

        self._warned_nan = False
        self.mlog.info(
            "MODEL CONNECTED: %s | classes=%s | benign=%r (index=%s) | "
            "features=%d | label_encoder=%s | log=%s",
            self.model_path.name,
            self._display_classes,
            meta.benign_label,
            self._benign_idx,
            len(meta.feature_names),
            meta.label_encoder_path or "(none)",
            getattr(self.mlog.handlers[0], "baseFilename", "(console)")
            if self.mlog.handlers else "(console)",
        )
        self.mlog.info("=" * 60)

    # ------------------------------------------------------------------ API
    def status(self) -> tuple[str, str]:
        return (
            "ok",
            f"loaded {self.model_path.name} ({len(self.meta.classes)} classes, "
            f"{self._predict_ok} scored, {self._predict_fail} failed)",
        )

    def predict(self, features: dict[str, float]) -> Detection:
        missing = [f for f in self.meta.feature_names if f not in features]
        if missing:
            self._predict_fail += 1
            if self._predict_fail <= 5 or self._predict_fail % 100 == 0:
                self.mlog.error(
                    "MODEL PREDICT FAILED (%d total): missing %d feature(s): %s%s",
                    self._predict_fail, len(missing), missing[:8],
                    "..." if len(missing) > 8 else "",
                )
                self.mlog.error(
                    "MODEL PREDICT HINT: flow_aggregator feature names must match "
                    "models/model_meta.json exactly (order + spelling)"
                )
            raise DetectorInputError(
                f"flow is missing {len(missing)} feature(s) the model requires: "
                f"{missing[:8]}{'...' if len(missing) > 8 else ''}"
            )

        # Exact training order. Never reorder, never zero-fill a missing column.
        # Use a DataFrame when the model was fitted with feature names so
        # sklearn does not warn about missing feature names.
        values = [features[f] for f in self.meta.feature_names]
        if getattr(self.model, "feature_names_in_", None) is not None:
            try:
                import pandas as pd

                X = pd.DataFrame([values], columns=self.meta.feature_names)
            except ImportError:
                X = np.asarray([values], dtype=float)
        else:
            X = np.asarray([values], dtype=float)

        arr = X.to_numpy(dtype=float, copy=True) if hasattr(X, "to_numpy") else np.asarray(X, dtype=float)
        if not np.isfinite(arr).all():
            # Mirrors the training notebook cleaning step: inf/NaN -> 0.
            if not self._warned_nan:
                self.mlog.warning(
                    "MODEL PREDICT WARNING: non-finite feature values replaced "
                    "with 0 (first occurrence only; further hits silent)"
                )
                self._warned_nan = True
            arr = np.nan_to_num(arr, nan=0.0, posinf=0.0, neginf=0.0)
            if hasattr(X, "to_numpy"):
                X = type(X)(arr, columns=self.meta.feature_names)
            else:
                X = arr

        proba = self.model.predict_proba(X)[0]
        classes = [str(c) for c in getattr(self.model, "classes_", self.meta.classes)]
        display = self._display_classes if len(self._display_classes) == len(classes) else classes

        if self._benign_idx is None:
            benign_idx = (
                display.index(self.meta.benign_label)
                if self.meta.benign_label in display else 0
            )
        else:
            benign_idx = self._benign_idx

        attack_score = float(1.0 - proba[benign_idx])

        # attack type = argmax over the NON-benign classes (feeds the donut)
        non_benign = [(i, p) for i, p in enumerate(proba) if i != benign_idx]
        best_i, _ = max(non_benign, key=lambda t: t[1]) if non_benign else (benign_idx, 0.0)
        predicted_raw = display[best_i] if attack_score >= 0.5 else self.meta.benign_label
        predicted = _normalize_label(str(predicted_raw))

        self._predict_ok += 1
        if self._predict_ok == 1 or self._predict_ok % 500 == 0:
            self.mlog.info(
                "MODEL PREDICT: scored %d flow(s) ok | last score=%.3f class=%s",
                self._predict_ok, attack_score, predicted,
            )

        return Detection(
            attack_score=max(0.0, min(1.0, attack_score)),
            predicted_class=predicted,
            probabilities={
                _normalize_label(str(c)): float(p) for c, p in zip(display, proba)
            },
            detector=self.name,
        )


class UnavailableDetector(Detector):
    """Model file missing or unloadable. Health must report 'down', never fake scores."""

    def __init__(self, reason: str, name: str = "random_forest"):
        self.name = name
        self.reason = reason

    def status(self) -> tuple[str, str]:
        return "down", self.reason

    def predict(self, features: dict[str, float]) -> Detection:
        raise DetectorInputError(f"detector unavailable: {self.reason}")


def build_detector(
    model_path: Path,
    meta_path: Path,
    benign_label: str,
    log_path: Path | None = None,
) -> Detector:
    """Construct the configured detector; never raises - failures become health 'down'.

    Every attempt is mirrored to the model log (default: <project>/data/model.log).
    """
    model_path = Path(model_path)
    meta_path = Path(meta_path)
    if log_path is None:
        # default: data/model.log next to the models dir's parent (project root)
        log_path = _model_log_path(model_path.resolve().parent.parent)
    mlog = _ensure_model_log(log_path)

    mlog.info("build_detector: model.path=%s", model_path)
    mlog.info("build_detector: model.meta_path=%s", meta_path)
    mlog.info("build_detector: benign_label=%r", benign_label)

    if not model_path.exists():
        reason = (
            f"model file not found: {model_path} (ask for the trained Random Forest "
            "and set model.path in config.yaml)"
        )
        mlog.error("MODEL UNAVAILABLE: %s", reason)
        return UnavailableDetector(reason)

    try:
        meta = ModelMeta.load(meta_path, benign_label)
        mlog.info(
            "build_detector: metadata ok (%d features, %d classes: %s)",
            len(meta.feature_names), len(meta.classes), meta.classes,
        )
        return RandomForestDetector(model_path, meta, mlog=mlog)
    except DetectorError as e:
        mlog.error("MODEL UNAVAILABLE: %s", e)
        return UnavailableDetector(str(e))
    except Exception as e:  # unexpected - still log and degrade honestly
        mlog.exception("MODEL UNAVAILABLE (unexpected error): %s", e)
        return UnavailableDetector(f"unexpected model load error: {e}")
