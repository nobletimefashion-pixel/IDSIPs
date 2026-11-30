"""Load and validate models/model_meta.json (feature order + class labels).

Also accepts a model_spec.json-style file (features_used / classes_learned)
and, when integer class ids are found, maps them through label_encoder.pkl.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from .base import DetectorError

# CICIDS2017 CSVs sometimes ship a corrupted dash (U+FFFD) in Web Attack labels.
_DASH_FIX = "\ufffd"


def _normalize_label(s: str) -> str:
    return s.replace(_DASH_FIX, "-")


@dataclass
class ModelMeta:
    feature_names: list[str]
    classes: list[str]
    benign_label: str
    trained_with: dict
    label_encoder_path: Path | None = field(default=None, repr=False)

    @classmethod
    def load(cls, path: str | Path, benign_label: str = "BENIGN") -> "ModelMeta":
        p = Path(path)
        if not p.exists():
            raise DetectorError(
                f"model metadata not found: {p} (create it with the exact ordered "
                "feature column list used in training)"
            )
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as e:
            raise DetectorError(f"cannot read model metadata {p}: {e}") from e

        # --- feature list: model_meta.json key, or model_spec.json fallback ---
        features = raw.get("feature_names") or raw.get("features_used")
        if not isinstance(features, list) or not features:
            raise DetectorError(
                f"{p}: 'feature_names' (or 'features_used') must be a non-empty list"
            )
        if not all(isinstance(f, str) and f for f in features):
            raise DetectorError(f"{p}: feature names must be non-empty strings")
        if len(set(features)) != len(features):
            raise DetectorError(f"{p}: duplicate feature names")

        # --- classes: model_meta.json key, or model_spec.json integer ids ---
        classes_raw = raw.get("classes") or raw.get("classes_learned")
        if not isinstance(classes_raw, list) or not classes_raw:
            raise DetectorError(
                f"{p}: 'classes' (or 'classes_learned') must be a non-empty list"
            )

        # Optional label encoder sitting next to the metadata / model
        le_path: Path | None = None
        le_name = raw.get("label_encoder")
        candidates = []
        if le_name:
            candidates.append(p.parent / le_name)
        candidates.append(p.parent / "label_encoder.pkl")
        for cand in candidates:
            if cand.exists():
                le_path = cand
                break

        classes = [str(c) for c in classes_raw]
        # Integer-only class list + a label encoder -> map ids to human labels
        if le_path is not None and all(c.lstrip("-").isdigit() for c in classes):
            classes = _load_encoder_labels(le_path, classes_raw)

        classes = [_normalize_label(c) for c in classes]
        if benign_label not in classes:
            raise DetectorError(
                f"{p}: benign_label '{benign_label}' not in classes {classes}"
            )

        trained = raw.get("trained_with") or {}
        # model_spec.json stores hyperparams at top level; keep a few useful bits
        if not trained and "model_type" in raw:
            trained = {
                "model_type": raw.get("model_type"),
                "n_features": raw.get("number_of_features"),
                "training_samples_after_smote": raw.get("training_samples_after_smote"),
            }

        return cls(
            feature_names=features,
            classes=classes,
            benign_label=benign_label,
            trained_with=trained,
            label_encoder_path=le_path,
        )


def _load_encoder_labels(le_path: Path, class_ids: list) -> list[str]:
    """Map integer class ids through a sklearn LabelEncoder saved with joblib."""
    try:
        import joblib
    except ImportError as e:  # pragma: no cover
        raise DetectorError(
            f"label encoder found at {le_path} but joblib is not installed: {e}"
        ) from e
    try:
        le = joblib.load(le_path)
        le_classes = list(le.classes_)
    except Exception as e:
        raise DetectorError(f"cannot load label encoder {le_path}: {e}") from e

    out: list[str] = []
    for cid in class_ids:
        try:
            out.append(str(le_classes[int(cid)]))
        except (IndexError, ValueError, TypeError) as e:
            raise DetectorError(
                f"label encoder {le_path} cannot map class id {cid!r}: {e}"
            ) from e
    return out
