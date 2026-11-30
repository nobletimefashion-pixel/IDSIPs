"""Detector interface: the only place the ML model is touched."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field


class DetectorError(Exception):
    """Raised when a model cannot be loaded or input is invalid."""


class DetectorInputError(DetectorError):
    """The feature vector does not match what the model was trained on."""


@dataclass
class Detection:
    attack_score: float            # 0..1, 1 - P(benign); what the chart plots
    predicted_class: str           # argmax over non-benign classes (or benign if all)
    probabilities: dict[str, float] = field(default_factory=dict)
    detector: str = "none"


class Detector(ABC):
    """Serve one model. Isolation Forest / Autoencoder can be added later."""

    name: str = "none"

    @abstractmethod
    def predict(self, features: dict[str, float]) -> Detection:
        """Score one flow. Raises DetectorInputError on bad input."""

    @abstractmethod
    def status(self) -> tuple[str, str]:
        """('ok'|'degraded'|'down', reason)."""

    @property
    def available(self) -> bool:
        return self.status()[0] != "down"
