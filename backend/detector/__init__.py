"""Detector factory: selects the implementation based on the model artifact."""
from .isolation_forest import build_detector

__all__ = ["build_detector"]
