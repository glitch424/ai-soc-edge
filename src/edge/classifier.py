"""
Decision Tree classifier for edge security filtering.

Trains on synthetic labelled data and produces:
  - attack_probability: the tree's estimated probability for the attack class.
  - model_confidence: max(class probabilities) — a coarse confidence proxy.

IMPORTANT: Decision Tree class probabilities reflect leaf-node purity,
NOT calibrated predictive confidence.  All performance numbers from
synthetic data must be labelled "synthetic-data only".
"""

from __future__ import annotations

import os
import pickle
from dataclasses import dataclass
from typing import Optional

import numpy as np
from sklearn.tree import DecisionTreeClassifier

from src.common.schemas import FEATURE_NAMES


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

@dataclass
class ClassifierConfig:
    """Configurable thresholds for edge forwarding decisions."""
    # Forward event if attack_probability >= this threshold
    attack_threshold: float = 0.5
    # Forward event if model_confidence < this floor (uncertain)
    confidence_floor: float = 0.7
    # Decision tree hyperparameters
    max_depth: int = 5
    random_state: int = 42


# ---------------------------------------------------------------------------
# Classifier wrapper
# ---------------------------------------------------------------------------

class EdgeClassifier:
    """
    Wraps a scikit-learn DecisionTreeClassifier for edge filtering.

    Usage:
        clf = EdgeClassifier(config)
        clf.train(X_train, y_train)
        result = clf.predict(feature_vector)
    """

    def __init__(self, config: Optional[ClassifierConfig] = None):
        self.config = config or ClassifierConfig()
        self.model = DecisionTreeClassifier(
            max_depth=self.config.max_depth,
            random_state=self.config.random_state,
        )
        self._is_trained = False

    def train(self, X: list[list[float]], y: list[int]) -> dict:
        """
        Train the decision tree on labelled feature vectors.

        Args:
            X: list of feature vectors (each in FEATURE_NAMES order).
            y: list of labels (0 = benign, 1 = attack).

        Returns:
            dict with training metadata (n_samples, n_features, classes).
        """
        X_arr = np.array(X)
        y_arr = np.array(y)
        self.model.fit(X_arr, y_arr)
        self._is_trained = True
        return {
            "n_samples": len(y),
            "n_features": X_arr.shape[1],
            "feature_names": FEATURE_NAMES,
            "classes": self.model.classes_.tolist(),
            "max_depth_actual": self.model.get_depth(),
        }

    def predict(self, feature_vector: list[float]) -> dict:
        """
        Classify a single event.

        Args:
            feature_vector: list of floats in FEATURE_NAMES order.

        Returns:
            dict with:
              - label: 0 (benign) or 1 (attack)
              - attack_probability: float [0, 1]
              - model_confidence: float [0, 1] — max(class_probs)
              - should_forward: bool — True if the event should be sent to cloud
              - forward_reason: str — why the event was forwarded or filtered
        """
        if not self._is_trained:
            # Safe fallback: forward everything if model is not trained
            return {
                "label": 1,
                "attack_probability": 1.0,
                "model_confidence": 0.0,
                "should_forward": True,
                "forward_reason": "Model not trained — forwarding by default",
            }

        X = np.array([feature_vector])
        proba = self.model.predict_proba(X)[0]
        label = int(self.model.predict(X)[0])

        # attack_probability: probability of the attack class (class 1)
        # The model's classes_ may be [0, 1] — find the index of class 1
        classes = self.model.classes_.tolist()
        if 1 in classes:
            attack_prob = float(proba[classes.index(1)])
        else:
            attack_prob = 0.0

        # model_confidence: max of class probabilities (coarse proxy)
        confidence = float(np.max(proba))

        # Forwarding decision (per design principle P2)
        should_forward = False
        forward_reason = ""

        if attack_prob >= self.config.attack_threshold:
            should_forward = True
            forward_reason = (
                f"attack_probability ({attack_prob:.3f}) >= "
                f"threshold ({self.config.attack_threshold})"
            )
        elif confidence < self.config.confidence_floor:
            should_forward = True
            forward_reason = (
                f"model_confidence ({confidence:.3f}) < "
                f"floor ({self.config.confidence_floor}) — uncertain, forwarding"
            )
        else:
            forward_reason = (
                f"Benign with high confidence ({confidence:.3f}) — filtered"
            )

        return {
            "label": label,
            "attack_probability": attack_prob,
            "model_confidence": confidence,
            "should_forward": should_forward,
            "forward_reason": forward_reason,
        }

    def save(self, path: str) -> None:
        """Save the trained model to disk."""
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "wb") as f:
            pickle.dump(self.model, f)

    def load(self, path: str) -> None:
        """Load a trained model from disk."""
        with open(path, "rb") as f:
            self.model = pickle.load(f)
        self._is_trained = True

