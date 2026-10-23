"""
Train the edge Decision Tree classifier on synthetic data.

This script generates synthetic labelled telemetry, trains a
Decision Tree, and saves the model to models/edge_classifier.pkl.

All performance numbers are on SYNTHETIC DATA ONLY.
"""

from __future__ import annotations

import os
import sys
import json

# Ensure project root is on the path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sklearn.metrics import classification_report, confusion_matrix

from src.edge.telemetry import generate_telemetry
from src.edge.features import extract_features, features_to_vector
from src.edge.classifier import EdgeClassifier, ClassifierConfig


def main():
    print("=" * 60)
    print("AI-SOC Edge — Training Edge Classifier (Synthetic Data)")
    print("=" * 60)

    # Generate a larger dataset for training
    records = generate_telemetry(n_benign=200, n_attack=150, seed=42)
    print(f"\nGenerated {len(records)} synthetic telemetry records")
    print(f"  Benign: {sum(1 for r in records if r['is_attack'] == 0)}")
    print(f"  Attack: {sum(1 for r in records if r['is_attack'] == 1)}")

    # Extract features
    X = []
    y = []
    errors = 0
    for record in records:
        features, error = extract_features(record)
        if features is None:
            errors += 1
            continue
        X.append(features_to_vector(features))
        y.append(record["is_attack"])

    print(f"  Feature extraction errors: {errors}")
    print(f"  Valid samples: {len(X)}")

    # Split 70/30
    split_idx = int(len(X) * 0.7)
    X_train, X_test = X[:split_idx], X[split_idx:]
    y_train, y_test = y[:split_idx], y[split_idx:]

    print(f"\nTraining set: {len(X_train)} samples")
    print(f"Test set:     {len(X_test)} samples")

    # Train
    config = ClassifierConfig(
        attack_threshold=0.5,
        confidence_floor=0.7,
        max_depth=5,
        random_state=42,
    )
    clf = EdgeClassifier(config)
    meta = clf.train(X_train, y_train)
    print(f"\nModel trained: {json.dumps(meta, indent=2)}")

    # Evaluate on test set
    print("\n--- Test Set Evaluation (SYNTHETIC DATA ONLY) ---")
    y_pred = []
    for vec in X_test:
        result = clf.predict(vec)
        y_pred.append(result["label"])

    print(classification_report(y_test, y_pred, target_names=["benign", "attack"]))
    print("Confusion Matrix:")
    print(confusion_matrix(y_test, y_pred))

    # Save model
    model_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "models", "edge_classifier.pkl",
    )
    clf.save(model_path)
    print(f"\nModel saved to: {model_path}")
    print("=" * 60)


if __name__ == "__main__":
    main()

