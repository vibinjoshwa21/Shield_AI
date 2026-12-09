"""
Shield AI model training pipeline.

Usage:
    python ml/train.py --data-path ml/data/phishing_site_urls.csv --out ml/models/shield_ai_model.joblib

Trains Random Forest and XGBoost classifiers on lexical URL features,
evaluates both on a held-out stratified test split, saves the best model
bundle along with metadata and comparison metrics, and exports a lightweight
in-browser ML classifier for the browser extension.
"""
import argparse
import json
import os
import time
from datetime import datetime, timezone

import joblib
import numpy as np
import pandas as pd
from joblib import Parallel, delayed
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from xgboost import XGBClassifier

from features import FEATURE_COLUMNS, extract_feature_row


def load_and_clean_data(data_path: str) -> pd.DataFrame:
    """Load dataset, normalize column names, map labels, drop duplicates & nulls."""
    print(f"Loading raw dataset from {data_path}...")
    t0 = time.time()
    raw_df = pd.read_csv(data_path)
    print(f"Loaded {len(raw_df):,} rows in {time.time() - t0:.2f}s")

    # Normalize column names to lowercase
    raw_df = raw_df.rename(columns={c: str(c).strip().lower() for c in raw_df.columns})

    if not {"url", "label"}.issubset(raw_df.columns):
        raise ValueError(f"Dataset must have 'url' and 'label' columns. Found: {list(raw_df.columns)}")

    # Drop null URLs and labels
    raw_df = raw_df.dropna(subset=["url", "label"])

    # Standardize label mapping
    if raw_df["label"].dtype == object:
        label_map = {
            "bad": 1,
            "phishing": 1,
            "malicious": 1,
            "1": 1,
            1: 1,
            "good": 0,
            "safe": 0,
            "benign": 0,
            "0": 0,
            0: 0,
        }
        raw_df["label"] = raw_df["label"].astype(str).str.strip().str.lower().map(label_map)
        raw_df = raw_df.dropna(subset=["label"])

    raw_df["label"] = raw_df["label"].astype(int)

    # Clean malformed non-string or empty URLs
    raw_df = raw_df[raw_df["url"].apply(lambda u: isinstance(u, str) and len(u.strip()) > 0)]

    # Deduplicate by URL to prevent train/test data leakage
    before_dedup = len(raw_df)
    raw_df = raw_df.drop_duplicates(subset=["url"]).reset_index(drop=True)
    dedup_count = before_dedup - len(raw_df)
    if dedup_count > 0:
        print(f"Removed {dedup_count:,} duplicate URLs. Clean dataset has {len(raw_df):,} unique URLs.")

    good_count = int((raw_df["label"] == 0).sum())
    bad_count = int((raw_df["label"] == 1).sum())
    print(f"Class distribution: Legitimate/Good = {good_count:,} ({good_count/len(raw_df):.1%}), Phishing/Bad = {bad_count:,} ({bad_count/len(raw_df):.1%})")

    return raw_df


def build_feature_dataframe(urls: list[str], n_jobs: int = -1, batch_size: int = 5000) -> pd.DataFrame:
    """Extract lexical URL features in parallel."""
    print(f"Extracting {len(FEATURE_COLUMNS)} lexical features across {len(urls):,} URLs using {n_jobs} cores...")
    t0 = time.time()
    rows = Parallel(n_jobs=n_jobs, batch_size=batch_size)(
        delayed(extract_feature_row)(u) for u in urls
    )
    feature_df = pd.DataFrame(rows, columns=FEATURE_COLUMNS)
    elapsed = time.time() - t0
    rate = len(urls) / elapsed if elapsed > 0 else 0
    print(f"Feature extraction completed in {elapsed:.2f}s ({rate:,.0f} URLs/sec)")
    return feature_df


def export_in_browser_extension_model(X_train, y_train, out_js_path: str, feature_columns: list[str], random_state: int = 42):
    """
    Trains and exports a lightweight, highly optimized decision tree ensemble into pure JavaScript
    for offline in-browser classification directly inside the Chrome extension.
    """
    print("\nTraining compact in-browser Random Forest model (12 trees, max_depth=9) for the Chrome extension...")
    t0 = time.time()
    browser_rf = RandomForestClassifier(
        n_estimators=12,
        max_depth=9,
        n_jobs=-1,
        random_state=random_state,
    )
    browser_rf.fit(X_train, y_train)
    print(f"Browser RF trained in {time.time() - t0:.2f}s")

    os.makedirs(os.path.dirname(out_js_path), exist_ok=True)
    trees_data = []

    for estimator in browser_rf.estimators_:
        t = estimator.tree_
        values = []
        for v in t.value:
            total = float(v[0][0] + v[0][1])
            proba_phishing = float(v[0][1] / total) if total > 0 else 0.5
            values.append(round(proba_phishing, 4))

        trees_data.append({
            "feature": t.feature.tolist(),
            "threshold": [round(float(th), 4) if th != -2.0 else -2.0 for th in t.threshold.tolist()],
            "left": t.children_left.tolist(),
            "right": t.children_right.tolist(),
            "value": values,
        })

    now_iso = datetime.now(timezone.utc).isoformat()
    js_content = f"""/**
 * mlClassifier.js
 * In-browser machine learning classifier for Shield AI.
 * Generated automatically from trained model on {now_iso}.
 * Executes offline in pure JavaScript with zero external dependencies.
 */

const ML_MODEL_METADATA = {{
  modelType: "RandomForestEnsemble",
  numTrees: {len(trees_data)},
  featureColumns: {json.dumps(feature_columns)},
  trainedAt: "{now_iso}"
}};

const ML_ENSEMBLE_TREES = {json.dumps(trees_data, separators=(',', ':'))};

function vectorizeFeatures(features) {{
  return [
    Number(features.url_length || 0),
    Number(features.domain_length || 0),
    Number(features.num_dots || 0),
    Number(features.num_hyphens || 0),
    Number(features.num_digits || 0),
    Number(features.entropy || 0.0),
    features.is_https ? 1 : 0,
    features.is_ip_address ? 1 : 0,
    Number(features.subdomain_count || 0),
    Number(Array.isArray(features.suspicious_keywords) ? features.suspicious_keywords.length : (features.suspicious_keyword_count || 0)),
    features.typosquat_candidate || features.typosquat_flag ? 1 : 0,
    features.homograph_suspected || features.homograph_flag ? 1 : 0
  ];
}}

function evaluateTree(tree, x) {{
  let node = 0;
  while (tree.left[node] !== -1) {{
    const featIdx = tree.feature[node];
    const val = x[featIdx];
    if (val <= tree.threshold[node]) {{
      node = tree.left[node];
    }} else {{
      node = tree.right[node];
    }}
  }}
  return tree.value[node];
}}

function predict(features) {{
  const x = vectorizeFeatures(features);
  let totalProba = 0;
  for (let i = 0; i < ML_ENSEMBLE_TREES.length; i++) {{
    totalProba += evaluateTree(ML_ENSEMBLE_TREES[i], x);
  }}
  const maliciousProba = totalProba / ML_ENSEMBLE_TREES.length;
  const riskScore = Math.min(Math.max(Math.round(maliciousProba * 100), 0), 100);
  const confidence = Math.max(maliciousProba, 1 - maliciousProba);

  return {{
    risk_score: riskScore,
    malicious_proba: maliciousProba,
    confidence: Number(confidence.toFixed(3)),
    threat_level: riskScore >= 70 ? "High" : riskScore >= 40 ? "Medium" : "Low",
    model_used: "random_forest"
  }};
}}

function predictFromSignals(signals) {{
  const f = signals?.urlFeatures || {{}};
  const prediction = predict(f);
  const reasons = [];

  if (f.homograph_suspected) reasons.push("Non-standard / homograph characters detected in domain");
  if (f.typosquat_candidate) reasons.push(`Domain resembles known brand: ${{f.typosquat_candidate}}.com`);
  if (f.is_ip_address) reasons.push("Domain is a raw IP address");
  if (!f.is_https) reasons.push("Connection is not using HTTPS");
  if (f.suspicious_keywords && f.suspicious_keywords.length > 0) {{
    reasons.push(`Suspicious keywords found: ${{f.suspicious_keywords.slice(0, 3).join(", ")}}`);
  }}
  if (f.entropy > 4.5) reasons.push("Unusually high character randomness (entropy) in URL");
  if (signals?.behavior?.hidden_login_form) reasons.push("Hidden password field detected in page");
  if (signals?.behavior?.invisible_iframe_count > 0) reasons.push("Invisible iframe(s) detected");

  if (reasons.length === 0) {{
    reasons.push(prediction.risk_score >= 50 ? "Lexical URL structure indicates phishing risk" : "No high-risk URL indicators detected");
  }}

  return {{
    source: "extension_ml:random_forest",
    risk_score: prediction.risk_score,
    threat_level: prediction.threat_level,
    confidence: prediction.confidence,
    reasons: reasons,
    ssl_status: f.is_https ? "Valid (HTTPS)" : "Unencrypted (HTTP)",
    domain_age: "Unknown (Local scan)",
    threat_intel_status: "Clean (Local scan)",
    recommendation: prediction.risk_score >= 70
      ? "Leave this website immediately."
      : prediction.risk_score >= 40
        ? "Proceed with caution."
        : "No immediate threats detected."
  }};
}}

if (typeof module !== "undefined" && module.exports) {{
  module.exports = {{
    predict,
    predictFromSignals,
    vectorizeFeatures,
    ML_MODEL_METADATA
  }};
}} else {{
  self.ShieldAI = self.ShieldAI || {{}};
  self.ShieldAI.MLClassifier = {{
    predict,
    predictFromSignals,
    vectorizeFeatures,
    ML_MODEL_METADATA
  }};
}}
"""
    with open(out_js_path, "w", encoding="utf-8") as f:
        f.write(js_content)
    print(f"Exported in-browser ML model ({len(trees_data)} trees) to {out_js_path} ({len(js_content):,} bytes)")


def train(data_path: str, out_path: str, test_size: float = 0.2, random_state: int = 42, export_extension: bool = True):
    print("=" * 70)
    print("Shield AI - Machine Learning Training Pipeline")
    print("=" * 70)

    # 1. Load and clean
    df = load_and_clean_data(data_path)

    # 2. Extract features
    X = build_feature_dataframe(df["url"].tolist())
    y = df["label"].values

    # 3. Stratified Train/Test Split
    print(f"\nPerforming stratified train/test split (test_size={test_size:.0%}, random_state={random_state})...")
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=test_size, random_state=random_state, stratify=y
    )
    print(f"Training set: {len(X_train):,} samples | Test set: {len(X_test):,} samples")

    # 4. Model candidates
    candidates = {
        "random_forest": RandomForestClassifier(
            n_estimators=150,
            max_depth=16,
            n_jobs=-1,
            random_state=random_state,
        ),
        "xgboost": XGBClassifier(
            n_estimators=200,
            max_depth=8,
            learning_rate=0.1,
            eval_metric="logloss",
            n_jobs=-1,
            random_state=random_state,
        ),
    }

    results = {}
    fitted_models = {}

    print("\nTraining and evaluating candidate models...")
    for name, model in candidates.items():
        print(f"\n--- Training {name} ---")
        t0 = time.time()
        model.fit(X_train, y_train)
        fit_time = time.time() - t0

        t0 = time.time()
        preds = model.predict(X_test)
        proba = model.predict_proba(X_test)[:, 1]
        eval_time = time.time() - t0

        acc = accuracy_score(y_test, preds)
        prec = precision_score(y_test, preds, zero_division=0)
        rec = recall_score(y_test, preds, zero_division=0)
        f1 = f1_score(y_test, preds, zero_division=0)
        auc = roc_auc_score(y_test, proba)
        cm = confusion_matrix(y_test, preds).tolist()
        report = classification_report(y_test, preds, output_dict=True)

        results[name] = {
            "accuracy": round(float(acc), 4),
            "precision": round(float(prec), 4),
            "recall": round(float(rec), 4),
            "f1": round(float(f1), 4),
            "roc_auc": round(float(auc), 4),
            "fit_time_seconds": round(float(fit_time), 2),
            "eval_time_seconds": round(float(eval_time), 2),
            "confusion_matrix": cm,
            "report": report,
        }
        fitted_models[name] = model

        print(f"Fit Time:  {fit_time:.2f}s | Eval Time: {eval_time:.2f}s")
        print(f"Accuracy:  {acc:.4f} ({acc*100:.2f}%)")
        print(f"Precision: {prec:.4f}")
        print(f"Recall:    {rec:.4f}")
        print(f"F1 Score:  {f1:.4f}")
        print(f"ROC-AUC:   {auc:.4f}")
        print("Confusion Matrix [[TN, FP], [FN, TP]]:", cm)

    # 5. Best model selection
    best_name = max(results, key=lambda n: results[n]["roc_auc"] + results[n]["f1"])
    best_model = fitted_models[best_name]
    print(f"\nSelected Best Model: {best_name} (F1={results[best_name]['f1']:.4f}, ROC-AUC={results[best_name]['roc_auc']:.4f})")

    # Feature importances
    if hasattr(best_model, "feature_importances_"):
        importances = {
            col: round(float(imp), 4)
            for col, imp in sorted(
                zip(FEATURE_COLUMNS, best_model.feature_importances_),
                key=lambda x: -x[1],
            )
        }
        print("\nFeature Importances (Best Model):")
        for col, imp in importances.items():
            print(f"  {col:26}: {imp:.4f}")
    else:
        importances = {}

    # 6. Save Python model bundle
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    bundle = {
        "model": best_model,
        "model_name": best_name,
        "feature_columns": FEATURE_COLUMNS,
        "feature_importances": importances,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "dataset_info": {
            "source_path": data_path,
            "total_samples": len(df),
            "train_samples": len(X_train),
            "test_samples": len(X_test),
        },
        "metrics": results[best_name],
        "all_metrics": results,
    }
    joblib.dump(bundle, out_path)
    print(f"\nSaved best model bundle to {out_path}")

    # 7. Save JSON comparison metrics
    metrics_path = out_path.replace(".joblib", "_metrics.json")
    with open(metrics_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "best_model": best_name,
                "trained_at": bundle["trained_at"],
                "dataset_samples": len(df),
                "feature_importances": importances,
                "models": results,
            },
            f,
            indent=2,
        )
    print(f"Saved comparison metrics to {metrics_path}")

    # 8. Export in-browser ML model for the extension
    if export_extension:
        js_out = os.path.join(
            os.path.dirname(os.path.abspath(__file__)),
            "..",
            "extension",
            "utils",
            "mlClassifier.js",
        )
        export_in_browser_extension_model(X_train, y_train, js_out, FEATURE_COLUMNS, random_state=random_state)

    print("\nTraining and extension export complete successfully!")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train ML model for Shield AI phishing URL detection")
    parser.add_argument("--data-path", default="ml/data/phishing_site_urls.csv", help="Path to input CSV dataset")
    parser.add_argument("--out", default="ml/models/shield_ai_model.joblib", help="Output path for joblib model bundle")
    parser.add_argument("--test-size", type=float, default=0.2, help="Proportion of dataset to include in test split")
    parser.add_argument("--no-export-extension", action="store_true", help="Skip exporting in-browser JS model")
    args = parser.parse_args()

    train(
        data_path=args.data_path,
        out_path=args.out,
        test_size=args.test_size,
        export_extension=not args.no_export_extension,
    )
