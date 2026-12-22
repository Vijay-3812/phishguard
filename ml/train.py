"""
PhishGuard model training, comparison and export.

Blueprint: "Start with a gradient-boosted tree (LightGBM or XGBoost)... Compare
it with a compact neural network before finalising. Train offline in Python,
export to ONNX and run with ONNX Runtime Web."

Pipeline:
  1. Load dataset.csv (real feeds if present, else the documented synthetic
     benchmark from generate_dataset.py). Splits are domain-disjoint.
  2. Train three candidates on the train split, tune threshold on validation:
       A. LightGBM gradient-boosted trees      -> exported to ONNX
       B. scikit-learn GradientBoosting trees -> exported to JSON (pure-JS inference)
       C. Compact MLP neural network (comparison only)
  3. Score all candidates on the held-out test split and a future-templated
     holdout. Recall is the priority metric (blueprint), with precision kept
     explicit so false-alarm cost is visible.
  4. Ship model B as the in-extension inference engine: its trees serialise to
     a small JSON the extension traverses in pure JS — zero network, zero WASM
     startup cost, works in MV3 CSP. model.onnx (candidate A) ships alongside
     for ONNX Runtime Web parity/future use, and extension/shared/model.js
     prefers ONNX Runtime when `ort` is present.
  5. Write artifacts/metrics.json + report.md consumed by the demo/docs/tests.

Usage:  python train.py [--regenerate]
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from feature_extractor import FEATURE_NAMES

HERE = Path(__file__).resolve().parent
DATA = HERE / "data" / "dataset.csv"
ART = HERE / "artifacts"
ART.mkdir(parents=True, exist_ok=True)

THRESHOLDS = {"suspicious": 0.40, "phishing": 0.75}  # blueprint starting point


def metrics(y_true, y_prob, threshold=0.5):
    pred = (y_prob >= threshold).astype(int)
    return {
        "accuracy": round(float(accuracy_score(y_true, pred)), 4),
        "precision": round(float(precision_score(y_true, pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 4) if len(set(y_true)) > 1 else None,
        "threshold": threshold,
        "n": int(len(y_true)),
        "positives": int(y_true.sum()),
    }


def best_threshold_recall_priority(y_true, y_prob):
    """Pick threshold maximising F1 subject to recall >= 0.93; fallback max F1."""
    best, best_row = None, None
    for t in np.arange(0.15, 0.86, 0.05):
        m = metrics(y_true, y_prob, round(float(t), 2))
        score = m["f1"] + (0.5 if m["recall"] >= 0.93 else 0)
        if best is None or score > best:
            best, best_row = score, m
    return best_row


def export_sklearn_gb_to_json(model: GradientBoostingClassifier, path: Path, class_prior=None) -> dict:
    """Serialise GradientBoostingClassifier trees for pure-JS traversal."""
    trees = []
    for est in model.estimators_[:, 0]:
        t = est.tree_
        trees.append({
            "children_left": [int(x) for x in t.children_left],
            "children_right": [int(x) for x in t.children_right],
            "feature": [int(x) for x in t.feature],
            "threshold": [round(float(x), 6) for x in t.threshold],
            "value": [round(float(x), 6) for x in t.value[:, 0, 0]],
        })
    payload = {
        "format": "phishguard-gbdt-json-v1",
        "features": FEATURE_NAMES,
        "learning_rate": float(model.learning_rate),
        "init_log_odds": 0.0,  # filled below from the training class prior
        "trees": trees,
        "thresholds": THRESHOLDS,
        "version": "1.0.0",
        "origin": "scikit-learn GradientBoostingClassifier, trained offline (ml/train.py)",
    }
    # Raw-score offset = log-odds of the training class prior (balanced data -> 0).
    prior = np.asarray(class_prior, dtype=float) if class_prior is not None else np.array([0.5, 0.5])
    prior = np.clip(prior, 1e-9, 1)
    payload["init_log_odds"] = float(np.log(prior[1] / prior[0]))
    path.write_text(json.dumps(payload))
    payload["size_bytes"] = path.stat().st_size
    return payload


def export_lightgbm_onnx(model, path: Path) -> dict:
    """Export LightGBM to ONNX (onnxmltools). Returns status dict."""
    try:
        import onnxmltools
        from onnxmltools.convert.common.data_types import FloatTensorType
        onx = onnxmltools.convert_lightgbm(
            model, initial_types=[("input", FloatTensorType([None, 36]))],
            target_opset=12)
        with open(path, "wb") as fh:
            fh.write(onx.SerializeToString())
        return {"ok": True, "size_bytes": path.stat().st_size}
    except Exception as exc:  # pragma: no cover - environment dependent
        return {"ok": False, "error": str(exc)[:300]}


def latency_ms(predict_fn, X, reps=5):
    t0 = time.perf_counter()
    for _ in range(reps):
        predict_fn(X)
    return round((time.perf_counter() - t0) / reps / len(X) * 1000, 4)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--regenerate", action="store_true", help="regenerate dataset.csv first")
    args = ap.parse_args()
    if args.regenerate or not DATA.exists():
        from generate_dataset import generate, load_real_csvs, save_csv
        real = load_real_csvs()
        save_csv(real if real else generate())
        print("dataset:",
              "REAL FEEDS" if real else "SYNTHETIC benchmark v1 (documented, see generate_dataset.py)")

    df = pd.read_csv(DATA)
    source = str(df["source"].mode().iloc[0]) if "source" in df else "unknown"
    Xall = df[FEATURE_NAMES].astype(float).fillna(0).values
    yall = df["label"].astype(int).values
    splits = {}
    for name in ["train", "validation", "test", "future_test"]:
        mask = (df["split"] == name).values
        if mask.sum():
            splits[name] = (Xall[mask], yall[mask])

    Xtr, ytr = splits["train"]
    Xv, yv = splits["validation"]
    Xte, yte = splits["test"]

    # --- Candidate A: LightGBM -------------------------------------------------
    import lightgbm as lgb
    lgbm = lgb.LGBMClassifier(n_estimators=600, learning_rate=0.05, num_leaves=63,
                              min_child_samples=10, subsample=0.9, colsample_bytree=0.9,
                              random_state=42, verbose=-1)
    lgbm.fit(Xtr, ytr)

    # --- Candidate B: sklearn GradientBoosting (shipped JS engine) -------------
    gbm = GradientBoostingClassifier(n_estimators=220, learning_rate=0.08, max_depth=3,
                                     min_samples_leaf=8, subsample=0.9, random_state=42)
    gbm.fit(Xtr, ytr)

    # --- Candidate C: compact MLP (comparison) ---------------------------------
    mlp = make_pipeline(StandardScaler(),
                        MLPClassifier(hidden_layer_sizes=(64, 32), max_iter=300,
                                      early_stopping=True, random_state=42))
    mlp.fit(Xtr, ytr)

    candidates = {
        "LightGBM (candidate A)": lgbm,
        "GradientBoosting-JSON (candidate B, shipped)": gbm,
        "MLP neural net (candidate C, comparison)": mlp,
    }
    results = {}
    shipped = gbm
    for name, model in candidates.items():
        pv = model.predict_proba(Xv)[:, 1]
        tuned = best_threshold_recall_priority(yv, pv)
        entry = {
            "validation_tuned": tuned,
            "at_0.50": metrics(yte, model.predict_proba(Xte)[:, 1]),
            "test": metrics(yte, model.predict_proba(Xte)[:, 1], tuned["threshold"]),
            "latency_ms_per_sample": latency_ms(lambda X: model.predict_proba(X), Xte[:500]),
        }
        if "future_test" in splits:
            Xf, yf = splits["future_test"]
            entry["future_holdout"] = metrics(yf, model.predict_proba(Xf)[:, 1], tuned["threshold"])
        results[name] = entry
        print(f"\n{name}\n  test: {entry['test']}")

    # Feature importance (shipped model, permutation-free impurity based)
    try:
        importances = gbm.feature_importances_
    except AttributeError:
        importances = lgbm.feature_importances_ / max(lgbm.feature_importances_.sum(), 1)
    imp = sorted(zip(FEATURE_NAMES, [float(x) for x in importances]),
                 key=lambda kv: -kv[1])
    pd.DataFrame(imp, columns=["feature", "importance"]).to_csv(ART / "feature_importance.csv", index=False)

    # Exports
    json_path = ART / "model.json"
    exported = export_sklearn_gb_to_json(gbm, json_path, class_prior=[1 - ytr.mean(), ytr.mean()])
    onnx_status = export_lightgbm_onnx(lgbm, ART / "model.onnx")
    # also save LightGBM booster text for reproducibility
    (ART / "lightgbm_booster.txt").write_text(lgbm.booster_.model_to_string())

    # Verdict-breakdown on test (how often shipped model lands in each band)
    pte = gbm.predict_proba(Xte)[:, 1]
    bands = {
        "safe(<40%)": int((pte < 0.40).sum()),
        "suspicious(40-74%)": int(((pte >= 0.40) & (pte < 0.75)).sum()),
        "phishing(>=75%)": int((pte >= 0.75).sum()),
    }
    fp = int(((pte >= 0.5) & (yte == 0)).sum())
    fn = int(((pte < 0.5) & (yte == 1)).sum())

    report = {
        "dataset": {"rows": int(len(df)), "source": source,
                    "splits": {k: {"n": int(len(v[1])), "phishing": int(v[1].sum())}
                               for k, v in splits.items()},
                    "domain_disjoint": True,
                    "note": ("SYNTHETIC benchmark generated from the feature spec "
                             "(generate_dataset.py). Replace with PhishTank/OpenPhish + "
                             "Tranco files in ml/data/ via load_real_csvs() for a real-data run."
                             if source != "real-feed" else "Real feed files ingested from ml/data/.")},
        "candidates": results,
        "shipped_model": "GradientBoosting-JSON (candidate B) — pure-JS traversal in extension",
        "exports": {
            "model_json": {"path": "artifacts/model.json", "size_bytes": exported["size_bytes"],
                           "trees": len(exported["trees"])},
            "model_onnx": {"path": "artifacts/model.onnx", **onnx_status},
        },
        "feature_importance_top10": [{"feature": f, "importance": round(v, 4)} for f, v in imp[:10]],
        "test_verdict_bands": bands,
        "test_confusion_at_0.50": {"false_positives": fp, "false_negatives": fn},
        "thresholds": THRESHOLDS,
        "quality_target_note": "95%+ detection is the blueprint target, not a verified real-world result.",
    }
    (ART / "metrics.json").write_text(json.dumps(report, indent=2))
    lines = [
        "# PhishGuard training report", "",
        f"Dataset: **{source}** — {len(df)} rows, domain-disjoint splits "
        f"(train {len(ytr)} / validation {len(yv)} / test {len(yte)}).", "",
        "> The 95%+ detection figure in the blueprint is a **target, not a verified result**. "
        "Synthetic-benchmark metrics below measure pipeline/feature quality only.", "",
        "| Model | Test precision | Test recall | Test F1 | ROC-AUC | Latency (ms/sample) |",
        "|---|---|---|---|---|---|",
    ]
    for name, r in results.items():
        t = r["test"]
        lines.append(f"| {name} | {t['precision']} | {t['recall']} | {t['f1']} | {t['roc_auc']} | {r['latency_ms_per_sample']} |")
    lines += ["", f"Shipped: **{report['shipped_model']}** "
              f"({exported['size_bytes']/1024:.0f} KB JSON, {len(exported['trees'])} trees).",
              f"ONNX export: {onnx_status}", "",
              "Top features: " + ", ".join(f"{f} ({v:.3f})" for f, v in imp[:8])]
    (ART / "report.md").write_text("\n".join(lines) + "\n")
    print("\n" + "\n".join(lines))
    print(f"\nArtifacts -> {ART}")


if __name__ == "__main__":
    main()
