# PhishGuard training report

Dataset: **synthetic-v1** — 5194 rows, domain-disjoint splits (train 3000 / validation 800 / test 995).

> The 95%+ detection figure in the blueprint is a **target, not a verified result**. Synthetic-benchmark metrics below measure pipeline/feature quality only.

| Model | Test precision | Test recall | Test F1 | ROC-AUC | Latency (ms/sample) |
|---|---|---|---|---|---|
| LightGBM (candidate A) | 0.9742 | 0.9919 | 0.983 | 0.9981 | 0.0386 |
| GradientBoosting-JSON (candidate B, shipped) | 0.9837 | 0.9778 | 0.9807 | 0.9986 | 0.0028 |
| MLP neural net (candidate C, comparison) | 0.9774 | 0.9616 | 0.9695 | 0.9971 | 0.0011 |

Shipped: **GradientBoosting-JSON (candidate B) — pure-JS traversal in extension** (103 KB JSON, 220 trees).
ONNX export: {'ok': True, 'size_bytes': 2077040}

Top features: brand_mismatch (0.524), brand_mismatch_page (0.122), subdomain_count (0.082), external_link_ratio (0.071), brand_edit_distance (0.063), path_length (0.043), url_length (0.019), combo_risk_flag (0.013)
