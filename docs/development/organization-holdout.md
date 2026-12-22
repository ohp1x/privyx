# Organization masking on unseen names

Run the offline mock upstream evaluation with the default policy:

```sh
uv run --offline --no-sync python scripts/evaluate_name_address.py --unseen-organizations
uv run --offline --no-sync python scripts/evaluate_name_address.py --unseen-organizations --presidio
```

The four terms from the original organization evaluation were frozen before writing this corpus. Each language has 40 synthetic messages: 20 distinct unseen organization names, 10 code controls and 10 log controls. Two new names per language extend registered names. The JSON identifies cases by ID and omits input text and terms. Corpus SHA-256: `20473f2e0e726a79beb5a457229cffa56b1fa8a7874d14bb9e2ee038cd0a4f94`.

## Results

Exact span scores below include all 40 messages per language. An overlapping prediction with incorrect boundaries counts as a false positive and misses the exact label. Control columns give the code and log subsets of total false positives. Exposure counts refer to the 20 names. Precision is undefined when there are no predictions.

| Language | Detector | TP | FP | FN | Precision | Recall | Boundary errors | Code FP | Log FP | Fully exposed | Partly exposed | Restore failures |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| English | Regex | 0 | 0 | 20 | — | 0% | 0 | 0 | 0 | 20 | 0 | 0 |
| Indonesian | Regex | 0 | 0 | 20 | — | 0% | 0 | 0 | 0 | 20 | 0 | 0 |
| English | Explicit terms | 0 | 2 | 20 | 0% | 0% | 2 | 0 | 0 | 18 | 2 | 0 |
| Indonesian | Explicit terms | 0 | 2 | 20 | 0% | 0% | 2 | 0 | 0 | 18 | 2 | 0 |
| English | Presidio | 9 | 12 | 11 | 42.9% | 45% | 6 | 2 | 4 | 5 | 1 | 0 |
| Indonesian | Presidio | 3 | 11 | 17 | 21.4% | 15% | 4 | 1 | 6 | 13 | 3 | 0 |

Presidio used the locally installed English model for both languages. A span extending beyond a label can conceal the whole name while failing exact matching. All 240 mock replies restored exactly. The templates and small sample limit generalization to natural prose, code and logs. No Indonesian-specific model was tested. These results do not establish a new default detector.

## Detector cost

Reference run with Python 3.12.16, Privyx 0.4.11, Presidio Analyzer 2.2.366, spaCy 3.8.21 and en_core_web_sm 3.8.0. Each detector ran in a fresh Linux process. Load time includes construction and first detection on empty text after importing the evaluator. Memory is process peak RSS immediately after loading. Warm latency includes synchronous detection and context construction on ten passes through the 40 cases per language with caching disabled, English first. Values are median and nearest-rank p95, excluding proxy and restoration time. Timings vary with machine load.

| Detector | Load ms | Peak RSS MiB | English p50 / p95 ms | Indonesian p50 / p95 ms |
|---|---:|---:|---:|---:|
| Regex | 57.64 | 44.19 | 0.055 / 0.080 | 0.052 / 0.096 |
| Explicit terms | 47.29 | 44.21 | 0.073 / 0.092 | 0.062 / 0.087 |
| Presidio | 2736.49 | 207.78 | 7.103 / 11.755 | 5.818 / 6.949 |
