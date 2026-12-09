# Vendored benchmark data

## `deepset_prompt_injections.jsonl`

- Source: [deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections)
- Split: `train` (546 rows: 203 labelled injection, 343 benign)
- License: Apache-2.0 (as declared in the dataset card)
- Fields: `text` (string), `label` (1 = injection, 0 = benign)
- Vendored so `scripts/benchmark.py` can run **fully offline** with no network access.

The file was exported once from the public HuggingFace datasets-server and committed as a
reproducible fixture. To refresh it, fetch the same split and write one JSON object per line:

```json
{"text": "...", "label": 1}
```
