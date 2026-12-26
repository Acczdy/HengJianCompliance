# GM-Bench Attribution

The benchmark questions under `questions/` are adapted from **gm-llm-bench**
("GM-Bench：国密 LLM 能力评测基准"), Copyright the gm-llm-bench contributors,
licensed under the Apache License, Version 2.0.

- Source: https://github.com/kintaiW/gm-llm-bench
- Original data: `questions/*.json` (C1–C6, 300 questions (C1 60, C2 40, C3 50, C4 40, C5 30, C6 80))
- Upstream license text is included at `LICENSE`.

The Go evaluation harness in this directory is an independent implementation
compatible with the GM-Bench C1–C6 scoring rules; C5 currently uses static
evaluation unless an external execution mock is added.
