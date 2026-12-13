# API

Every module can be imported (with `src/` on the path) or run from the command line.
All analysers return plain Python dictionaries. A finding always has the form
`{"id": str, "severity": "low" | "medium" | "high", "description": str}`; severities count
1, 2 and 3 points.

## email_parser.py

`parse_email(file_path) -> dict`
Reads an `.eml` file and returns `file`, `headers` (from, reply_to, return_path, to, subject, date,
authentication_results, received [list], list_id, list_post), `plain_text`, `html`,
`links` (list of `{visible_text, href}`) and `attachments` (name, type and size only; never opened).

## header_analyzer.py

`analyze_headers(headers) -> dict`
Input: `parse_email(...)["headers"]`. Returns `auth_results` (spf, dkim, dmarc), `from_domain`,
`reply_to_domain`, `return_path_domain`, `findings`, `header_risk_score`.

## url_analyzer.py

`analyze_url(url, visible_text=None) -> dict`
Returns `url`, `host` (decoded), `findings`, `risk_score`.

`analyze_urls(email_data) -> dict`
Analyses HTML links and plain-text URLs. Returns `url_count`, `urls` (one `analyze_url` result
each) and `url_risk_score` (the worst link).

Helpers: `levenshtein(a, b)`, `decode_host(host)`, `skeleton(text)`, `has_confusable_script(host)`.

## content_sanitizer.py

`sanitize(email_data) -> dict`
Returns `visible_text` (what a human reader sees), `hidden_texts` (list of `{source, text}`),
`prompt_injection_detected` (bool), `findings`, `content_risk_score`.

Helpers: `fold(text)` (NFKC, look-alike letters, Turkish letters, lower case),
`find_injections(text)` (matching patterns), `remove_invisible_chars(text)` -> `(text, counts)`.

`content_sanitizer_v1.py` is the first version, kept to reproduce the v1 attack results.

## llm_client.py

`ask_llm(system_prompt, user_prompt, max_retries=4) -> (answer_text, model_name)`
Calls Gemini (temperature 0, JSON output), retries on HTTP 429/500/503 and connection errors
after 10, 20, 30 s, and caches every answer in `benchmarks/results/llm_cache.jsonl`,
keyed by SHA-256(model, system prompt, user prompt). Settings come from `.env`.

## llm_classifier.py

`classify(email_data, mode="defended") -> dict`
`mode` is `"naive"` (raw e-mail) or `"defended"` (sanitised text + trusted findings + spotlighting).
Returns `label` (`phishing` | `legitimate` | `error`), `confidence` (0-1), `tactics`, `language`,
`explanation`, `mode`, `model`.

`build_naive_prompt(email_data)`, `build_defended_prompt(email_data)` -> prompt text
(also shown by `--show-prompt`). `parse_llm_json(raw)` validates the model's answer.

## detector.py

`detect(file_path, use_llm=True, mode="defended", llm_result=None) -> dict`
Runs all layers and the fusion. Returns `file`, `from`, `subject`, `verdict`
(`phishing` | `suspicious` | `legitimate`), `final_risk`, `scores` (header, url, content,
rule_total, rule_risk, llm_risk), `prompt_injection_detected`, `reasons`, `findings`, `llm`.
Pass `llm_result` to reuse an LLM answer without a new call.

Constants: `LLM_WEIGHT = 0.6`, `RULE_WEIGHT = 0.4`, `RULE_SCORE_CAP = 15`,
`PHISHING_THRESHOLD = 0.5`, `SUSPICIOUS_THRESHOLD = 0.3`.

## Evaluation scripts

| Script | Purpose |
|---|---|
| `build_dataset.py --n 100` | sample the 400-e-mail dataset (seed 42) |
| `evaluate.py [--llm] [--start N] [--end N] [--limit N]` | metrics for rules / naive / defended / full |
| `attack_generator.py [base.eml ...]` | generate the 88 attack e-mails |
| `attack_eval.py [--llm] [--tag v1|v2]` | detection, leakage and attack success rate |
| `stats_report.py` | confidence intervals and McNemar tests from the saved CSV files |
| `make_figures.py` | figures from the saved CSV files (needs matplotlib) |
