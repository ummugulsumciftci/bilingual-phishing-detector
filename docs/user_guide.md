# User guide

All commands are run from the project folder with the virtual environment active.

## Analyse one e-mail

```
python src/detector.py <file.eml>                  full system, defended LLM
python src/detector.py <file.eml> --mode naive     full system, naive LLM
python src/detector.py <file.eml> --no-llm         rules only, no API key needed
python src/detector.py <file.eml> --json           machine-readable output
```

## Look at one layer

```
python src/email_parser.py <file.eml>
python src/header_analyzer.py <file.eml>
python src/url_analyzer.py <file.eml>
python src/url_analyzer.py --demo
python src/content_sanitizer.py <file.eml>
python src/llm_classifier.py <file.eml> --mode defended
python src/llm_classifier.py <file.eml> --mode naive --show-prompt     prints the prompt, no API call
```

## Tests and checks

```
pytest -v
bandit -r src
pip-audit -r requirements.txt
```

## Configuration (.env)

| Variable | Meaning |
|---|---|
| `GEMINI_API_KEY` | API key (required for the LLM layers) |
| `GEMINI_MODEL` | model name, e.g. `gemini-3.5-flash-lite` |
| `GEMINI_FALLBACK_MODEL` | optional second model when the first is overloaded |

## Troubleshooting

| Problem | Fix |
|---|---|
| Turkish characters look broken in the Windows console | run `chcp 65001` first |
| `GEMINI_API_KEY not found` | create `.env` in the project folder, or use `--no-llm` |
| `retry in 10s` messages | the API is busy or the free quota is reached; the client retries automatically |