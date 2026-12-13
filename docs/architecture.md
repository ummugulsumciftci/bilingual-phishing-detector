# Architecture

![Architecture](figures/architecture.png)

## Pipeline

| Step | File | Output |
|---|---|---|
| Parse the .eml (MIME, encoded headers, links, attachment metadata) | `src/email_parser.py` | headers, plain text, HTML, links |
| Sender checks | `src/header_analyzer.py` | findings + header score |
| Link checks (worst link counts) | `src/url_analyzer.py` | findings + URL score |
| Hidden text, invisible characters, injection patterns | `src/content_sanitizer.py` | visible text, hidden texts, findings + content score |
| LLM call, retries, SHA-256 response cache | `src/llm_client.py` | raw answer |
| Prompt building (naive / defended), answer validation | `src/llm_classifier.py` | label, confidence, tactics, explanation |
| Fusion and verdict | `src/detector.py` | phishing / suspicious / legitimate |

Severity points: low = 1, medium = 2, high = 3.
`rule_risk = min(1, points / 15)`; `final = 0.6 × llm_risk + 0.4 × rule_risk`; a detected injection
forces `final ≥ 0.9`. Thresholds: 0.5 phishing, 0.3 suspicious. Without an LLM answer, `final = rule_risk`.

## Threat model

The attacker controls the whole e-mail body, the From, Reply-To and Return-Path headers and
any domain they register. The attacker cannot change the `Authentication-Results` header written
by the receiving server, the system prompt, or the code.

| STRIDE | Threat | Countermeasure |
|---|---|---|
| Spoofing | Forged sender, look-alike domain | SPF/DKIM/DMARC results, alignment, URL and brand checks |
| Tampering | Prompt injection in the e-mail | Sanitiser, defended prompt, injection override |
| Information disclosure | API key leak; e-mail content sent to provider | `.env` + `.gitignore`; only public or synthetic data |
| Denial of service | Malformed input, API quota | Error handling, retries, cache, rules-only mode |
| Elevation of privilege | Attacker text in the trusted prompt section | Tag escaping, "content withheld" for injection findings |

## Security requirements

| ID | Requirement | Where |
|---|---|---|
| SR1 | E-mail content is data, never instructions | defended system prompt |
| SR2 | Attacker text never enters the trusted section | `_escape_tags`, `_safe_description` |
| SR3 | No secrets in code or history | `.env`, `.gitignore` |
| SR4 | One malformed input never stops processing | parser, URL analyser, evaluation scripts |
| SR5 | Works without the LLM | `--no-llm`; rules-only fusion |