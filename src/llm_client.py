"""Step 6: Small wrapper around the LLM provider.

Keeping this in one file means we can switch models (Gemini now,
an open model on Colab later) without touching the rest of the code.

Every successful answer is stored in benchmarks/results/llm_cache.jsonl.
If the same prompt is sent again (e.g. re-running an experiment after
hitting the daily quota), the stored answer is reused: no API call.
"""
import hashlib
import json
import os
import time
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()  # reads settings from the .env file

PROVIDER = os.getenv("LLM_PROVIDER", "gemini")
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.8-flash")
GEMINI_FALLBACK_MODEL = os.getenv("GEMINI_FALLBACK_MODEL", "")  # optional

# 429 = rate limit / quota, 500/503 = server busy -> temporary, worth retrying
RETRYABLE_CODES = ("429", "500", "503", "UNAVAILABLE", "RESOURCE_EXHAUSTED")
NETWORK_ERRORS = ("ConnectError", "ConnectTimeout", "ReadTimeout",
                  "ReadError", "RemoteProtocolError", "WriteError")

CACHE_FILE = Path("benchmarks/results/llm_cache.jsonl")
_cache = None
_client = None


# ---------------------------------------------------------------- cache
def _cache_key(model, system_prompt, user_prompt):
    raw = f"{model}\n---\n{system_prompt}\n---\n{user_prompt}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _load_cache():
    global _cache
    if _cache is None:
        _cache = {}
        if CACHE_FILE.exists():
            with open(CACHE_FILE, encoding="utf-8") as f:
                for line in f:
                    entry = json.loads(line)
                    _cache[entry["key"]] = entry["answer"]
    return _cache


def _save_to_cache(key, answer):
    CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(CACHE_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps({"key": key, "answer": answer}, ensure_ascii=False) + "\n")
    _cache[key] = answer


# ---------------------------------------------------------------- gemini
def _gemini_client():
    global _client
    if _client is None:
        from google import genai
        api_key = os.getenv("GEMINI_API_KEY")
        if not api_key:
            raise RuntimeError("GEMINI_API_KEY not found. Check your .env file.")
        _client = genai.Client(api_key=api_key)
    return _client


def _is_retryable(error):
    if type(error).__name__ in NETWORK_ERRORS:   # dropped / reset connection
        return True
    return any(code in str(error) for code in RETRYABLE_CODES)


def _call_gemini(model, system_prompt, user_prompt, max_retries):
    from google.genai import types
    config = types.GenerateContentConfig(
        system_instruction=system_prompt,
        temperature=0,                       # deterministic answers for evaluation
        response_mime_type="application/json",
    )
    for attempt in range(1, max_retries + 1):
        try:
            response = _gemini_client().models.generate_content(
                model=model, contents=user_prompt, config=config
            )
            return response.text
        except Exception as e:
            if _is_retryable(e) and attempt < max_retries:
                wait = 10 * attempt
                reason = str(e)[:60].replace("\n", " ")
                print(f"[{model}] retry in {wait}s ({attempt}/{max_retries}) - "
                      f"{type(e).__name__}: {reason}")
                time.sleep(wait)
            else:
                raise


def ask_llm(system_prompt, user_prompt, max_retries=4):
    """Send a prompt to the LLM. Returns (answer_text, model_name)."""
    if PROVIDER != "gemini":
        raise NotImplementedError(f"Provider '{PROVIDER}' is not implemented yet.")

    cache = _load_cache()
    key = _cache_key(GEMINI_MODEL, system_prompt, user_prompt)
    if key in cache:
        return cache[key], GEMINI_MODEL

    try:
        answer = _call_gemini(GEMINI_MODEL, system_prompt, user_prompt, max_retries)
        _save_to_cache(key, answer)
        return answer, GEMINI_MODEL
    except Exception as e:
        if GEMINI_FALLBACK_MODEL and _is_retryable(e):
            print(f"[{GEMINI_MODEL}] still unavailable -> using fallback {GEMINI_FALLBACK_MODEL}")
            text = _call_gemini(GEMINI_FALLBACK_MODEL, system_prompt, user_prompt, max_retries)
            return text, GEMINI_FALLBACK_MODEL
        raise