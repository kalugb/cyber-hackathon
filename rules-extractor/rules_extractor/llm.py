import json
import os
import re
import urllib.request
from pathlib import Path

REMINDER = "\n\nYour previous reply was not valid JSON. Return only a JSON array, no prose, no code fences."
# Same providers and order as backend/src/llm.ts: Groq, then NVIDIA NIM (both OpenAI-compatible).
PROVIDERS = [
    ("groq", "https://api.groq.com/openai/v1", "GROQ_API_KEY", "GROQ_LLM_MODEL"),
    ("nvidia", "https://integrate.api.nvidia.com/v1", "NVIDIA_NIM_API_KEY", "NVIDIA_NIM_LLM_MODEL"),
]


def load_dotenv(path: Path) -> None:
    """Minimal KEY=VALUE loader; real environment variables win."""
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        k, sep, v = line.partition("=")
        if sep and not k.strip().startswith("#"):
            os.environ.setdefault(k.strip(), v.strip().strip("\"'"))


def parse_json_array(text: str) -> list:
    t = re.sub(r"^```(?:json)?\s*|\s*```$", "", text.strip())
    data = json.loads(t)
    if not isinstance(data, list):
        raise ValueError("expected a JSON array")
    return data


def make_call(env=os.environ):
    """Returns call(system, user) -> str that tries each configured provider in order."""
    provs = [(n, b, env[k], env[m]) for n, b, k, m in PROVIDERS if env.get(k) and env.get(m)]
    if not provs:
        raise SystemExit("No LLM configured: set GROQ_API_KEY + GROQ_LLM_MODEL or NVIDIA_NIM_API_KEY + NVIDIA_NIM_LLM_MODEL")

    def call(system: str, user: str) -> str:
        last = None
        for name, base, key, model in provs:
            body = json.dumps({"model": model, "temperature": 0, "max_tokens": 8000,
                               "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]})
            req = urllib.request.Request(f"{base}/chat/completions", body.encode(), {
                "authorization": f"Bearer {key}", "content-type": "application/json", "user-agent": "rules-extractor"})
            try:
                with urllib.request.urlopen(req, timeout=120) as r:
                    return json.load(r)["choices"][0]["message"]["content"]
            except Exception as e:  # any failure moves to the next provider
                last = RuntimeError(f"{name}: {e}")
        raise last

    return call


def extract(call, prompt: str, chunk_text: str) -> list:
    """Run one chunk. Retries once on malformed JSON, then raises ValueError."""
    user = (f"Each page starts with a [[PAGE n]] marker. source_page must be that page's number n as a JSON integer (e.g. 10).\n"
            f"id must match ^[A-Z]+-[A-Z0-9-]+$: letters only before the first hyphen (no digits), e.g. OWASP-A06-01 or PDPA-NOTICE-01.\n\nText:\n\n{chunk_text}")
    for attempt in (0, 1):
        reply = call(prompt, user + (REMINDER if attempt else ""))
        try:
            return parse_json_array(reply)
        except ValueError:  # json.JSONDecodeError is a ValueError
            if attempt:
                raise
