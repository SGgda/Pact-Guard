"""Pluggable, free-to-run LLM access.

Choose a backend with environment variables:

  PACTGUARD_LLM=none        (default) no LLM; rule-based fallbacks are used everywhere
  PACTGUARD_LLM=ollama      local Ollama  (PACTGUARD_OLLAMA_URL, default http://localhost:11434;
                            PACTGUARD_LLM_MODEL, default qwen2.5:3b)
  PACTGUARD_LLM=openai      any OpenAI-compatible endpoint, e.g. a free Gemini or Groq tier
                            (PACTGUARD_LLM_BASE_URL, PACTGUARD_LLM_API_KEY, PACTGUARD_LLM_MODEL)

Every caller must cope with `None` being returned (backend off or failed).
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass

import httpx


@dataclass
class LLMConfig:
    backend: str = "none"
    model: str = "qwen2.5:3b"
    ollama_url: str = "http://localhost:11434"
    base_url: str = ""
    api_key: str = ""
    timeout: float = 120.0

    @classmethod
    def from_env(cls) -> "LLMConfig":
        backend = os.environ.get("PACTGUARD_LLM", "none").lower()
        default_model = "qwen2.5:3b" if backend == "ollama" else "gemini-2.0-flash"
        return cls(
            backend=backend,
            model=os.environ.get("PACTGUARD_LLM_MODEL", default_model),
            ollama_url=os.environ.get("PACTGUARD_OLLAMA_URL", "http://localhost:11434"),
            base_url=os.environ.get("PACTGUARD_LLM_BASE_URL", ""),
            api_key=os.environ.get("PACTGUARD_LLM_API_KEY", ""),
            timeout=float(os.environ.get("PACTGUARD_LLM_TIMEOUT", "120")),
        )


class LLM:
    def __init__(self, config: LLMConfig | None = None):
        self.config = config or LLMConfig.from_env()

    @property
    def enabled(self) -> bool:
        return self.config.backend in ("ollama", "openai")

    @property
    def name(self) -> str:
        return f"{self.config.backend}:{self.config.model}" if self.enabled else "none"

    def chat(self, system: str, user: str) -> str | None:
        if not self.enabled:
            return None
        try:
            if self.config.backend == "ollama":
                r = httpx.post(
                    f"{self.config.ollama_url.rstrip('/')}/api/chat",
                    json={
                        "model": self.config.model,
                        "stream": False,
                        "options": {"temperature": 0.2},
                        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
                    },
                    timeout=self.config.timeout,
                )
                r.raise_for_status()
                return r.json()["message"]["content"]
            r = httpx.post(
                f"{self.config.base_url.rstrip('/')}/chat/completions",
                headers={"Authorization": f"Bearer {self.config.api_key}"},
                json={
                    "model": self.config.model,
                    "temperature": 0.2,
                    "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
                },
                timeout=self.config.timeout,
            )
            r.raise_for_status()
            return r.json()["choices"][0]["message"]["content"]
        except Exception:
            return None

    def chat_json(self, system: str, user: str) -> dict | list | None:
        """Ask for JSON and parse the first JSON object or array in the reply."""
        text = self.chat(system + "\nReply with JSON only, no prose.", user)
        if not text:
            return None
        return parse_json_loose(text)


def parse_json_loose(text: str) -> dict | list | None:
    text = re.sub(r"^```(?:json)?|```$", "", text.strip(), flags=re.MULTILINE).strip()
    for opener, closer in (("{", "}"), ("[", "]")):
        start = text.find(opener)
        end = text.rfind(closer)
        if start != -1 and end > start:
            try:
                return json.loads(text[start : end + 1])
            except json.JSONDecodeError:
                continue
    return None
