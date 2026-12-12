"""Optional bounded LLM client for narrative wording enrichment ONLY.

SAFETY & HONESTY RULES:
  * Default mode is 100% deterministic local synthesis (zero API keys required).
  * Only performs an outbound `httpx` call when ALL THREE env vars
    (`LLM_API_KEY`, `LLM_BASE_URL`, `LLM_MODEL`) are explicitly set AND
    `simulate_llm_error` is False.
  * Strict timeout (default 5.0s), never logs secrets or Authorization headers.
  * LLM output NEVER controls safety decisions, state transitions, permissions,
    approval validation, or Memory writes.
  * On any provider error or `simulate_llm_error=True`, falls back cleanly to
    the deterministic summary and returns `llm_fallback_used=True`.
"""

from __future__ import annotations

import os
from typing import Optional

import httpx
from pydantic import BaseModel, ConfigDict


class NarrativeResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    narrative: str
    mode: str  # "deterministic" | "llm_enriched" | "deterministic_fallback"
    llm_attempted: bool = False
    llm_fallback_used: bool = False
    fallback_reason: Optional[str] = None


class BoundedLLMClient:
    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        model: Optional[str] = None,
        timeout_sec: float = 5.0,
    ):
        self._api_key = (api_key if api_key is not None else os.environ.get("LLM_API_KEY", "")).strip()
        self._base_url = (base_url if base_url is not None else os.environ.get("LLM_BASE_URL", "")).strip().rstrip("/")
        self._model = (model if model is not None else os.environ.get("LLM_MODEL", "")).strip()
        self._timeout_sec = timeout_sec

    @property
    def configured(self) -> bool:
        return bool(self._api_key and self._base_url and self._model)

    def enrich_narrative(
        self,
        deterministic_summary: str,
        *,
        simulate_llm_error: bool = False,
    ) -> NarrativeResult:
        """Optionally enrich narrative wording; never crashes and never fabricates LLM success."""
        if simulate_llm_error:
            return NarrativeResult(
                narrative=deterministic_summary,
                mode="deterministic_fallback",
                llm_attempted=True,
                llm_fallback_used=True,
                fallback_reason="simulated_llm_provider_error",
            )

        if not self.configured:
            return NarrativeResult(
                narrative=deterministic_summary,
                mode="deterministic",
                llm_attempted=False,
                llm_fallback_used=False,
            )

        url = f"{self._base_url}/chat/completions"
        payload = {
            "model": self._model,
            "temperature": 0.0,
            "max_tokens": 200,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "Rewrite the following incident triage summary concisely for an on-call operator. "
                        "Do not invent metrics, commits, or facts not present in the input."
                    ),
                },
                {"role": "user", "content": deterministic_summary},
            ],
        }
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }
        try:
            with httpx.Client(timeout=self._timeout_sec) as client:
                resp = client.post(url, json=payload, headers=headers)
                resp.raise_for_status()
                data = resp.json()
                content = data["choices"][0]["message"]["content"].strip()
                if not content:
                    raise ValueError("empty LLM completion")
                return NarrativeResult(
                    narrative=content[:800],
                    mode="llm_enriched",
                    llm_attempted=True,
                    llm_fallback_used=False,
                )
        except Exception as exc:
            # Never log headers/API key; record only exception class name.
            return NarrativeResult(
                narrative=deterministic_summary,
                mode="deterministic_fallback",
                llm_attempted=True,
                llm_fallback_used=True,
                fallback_reason=f"provider_error:{type(exc).__name__}",
            )
