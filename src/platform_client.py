"""
platform_client.py — MiMo V2.5-Pro API wrapper with retry, timeout,
rate limiting, and structured JSON output validation.
"""

import json
import time
from dataclasses import dataclass
from typing import Any, Optional

import requests


@dataclass
class APIConfig:
    """Configuration for the MiMo API client."""
    api_url: str = "https://api.xiaomimimo.com/v1/chat/completions"
    api_key: str = ""
    model: str = "mimo-v2.5-pro"
    max_tokens: int = 16384
    temperature: float = 0.1
    timeout: int = 120
    max_retries: int = 3
    retry_delay: float = 2.0
    rate_limit_delay: float = 1.0


class RateLimiter:
    """Simple rate limiter using last-request timestamps."""

    def __init__(self, min_interval: float = 1.0):
        self.min_interval = min_interval
        self._last_request: float = 0.0

    def wait(self) -> None:
        now = time.time()
        elapsed = now - self._last_request
        if elapsed < self.min_interval:
            time.sleep(self.min_interval - elapsed)
        self._last_request = time.time()


class MiMoClient:
    """HTTP client for Xiaomi MiMo V2.5-Pro chat completions API."""

    def __init__(self, config: Optional[APIConfig] = None):
        self.config = config or APIConfig()
        self.rate_limiter = RateLimiter(self.config.rate_limit_delay)
        self._session = requests.Session()
        if self.config.api_key:
            self._session.headers["Authorization"] = f"Bearer {self.config.api_key}"

    def chat(
        self,
        messages: list[dict[str, str]],
        response_format: Optional[dict] = None,
    ) -> dict[str, Any]:
        """
        Send a chat completion request with retry logic.

        Args:
            messages: Chat messages in OpenAI format.
            response_format: Optional JSON mode / structured output spec.

        Returns:
            The parsed API response dict.
        """
        payload: dict[str, Any] = {
            "model": self.config.model,
            "messages": messages,
            "max_tokens": self.config.max_tokens,
            "temperature": self.config.temperature,
        }
        if response_format:
            payload["response_format"] = response_format

        last_error: Optional[Exception] = None
        for attempt in range(self.config.max_retries):
            self.rate_limiter.wait()
            try:
                resp = self._session.post(
                    self.config.api_url,
                    json=payload,
                    timeout=self.config.timeout,
                )
                if resp.status_code == 429:
                    retry_after = float(resp.headers.get("Retry-After", self.config.retry_delay * (attempt + 1)))
                    time.sleep(retry_after)
                    continue
                resp.raise_for_status()
                return resp.json()
            except requests.exceptions.Timeout as e:
                last_error = e
                time.sleep(self.config.retry_delay * (attempt + 1))
            except requests.exceptions.RequestException as e:
                last_error = e
                if attempt < self.config.max_retries - 1:
                    time.sleep(self.config.retry_delay * (attempt + 1))

        raise RuntimeError(
            f"MiMo API request failed after {self.config.max_retries} retries: {last_error}"
        )

    def chat_json(
        self,
        messages: list[dict[str, str]],
        schema: Optional[dict] = None,
    ) -> Any:
        """
        Send a chat request and parse structured JSON from the response.

        Returns:
            Parsed JSON content from the assistant's message.
        """
        fmt = {"type": "json_object"}
        if schema:
            fmt["schema"] = schema

        resp = self.chat(messages, response_format=fmt)
        content = resp["choices"][0]["message"]["content"]
        return self._parse_json_strict(content)

    @staticmethod
    def _parse_json_strict(text: str) -> Any:
        """Parse JSON, handling markdown code fences if present."""
        text = text.strip()
        # Strip markdown code fences
        if text.startswith("```"):
            lines = text.splitlines()
            # Remove first and last fence lines
            start = 1
            end = len(lines) - 1
            # Strip optional language tag from first line
            if lines[0].startswith("```"):
                start = 1
            if end > 0 and lines[end].strip() == "```":
                end -= 1
            text = "\n".join(lines[start:end]).strip()

        try:
            return json.loads(text)
        except json.JSONDecodeError as e:
            # Try to find JSON object/array in the text
            for start_char, end_char in [("{", "}"), ("[", "]")]:
                idx_start = text.find(start_char)
                idx_end = text.rfind(end_char)
                if idx_start != -1 and idx_end > idx_start:
                    try:
                        return json.loads(text[idx_start:idx_end + 1])
                    except json.JSONDecodeError:
                        continue
            raise ValueError(f"Failed to parse JSON from API response: {e}\nRaw: {text[:500]}")

    def close(self) -> None:
        self._session.close()
