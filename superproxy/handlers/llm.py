"""LLM API handlers: OpenRouter, OpenAI, and Anthropic."""

from superproxy.auth import HeaderAuthProvider
from superproxy.handler import Handler, register


class _OpenAICompat(Handler):
  ALLOWED = (
    ("chat/completions", ("POST",)),
    ("embeddings", ("POST",)),
    ("models", ("GET",)),
  )
  TIMEOUT = (10.0, 300.0)


@register
class OpenRouter(_OpenAICompat):
  NAME = "openrouter"
  UPSTREAM = "https://openrouter.ai/api/v1"
  AUTH_ENV = "OPENROUTER_API_KEY"
  CONTAINER_ENV_VAR = "OPENROUTER_BASE_URL"


@register
class OpenAI(_OpenAICompat):
  NAME = "openai"
  UPSTREAM = "https://api.openai.com/v1"
  AUTH_ENV = "OPENAI_API_KEY"
  CONTAINER_ENV_VAR = "OPENAI_BASE_URL"
  ALLOWED = (
    ("chat/completions", ("POST",)),
    ("responses", ("POST",)),
    ("embeddings", ("POST",)),
    ("models", ("GET",)),
  )

  def normalize_path(self, path: str) -> str:
    clean = super().normalize_path(path)
    if clean.startswith("v1/"):
      return clean[3:]
    if clean == "v1":
      return ""
    return clean


@register
class Anthropic(Handler):
  NAME = "anthropic"
  UPSTREAM = "https://api.anthropic.com"
  AUTH_ENV = "ANTHROPIC_API_KEY"
  CONTAINER_ENV_VAR = "ANTHROPIC_BASE_URL"
  ALLOWED_METHODS = frozenset({"GET", "POST"})
  TIMEOUT = (10.0, 300.0)
  PASSTHROUGH_HEADERS = frozenset({"anthropic-version", "anthropic-beta"})

  def _build_auth_provider(self):
    key = self._key
    return HeaderAuthProvider(
      headers=lambda: {"x-api-key": key, "anthropic-version": "2023-06-01"},
      secrets=lambda: [key],
      strip_headers=("x-api-key",),
    )
