"""LLM API handlers: OpenRouter, OpenAI, and Anthropic."""

import json
import math
from typing import Any, Dict, List, Optional, Tuple

from superproxy.auth import HeaderAuthProvider
from superproxy.handler import BadRequestError, Handler, register


def _parse_scalar(raw_val: str) -> Any:
  """Parse a scalar parameter value from a model suffix."""
  lower = raw_val.lower()
  if lower == "true":
    return True
  if lower == "false":
    return False
  try:
    return int(raw_val)
  except ValueError:
    pass
  try:
    num = float(raw_val)
  except ValueError:
    return raw_val
  if not math.isfinite(num):
    raise BadRequestError(f"non-finite numeric parameter value: {raw_val!r}")
  return num


def _parse_model_spec(model: str) -> Tuple[str, List[Tuple[str, Any]]]:
  """Split 'base_model@VAR[=VALUE]:...' into (base_model, [(var, value), ...])."""
  if "@" not in model:
    return model, []
  base_model, raw_params = model.split("@", 1)
  if not base_model:
    raise BadRequestError("invalid model specification: missing model name")
  if not raw_params:
    raise BadRequestError("invalid model specification: empty parameter suffix")
  params: List[Tuple[str, Any]] = []
  for token in raw_params.split(":"):
    if not token:
      raise BadRequestError(f"invalid empty parameter in model specification: {model!r}")
    if "=" in token:
      key, raw_val = token.split("=", 1)
      val = _parse_scalar(raw_val)
    else:
      key = token
      val = True
    key = key.strip().lower()
    if not key:
      raise BadRequestError(f"invalid empty parameter name in model specification: {model!r}")
    params.append((key, val))
  return base_model, params


def _merge_dict_field(payload: Dict[str, Any], field: str, update: Dict[str, Any]) -> None:
  """Merge update into payload[field] when it is already a dict, otherwise replace it."""
  existing = payload.get(field)
  if isinstance(existing, dict):
    merged = dict(existing)
    merged.update(update)
    payload[field] = merged
  else:
    payload[field] = update


class _OpenAICompat(Handler):
  ALLOWED = (
    ("chat/completions", ("POST",)),
    ("embeddings", ("POST",)),
    ("models", ("GET",)),
  )
  TIMEOUT = (10.0, 300.0)
  MODEL_PARAM_PATHS = frozenset({"chat/completions", "responses"})
  COMMON_ALIASES = {
    "temp": "temperature",
  }

  def needs_buffered_body(self, method: str, path: str, content_type: Optional[str]) -> bool:
    """Buffer JSON POST bodies on LLM generation endpoints to support model@params syntax."""
    return (
      method == "POST"
      and path in self.MODEL_PARAM_PATHS
      and (content_type is None or "json" in content_type.lower())
    )

  def transform_body(
    self,
    method: str,
    path: str,
    body: Optional[bytes],
    content_type: Optional[str],
  ) -> Optional[bytes]:
    """Strip @VAR[=VALUE]:... from payload['model'] and apply provider-specific params."""
    if not self.needs_buffered_body(method, path, content_type) or not body:
      return body
    try:
      payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
      return body
    if not isinstance(payload, dict):
      return body
    model = payload.get("model")
    if not isinstance(model, str) or "@" not in model:
      return body
    base_model, params = _parse_model_spec(model)
    payload["model"] = base_model
    for key, val in params:
      self._apply_model_param(payload, path, key, val)
    return json.dumps(payload, allow_nan=False).encode("utf-8")

  def _apply_model_param(self, payload: Dict[str, Any], path: str, key: str, val: Any) -> None:
    """Apply a single parsed model parameter to the request payload."""
    canonical = self.COMMON_ALIASES.get(key, key)
    if canonical == "reasoning":
      effort = ("medium" if val else "none") if isinstance(val, bool) else val
      if not isinstance(effort, str):
        raise BadRequestError("reasoning parameter expects a string effort or boolean")
      payload["reasoning_effort"] = effort
      return
    payload[canonical] = val


@register
class OpenRouter(_OpenAICompat):
  NAME = "openrouter"
  UPSTREAM = "https://openrouter.ai/api/v1"
  AUTH_ENV = "OPENROUTER_API_KEY"
  CONTAINER_ENV_VAR = "OPENROUTER_BASE_URL"

  def _apply_model_param(self, payload: Dict[str, Any], path: str, key: str, val: Any) -> None:
    """Translate model parameters for OpenRouter's chat/completions schema."""
    if key == "reasoning":
      if isinstance(val, bool):
        update: Dict[str, Any] = {"enabled": val}
      elif isinstance(val, int):
        update = {"max_tokens": val}
      elif isinstance(val, str):
        low = val.lower()
        if low in ("off", "none", "disabled"):
          update = {"enabled": False}
        elif low in ("on", "enabled"):
          update = {"enabled": True}
        else:
          update = {"effort": val}
      else:
        raise BadRequestError("OpenRouter reasoning parameter expects effort string, token int, or boolean")
      _merge_dict_field(payload, "reasoning", update)
      return
    super()._apply_model_param(payload, path, key, val)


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

  def _apply_model_param(self, payload: Dict[str, Any], path: str, key: str, val: Any) -> None:
    """Translate model parameters for OpenAI chat/completions and responses schemas."""
    if path == "responses":
      if key == "reasoning":
        effort = ("medium" if val else "none") if isinstance(val, bool) else val
        if not isinstance(effort, str):
          raise BadRequestError("OpenAI responses reasoning expects a string effort or boolean")
        _merge_dict_field(payload, "reasoning", {"effort": effort})
        return
      if key == "max_tokens":
        payload["max_output_tokens"] = val
        return
    super()._apply_model_param(payload, path, key, val)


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
