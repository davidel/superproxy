"""Tests for model@VAR[=VALUE]:... parsing and endpoint-specific parameter routing."""

import json

import httpx
import pytest

from superproxy.handler import BadRequestError
from superproxy.handlers.llm import OpenAI, OpenRouter
from superproxy.server import create_default_proxy


class _CapturingTransport(httpx.BaseTransport):

  def __init__(self):
    self.requests = []

  def handle_request(self, request: httpx.Request) -> httpx.Response:
    body = request.read()
    self.requests.append((request, body))
    return httpx.Response(200, json={"ok": True})


def _post_json(handler, path: str, payload: dict) -> dict:
  raw = json.dumps(payload).encode("utf-8")
  _, _, _, up_content = handler.build_upstream_request(
    method="POST",
    path=path,
    body=raw,
    content_type="application/json",
  )
  assert up_content is not None
  return json.loads(up_content.decode("utf-8"))


def test_openrouter_parses_floor_suffix_and_reasoning_variants():
  handler = OpenRouter(env={"OPENROUTER_API_KEY": "or-key"})

  out = _post_json(
    handler,
    "chat/completions",
    {
      "model": "deepseek/deepseek-v4-flash:floor@reasoning=high:temp=0.2",
      "temperature": 0.9,
      "messages": [{"role": "user", "content": "hi"}],
    },
  )
  assert out["model"] == "deepseek/deepseek-v4-flash:floor"
  assert out["reasoning"] == {"effort": "high"}
  assert out["temperature"] == 0.2
  assert "temp" not in out

  out_flag = _post_json(
    handler,
    "chat/completions",
    {"model": "deepseek/deepseek-v4-flash:floor@reasoning"},
  )
  assert out_flag["model"] == "deepseek/deepseek-v4-flash:floor"
  assert out_flag["reasoning"] == {"enabled": True}

  out_budget = _post_json(
    handler,
    "chat/completions",
    {"model": "deepseek/deepseek-v4-flash@reasoning=2048:seed=42"},
  )
  assert out_budget["reasoning"] == {"max_tokens": 2048}
  assert out_budget["seed"] == 42

  out_merged = _post_json(
    handler,
    "chat/completions",
    {
      "model": "deepseek/deepseek-v4-flash@reasoning=low",
      "reasoning": {"exclude": True},
    },
  )
  assert out_merged["reasoning"] == {"exclude": True, "effort": "low"}

  out_off = _post_json(
    handler,
    "chat/completions",
    {"model": "deepseek/deepseek-v4-flash@reasoning=false"},
  )
  assert out_off["reasoning"] == {"enabled": False}


def test_openai_chat_completions_routing():
  handler = OpenAI(env={"OPENAI_API_KEY": "oa-key"})

  out = _post_json(
    handler,
    "chat/completions",
    {"model": "gpt-5@reasoning=high:temp=0.5:max_tokens=1024"},
  )
  assert out["model"] == "gpt-5"
  assert out["reasoning_effort"] == "high"
  assert out["temperature"] == 0.5
  assert out["max_tokens"] == 1024
  assert "reasoning" not in out

  out_flag = _post_json(
    handler,
    "chat/completions",
    {"model": "gpt-5@reasoning"},
  )
  assert out_flag["reasoning_effort"] == "medium"

  out_off = _post_json(
    handler,
    "chat/completions",
    {"model": "gpt-5@reasoning=false"},
  )
  assert out_off["reasoning_effort"] == "none"


def test_openai_responses_routing():
  handler = OpenAI(env={"OPENAI_API_KEY": "oa-key"})

  out = _post_json(
    handler,
    "responses",
    {"model": "gpt-5@reasoning=high:max_tokens=2048:temp=0.1"},
  )
  assert out["model"] == "gpt-5"
  assert out["reasoning"] == {"effort": "high"}
  assert out["max_output_tokens"] == 2048
  assert out["temperature"] == 0.1
  assert "max_tokens" not in out
  assert "reasoning_effort" not in out


def test_passthrough_when_no_at_suffix():
  handler = OpenRouter(env={"OPENROUTER_API_KEY": "or-key"})
  raw = b'{"model": "deepseek/deepseek-v4-flash:floor", "temperature": 0.7}'
  _, _, _, up_content = handler.build_upstream_request(
    method="POST",
    path="chat/completions",
    body=raw,
    content_type="application/json",
  )
  assert up_content is raw


@pytest.mark.parametrize(
  "bad_model",
  [
    "@temp=0.2",
    "gpt-5@",
    "gpt-5@temp=0.2:",
    "gpt-5@=1",
    "gpt-5@temp=nan",
    "gpt-5@reasoning=1024",
  ],
)
def test_invalid_model_specs_raise_bad_request(bad_model):
  handler = OpenAI(env={"OPENAI_API_KEY": "oa-key"})
  with pytest.raises(BadRequestError):
    _post_json(handler, "chat/completions", {"model": bad_model})


def test_end_to_end_proxy_rewrites_body_and_returns_400_on_invalid_spec():
  transport = _CapturingTransport()
  client = httpx.Client(transport=transport, follow_redirects=False)
  env = {
    "OPENROUTER_API_KEY": "or-secret",
    "OPENAI_API_KEY": "oa-secret",
  }
  with create_default_proxy(env=env, client=client) as proxy:
    resp_or = httpx.post(
      f"http://127.0.0.1:{proxy.port}/openrouter/chat/completions",
      json={"model": "deepseek/deepseek-v4-flash:floor@reasoning=high:temp=0.3"},
    )
    assert resp_or.status_code == 200

    resp_oa = httpx.post(
      f"http://127.0.0.1:{proxy.port}/openai/v1/responses",
      json={"model": "gpt-5@reasoning=low:max_tokens=512"},
    )
    assert resp_oa.status_code == 200

    resp_bad = httpx.post(
      f"http://127.0.0.1:{proxy.port}/openai/chat/completions",
      json={"model": "gpt-5@"},
    )
    assert resp_bad.status_code == 400

  assert len(transport.requests) == 2
  or_req, or_body = transport.requests[0]
  assert or_req.headers["content-length"] == str(len(or_body))
  assert json.loads(or_body) == {
    "model": "deepseek/deepseek-v4-flash:floor",
    "reasoning": {"effort": "high"},
    "temperature": 0.3,
  }

  oa_req, oa_body = transport.requests[1]
  assert oa_req.url.path == "/v1/responses"
  assert json.loads(oa_body) == {
    "model": "gpt-5",
    "reasoning": {"effort": "low"},
    "max_output_tokens": 512,
  }
