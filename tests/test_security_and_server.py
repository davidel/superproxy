"""End-to-end security and server lifecycle tests against MockTransport."""

import json

import httpx

from superproxy.cli import main as cli_main
from superproxy.server import create_default_proxy


class _CapturingTransport(httpx.BaseTransport):
  """Returns canned responses and records outgoing upstream requests."""

  def __init__(self, factory):
    self.requests = []
    self._factory = factory

  def handle_request(self, request):
    self.requests.append(request)
    return self._factory(request)


def _key_echo_factory(request):
  echoed = {
    "method": request.method,
    "url": str(request.url),
    "headers": dict(request.headers),
    "body": request.read().decode("utf-8", "replace"),
  }
  return httpx.Response(200, json=echoed, headers={"Content-Type": "application/json"})


def test_security_invariants_end_to_end():
  transport = _CapturingTransport(_key_echo_factory)
  client = httpx.Client(transport=transport, follow_redirects=False)
  env = {
    "SERPER_API_KEY": "sk-serper-secret",
    "TAVILY_API_KEY": "tv-tavily-secret",
    "OPENAI_API_KEY": "oa-openai-secret",
    "ANTHROPIC_API_KEY": "an-anthropic-secret",
    "WANDB_API_KEY": "wb-wandb-secret",
  }
  with create_default_proxy(env=env, client=client) as proxy:
    # /healthz lists enabled handlers
    hz = httpx.get(f"{proxy.url}/healthz")
    assert hz.status_code == 200
    assert set(hz.json()["handlers"]) == {"anthropic", "openai", "serper", "tavily", "wandb"}

    # Client headers never leak upstream; response secrets are scrubbed
    resp = httpx.post(
      f"{proxy.url}/serper/search",
      json={"q": "hello"},
      headers={
        "Authorization": "Bearer attacker",
        "X-API-KEY": "attacker",
        "X-Custom-Evil": "leak",
      },
    )
    assert resp.status_code == 200
    sent = transport.requests[-1]
    assert sent.headers.get("x-api-key") == "sk-serper-secret"
    assert sent.headers.get("authorization") is None
    assert sent.headers.get("x-custom-evil") is None
    assert "sk-serper-secret" not in resp.text
    assert "***" in resp.text

    # Tavily body injection + malformed body -> 404
    tv_ok = httpx.post(f"{proxy.url}/tavily/search", json={"query": "python"})
    assert tv_ok.status_code == 200
    assert json.loads(transport.requests[-1].read())["api_key"] == "tv-tavily-secret"
    assert "tv-tavily-secret" not in tv_ok.text

    tv_bad = httpx.post(f"{proxy.url}/tavily/search", content=b"not-json", headers={"Content-Type": "text/plain"})
    assert tv_bad.status_code == 404

    # OpenAI accepts both /openai/chat/completions and /openai/v1/chat/completions
    oa1 = httpx.post(f"{proxy.url}/openai/chat/completions", json={"model": "gpt", "messages": []})
    oa2 = httpx.post(f"{proxy.url}/openai/v1/chat/completions", json={"model": "gpt", "messages": []})
    assert oa1.status_code == 200
    assert oa2.status_code == 200
    assert str(transport.requests[-2].url) == "https://api.openai.com/v1/chat/completions"
    assert str(transport.requests[-1].url) == "https://api.openai.com/v1/chat/completions"

    # Unknown handler, disallowed path, wrong method -> uniform 404
    assert httpx.get(f"{proxy.url}/unknown/path").status_code == 404
    assert httpx.post(f"{proxy.url}/openai/admin/users", json={}).status_code == 404
    assert httpx.get(f"{proxy.url}/serper/search").status_code == 404

    # Container env and redaction patterns
    c_env = proxy.get_container_env()
    assert c_env["OPENAI_BASE_URL"] == f"http://host.docker.internal:{proxy.port}/openai"
    assert c_env["ANTHROPIC_BASE_URL"] == f"http://host.docker.internal:{proxy.port}/anthropic"
    assert "sk-serper-secret" in proxy.get_redaction_patterns()


def test_redirect_policies_none_vs_same_origin():
  def _redirect_factory(request):
    url = str(request.url)
    if "step1" in url:
      return httpx.Response(302, headers={"Location": "https://huggingface.co/step2"})
    if "step2" in url:
      return httpx.Response(302, headers={"Location": "https://cdn.example.com/blob"})
    return httpx.Response(302, headers={"Location": "https://evil.example/steal"})

  transport = _CapturingTransport(_redirect_factory)
  client = httpx.Client(transport=transport, follow_redirects=False)
  env = {"OPENROUTER_API_KEY": "or-secret", "HF_TOKEN": "hf-secret"}

  with create_default_proxy(env=env, client=client) as proxy:
    # OpenRouter: never follows redirects
    r_or = httpx.post(f"{proxy.url}/openrouter/chat/completions", json={"model": "x"}, follow_redirects=False)
    assert r_or.status_code == 302
    assert r_or.headers["location"] == "https://evil.example/steal"

    # HuggingFace: follows same-origin (step1 -> step2), stops at cross-origin (cdn.example.com)
    r_hf = httpx.get(f"{proxy.url}/hf/step1", follow_redirects=False)
    assert r_hf.status_code == 302
    assert r_hf.headers["location"] == "https://cdn.example.com/blob"
    assert len(transport.requests) == 3  # 1 openrouter + 2 hf hops


def test_rw_url_filter_enforced_on_storage():
  transport = _CapturingTransport(_key_echo_factory)
  client = httpx.Client(transport=transport, follow_redirects=False)
  env = {
    "AWS_ACCESS_KEY_ID": "AKIAEXAMPLE123",
    "AWS_SECRET_ACCESS_KEY": "SKIAEXAMPLE456",
  }
  with create_default_proxy(env=env, rw_urls="s3://allowed-bucket/*", client=client) as proxy:
    denied = httpx.put(f"{proxy.url}/s3/blocked-bucket/obj.txt", content=b"data")
    assert denied.status_code == 403

    allowed = httpx.put(f"{proxy.url}/s3/allowed-bucket/obj.txt", content=b"data")
    assert allowed.status_code == 200
    assert transport.requests[-1].headers["authorization"].startswith("AWS4-HMAC-SHA256")


def test_binary_streaming_passthrough():
  payload = b"\x00\x01\x02\x03" * 4096

  def _bin_factory(request):
    return httpx.Response(
      200,
      content=payload,
      headers={"Content-Type": "application/octet-stream", "Content-Length": str(len(payload))},
    )

  transport = _CapturingTransport(_bin_factory)
  client = httpx.Client(transport=transport, follow_redirects=False)
  with create_default_proxy(env={"HF_TOKEN": "hf-secret"}, client=client) as proxy:
    resp = httpx.get(f"{proxy.url}/hf/org/repo/resolve/main/weights.bin")
    assert resp.status_code == 200
    assert resp.content == payload


def test_cli_list_handlers(capsys, monkeypatch):
  monkeypatch.setenv("OPENAI_API_KEY", "oa-test")
  rc = cli_main(["--list-handlers"])
  assert rc == 0
  out = capsys.readouterr().out
  assert "enabled:  openai" in out
