"""Additional E2E tests for remaining handlers, timeouts, IP ACL, streaming, and logging."""

import base64
import logging
from unittest.mock import MagicMock, patch

import httpx
import pytest

from superproxy.auth import BearerTokenProvider
from superproxy.handler import Handler
from superproxy.logging_setup import setup_logging
from superproxy.server import SuperProxy, create_default_proxy


class _CapturingTransport(httpx.BaseTransport):

  def __init__(self, factory):
    self.requests = []
    self._factory = factory

  def handle_request(self, request):
    self.requests.append(request)
    return self._factory(request)


def _echo_factory(request):
  return httpx.Response(
    200,
    json={
      "method": request.method,
      "url": str(request.url),
      "headers": dict(request.headers),
      "body": request.read().decode("utf-8", "replace"),
    },
    headers={"Content-Type": "application/json"},
  )


def test_remaining_handlers_e2e():
  transport = _CapturingTransport(_echo_factory)
  client = httpx.Client(transport=transport, follow_redirects=False)
  env = {
    "ANTHROPIC_API_KEY": "an-secret-key",
    "BRAVE_API_KEY": "br-secret-key",
    "BRIGHTDATA_API_KEY": "bd-secret-key",
    "GITHUB_TOKEN": "gh-secret-key",
    "WANDB_API_KEY": "wb-secret-key",
    "CLOUDFLARE_ACCOUNT_ID": "cf-acc",
    "R2_ACCESS_KEY_ID": "r2-ak-1234",
    "R2_SECRET_ACCESS_KEY": "r2-sk-5678",
  }
  with create_default_proxy(env=env, rw_urls="r2://allowed-bucket/*", client=client) as proxy:
    # Anthropic: injects x-api-key and defaults/passthroughs anthropic-version
    r_an = httpx.post(
      f"{proxy.url}/anthropic/v1/messages",
      json={"model": "claude"},
      headers={"anthropic-beta": "prompt-caching-2024-07-31", "x-api-key": "attacker"},
    )
    assert r_an.status_code == 200
    sent_an = transport.requests[-1]
    assert sent_an.headers["x-api-key"] == "an-secret-key"
    assert sent_an.headers["anthropic-version"] == "2023-06-01"
    assert sent_an.headers["anthropic-beta"] == "prompt-caching-2024-07-31"

    # Brave: X-Subscription-Token + query string preserved
    r_br = httpx.get(f"{proxy.url}/brave/res/search?q=superproxy&count=5")
    assert r_br.status_code == 200
    sent_br = transport.requests[-1]
    assert sent_br.headers["x-subscription-token"] == "br-secret-key"
    assert str(sent_br.url) == "https://api.search.brave.com/res/search?q=superproxy&count=5"

    # BrightData: Bearer token
    r_bd = httpx.post(f"{proxy.url}/brightdata/request", json={"zone": "serp"})
    assert r_bd.status_code == 200
    assert transport.requests[-1].headers["authorization"] == "Bearer bd-secret-key"

    # GitHub: Bearer token + GET/HEAD only
    r_gh = httpx.get(f"{proxy.url}/github/repos/octocat/hello-world")
    assert r_gh.status_code == 200
    assert transport.requests[-1].headers["authorization"] == "Bearer gh-secret-key"
    assert httpx.post(f"{proxy.url}/github/repos/octocat/hello-world", json={}).status_code == 404

    # WandB: Basic auth base64("api:<key>")
    r_wb = httpx.post(f"{proxy.url}/wandb/graphql", json={"query": "{}"})
    assert r_wb.status_code == 200
    expected_basic = base64.b64encode(b"api:wb-secret-key").decode("utf-8")
    assert transport.requests[-1].headers["authorization"] == f"Basic {expected_basic}"
    assert "wb-secret-key" not in r_wb.text

    # R2: SigV4 + RWUrlFilter
    pytest.importorskip("botocore")
    assert httpx.put(f"{proxy.url}/r2/other-bucket/k", content=b"x").status_code == 403
    r_r2 = httpx.put(f"{proxy.url}/r2/allowed-bucket/k", content=b"streaming-data")
    assert r_r2.status_code == 200
    assert transport.requests[-1].headers["authorization"].startswith("AWS4-HMAC-SHA256")
    assert r_r2.json()["body"] == "streaming-data"


def test_gcs_handler_e2e():
  transport = _CapturingTransport(_echo_factory)
  client = httpx.Client(transport=transport, follow_redirects=False)
  with create_default_proxy(
    env={"ENABLE_GCS_PROXY": "1"},
    rw_urls="gs://gcs-rw-bucket/*",
    client=client,
  ) as proxy:
    mock_creds = MagicMock()
    mock_creds.valid = True
    mock_creds.token = "ya29.gcs-mock-token"
    proxy.handlers["gcs"].auth_provider._credentials = mock_creds

    assert httpx.put(f"{proxy.url}/gcs/storage/v1/b/ro-bucket/o/file", content=b"x").status_code == 403
    r_ok = httpx.put(f"{proxy.url}/gcs/storage/v1/b/gcs-rw-bucket/o/file", content=b"gcs-payload")
    assert r_ok.status_code == 200
    assert transport.requests[-1].headers["authorization"] == "Bearer ya29.gcs-mock-token"
    assert "ya29.gcs-mock-token" not in r_ok.text


def test_head_request_and_upstream_502():
  def _err_factory(request):
    if "fail" in str(request.url):
      raise httpx.ConnectError("connection refused", request=request)
    return httpx.Response(200, content=b"", headers={"Content-Length": "123", "Content-Type": "application/json"})

  transport = _CapturingTransport(_err_factory)
  client = httpx.Client(transport=transport, follow_redirects=False)
  with create_default_proxy(env={"HF_TOKEN": "hf-secret"}, client=client) as proxy:
    r_head = httpx.head(f"{proxy.url}/hf/org/model/resolve/main/config.json")
    assert r_head.status_code == 200
    assert r_head.content == b""

    r_502 = httpx.get(f"{proxy.url}/hf/fail")
    assert r_502.status_code == 502
    assert r_502.json() == {"error": "upstream unreachable"}


def test_timeout_env_overrides_and_validation(monkeypatch):
  transport = _CapturingTransport(_echo_factory)
  client = httpx.Client(transport=transport, follow_redirects=False)
  with create_default_proxy(env={"SERPER_API_KEY": "sp-key"}, client=client) as proxy:
    monkeypatch.setenv("SUPERPROXY_CONNECT_TIMEOUT_S", "2.5")
    monkeypatch.setenv("SUPERPROXY_READ_TIMEOUT_S", "15.0")
    r_ok = httpx.post(f"{proxy.url}/serper/search", json={"q": "test"})
    assert r_ok.status_code == 200

    monkeypatch.setenv("SUPERPROXY_READ_TIMEOUT_S", "-1")
    r_bad = httpx.post(f"{proxy.url}/serper/search", json={"q": "test"})
    assert r_bad.status_code == 500


def test_enforce_client_ip_and_custom_route_filters():
  transport = _CapturingTransport(_echo_factory)
  client = httpx.Client(transport=transport, follow_redirects=False)
  proxy = SuperProxy(bind_host="127.0.0.1", port=0, client=client, enforce_client_ip=True)

  class _CustomHandler(Handler):
    NAME = "custom"
    UPSTREAM = "https://example.invalid"

  custom = _CustomHandler(
    auth_provider=BearerTokenProvider("custom-tok"),
    allowed_methods=frozenset({"GET"}),
    path_filter=lambda p: not p.startswith("/admin"),
    path_rewriter=lambda p: "/v2" + p,
  )
  proxy.add_handler(custom)

  with proxy:
    assert httpx.get(f"{proxy.url}/custom/admin/secret").status_code == 403
    r_ok = httpx.get(f"{proxy.url}/custom/items")
    assert r_ok.status_code == 200
    assert str(transport.requests[-1].url) == "https://example.invalid/v2/items"

    with patch("superproxy.server.is_allowed_client_ip", return_value=False):
      r_denied = httpx.get(f"{proxy.url}/custom/items")
      assert r_denied.status_code == 403


def test_logging_never_logs_bodies(tmp_path):
  log_file = tmp_path / "proxy.log"
  setup_logging(log_level="debug0", log_file=str(log_file))
  transport = _CapturingTransport(_echo_factory)
  client = httpx.Client(transport=transport, follow_redirects=False)

  with create_default_proxy(env={"SERPER_API_KEY": "sp-secret-999"}, client=client) as proxy:
    r = httpx.post(f"{proxy.url}/serper/search", json={"q": "TOP_SECRET_QUERY_STRING"})
    assert r.status_code == 200

  for h in logging.getLogger("superproxy").handlers:
    h.flush()
  log_text = log_file.read_text(encoding="utf-8")
  assert "serper/search POST -> 200" in log_text
  assert "TOP_SECRET_QUERY_STRING" not in log_text
  assert "sp-secret-999" not in log_text
