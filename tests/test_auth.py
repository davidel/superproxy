"""Tests for auth providers and security/policy helpers."""

import io
import json
import os
from unittest.mock import MagicMock, patch

import pytest

from superproxy.auth import (
  BearerTokenProvider,
  GCSAuthProvider,
  HeaderAuthProvider,
  JsonBodyKeyProvider,
  SigV4AuthProvider,
)
from superproxy.policy import BoundedStream, RWUrlFilter, is_allowed_client_ip, scrub_bytes


def test_allowed_and_disallowed_client_ips():
  assert is_allowed_client_ip("127.0.0.1")
  assert is_allowed_client_ip("::1")
  assert is_allowed_client_ip("172.17.0.2")
  assert is_allowed_client_ip("10.0.4.5")
  assert is_allowed_client_ip("192.168.1.100")
  assert not is_allowed_client_ip("8.8.8.8")
  assert not is_allowed_client_ip("1.1.1.1")
  assert not is_allowed_client_ip("invalid_ip")


def test_bearer_token_provider_literal_and_env():
  provider = BearerTokenProvider("hf_secret_token_12345")
  assert provider.get_headers("GET", "https://huggingface.co/api/models") == {
    "Authorization": "Bearer hf_secret_token_12345"
  }
  assert provider.get_secrets() == ["hf_secret_token_12345"]
  assert provider.clean_headers({"Authorization": "Bearer evil", "Accept": "*/*"}) == {"Accept": "*/*"}

  with patch.dict(os.environ, {"CUSTOM_HF_TOKEN": "hf_env_token_abcde"}):
    env_provider = BearerTokenProvider("CUSTOM_HF_TOKEN")
    assert env_provider.get_headers("GET", "https://huggingface.co/api/models") == {
      "Authorization": "Bearer hf_env_token_abcde"
    }
    assert env_provider.get_secrets() == ["hf_env_token_abcde"]


def test_header_auth_provider():
  provider = HeaderAuthProvider(
    headers=lambda: {"x-api-key": "anthropic-secret-123", "anthropic-version": "2023-06-01"},
    secrets=lambda: ["anthropic-secret-123"],
    strip_headers=("x-api-key",),
  )
  headers = provider.get_headers("POST", "https://api.anthropic.com/v1/messages")
  assert headers["x-api-key"] == "anthropic-secret-123"
  assert provider.clean_headers({"X-API-Key": "evil", "Content-Type": "application/json"}) == {
    "Content-Type": "application/json"
  }
  assert provider.get_secrets() == ["anthropic-secret-123"]


def test_json_body_key_provider():
  provider = JsonBodyKeyProvider("tv-secret-123", field_name="api_key")
  extra, body = provider.transform_body(b'{"query": "python"}', "application/json")
  assert extra == {"Content-Type": "application/json"}
  assert json.loads(body) == {"query": "python", "api_key": "tv-secret-123"}
  assert provider.get_secrets() == ["tv-secret-123"]

  with pytest.raises(ValueError):
    provider.transform_body(b"not-json", "text/plain")
  with pytest.raises(ValueError):
    provider.transform_body(b"[1, 2, 3]", "application/json")


def test_sigv4_auth_provider():
  pytest.importorskip("botocore")
  empty_sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  provider = SigV4AuthProvider(
    access_key="AKIAEXAMPLEKEY123",
    secret_key="SKIAEXAMPLESECRETKEY456",
    service="s3",
    region="us-east-1",
  )
  for method in ("GET", "HEAD", "DELETE"):
    headers = provider.get_headers(method, "https://s3.amazonaws.com/my-bucket/file.txt")
    assert "Host" in headers
    assert headers["Authorization"].startswith("AWS4-HMAC-SHA256")
    assert "AKIAEXAMPLEKEY123" in headers["Authorization"]
    assert headers.get("X-Amz-Content-SHA256") == empty_sha256
    assert "x-amz-content-sha256" in headers["Authorization"]

  put_headers = provider.get_headers("PUT", "https://s3.amazonaws.com/my-bucket/file.txt")
  assert put_headers.get("X-Amz-Content-SHA256") == "UNSIGNED-PAYLOAD"
  assert "x-amz-content-sha256" in put_headers["Authorization"]

  signed_provider = SigV4AuthProvider(
    access_key="AKIAEXAMPLEKEY123",
    secret_key="SKIAEXAMPLESECRETKEY456",
    service="s3",
    region="auto",
    use_unsigned_payload=False,
  )
  signed_put = signed_provider.get_headers("PUT", "https://acct.r2.cloudflarestorage.com/bucket/k", body=b"hello")
  assert signed_put.get("X-Amz-Content-SHA256") == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
  assert set(provider.get_secrets()) == {"AKIAEXAMPLEKEY123", "SKIAEXAMPLESECRETKEY456"}


def test_gcs_auth_provider():
  provider = GCSAuthProvider()
  mock_creds = MagicMock()
  mock_creds.valid = True
  mock_creds.token = "ya29.mock_oauth2_token_xyz"
  provider._credentials = mock_creds

  assert provider.get_headers("GET", "https://storage.googleapis.com/b/bucket/o") == {
    "Authorization": "Bearer ya29.mock_oauth2_token_xyz"
  }
  assert provider.get_secrets() == ["ya29.mock_oauth2_token_xyz"]


def test_rw_url_filter():
  empty = RWUrlFilter("")
  assert not empty.is_write_allowed("/s3", "/bucket/key")
  assert not empty.has_gcs_rules()

  flt = RWUrlFilter("s3://my-bucket/*;gs://gcs-bucket/prefix/*")
  assert flt.is_write_allowed("/s3", "/my-bucket/file.txt")
  assert not flt.is_write_allowed("/s3", "/other-bucket/file.txt")
  assert flt.has_gcs_rules()
  assert flt.is_write_allowed("/gcs", "/storage/v1/b/gcs-bucket/o/prefix/obj")
  assert not flt.is_write_allowed("/gcs", "/storage/v1/b/other-bucket/o/obj")


def test_bounded_stream_and_scrub_bytes():
  raw = io.BytesIO(b"hello world extra bytes")
  stream = BoundedStream(raw, 11)
  assert stream.read(5) == b"hello"
  assert stream.read(100) == b" world"
  assert stream.read(10) == b""

  scrubbed = scrub_bytes(b"err: secret-key-1234 leaked", ["secret-key-1234", "ab"])
  assert scrubbed == b"err: *** leaked"
