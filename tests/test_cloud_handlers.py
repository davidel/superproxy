"""Tests for EC2, AWS Pricing, GCE, GCP Billing, and multi-profile/account handlers."""

from contextlib import contextmanager
from unittest.mock import MagicMock

import httpx
import pytest

from superproxy.handler import BadRequestError, ForbiddenError, build_registry
import superproxy.handlers
from superproxy.policy import RWUrlFilter
from superproxy.server import create_default_proxy

assert superproxy.handlers.HANDLERS_LOADED


def _fake_stream_client(captured):
  @contextmanager
  def _stream(method, url, headers=None, content=None, timeout=None, follow_redirects=False):
    captured.append({
      "method": method,
      "url": url,
      "headers": dict(headers or {}),
      "content": content,
    })
    yield httpx.Response(200, json={"ok": True}, headers={"Content-Type": "application/json"})

  client = MagicMock(spec=httpx.Client)
  client.stream = _stream
  return client


def test_ec2_read_only_and_multi_region():
  pytest.importorskip("botocore")
  env = {
    "AWS_ACCESS_KEY_ID": "AKIAEXAMPLEKEY123",
    "AWS_SECRET_ACCESS_KEY": "SKIAEXAMPLESECRETKEY456",
    "AWS_DEFAULT_REGION": "us-east-1",
  }
  enabled, _ = build_registry(env)
  ec2 = enabled["ec2"]

  method, url, headers, body = ec2.build_upstream_request(
    "POST",
    "",
    body=b"Action=DescribeInstances&Version=2016-11-15",
    content_type="application/x-www-form-urlencoded",
  )
  assert method == "POST"
  assert url == "https://ec2.us-east-1.amazonaws.com"
  assert "/us-east-1/ec2/aws4_request" in headers["Authorization"]
  assert body == b"Action=DescribeInstances&Version=2016-11-15"

  # Dynamic region in path overrides default region for both URL and SigV4 signing.
  _, url_west, headers_west, _ = ec2.build_upstream_request(
    "POST",
    "us-west-2",
    body=b"Action=DescribeInstanceTypes&Version=2016-11-15",
    content_type="application/x-www-form-urlencoded",
  )
  assert url_west == "https://ec2.us-west-2.amazonaws.com"
  assert "/us-west-2/ec2/aws4_request" in headers_west["Authorization"]

  with pytest.raises(ForbiddenError):
    ec2.build_upstream_request(
      "POST",
      "",
      body=b"Action=RunInstances&MinCount=1&MaxCount=1",
      content_type="application/x-www-form-urlencoded",
    )

  with pytest.raises(BadRequestError):
    ec2.build_upstream_request("POST", "", body=b"Version=2016-11-15")


def test_ec2_write_allowed_with_rw_filter():
  pytest.importorskip("botocore")
  env = {
    "AWS_ACCESS_KEY_ID": "AKIAEXAMPLEKEY123",
    "AWS_SECRET_ACCESS_KEY": "SKIAEXAMPLESECRETKEY456",
    "AWS_DEFAULT_REGION": "us-east-1",
  }
  enabled, _ = build_registry(env, rw_filter=RWUrlFilter("ec2://us-west-2/*"))
  ec2 = enabled["ec2"]

  _, url, _, _ = ec2.build_upstream_request(
    "POST",
    "us-west-2",
    body=b"Action=RunInstances&MinCount=1&MaxCount=1",
    content_type="application/x-www-form-urlencoded",
  )
  assert url == "https://ec2.us-west-2.amazonaws.com"

  with pytest.raises(ForbiddenError):
    ec2.build_upstream_request(
      "POST",
      "us-east-1",
      body=b"Action=RunInstances&MinCount=1&MaxCount=1",
      content_type="application/x-www-form-urlencoded",
    )


def test_aws_pricing_handler():
  pytest.importorskip("botocore")
  env = {
    "AWS_ACCESS_KEY_ID": "AKIAEXAMPLEKEY123",
    "AWS_SECRET_ACCESS_KEY": "SKIAEXAMPLESECRETKEY456",
  }
  enabled, _ = build_registry(env)
  pricing = enabled["aws-pricing"]
  assert not pricing.allows("", "GET")
  assert pricing.allows("", "POST")

  _, url, headers, _ = pricing.build_upstream_request(
    "POST",
    "",
    body=b'{"ServiceCode": "AmazonEC2"}',
    content_type="application/x-amz-json-1.1",
    client_headers={"X-Amz-Target": "AWSPriceListService.GetProducts"},
  )
  assert url == "https://api.pricing.us-east-1.amazonaws.com"
  assert headers["X-Amz-Target"] == "AWSPriceListService.GetProducts"
  assert "/us-east-1/pricing/aws4_request" in headers["Authorization"]


def test_gce_and_gcp_billing_handlers():
  env = {"ENABLE_GCE_PROXY": "1"}
  enabled_ro, _ = build_registry(env)
  gce_ro = enabled_ro["gce"]
  billing = enabled_ro["gcp-billing"]

  assert gce_ro.auth_provider.scopes == ["https://www.googleapis.com/auth/compute.readonly"]
  assert billing.auth_provider.scopes == ["https://www.googleapis.com/auth/cloud-billing.readonly"]
  assert gce_ro.allows("compute/v1/projects/p1/zones/us-central1-a/instances", "GET")
  assert not gce_ro.allows("compute/v1/projects/p1/zones/us-central1-a/instances", "POST")

  enabled_rw, _ = build_registry(env, rw_filter=RWUrlFilter("gce://my-proj/*"))
  gce_rw = enabled_rw["gce"]
  assert gce_rw.auth_provider.scopes == ["https://www.googleapis.com/auth/compute"]
  assert gce_rw.allows("compute/v1/projects/my-proj/zones/us-central1-a/instances", "POST")
  assert gce_rw.is_write_allowed("compute/v1/projects/my-proj/zones/us-central1-a/instances")
  assert not gce_rw.is_write_allowed("compute/v1/projects/other-proj/zones/us-central1-a/instances")


def test_multi_aws_profiles_and_gcp_accounts():
  env = {
    "SUPERPROXY_AWS_PROFILES": "dev;team-b=aws-prod",
    "AWS_DEFAULT_REGION": "eu-west-1",
    "SUPERPROXY_GCP_ACCOUNTS": "alpha=/tmp/alpha.json;beta=/tmp/beta.json",
  }
  enabled, _ = build_registry(env)

  for alias in ("dev", "team-b"):
    assert f"ec2-{alias}" in enabled
    assert f"aws-pricing-{alias}" in enabled
    assert f"s3-{alias}" in enabled
  assert enabled["ec2-dev"].auth_provider._profile_name == "dev"
  assert enabled["ec2-team-b"].auth_provider._profile_name == "aws-prod"

  for alias, path in (("alpha", "/tmp/alpha.json"), ("beta", "/tmp/beta.json")):
    assert f"gce-{alias}" in enabled
    assert f"gcp-billing-{alias}" in enabled
    assert f"gcs-{alias}" in enabled
    assert enabled[f"gce-{alias}"].auth_provider._credentials_file == path
    assert enabled[f"gcp-billing-{alias}"].auth_provider._credentials_file == path
    assert enabled[f"gcs-{alias}"].auth_provider._credentials_file == path


def test_http_roundtrip_ec2_and_gce():
  pytest.importorskip("botocore")
  captured = []
  client = _fake_stream_client(captured)
  env = {
    "AWS_ACCESS_KEY_ID": "AKIAEXAMPLEKEY123",
    "AWS_SECRET_ACCESS_KEY": "SKIAEXAMPLESECRETKEY456",
    "AWS_DEFAULT_REGION": "us-east-1",
    "ENABLE_GCE_PROXY": "1",
  }
  with create_default_proxy(env=env, client=client) as proxy:
    mock_creds = MagicMock()
    mock_creds.valid = True
    mock_creds.token = "ya29.gce_mock_token_1234"
    proxy.handlers["gce"].auth_provider._credentials = mock_creds

    resp_ro = httpx.post(
      f"{proxy.url}/ec2/us-west-2",
      data={"Action": "DescribeInstances", "Version": "2016-11-15"},
    )
    assert resp_ro.status_code == 200
    assert captured[-1]["url"] == "https://ec2.us-west-2.amazonaws.com"

    resp_denied = httpx.post(
      f"{proxy.url}/ec2",
      data={"Action": "RunInstances", "MinCount": "1", "MaxCount": "1"},
    )
    assert resp_denied.status_code == 403

    resp_gce = httpx.get(
      f"{proxy.url}/gce/compute/v1/projects/my-proj/zones/us-central1-a/instances",
      headers={"Authorization": "Bearer dummy"},
    )
    assert resp_gce.status_code == 200
    assert captured[-1]["url"] == "https://compute.googleapis.com/compute/v1/projects/my-proj/zones/us-central1-a/instances"
    assert captured[-1]["headers"]["Authorization"] == "Bearer ya29.gce_mock_token_1234"
