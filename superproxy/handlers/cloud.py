"""Cloud compute and billing handlers: EC2, AWS Pricing, GCE, GCP Billing."""

import re
import urllib.parse
from typing import Dict, List, Mapping, Optional, Tuple

from superproxy.auth import GCSAuthProvider, SigV4AuthProvider
from superproxy.handler import (
  BadRequestError,
  ForbiddenError,
  Handler,
  register,
  register_extra_builder,
)
from superproxy.handlers.storage import GCS, S3
from superproxy.policy import RWUrlFilter

_AWS_REGION_RE = re.compile(r"^[a-z]{2}(?:-[a-z]+)+-\d+$")
_SAFE_ALIAS_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
_EC2_READ_ACTION_PREFIXES = ("Describe", "Get", "List")


def _sanitize_alias(raw: str) -> str:
  alias = re.sub(r"[^a-z0-9_-]+", "-", raw.strip().lower()).strip("-_")
  if not alias or not _SAFE_ALIAS_RE.match(alias):
    raise ValueError(f"Invalid profile/account alias: {raw!r}")
  return alias


def _parse_aws_credentials(env: Mapping[str, str]) -> Tuple[str, str, str, str, str]:
  """Resolve AWS credentials and region from env, returning (ak, sk, st, profile, region)."""
  cf_account = env.get("CLOUDFLARE_ACCOUNT_ID", "").strip()
  r2_ak = env.get("R2_ACCESS_KEY_ID", "").strip()
  aws_ak = env.get("AWS_ACCESS_KEY_ID", "").strip()
  aws_sk = env.get("AWS_SECRET_ACCESS_KEY", "").strip()
  aws_st = env.get("AWS_SESSION_TOKEN", "").strip()
  aws_profile = env.get("AWS_PROFILE", "").strip()
  aws_region = (
    env.get("AWS_REGION", "").strip()
    or env.get("AWS_DEFAULT_REGION", "").strip()
    or "us-east-1"
  )
  if cf_account and aws_ak and aws_ak == r2_ak:
    return "", "", "", aws_profile, aws_region
  return aws_ak, aws_sk, aws_st, aws_profile, aws_region


def _extract_ec2_action(method: str, query_string: str, body: Optional[bytes]) -> str:
  if body:
    params = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"), keep_blank_values=True)
    actions = params.get("Action")
    if actions and actions[0]:
      return actions[0].strip()
  if query_string:
    params = urllib.parse.parse_qs(query_string, keep_blank_values=True)
    actions = params.get("Action")
    if actions and actions[0]:
      return actions[0].strip()
  if method in ("GET", "HEAD") and not query_string and not body:
    return ""
  return ""


def _is_ec2_read_action(action: str) -> bool:
  return any(action.startswith(prefix) for prefix in _EC2_READ_ACTION_PREFIXES)


@register
class EC2(Handler):
  NAME = "ec2"
  UPSTREAM = "https://ec2.us-east-1.amazonaws.com"
  CONTAINER_ENV_VAR = "AWS_ENDPOINT_URL_EC2"
  ALLOWED_METHODS = frozenset({"GET", "HEAD", "POST"})
  TIMEOUT = (10.0, 60.0)
  PASSTHROUGH_HEADERS = frozenset({"content-type"})

  def __init__(self, *args, ec2_rw_filter: Optional[RWUrlFilter] = None, default_region: str = "us-east-1", **kwargs):
    super().__init__(*args, **kwargs)
    self._ec2_rw_filter = ec2_rw_filter
    self._default_region = default_region

  @classmethod
  def from_env(cls, env: Mapping[str, str], rw_filter: Optional[RWUrlFilter] = None) -> "EC2":
    aws_ak, aws_sk, aws_st, aws_profile, aws_region = _parse_aws_credentials(env)
    if not ((aws_ak and aws_sk) or aws_profile):
      inst = cls(env=env, rw_filter=rw_filter)
      inst._disabled_reason = "missing env AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY or AWS_PROFILE"
      return inst
    provider = SigV4AuthProvider(
      access_key=aws_ak or None,
      secret_key=aws_sk or None,
      session_token=aws_st or None,
      profile_name=aws_profile or None,
      service="ec2",
      region=aws_region,
      use_unsigned_payload=False,
      dynamic_region_from_host=True,
    )
    inst = cls(
      env=env,
      rw_filter=rw_filter,
      upstream=f"https://ec2.{aws_region}.amazonaws.com",
      auth_provider=provider,
      ec2_rw_filter=rw_filter,
      default_region=aws_region,
    )
    inst._key = aws_ak or aws_profile
    return inst

  def needs_buffered_body(self, method: str, path: str, content_type: Optional[str]) -> bool:
    return True

  def _split_region_and_subpath(self, path: str) -> Tuple[str, str]:
    clean = path.lstrip("/")
    if not clean:
      return self._default_region, ""
    head, _, tail = clean.partition("/")
    if _AWS_REGION_RE.match(head):
      return head, tail
    return self._default_region, clean

  def build_upstream_request(
    self,
    method: str,
    path: str,
    query_string: str = "",
    body: Optional[bytes] = None,
    content_type: Optional[str] = None,
    client_headers: Optional[Mapping[str, str]] = None,
  ) -> Tuple[str, str, Dict[str, str], Optional[bytes]]:
    region, clean_subpath = self._split_region_and_subpath(path)
    action = _extract_ec2_action(method, query_string, body)
    if method == "POST" and not action:
      raise BadRequestError("missing EC2 Action parameter")
    if action and not _is_ec2_read_action(action):
      allowed = bool(
        self._ec2_rw_filter is not None
        and self._ec2_rw_filter.is_write_allowed(
          f"/{self.NAME}",
          f"/{region}/{action}",
          f"https://ec2.{region}.amazonaws.com",
        )
      )
      if not allowed:
        raise ForbiddenError("write access denied by policy")

    saved_upstream = self.UPSTREAM
    self.UPSTREAM = f"https://ec2.{region}.amazonaws.com"
    try:
      return super().build_upstream_request(
        method=method,
        path=clean_subpath,
        query_string=query_string,
        body=body,
        content_type=content_type,
        client_headers=client_headers,
      )
    finally:
      self.UPSTREAM = saved_upstream


@register
class AWSPricing(Handler):
  NAME = "aws-pricing"
  UPSTREAM = "https://api.pricing.us-east-1.amazonaws.com"
  CONTAINER_ENV_VAR = "AWS_ENDPOINT_URL_PRICING"
  ALLOWED_METHODS = frozenset({"POST"})
  TIMEOUT = (10.0, 60.0)
  PASSTHROUGH_HEADERS = frozenset({"content-type", "x-amz-target"})

  @classmethod
  def from_env(cls, env: Mapping[str, str], rw_filter: Optional[RWUrlFilter] = None) -> "AWSPricing":
    aws_ak, aws_sk, aws_st, aws_profile, _ = _parse_aws_credentials(env)
    if not ((aws_ak and aws_sk) or aws_profile):
      inst = cls(env=env, rw_filter=rw_filter)
      inst._disabled_reason = "missing env AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY or AWS_PROFILE"
      return inst
    provider = SigV4AuthProvider(
      access_key=aws_ak or None,
      secret_key=aws_sk or None,
      session_token=aws_st or None,
      profile_name=aws_profile or None,
      service="pricing",
      region="us-east-1",
      use_unsigned_payload=False,
    )
    inst = cls(env=env, rw_filter=rw_filter, auth_provider=provider)
    inst._key = aws_ak or aws_profile
    return inst


@register
class GCE(Handler):
  NAME = "gce"
  UPSTREAM = "https://compute.googleapis.com"
  CONTAINER_ENV_VAR = "GCE_ENDPOINT"
  ALLOWED_METHODS = frozenset({"GET", "HEAD"})
  TIMEOUT = (10.0, 60.0)
  PASSTHROUGH_HEADERS = frozenset({"content-type", "x-goog-api-client"})
  SUPPORTS_RW_FILTER = True

  @classmethod
  def from_env(cls, env: Mapping[str, str], rw_filter: Optional[RWUrlFilter] = None) -> "GCE":
    gcp_creds = env.get("GOOGLE_APPLICATION_CREDENTIALS", "").strip()
    if not (gcp_creds or env.get("ENABLE_GCE_PROXY") == "1" or env.get("ENABLE_GCP_PROXY") == "1"):
      inst = cls(env=env, rw_filter=rw_filter)
      inst._disabled_reason = "missing env GOOGLE_APPLICATION_CREDENTIALS or ENABLE_GCE_PROXY=1"
      return inst
    has_rw = bool(rw_filter and rw_filter.patterns)
    scopes = (
      ["https://www.googleapis.com/auth/compute"]
      if (has_rw and rw_filter is not None and rw_filter.has_gce_rules())
      else ["https://www.googleapis.com/auth/compute.readonly"]
    )
    provider = GCSAuthProvider(scopes=scopes)
    inst = cls(env=env, rw_filter=rw_filter, auth_provider=provider)
    inst._key = gcp_creds or "enabled"
    return inst


@register
class GCPBilling(Handler):
  NAME = "gcp-billing"
  UPSTREAM = "https://cloudbilling.googleapis.com"
  CONTAINER_ENV_VAR = "GCP_BILLING_ENDPOINT"
  ALLOWED_METHODS = frozenset({"GET", "HEAD"})
  TIMEOUT = (10.0, 60.0)
  PASSTHROUGH_HEADERS = frozenset({"x-goog-api-client"})

  @classmethod
  def from_env(cls, env: Mapping[str, str], rw_filter: Optional[RWUrlFilter] = None) -> "GCPBilling":
    gcp_creds = env.get("GOOGLE_APPLICATION_CREDENTIALS", "").strip()
    if not (gcp_creds or env.get("ENABLE_GCE_PROXY") == "1" or env.get("ENABLE_GCP_PROXY") == "1"):
      inst = cls(env=env, rw_filter=rw_filter)
      inst._disabled_reason = "missing env GOOGLE_APPLICATION_CREDENTIALS or ENABLE_GCE_PROXY=1"
      return inst
    provider = GCSAuthProvider(scopes=["https://www.googleapis.com/auth/cloud-billing.readonly"])
    inst = cls(env=env, rw_filter=rw_filter, auth_provider=provider)
    inst._key = gcp_creds or "enabled"
    return inst


def _build_multi_cloud_handlers(
  env: Mapping[str, str],
  rw_filter: Optional[RWUrlFilter] = None,
) -> Tuple[Dict[str, Handler], List[Tuple[str, str]]]:
  enabled: Dict[str, Handler] = {}
  disabled: List[Tuple[str, str]] = []

  raw_aws_profiles = env.get("SUPERPROXY_AWS_PROFILES", "").strip()
  if raw_aws_profiles:
    aws_region = (
      env.get("AWS_REGION", "").strip()
      or env.get("AWS_DEFAULT_REGION", "").strip()
      or "us-east-1"
    )
    s3_host = f"https://s3.{aws_region}.amazonaws.com" if aws_region != "us-east-1" else "https://s3.amazonaws.com"
    for item in raw_aws_profiles.split(";"):
      part = item.strip()
      if not part:
        continue
      if "=" in part:
        raw_alias, profile_name = part.split("=", 1)
      else:
        raw_alias, profile_name = part, part
      profile_name = profile_name.strip()
      alias = _sanitize_alias(raw_alias)

      ec2_inst = EC2(
        env=env,
        rw_filter=rw_filter,
        upstream=f"https://ec2.{aws_region}.amazonaws.com",
        auth_provider=SigV4AuthProvider(
          profile_name=profile_name,
          service="ec2",
          region=aws_region,
          use_unsigned_payload=False,
          dynamic_region_from_host=True,
        ),
        ec2_rw_filter=rw_filter,
        default_region=aws_region,
      )
      ec2_inst.NAME = f"ec2-{alias}"
      ec2_inst._key = profile_name
      enabled[ec2_inst.NAME] = ec2_inst

      pricing_inst = AWSPricing(
        env=env,
        rw_filter=rw_filter,
        auth_provider=SigV4AuthProvider(
          profile_name=profile_name,
          service="pricing",
          region="us-east-1",
          use_unsigned_payload=False,
        ),
      )
      pricing_inst.NAME = f"aws-pricing-{alias}"
      pricing_inst._key = profile_name
      enabled[pricing_inst.NAME] = pricing_inst

      s3_inst = S3(
        env=env,
        rw_filter=rw_filter,
        upstream=s3_host,
        auth_provider=SigV4AuthProvider(
          profile_name=profile_name,
          service="s3",
          region=aws_region,
        ),
      )
      s3_inst.NAME = f"s3-{alias}"
      s3_inst._key = profile_name
      enabled[s3_inst.NAME] = s3_inst

  raw_gcp_accounts = env.get("SUPERPROXY_GCP_ACCOUNTS", "").strip()
  if raw_gcp_accounts:
    has_rw = bool(rw_filter and rw_filter.patterns)
    gce_scopes = (
      ["https://www.googleapis.com/auth/compute"]
      if (has_rw and rw_filter is not None and rw_filter.has_gce_rules())
      else ["https://www.googleapis.com/auth/compute.readonly"]
    )
    gcs_scopes = (
      ["https://www.googleapis.com/auth/devstorage.read_write"]
      if (has_rw and rw_filter is not None and rw_filter.has_gcs_rules())
      else ["https://www.googleapis.com/auth/devstorage.read_only"]
    )
    for item in raw_gcp_accounts.split(";"):
      part = item.strip()
      if not part:
        continue
      if "=" not in part:
        raise ValueError(f"SUPERPROXY_GCP_ACCOUNTS entries must be alias=path: {part!r}")
      raw_alias, sa_path = part.split("=", 1)
      alias = _sanitize_alias(raw_alias)
      sa_path = sa_path.strip()

      gce_inst = GCE(
        env=env,
        rw_filter=rw_filter,
        auth_provider=GCSAuthProvider(scopes=gce_scopes, credentials_file=sa_path),
      )
      gce_inst.NAME = f"gce-{alias}"
      gce_inst._key = sa_path
      enabled[gce_inst.NAME] = gce_inst

      billing_inst = GCPBilling(
        env=env,
        rw_filter=rw_filter,
        auth_provider=GCSAuthProvider(
          scopes=["https://www.googleapis.com/auth/cloud-billing.readonly"],
          credentials_file=sa_path,
        ),
      )
      billing_inst.NAME = f"gcp-billing-{alias}"
      billing_inst._key = sa_path
      enabled[billing_inst.NAME] = billing_inst

      gcs_inst = GCS(
        env=env,
        rw_filter=rw_filter,
        auth_provider=GCSAuthProvider(scopes=gcs_scopes, credentials_file=sa_path),
      )
      gcs_inst.NAME = f"gcs-{alias}"
      gcs_inst._key = sa_path
      enabled[gcs_inst.NAME] = gcs_inst

  return enabled, disabled


register_extra_builder(_build_multi_cloud_handlers)
