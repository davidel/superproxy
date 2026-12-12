"""Cloud storage and model hub handlers: Hugging Face, R2, S3, GCS."""

from typing import Mapping, Optional

from superproxy.auth import GCSAuthProvider, SigV4AuthProvider
from superproxy.handler import Handler, register
from superproxy.policy import RWUrlFilter


@register
class HuggingFace(Handler):
  NAME = "hf"
  UPSTREAM = "https://huggingface.co"
  AUTH_ENV = ("HF_TOKEN", "HUGGING_FACE_HUB_TOKEN")
  CONTAINER_ENV_VAR = "HF_ENDPOINT"
  ALLOWED_METHODS = frozenset({"GET", "HEAD"})
  TIMEOUT = (10.0, 120.0)
  REDIRECT_POLICY = "same_origin"
  PASSTHROUGH_HEADERS = frozenset({"range", "if-none-match", "if-modified-since", "accept"})


@register
class R2(Handler):
  NAME = "r2"
  UPSTREAM = ""
  CONTAINER_ENV_VAR = "AWS_ENDPOINT_URL_S3"
  ALLOWED_METHODS = frozenset({"GET", "HEAD"})
  TIMEOUT = (10.0, 120.0)
  PASSTHROUGH_HEADERS = frozenset({"range", "if-none-match", "if-modified-since", "content-md5"})
  SUPPORTS_RW_FILTER = True

  @classmethod
  def from_env(cls, env: Mapping[str, str], rw_filter: Optional[RWUrlFilter] = None) -> "R2":
    cf_account = env.get("CLOUDFLARE_ACCOUNT_ID", "").strip()
    r2_ak = env.get("R2_ACCESS_KEY_ID", "").strip()
    r2_sk = env.get("R2_SECRET_ACCESS_KEY", "").strip()
    if not (cf_account and r2_ak and r2_sk):
      inst = cls(env=env, rw_filter=rw_filter)
      inst._disabled_reason = "missing env CLOUDFLARE_ACCOUNT_ID/R2_ACCESS_KEY_ID/R2_SECRET_ACCESS_KEY"
      return inst
    provider = SigV4AuthProvider(access_key=r2_ak, secret_key=r2_sk, service="s3", region="auto")
    inst = cls(
      env=env,
      rw_filter=rw_filter,
      upstream=f"https://{cf_account}.r2.cloudflarestorage.com",
      auth_provider=provider,
    )
    inst._key = r2_ak
    return inst


@register
class S3(Handler):
  NAME = "s3"
  UPSTREAM = "https://s3.amazonaws.com"
  CONTAINER_ENV_VAR = "AWS_ENDPOINT_URL"
  ALLOWED_METHODS = frozenset({"GET", "HEAD"})
  TIMEOUT = (10.0, 120.0)
  PASSTHROUGH_HEADERS = frozenset({"range", "if-none-match", "if-modified-since", "content-md5"})
  SUPPORTS_RW_FILTER = True

  @classmethod
  def from_env(cls, env: Mapping[str, str], rw_filter: Optional[RWUrlFilter] = None) -> "S3":
    cf_account = env.get("CLOUDFLARE_ACCOUNT_ID", "").strip()
    r2_ak = env.get("R2_ACCESS_KEY_ID", "").strip()
    aws_ak = env.get("AWS_ACCESS_KEY_ID", "").strip()
    aws_sk = env.get("AWS_SECRET_ACCESS_KEY", "").strip()
    if not (aws_ak and aws_sk):
      inst = cls(env=env, rw_filter=rw_filter)
      inst._disabled_reason = "missing env AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY"
      return inst
    if cf_account and aws_ak == r2_ak:
      inst = cls(env=env, rw_filter=rw_filter)
      inst._disabled_reason = "AWS credentials match R2; using r2 handler"
      return inst
    aws_region = env.get("AWS_DEFAULT_REGION", "us-east-1").strip() or "us-east-1"
    s3_host = f"https://s3.{aws_region}.amazonaws.com" if aws_region != "us-east-1" else "https://s3.amazonaws.com"
    provider = SigV4AuthProvider(access_key=aws_ak, secret_key=aws_sk, service="s3", region=aws_region)
    inst = cls(
      env=env,
      rw_filter=rw_filter,
      upstream=s3_host,
      auth_provider=provider,
    )
    inst._key = aws_ak
    return inst


@register
class GCS(Handler):
  NAME = "gcs"
  UPSTREAM = "https://storage.googleapis.com"
  CONTAINER_ENV_VAR = "STORAGE_EMULATOR_HOST"
  ALLOWED_METHODS = frozenset({"GET", "HEAD"})
  TIMEOUT = (10.0, 120.0)
  PASSTHROUGH_HEADERS = frozenset({"range", "if-none-match", "if-modified-since", "x-upload-content-type"})
  SUPPORTS_RW_FILTER = True

  @classmethod
  def from_env(cls, env: Mapping[str, str], rw_filter: Optional[RWUrlFilter] = None) -> "GCS":
    gcp_creds = env.get("GOOGLE_APPLICATION_CREDENTIALS", "").strip()
    if not (gcp_creds or env.get("ENABLE_GCS_PROXY") == "1"):
      inst = cls(env=env, rw_filter=rw_filter)
      inst._disabled_reason = "missing env GOOGLE_APPLICATION_CREDENTIALS or ENABLE_GCS_PROXY=1"
      return inst
    has_rw = bool(rw_filter and rw_filter.patterns)
    scopes = (
      ["https://www.googleapis.com/auth/devstorage.read_write"]
      if (has_rw and rw_filter is not None and rw_filter.has_gcs_rules())
      else ["https://www.googleapis.com/auth/devstorage.read_only"]
    )
    provider = GCSAuthProvider(scopes=scopes)
    inst = cls(env=env, rw_filter=rw_filter, auth_provider=provider)
    inst._key = gcp_creds or "enabled"
    return inst
