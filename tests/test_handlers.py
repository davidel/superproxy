"""Tests for handler registry, env resolution, and route normalization."""

from superproxy.handler import build_registry
import superproxy.handlers
from superproxy.policy import RWUrlFilter

assert superproxy.handlers.HANDLERS_LOADED


def test_all_thirteen_handlers_enable_with_env():
  env = {
    "OPENROUTER_API_KEY": "or-key",
    "OPENAI_API_KEY": "oa-key",
    "ANTHROPIC_API_KEY": "an-key",
    "SERPER_API_KEY": "sp-key",
    "TAVILY_API_KEY": "tv-key",
    "BRAVE_API_KEY": "br-key",
    "BRIGHTDATA_API_KEY": "bd-key",
    "HF_TOKEN": "hf-key",
    "CLOUDFLARE_ACCOUNT_ID": "cf-acc",
    "R2_ACCESS_KEY_ID": "r2-ak",
    "R2_SECRET_ACCESS_KEY": "r2-sk",
    "AWS_ACCESS_KEY_ID": "aws-ak",
    "AWS_SECRET_ACCESS_KEY": "aws-sk",
    "AWS_DEFAULT_REGION": "eu-west-1",
    "ENABLE_GCS_PROXY": "1",
    "ENABLE_GCE_PROXY": "1",
    "GITHUB_TOKEN": "gh-key",
    "WANDB_API_KEY": "wb-key",
  }
  enabled, disabled = build_registry(env, rw_filter=RWUrlFilter("s3://b1/*;gs://b2/*"))
  assert disabled == []
  assert set(enabled) == {
    "openrouter",
    "openai",
    "anthropic",
    "serper",
    "tavily",
    "brave",
    "brightdata",
    "hf",
    "r2",
    "s3",
    "gcs",
    "gce",
    "gcp-billing",
    "ec2",
    "aws-pricing",
    "github",
    "github-git",
    "wandb",
  }
  assert enabled["s3"].UPSTREAM == "https://s3.eu-west-1.amazonaws.com"
  assert enabled["r2"].UPSTREAM == "https://cf-acc.r2.cloudflarestorage.com"
  assert "PUT" in enabled["s3"].ALLOWED_METHODS
  assert "PUT" in enabled["gcs"].ALLOWED_METHODS


def test_s3_skipped_when_credentials_match_r2():
  env = {
    "CLOUDFLARE_ACCOUNT_ID": "cf-acc",
    "R2_ACCESS_KEY_ID": "shared-ak",
    "R2_SECRET_ACCESS_KEY": "shared-sk",
    "AWS_ACCESS_KEY_ID": "shared-ak",
    "AWS_SECRET_ACCESS_KEY": "shared-sk",
  }
  enabled, _ = build_registry(env)
  assert "r2" in enabled
  assert "s3" not in enabled


def test_openai_normalizes_optional_v1_prefix():
  enabled, _ = build_registry({"OPENAI_API_KEY": "oa-key"})
  oa = enabled["openai"]
  assert oa.normalize_path("chat/completions") == "chat/completions"
  assert oa.normalize_path("v1/chat/completions") == "chat/completions"
  assert oa.allows(oa.normalize_path("v1/chat/completions"), "POST")
  assert oa.allows(oa.normalize_path("models"), "GET")
  assert not oa.allows(oa.normalize_path("v1/unknown"), "POST")


def test_fallback_env_vars_for_hf_and_github():
  enabled, _ = build_registry({
    "HUGGING_FACE_HUB_TOKEN": "hf-alt",
    "GH_TOKEN": "gh-alt",
  })
  assert "hf" in enabled
  assert "github" in enabled
  assert "github-git" in enabled
