"""Developer and experiment-tracking handlers: GitHub, GitHub Git, and Weights & Biases."""

import base64
from typing import Dict, Mapping, Optional, Tuple

from superproxy.auth import HeaderAuthProvider
from superproxy.handler import Handler, register


@register
class GitHub(Handler):
  NAME = "github"
  UPSTREAM = "https://api.github.com"
  AUTH_ENV = ("GITHUB_TOKEN", "GH_TOKEN")
  CONTAINER_ENV_VAR = "GITHUB_API_URL"
  ALLOWED_METHODS = frozenset({"GET", "HEAD"})
  TIMEOUT = (10.0, 30.0)
  PASSTHROUGH_HEADERS = frozenset({"accept", "if-none-match"})


@register
class GitHubGit(Handler):
  """Read-only Git Smart HTTP proxy for github.com (clone/fetch/ls-remote)."""

  NAME = "github-git"
  UPSTREAM = "https://github.com"
  AUTH_ENV = ("GITHUB_TOKEN", "GH_TOKEN")
  ALLOWED_METHODS = frozenset({"GET", "HEAD", "POST"})
  TIMEOUT = (10.0, 300.0)
  PASSTHROUGH_HEADERS = frozenset({
    "accept",
    "accept-encoding",
    "content-encoding",
    "git-protocol",
    "user-agent",
  })

  def _build_auth_provider(self):
    key = self._key
    basic_val = base64.b64encode(f"x-access-token:{key}".encode("utf-8")).decode("utf-8")
    return HeaderAuthProvider(
      headers=lambda: {"Authorization": f"Basic {basic_val}"},
      secrets=lambda: [key],
      strip_headers=("authorization",),
    )

  def allows(self, path: str, method: str) -> bool:
    if method not in self.ALLOWED_METHODS:
      return False
    parts = [p for p in path.split("/") if p]
    if any(p in (".", "..") for p in parts):
      return False
    if method in ("GET", "HEAD") and len(parts) >= 4 and parts[-2:] == ["info", "refs"]:
      return True
    if method == "POST" and len(parts) >= 3 and parts[-1] == "git-upload-pack":
      return True
    return False

  def build_upstream_request(
    self,
    method: str,
    path: str,
    query_string: str = "",
    body: Optional[bytes] = None,
    content_type: Optional[str] = None,
    client_headers: Optional[Mapping[str, str]] = None,
  ) -> Tuple[str, str, Dict[str, str], Optional[bytes]]:
    up_method, up_url, up_headers, up_content = super().build_upstream_request(
      method=method,
      path=path,
      query_string=query_string,
      body=body,
      content_type=content_type,
      client_headers=client_headers,
    )
    has_client_accept = any(k.lower() == "accept" for k in (client_headers or {}))
    if has_client_accept and up_headers.get("Accept") == "application/json":
      up_headers.pop("Accept", None)
    elif not has_client_accept and up_headers.get("Accept") == "application/json":
      up_headers["Accept"] = "*/*"
    return up_method, up_url, up_headers, up_content


@register
class WandB(Handler):
  NAME = "wandb"
  UPSTREAM = "https://api.wandb.ai"
  AUTH_ENV = "WANDB_API_KEY"
  CONTAINER_ENV_VAR = "WANDB_BASE_URL"
  ALLOWED_METHODS = frozenset({"GET", "POST", "HEAD"})
  TIMEOUT = (10.0, 60.0)

  def _build_auth_provider(self):
    key = self._key
    basic_val = base64.b64encode(f"api:{key}".encode("utf-8")).decode("utf-8")
    return HeaderAuthProvider(
      headers=lambda: {"Authorization": f"Basic {basic_val}"},
      secrets=lambda: [key],
      strip_headers=("authorization",),
    )
