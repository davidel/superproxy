"""Developer and experiment-tracking handlers: GitHub and Weights & Biases."""

import base64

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
