"""superproxy: local credential-injecting proxy for sandboxed agents and containers."""

from superproxy.auth import (
  AuthProvider,
  BearerTokenProvider,
  GCSAuthProvider,
  HeaderAuthProvider,
  JsonBodyKeyProvider,
  SigV4AuthProvider,
)
from superproxy.handler import Handler, build_registry, register, unregister
from superproxy.policy import BoundedStream, RWUrlFilter, is_allowed_client_ip, scrub_bytes
from superproxy.server import SuperProxy, create_default_proxy

__all__ = [
  "AuthProvider",
  "BearerTokenProvider",
  "BoundedStream",
  "GCSAuthProvider",
  "Handler",
  "HeaderAuthProvider",
  "JsonBodyKeyProvider",
  "RWUrlFilter",
  "SigV4AuthProvider",
  "SuperProxy",
  "build_registry",
  "create_default_proxy",
  "is_allowed_client_ip",
  "register",
  "scrub_bytes",
  "unregister",
]
