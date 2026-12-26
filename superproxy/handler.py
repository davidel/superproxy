"""Handler contract and registry for superproxy routes."""

from typing import Callable, Dict, FrozenSet, List, Mapping, Optional, Tuple, Union

from superproxy.auth import AuthProvider, BearerTokenProvider
from superproxy.policy import RWUrlFilter

_REGISTRY: Dict[str, type] = {}


class BadRequestError(Exception):
  """Raised when an incoming request fails handler-level validation."""


class ForbiddenError(Exception):
  """Raised when an incoming request is denied by handler-level policy."""


def register(handler_cls):
  """Class decorator to register a handler by NAME."""
  name = handler_cls.NAME
  if not name:
    raise ValueError(f"Handler class {handler_cls!r} has no NAME")
  if name in _REGISTRY:
    raise ValueError(f"Duplicate handler name: {name}")
  _REGISTRY[name] = handler_cls
  return handler_cls


def unregister(name: str) -> None:
  """Remove a handler registration (test isolation helper)."""
  _REGISTRY.pop(name, None)


def _resolve_env_key(env: Mapping[str, str], auth_env: Union[str, Tuple[str, ...]]) -> Tuple[str, str]:
  """Resolve the first non-empty env var from auth_env."""
  if not auth_env:
    return "", ""
  names = (auth_env,) if isinstance(auth_env, str) else tuple(auth_env)
  for name in names:
    val = env.get(name, "").strip()
    if val:
      return val, name
  return "", names[0]


class Handler:
  """Base class for a proxied upstream service."""

  NAME: str = ""
  UPSTREAM: str = ""
  AUTH_ENV: Union[str, Tuple[str, ...]] = ""
  # Optional exact (path, methods) allowlist. When empty, ALLOWED_METHODS applies to any subpath.
  ALLOWED: Tuple[Tuple[str, Tuple[str, ...]], ...] = ()
  ALLOWED_METHODS: FrozenSet[str] = frozenset({"GET", "HEAD"})
  TIMEOUT: Tuple[float, float] = (10.0, 30.0)
  CONTAINER_ENV_VAR: Optional[str] = None
  # Lowercase client header names allowed to pass through to upstream.
  PASSTHROUGH_HEADERS: FrozenSet[str] = frozenset()
  # "none" (default: never follow redirects) or "same_origin" (e.g. HF resolve-cache).
  REDIRECT_POLICY: str = "none"
  SUPPORTS_RW_FILTER: bool = False

  def __init__(
    self,
    env: Optional[Mapping[str, str]] = None,
    rw_filter: Optional[RWUrlFilter] = None,
    upstream: Optional[str] = None,
    auth_provider: Optional[AuthProvider] = None,
    allowed_methods: Optional[FrozenSet[str]] = None,
    container_env_var: Optional[str] = None,
    path_rewriter: Optional[Callable[[str], str]] = None,
    path_filter: Optional[Callable[[str], bool]] = None,
  ):
    env_map = env if env is not None else {}
    self._key, self._missing_env = _resolve_env_key(env_map, self.AUTH_ENV)
    self._disabled_reason = ""
    if upstream is not None:
      self.UPSTREAM = upstream.rstrip("/")
    if container_env_var is not None:
      self.CONTAINER_ENV_VAR = container_env_var
    if allowed_methods is not None:
      self.ALLOWED_METHODS = allowed_methods
    self.path_rewriter = path_rewriter
    self.path_filter = path_filter

    if self.SUPPORTS_RW_FILTER and rw_filter is not None and rw_filter.patterns:
      self.rw_filter: Optional[RWUrlFilter] = rw_filter
      if allowed_methods is None:
        self.ALLOWED_METHODS = frozenset({"GET", "HEAD", "PUT", "POST", "DELETE"})
    else:
      self.rw_filter = None

    self.auth_provider = auth_provider if auth_provider is not None else self._build_auth_provider()

  @classmethod
  def from_env(cls, env: Mapping[str, str], rw_filter: Optional[RWUrlFilter] = None) -> "Handler":
    """Construct a handler instance from environment variables."""
    return cls(env=env, rw_filter=rw_filter)

  def _build_auth_provider(self) -> AuthProvider:
    """Default BearerTokenProvider using the resolved key."""
    return BearerTokenProvider(self._key)

  def enabled(self) -> bool:
    """Return True if credentials are configured and the handler is ready."""
    return bool(self._key) and not self._disabled_reason

  def disabled_reason(self) -> str:
    """Return a human-readable reason why the handler is disabled."""
    if self._disabled_reason:
      return self._disabled_reason
    if self._key:
      return ""
    return f"missing env {self._missing_env}"

  def get_secrets(self) -> List[str]:
    """Return secret strings associated with this handler for scrubbing."""
    return self.auth_provider.get_secrets()

  def normalize_path(self, path: str) -> str:
    """Normalize incoming subpath (without leading slash) before allowlist check."""
    clean = path.lstrip("/")
    if self.path_rewriter is not None:
      rewritten = self.path_rewriter("/" + clean if clean else "/")
      clean = rewritten.lstrip("/")
    return clean

  def allows(self, path: str, method: str) -> bool:
    """Check whether (path, method) is permitted on this handler."""
    if self.ALLOWED:
      return any(path == prefix and method in methods for prefix, methods in self.ALLOWED)
    return method in self.ALLOWED_METHODS

  def is_write_allowed(self, subpath: str) -> bool:
    """Check RWUrlFilter policy for write methods."""
    if self.rw_filter is None:
      return True
    return self.rw_filter.is_write_allowed(f"/{self.NAME}", f"/{subpath}" if subpath else "/", self.UPSTREAM)

  def needs_buffered_body(self, method: str, path: str, content_type: Optional[str]) -> bool:
    """Return True if this handler needs the request body buffered before forwarding."""
    return False

  def transform_body(
    self,
    method: str,
    path: str,
    body: Optional[bytes],
    content_type: Optional[str],
  ) -> Optional[bytes]:
    """Optionally transform the buffered request body before auth signing."""
    return body

  def build_upstream_request(
    self,
    method: str,
    path: str,
    query_string: str = "",
    body: Optional[bytes] = None,
    content_type: Optional[str] = None,
    client_headers: Optional[Mapping[str, str]] = None,
  ) -> Tuple[str, str, Dict[str, str], Optional[bytes]]:
    """Build (method, url, headers, content) for the upstream request."""
    clean_path = path.lstrip("/")
    base = self.UPSTREAM.rstrip("/")
    url = f"{base}/{clean_path}" if clean_path else base
    if query_string:
      url = f"{url}?{query_string}"

    headers: Dict[str, str] = {"Accept": "application/json"}
    if client_headers and self.PASSTHROUGH_HEADERS:
      for k, v in client_headers.items():
        if k.lower() in self.PASSTHROUGH_HEADERS:
          headers[k] = v

    headers = self.auth_provider.clean_headers(headers)
    body = self.transform_body(method, clean_path, body, content_type)
    extra_headers, content_override = self.auth_provider.transform_body(body, content_type)
    headers.update(extra_headers)
    if (body is not None or content_override is not None) and "Content-Type" not in headers:
      headers["Content-Type"] = content_type or "application/octet-stream"

    content = content_override if content_override is not None else body
    headers.update(self.auth_provider.get_headers(method, url, content))
    return method, url, headers, content


_EXTRA_BUILDERS: List[Callable[[Mapping[str, str], Optional[RWUrlFilter]], Tuple[Dict[str, Handler], List[Tuple[str, str]]]]] = []


def register_extra_builder(
  builder: Callable[[Mapping[str, str], Optional[RWUrlFilter]], Tuple[Dict[str, Handler], List[Tuple[str, str]]]],
) -> None:
  """Register a builder for dynamically named handlers (e.g. multi-profile/account)."""
  _EXTRA_BUILDERS.append(builder)


def build_registry(
  env: Mapping[str, str],
  rw_filter: Optional[RWUrlFilter] = None,
) -> Tuple[Dict[str, Handler], List[Tuple[str, str]]]:
  """Instantiate all registered handlers against `env`."""
  enabled: Dict[str, Handler] = {}
  disabled: List[Tuple[str, str]] = []
  for name, handler_cls in sorted(_REGISTRY.items()):
    instance = handler_cls.from_env(env, rw_filter=rw_filter)
    if instance.enabled():
      enabled[name] = instance
    else:
      disabled.append((name, instance.disabled_reason()))
  for builder in _EXTRA_BUILDERS:
    extra_enabled, extra_disabled = builder(env, rw_filter)
    enabled.update(extra_enabled)
    disabled.extend(extra_disabled)
  return enabled, disabled
