"""HTTP proxy server, streaming relay, and embeddable lifecycle manager."""

import json
import logging
import os
import socketserver
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Dict, Iterable, List, Optional, Set

import httpx

import superproxy.handlers
from superproxy.auth import JsonBodyKeyProvider, SigV4AuthProvider
from superproxy.handler import BadRequestError, ForbiddenError, Handler, build_registry
from superproxy.policy import (
  BoundedStream,
  RWUrlFilter,
  is_allowed_client_ip,
  is_text_response,
  scrub_bytes,
)

assert superproxy.handlers.HANDLERS_LOADED, "handler modules failed to import"

logger = logging.getLogger("superproxy")

HOP_BY_HOP_HEADERS = frozenset({
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailers",
  "transfer-encoding",
  "upgrade",
})

_MAX_SCRUB_BYTES = 4 * 1024 * 1024
_REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})


def _upstream_timeout(handler: Handler, env: Optional[Dict[str, str]] = None) -> httpx.Timeout:
  """Compute httpx.Timeout for a handler, honoring SUPERPROXY_*_TIMEOUT_S overrides."""
  e = os.environ if env is None else env
  connect, read = handler.TIMEOUT

  connect_raw = e.get("SUPERPROXY_CONNECT_TIMEOUT_S", "")
  if connect_raw:
    try:
      connect = float(connect_raw)
    except ValueError:
      raise ValueError(f"Invalid float for SUPERPROXY_CONNECT_TIMEOUT_S: {connect_raw!r}") from None
    if connect <= 0:
      raise ValueError(f"SUPERPROXY_CONNECT_TIMEOUT_S must be positive: {connect_raw!r}")

  read_raw = e.get("SUPERPROXY_READ_TIMEOUT_S", "")
  if read_raw:
    try:
      read = float(read_raw)
    except ValueError:
      raise ValueError(f"Invalid float for SUPERPROXY_READ_TIMEOUT_S: {read_raw!r}") from None
    if read <= 0:
      raise ValueError(f"SUPERPROXY_READ_TIMEOUT_S must be positive: {read_raw!r}")

  return httpx.Timeout(connect, read=read, write=read, pool=connect)


def _iter_bounded(stream: BoundedStream, chunk_size: int = 65536) -> Iterable[bytes]:
  """Yield chunks from a BoundedStream without buffering the whole body."""
  while True:
    chunk = stream.read(chunk_size)
    if not chunk:
      break
    yield chunk


def _iter_chunked(rfile) -> Iterable[bytes]:
  """Yield decoded bytes from an HTTP/1.1 Transfer-Encoding: chunked stream."""
  while True:
    line = rfile.readline(65536)
    if not line:
      break
    size_token = line.split(b";", 1)[0].strip()
    if not size_token:
      continue
    chunk_size = int(size_token, 16)
    if chunk_size == 0:
      while True:
        trailer = rfile.readline(65536)
        if not trailer or trailer in (b"\r\n", b"\n"):
          break
      break
    remaining = chunk_size
    while remaining > 0:
      data = rfile.read(min(remaining, 65536))
      if not data:
        raise EOFError("unexpected EOF in chunked request body")
      remaining -= len(data)
      yield data
    crlf = rfile.read(2)
    if crlf != b"\r\n":
      if crlf == b"\n":
        continue
      raise ValueError("missing CRLF after chunk data")


def _read_chunked_body(rfile) -> bytes:
  """Buffer a full HTTP/1.1 Transfer-Encoding: chunked request body."""
  return b"".join(_iter_chunked(rfile))


class ThreadingSuperProxyServer(socketserver.ThreadingMixIn, HTTPServer):
  daemon_threads = True
  allow_reuse_address = True


class SuperProxyHandler(BaseHTTPRequestHandler):
  """HTTP request handler dispatching to registered superproxy handlers."""

  server: ThreadingSuperProxyServer

  def do_GET(self):
    self._handle_request("GET")

  def do_HEAD(self):
    self._handle_request("HEAD")

  def do_POST(self):
    self._handle_request("POST")

  def do_PUT(self):
    self._handle_request("PUT")

  def do_DELETE(self):
    self._handle_request("DELETE")

  def do_PATCH(self):
    self._handle_request("PATCH")

  def do_OPTIONS(self):
    self._handle_request("OPTIONS")

  def _send_json(self, status: int, payload: dict) -> None:
    body = json.dumps(payload).encode("utf-8")
    try:
      self.send_response(status)
      self.send_header("Content-Type", "application/json")
      self.send_header("Content-Length", str(len(body)))
      self.end_headers()
      if self.command != "HEAD":
        self.wfile.write(body)
    except (BrokenPipeError, ConnectionResetError):
      logger.debug("client disconnected while sending %d JSON response", status)

  def _handle_request(self, method: str) -> None:
    proxy: "SuperProxy" = getattr(self.server, "superproxy", None)
    if proxy is None:
      self._send_json(500, {"error": "proxy instance missing"})
      return

    if proxy.enforce_client_ip and not is_allowed_client_ip(self.client_address[0]):
      self._send_json(403, {"error": "access denied: client IP not allowed"})
      return

    parsed = urllib.parse.urlsplit(self.path)
    raw_path = parsed.path

    if raw_path == "/healthz" and method == "GET":
      self._send_json(200, {"handlers": sorted(proxy.handlers)})
      return

    trimmed = raw_path.lstrip("/")
    if "/" in trimmed:
      handler_name, rest = trimmed.split("/", 1)
    else:
      handler_name, rest = trimmed, ""

    handler = proxy.handlers.get(handler_name)
    if handler is None:
      self._send_json(404, {"error": "not found"})
      return

    if handler.path_filter is not None and not handler.path_filter("/" + rest.lstrip("/") if rest else "/"):
      self._send_json(403, {"error": "access prohibited by policy"})
      return

    subpath = handler.normalize_path(rest)
    if not handler.allows(subpath, method):
      self._send_json(404, {"error": "not found"})
      return

    if method in {"PUT", "POST", "DELETE", "PATCH"} and not handler.is_write_allowed(subpath):
      self._send_json(403, {"error": "write access denied by policy"})
      return

    transfer_encoding = self.headers.get("Transfer-Encoding", "").lower()
    is_chunked = "chunked" in transfer_encoding
    content_len = int(self.headers.get("Content-Length", "0") or "0")
    content_type = self.headers.get("Content-Type")
    needs_buffered_body = (
      isinstance(handler.auth_provider, JsonBodyKeyProvider)
      or (
        isinstance(handler.auth_provider, SigV4AuthProvider)
        and not handler.auth_provider.use_unsigned_payload
      )
      or handler.needs_buffered_body(method, subpath, content_type)
    )

    body_bytes: Optional[bytes] = None
    body_stream: Optional[BoundedStream] = None
    chunked_stream: Optional[Iterable[bytes]] = None
    if is_chunked:
      if needs_buffered_body:
        try:
          body_bytes = _read_chunked_body(self.rfile)
        except (ValueError, EOFError) as exc:
          self._send_json(400, {"error": f"invalid chunked body: {exc}"})
          return
      else:
        chunked_stream = _iter_chunked(self.rfile)
    elif content_len > 0:
      bounded = BoundedStream(self.rfile, content_len)
      if needs_buffered_body:
        body_bytes = bounded.read()
      else:
        body_stream = bounded

    client_headers = {k: v for k, v in self.headers.items()}
    try:
      up_method, up_url, up_headers, up_content = handler.build_upstream_request(
        method=method,
        path=subpath,
        query_string=parsed.query,
        body=body_bytes,
        content_type=content_type,
        client_headers=client_headers,
      )
    except BadRequestError as exc:
      self._send_json(400, {"error": str(exc)})
      return
    except ForbiddenError as exc:
      self._send_json(403, {"error": str(exc)})
      return
    except ValueError:
      self._send_json(404, {"error": "not found"})
      return

    if body_stream is not None:
      up_headers["Content-Length"] = str(content_len)
      if content_type and "Content-Type" not in up_headers:
        up_headers["Content-Type"] = content_type
      request_content = _iter_bounded(body_stream)
      sent_bytes = content_len
    elif chunked_stream is not None:
      if content_type and "Content-Type" not in up_headers:
        up_headers["Content-Type"] = content_type
      request_content = chunked_stream
      sent_bytes = 0
    else:
      request_content = up_content
      sent_bytes = len(up_content) if up_content else 0

    try:
      timeout = _upstream_timeout(handler)
    except ValueError as exc:
      logger.error("Timeout config error: %s", exc)
      self._send_json(500, {"error": "invalid timeout configuration"})
      return

    started = time.monotonic()
    try:
      recv_bytes, status_code = self._execute_and_relay(
        proxy=proxy,
        handler=handler,
        method=up_method,
        url=up_url,
        headers=up_headers,
        content=request_content,
        timeout=timeout,
      )
    except httpx.HTTPError as exc:
      logger.warning("upstream %s/%s failed: %s", handler_name, subpath, exc.__class__.__name__)
      self._send_json(502, {"error": "upstream unreachable"})
      return
    except (BrokenPipeError, ConnectionResetError):
      logger.debug(
        "%s/%s %s client disconnected after %.1fms",
        handler_name,
        subpath,
        method,
        (time.monotonic() - started) * 1000.0,
      )
      return

    logger.info(
      "%s/%s %s -> %s sent=%d recv=%d %.1fms",
      handler_name,
      subpath,
      method,
      status_code,
      sent_bytes,
      recv_bytes,
      (time.monotonic() - started) * 1000.0,
    )

  def _execute_and_relay(
    self,
    proxy: "SuperProxy",
    handler: Handler,
    method: str,
    url: str,
    headers: Dict[str, str],
    content,
    timeout: httpx.Timeout,
  ):
    """Stream upstream request, optionally follow same-origin redirects, and relay."""
    current_url = url
    current_headers = dict(headers)
    max_hops = 5 if handler.REDIRECT_POLICY == "same_origin" else 0

    for hop in range(max_hops + 1):
      with proxy.client.stream(
        method,
        current_url,
        headers=current_headers,
        content=content,
        timeout=timeout,
        follow_redirects=False,
      ) as upstream:
        location = upstream.headers.get("location")
        if (
          handler.REDIRECT_POLICY == "same_origin"
          and upstream.status_code in _REDIRECT_CODES
          and location
          and hop < max_hops
        ):
          next_url = urllib.parse.urljoin(current_url, location)
          orig_netloc = urllib.parse.urlsplit(current_url).netloc.lower()
          next_netloc = urllib.parse.urlsplit(next_url).netloc.lower()
          if orig_netloc == next_netloc:
            current_url = next_url
            current_headers.pop("Host", None)
            content = None
            continue

        return self._relay_response(upstream, handler, method)

    return 0, 502

  def _relay_response(self, upstream: httpx.Response, handler: Handler, method: str):
    """Relay upstream response to client, scrubbing secrets on text/error responses."""
    status = upstream.status_code
    content_type = upstream.headers.get("content-type")
    raw_len = upstream.headers.get("content-length")
    try:
      expected_len = int(raw_len) if raw_len is not None else None
    except ValueError:
      expected_len = None

    secrets = handler.get_secrets()
    should_scrub = bool(secrets) and is_text_response(content_type, status) and (
      expected_len is None or expected_len <= _MAX_SCRUB_BYTES
    )

    if should_scrub:
      body = upstream.read() or b""
      body = scrub_bytes(body, secrets)
      self.send_response(status)
      for name, value in upstream.headers.items():
        lower = name.lower()
        if lower in HOP_BY_HOP_HEADERS or lower in ("content-length", "content-encoding"):
          continue
        self.send_header(name, value)
      self.send_header("Content-Length", str(len(body)))
      self.end_headers()
      if method != "HEAD" and body:
        self.wfile.write(body)
      return len(body), status

    self.send_response(status)
    for name, value in upstream.headers.items():
      if name.lower() in HOP_BY_HOP_HEADERS:
        continue
      self.send_header(name, value)
    self.end_headers()

    total = 0
    if method != "HEAD":
      if upstream.is_stream_consumed:
        data = upstream.content
        if data:
          self.wfile.write(data)
          total = len(data)
      else:
        for chunk in upstream.iter_raw(chunk_size=65536):
          if chunk:
            self.wfile.write(chunk)
            total += len(chunk)
    return total, status

  def log_message(self, format, *args):
    """Silence BaseHTTPRequestHandler's default stderr logging."""
    pass


class SuperProxy:
  """Manages the HTTP proxy server lifecycle and registered service handlers."""

  def __init__(
    self,
    handlers: Optional[Dict[str, Handler]] = None,
    bind_host: str = "127.0.0.1",
    port: int = 0,
    rw_filter: Optional[RWUrlFilter] = None,
    client: Optional[httpx.Client] = None,
    enforce_client_ip: Optional[bool] = None,
  ):
    self.handlers: Dict[str, Handler] = dict(handlers) if handlers else {}
    self.bind_host = bind_host
    self.port = port
    self.rw_filter = rw_filter
    self._owns_client = client is None
    self.client = client if client is not None else httpx.Client()
    if enforce_client_ip is None:
      self.enforce_client_ip = bind_host not in ("127.0.0.1", "::1", "localhost")
    else:
      self.enforce_client_ip = enforce_client_ip

    self._server: Optional[ThreadingSuperProxyServer] = None
    self._thread: Optional[threading.Thread] = None
    self.is_running: bool = False

  @property
  def url(self) -> str:
    return f"http://{self.bind_host}:{self.port}"

  def add_handler(self, handler: Handler) -> None:
    """Register or replace a handler instance by its NAME."""
    if not handler.NAME:
      raise ValueError("Handler must have a non-empty NAME")
    self.handlers[handler.NAME] = handler

  def start(self) -> None:
    """Start the proxy in a background daemon thread."""
    if self.is_running:
      return
    self._server = ThreadingSuperProxyServer((self.bind_host, self.port), SuperProxyHandler)
    self._server.superproxy = self
    self.port = self._server.server_address[1]
    self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
    self._thread.start()
    self.is_running = True
    logger.info("superproxy started on %s:%d (%d handler(s))", self.bind_host, self.port, len(self.handlers))

  def serve_forever(self) -> None:
    """Run the proxy in the foreground until interrupted."""
    self._server = ThreadingSuperProxyServer((self.bind_host, self.port), SuperProxyHandler)
    self._server.superproxy = self
    self.port = self._server.server_address[1]
    self.is_running = True
    logger.info("superproxy serving on %s:%d (%d handler(s))", self.bind_host, self.port, len(self.handlers))
    try:
      self._server.serve_forever()
    finally:
      self.stop()

  def stop(self) -> None:
    """Shut down the proxy server and close owned HTTP client."""
    if self._server is not None:
      try:
        self._server.shutdown()
        self._server.server_close()
      except Exception as exc:
        logger.debug("Error stopping superproxy: %s", exc)
      finally:
        self._server = None
        self._thread = None
        self.is_running = False
    if self._owns_client and self.client is not None:
      try:
        self.client.close()
      except Exception:
        pass
    logger.info("superproxy stopped")

  def __enter__(self) -> "SuperProxy":
    self.start()
    return self

  def __exit__(self, exc_type, exc_val, exc_tb) -> None:
    self.stop()

  def get_container_env(self, host_name: str = "host.docker.internal") -> Dict[str, str]:
    """Generate environment variables for a sandboxed container."""
    env: Dict[str, str] = {}
    base_url = f"http://{host_name}:{self.port}"
    for name, handler in self.handlers.items():
      if handler.CONTAINER_ENV_VAR:
        env[handler.CONTAINER_ENV_VAR] = f"{base_url}/{name}"
    return env

  def get_redaction_patterns(self) -> Set[str]:
    """Collect all active secret strings (>= 4 chars) for log/output scrubbing."""
    patterns: Set[str] = set()
    for handler in self.handlers.values():
      for secret in handler.get_secrets():
        if secret and len(secret) >= 4:
          patterns.add(secret)
    return patterns


def create_default_proxy(
  env: Optional[Dict[str, str]] = None,
  rw_urls: Optional[str] = None,
  bind_host: str = "127.0.0.1",
  port: int = 0,
  client: Optional[httpx.Client] = None,
  enforce_client_ip: Optional[bool] = None,
) -> SuperProxy:
  """Build a SuperProxy with all handlers enabled by `env`."""
  e = os.environ if env is None else env
  raw_rw = rw_urls if rw_urls is not None else (e.get("SUPERPROXY_RW_URLS") or e.get("CHATTY_RW_URLS"))
  rw_filter = RWUrlFilter(raw_rw)
  enabled, disabled = build_registry(e, rw_filter=rw_filter)
  for name, reason in disabled:
    logger.warning("superproxy: handler %r disabled (%s)", name, reason)
  logger.info("superproxy: serving handlers %s", sorted(enabled))
  return SuperProxy(
    handlers=enabled,
    bind_host=bind_host,
    port=port,
    rw_filter=rw_filter,
    client=client,
    enforce_client_ip=enforce_client_ip,
  )
