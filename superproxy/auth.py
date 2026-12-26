"""Credential providers for upstream authentication."""

import abc
import json
import logging
import os
import threading
import urllib.parse
from typing import Any, Callable, Dict, List, Optional, Tuple

logger = logging.getLogger("superproxy")


class AuthProvider(abc.ABC):
  """Abstract base class for upstream credential injectors."""

  @abc.abstractmethod
  def get_headers(self, method: str, url: str, body: Optional[Any] = None) -> Dict[str, str]:
    """Generate authentication headers for the upstream request."""

  def transform_body(self, body: Optional[bytes], content_type: Optional[str]) -> Tuple[Dict[str, str], Optional[bytes]]:
    """Optionally transform the request body (e.g. inject a JSON key)."""
    return {}, None

  def clean_headers(self, headers: Dict[str, str]) -> Dict[str, str]:
    """Strip any client-supplied auth headers before injecting credentials."""
    return dict(headers)

  def get_secrets(self) -> List[str]:
    """Return secret strings (>= 4 chars) for response scrubbing and redaction."""
    return []


class BearerTokenProvider(AuthProvider):
  """Injects a standard Bearer token from a literal or environment variable."""

  def __init__(self, token_or_env_var: str):
    self._token_or_env_var = token_or_env_var

  def _resolve_token(self) -> str:
    return os.environ.get(self._token_or_env_var, self._token_or_env_var).strip()

  def clean_headers(self, headers: Dict[str, str]) -> Dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() != "authorization"}

  def get_headers(self, method: str, url: str, body: Optional[Any] = None) -> Dict[str, str]:
    token = self._resolve_token()
    return {"Authorization": f"Bearer {token}"} if token else {}

  def get_secrets(self) -> List[str]:
    token = self._resolve_token()
    return [token] if token and len(token) >= 4 else []


class HeaderAuthProvider(AuthProvider):
  """Injects custom authentication headers via a dict or callable."""

  def __init__(
    self,
    headers: Any,
    secrets: Optional[Callable[[], List[str]]] = None,
    strip_headers: Optional[Tuple[str, ...]] = None,
  ):
    self._headers = headers
    self._secrets_fn = secrets
    self._strip_headers = frozenset(h.lower() for h in (strip_headers or ()))

  def clean_headers(self, headers: Dict[str, str]) -> Dict[str, str]:
    if not self._strip_headers:
      return dict(headers)
    return {k: v for k, v in headers.items() if k.lower() not in self._strip_headers}

  def get_headers(self, method: str, url: str, body: Optional[Any] = None) -> Dict[str, str]:
    try:
      raw = self._headers() if callable(self._headers) else self._headers
      return dict(raw)
    except Exception as exc:
      logger.warning("Error computing auth headers: %s", exc)
      return {}

  def get_secrets(self) -> List[str]:
    if self._secrets_fn:
      try:
        return [s for s in self._secrets_fn() if s and len(s) >= 4]
      except Exception:
        return []
    return []


class JsonBodyKeyProvider(AuthProvider):
  """Injects an API key into a top-level JSON request body field (e.g. Tavily)."""

  def __init__(self, key: str, field_name: str = "api_key"):
    self._key = key.strip()
    self._field_name = field_name

  def get_headers(self, method: str, url: str, body: Optional[Any] = None) -> Dict[str, str]:
    return {}

  def transform_body(self, body: Optional[bytes], content_type: Optional[str]) -> Tuple[Dict[str, str], Optional[bytes]]:
    if "json" not in (content_type or "").lower() or not body:
      raise ValueError("JSON body required for body-key injection")
    payload = json.loads(body)
    if not isinstance(payload, dict):
      raise ValueError("Request body must be a JSON object")
    payload[self._field_name] = self._key
    encoded = json.dumps(payload).encode("utf-8")
    return {"Content-Type": "application/json"}, encoded

  def get_secrets(self) -> List[str]:
    return [self._key] if self._key and len(self._key) >= 4 else []


class SigV4AuthProvider(AuthProvider):
  """Signs AWS/R2 requests dynamically using AWS Signature Version 4 (SigV4)."""

  SIGV4_STALE_HEADERS = frozenset({
    "authorization",
    "x-amz-date",
    "x-amz-security-token",
    "x-amz-content-sha256",
  })

  def __init__(
    self,
    access_key: Optional[str] = None,
    secret_key: Optional[str] = None,
    service: str = "s3",
    region: str = "auto",
    use_unsigned_payload: bool = True,
    session_token: Optional[str] = None,
    profile_name: Optional[str] = None,
    dynamic_region_from_host: bool = False,
  ):
    self._access_key = access_key
    self._secret_key = secret_key
    self._session_token = session_token
    self._profile_name = profile_name
    self.service = service
    self.region = region
    self.use_unsigned_payload = use_unsigned_payload
    self.dynamic_region_from_host = dynamic_region_from_host

  def _get_credentials(self) -> Tuple[str, str, Optional[str]]:
    if self._access_key and self._secret_key:
      return self._access_key.strip(), self._secret_key.strip(), (self._session_token.strip() if self._session_token else None)
    if self._profile_name:
      try:
        import botocore.session

        session = botocore.session.Session(profile=self._profile_name)
        creds = session.get_credentials()
        if creds is not None:
          frozen = creds.get_frozen_credentials()
          return frozen.access_key or "", frozen.secret_key or "", frozen.token
      except Exception as exc:
        logger.warning("Failed to load AWS profile %r: %s", self._profile_name, exc)
      return "", "", None
    ak = os.environ.get("AWS_ACCESS_KEY_ID") or os.environ.get("R2_ACCESS_KEY_ID") or ""
    sk = os.environ.get("AWS_SECRET_ACCESS_KEY") or os.environ.get("R2_SECRET_ACCESS_KEY") or ""
    st = os.environ.get("AWS_SESSION_TOKEN") or None
    if ak and sk:
      return ak.strip(), sk.strip(), (st.strip() if st else None)
    if os.environ.get("AWS_PROFILE"):
      try:
        import botocore.session

        session = botocore.session.get_session()
        creds = session.get_credentials()
        if creds is not None:
          frozen = creds.get_frozen_credentials()
          return frozen.access_key or "", frozen.secret_key or "", frozen.token
      except Exception as exc:
        logger.warning("Failed to load default AWS session credentials: %s", exc)
    return "", "", None

  def _resolve_signing_region(self, netloc: str) -> str:
    if self.dynamic_region_from_host:
      parts = netloc.split(":")[0].split(".")
      # e.g. ec2.us-west-2.amazonaws.com -> us-west-2
      if len(parts) >= 4 and parts[0] == self.service and parts[-2] == "amazonaws":
        return parts[1]
    return self.region

  def clean_headers(self, headers: Dict[str, str]) -> Dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() not in self.SIGV4_STALE_HEADERS}

  def get_headers(self, method: str, url: str, body: Optional[Any] = None) -> Dict[str, str]:
    ak, sk, st = self._get_credentials()
    if not ak or not sk:
      return {}
    try:
      import botocore.auth
      import botocore.awsrequest
      import botocore.config
      import botocore.credentials

      creds = botocore.credentials.Credentials(ak, sk, st)
      parsed = urllib.parse.urlparse(url)
      region = self._resolve_signing_region(parsed.netloc)
      signer_cls = botocore.auth.S3SigV4Auth if self.service == "s3" else botocore.auth.SigV4Auth
      signer = signer_cls(creds, self.service, region)
      headers = {"Host": parsed.netloc}

      is_write_method = method.upper() in {"PUT", "POST", "PATCH"}
      use_unsigned = self.use_unsigned_payload and (body is not None or is_write_method)
      if use_unsigned:
        headers["x-amz-content-sha256"] = "UNSIGNED-PAYLOAD"
        sign_data = None
      else:
        sign_data = body if isinstance(body, (bytes, bytearray)) else None

      aws_request = botocore.awsrequest.AWSRequest(
        method=method,
        url=url,
        headers=headers,
        data=sign_data,
      )
      if use_unsigned:
        aws_request.context["client_config"] = botocore.config.Config(s3={"payload_signing_enabled": False})
      signer.add_auth(aws_request)
      return dict(aws_request.headers)
    except Exception as exc:
      logger.warning("Failed to sign request with AWS SigV4: %s", exc)
      return {}

  def get_secrets(self) -> List[str]:
    ak, sk, st = self._get_credentials()
    secrets = []
    if ak and len(ak) >= 4:
      secrets.append(ak)
    if sk and len(sk) >= 4:
      secrets.append(sk)
    if st and len(st) >= 4:
      secrets.append(st)
    return secrets


class GCSAuthProvider(AuthProvider):
  """Refreshes and injects Google Cloud OAuth2 access tokens on the host."""

  def __init__(self, scopes: Optional[List[str]] = None, credentials_file: Optional[str] = None):
    self.scopes = scopes or ["https://www.googleapis.com/auth/devstorage.read_only"]
    self._credentials_file = credentials_file
    self._credentials = None
    self._auth_request = None
    self._lock = threading.Lock()

  def _ensure_credentials(self):
    if self._credentials is None:
      import google.auth
      import google.auth.transport.requests

      if self._credentials_file:
        from google.oauth2 import service_account

        self._credentials = service_account.Credentials.from_service_account_file(
          self._credentials_file,
          scopes=self.scopes,
        )
      else:
        self._credentials, _ = google.auth.default(scopes=self.scopes)
      self._auth_request = google.auth.transport.requests.Request()

  def get_headers(self, method: str, url: str, body: Optional[Any] = None) -> Dict[str, str]:
    try:
      with self._lock:
        self._ensure_credentials()
        if not self._credentials.valid:
          self._credentials.refresh(self._auth_request)
        token = self._credentials.token
      return {"Authorization": f"Bearer {token}"}
    except Exception as exc:
      logger.warning("Failed to obtain GCS OAuth2 token: %s", exc)
      return {}

  def get_secrets(self) -> List[str]:
    if self._credentials and getattr(self._credentials, "token", None):
      tok = str(self._credentials.token)
      if len(tok) >= 4:
        return [tok]
    return []
