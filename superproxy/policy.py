"""Network, write-policy, streaming, and secret-scrubbing helpers."""

import fnmatch
import io
import ipaddress
from typing import Iterable, List, Optional, Set


def is_allowed_client_ip(client_ip: str) -> bool:
  """Return True if client_ip is loopback or a private/Docker bridge address."""
  try:
    ip = ipaddress.ip_address(client_ip)
    return ip.is_loopback or ip.is_private
  except Exception:
    return False


class BoundedStream(io.RawIOBase):
  """Streams request body from client socket bounded by Content-Length."""

  def __init__(self, raw_socket, length: int):
    self.raw = raw_socket
    self.remaining = length

  def read(self, size: int = -1) -> bytes:
    if self.remaining <= 0:
      return b""
    to_read = self.remaining if size < 0 else min(size, self.remaining)
    chunk = self.raw.read(to_read)
    if not chunk:
      self.remaining = 0
      return b""
    self.remaining -= len(chunk)
    return chunk

  def readable(self) -> bool:
    return True

  def seekable(self) -> bool:
    return False

  def writable(self) -> bool:
    return False


class RWUrlFilter:
  """Determines whether write operations (PUT, POST, DELETE, PATCH) are permitted."""

  def __init__(self, raw_rules: Optional[str] = None):
    self.raw_rules = (raw_rules or "").strip()
    self.patterns: List[str] = []
    if self.raw_rules:
      for part in self.raw_rules.split(";"):
        pat = part.strip()
        if pat:
          self.patterns.append(pat)

  def has_gcs_rules(self) -> bool:
    """Return True if any rule targets or might target Google Cloud Storage."""
    if not self.patterns:
      return False
    for pat in self.patterns:
      pat_lower = pat.lower()
      if pat == "*" or "gcs" in pat_lower or "gs://" in pat_lower or "google" in pat_lower:
        return True
      if "://" not in pat:
        return True
    return False

  def has_gce_rules(self) -> bool:
    """Return True if any rule targets or might target Google Compute Engine."""
    if not self.patterns:
      return False
    for pat in self.patterns:
      pat_lower = pat.lower()
      if pat == "*" or "gce" in pat_lower or "compute" in pat_lower:
        return True
      if "://" not in pat:
        return True
    return False

  def is_write_allowed(self, prefix: str, subpath: str, target_base_url: str = "") -> bool:
    """Check if writing to prefix + subpath is allowed by any whitelist rule."""
    if not self.patterns:
      return False

    svc = prefix.lstrip("/").lower()
    clean_subpath = subpath.lstrip("/")

    bucket_name = ""
    obj_path = ""
    project_name = ""
    if "/b/" in subpath:
      parts = subpath.split("/b/")
      if len(parts) > 1:
        bucket_and_rest = parts[1].split("?")[0]
        if "/o/" in bucket_and_rest:
          b_parts = bucket_and_rest.split("/o/")
          bucket_name = b_parts[0]
          obj_path = b_parts[1]
        else:
          bucket_name = bucket_and_rest.split("/")[0]
    elif "/projects/" in subpath:
      proj_parts = subpath.split("/projects/", 1)[1].split("?")[0].split("/", 1)
      project_name = proj_parts[0]
    elif clean_subpath:
      sub_parts = clean_subpath.split("?")[0].split("/", 1)
      bucket_name = sub_parts[0]
      if len(sub_parts) > 1:
        obj_path = sub_parts[1]

    svc_base = svc.split("-", 1)[0]
    candidates: Set[str] = {
      clean_subpath,
      f"/{svc}/{clean_subpath}",
      f"{svc}://{clean_subpath}",
    }
    if svc_base != svc:
      candidates.add(f"/{svc_base}/{clean_subpath}")
      candidates.add(f"{svc_base}://{clean_subpath}")
    if project_name:
      candidates.add(project_name)
      candidates.add(f"{svc}://{project_name}")
      if svc_base != svc:
        candidates.add(f"{svc_base}://{project_name}")
    if bucket_name:
      candidates.add(bucket_name)
      candidates.add(f"{svc}://{bucket_name}")
      if svc_base in ("s3", "r2"):
        candidates.add(f"s3://{bucket_name}")
        candidates.add(f"r2://{bucket_name}")
      if svc_base == "gcs":
        candidates.add(f"gs://{bucket_name}")
      if obj_path:
        candidates.add(f"{bucket_name}/{obj_path}")
        candidates.add(f"{svc}://{bucket_name}/{obj_path}")
        if svc_base in ("s3", "r2"):
          candidates.add(f"s3://{bucket_name}/{obj_path}")
          candidates.add(f"r2://{bucket_name}/{obj_path}")
        if svc_base == "gcs":
          candidates.add(f"gs://{bucket_name}/{obj_path}")
    if target_base_url:
      target_clean = target_base_url.rstrip("/")
      candidates.add(f"{target_clean}/{clean_subpath}")

    for pattern in self.patterns:
      pat = pattern.strip()
      pat_base = pat[:-2] if pat.endswith("/*") else pat
      for cand in candidates:
        if (
          fnmatch.fnmatch(cand, pat)
          or fnmatch.fnmatch(cand, f"{pat}/*")
          or fnmatch.fnmatch(cand, f"{pat}*")
          or fnmatch.fnmatch(cand, pat_base)
        ):
          return True

    return False


def scrub_bytes(body: bytes, secrets: Iterable[str]) -> bytes:
  """Replace any secret occurrences in body with '***'."""
  if not body:
    return body
  out = body
  for secret in secrets:
    if not secret or len(secret) < 4:
      continue
    secret_bytes = secret.encode("utf-8")
    if secret_bytes in out:
      out = out.replace(secret_bytes, b"***")
  return out


def is_text_response(content_type: Optional[str], status_code: int) -> bool:
  """Return True if the response should be buffered and scrubbed for secrets."""
  if status_code >= 400:
    return True
  ct = (content_type or "").lower()
  if not ct:
    return True
  return any(tok in ct for tok in ("json", "text/", "xml", "javascript", "x-www-form-urlencoded"))
