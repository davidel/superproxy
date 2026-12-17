"""Client-side helper utilities for talking to a running superproxy instance."""

import os
import subprocess
from typing import Any, Optional, Sequence, Union


def git_clone(
  proxy_url: str,
  repo: str,
  dest: Union[str, os.PathLike],
  *,
  route: str = "github-git",
  branch: Optional[str] = None,
  depth: Optional[int] = None,
  extra_args: Optional[Sequence[str]] = None,
  **subprocess_kwargs: Any,
) -> subprocess.CompletedProcess:
  """Clone a GitHub repository through superproxy's Git Smart HTTP route."""
  base = proxy_url.strip().rstrip("/")
  if not base:
    raise ValueError("proxy_url must not be empty")

  clean_route = route.strip("/")
  clean_repo = repo.strip().strip("/")
  if not clean_repo:
    raise ValueError("repo must not be empty")
  if not clean_repo.endswith(".git"):
    clean_repo = f"{clean_repo}.git"

  if clean_route:
    url = f"{base}/{clean_route}/{clean_repo}"
  else:
    url = f"{base}/{clean_repo}"

  cmd = ["git", "clone"]
  if branch is not None:
    cmd.extend(["--branch", branch])
  if depth is not None:
    cmd.extend(["--depth", str(depth)])
  if extra_args:
    cmd.extend(extra_args)
  cmd.extend([url, os.fspath(dest)])

  subprocess_kwargs.setdefault("check", True)
  return subprocess.run(cmd, **subprocess_kwargs)
