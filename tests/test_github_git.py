"""Tests for the GitHubGit Smart HTTP handler, chunked requests, and client_utils."""

import base64
import http.client
from pathlib import Path
from unittest.mock import MagicMock, patch

import httpx
import pytest

from superproxy import create_default_proxy
from superproxy.client_utils import git_clone


def test_github_git_allows_only_read_only_smart_http():
  from superproxy.handlers.dev import GitHubGit

  handler = GitHubGit(env={"GITHUB_TOKEN": "ghp_secret"})

  assert handler.allows("owner/repo.git/info/refs", "GET")
  assert handler.allows("owner/repo/info/refs", "HEAD")
  assert handler.allows("owner/repo.git/git-upload-pack", "POST")

  assert not handler.allows("owner/repo.git/git-receive-pack", "POST")
  assert not handler.allows("owner/repo.git/info/refs", "POST")
  assert not handler.allows("owner/repo.git/git-upload-pack", "GET")
  assert not handler.allows("owner/../secret/info/refs", "GET")
  assert not handler.allows("owner/repo.git", "GET")
  assert not handler.allows("owner/repo.git/git-upload-pack", "DELETE")


def test_github_git_auth_and_headers():
  from superproxy.handlers.dev import GitHubGit

  token = "github_pat_test_123"
  handler = GitHubGit(env={"GITHUB_TOKEN": token})
  expected_b64 = base64.b64encode(f"x-access-token:{token}".encode("utf-8")).decode("utf-8")

  method, url, headers, content = handler.build_upstream_request(
    method="POST",
    path="owner/repo.git/git-upload-pack",
    query_string="",
    body=b"0000",
    content_type="application/x-git-upload-pack-request",
    client_headers={
      "Authorization": "Basic evil",
      "Git-Protocol": "version=2",
      "Accept": "application/x-git-upload-pack-result",
      "Content-Encoding": "gzip",
    },
  )

  assert method == "POST"
  assert url == "https://github.com/owner/repo.git/git-upload-pack"
  assert headers["Authorization"] == f"Basic {expected_b64}"
  assert headers["Git-Protocol"] == "version=2"
  assert headers["Accept"] == "application/x-git-upload-pack-result"
  assert headers["Content-Encoding"] == "gzip"
  assert content == b"0000"


def test_github_git_roundtrip_and_chunked_post():
  seen = []

  def transport_handler(request: httpx.Request) -> httpx.Response:
    body = request.read()
    seen.append((request.method, str(request.url), dict(request.headers), body))
    return httpx.Response(200, content=b"0000", headers={"Content-Type": "application/x-git-upload-pack-result"})

  client = httpx.Client(transport=httpx.MockTransport(transport_handler))
  with create_default_proxy(env={"GITHUB_TOKEN": "ghp_abc123"}, client=client) as proxy:
    resp = httpx.get(
      f"{proxy.url}/github-git/octocat/Hello-World.git/info/refs",
      params={"service": "git-upload-pack"},
      headers={"Git-Protocol": "version=2"},
    )
    assert resp.status_code == 200
    assert resp.content == b"0000"

    blocked = httpx.post(f"{proxy.url}/github-git/octocat/Hello-World.git/git-receive-pack", content=b"0000")
    assert blocked.status_code == 404

    conn = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=5)
    conn.putrequest("POST", "/github-git/octocat/Hello-World.git/git-upload-pack")
    conn.putheader("Transfer-Encoding", "chunked")
    conn.putheader("Content-Type", "application/x-git-upload-pack-request")
    conn.endheaders()
    chunk1 = b"0032want 1234567890\n"
    chunk2 = b"0000"
    conn.send(f"{len(chunk1):x}\r\n".encode("ascii") + chunk1 + b"\r\n")
    conn.send(f"{len(chunk2):x}\r\n".encode("ascii") + chunk2 + b"\r\n")
    conn.send(b"0\r\n\r\n")
    chunked_resp = conn.getresponse()
    assert chunked_resp.status == 200
    assert chunked_resp.read() == b"0000"
    conn.close()

  assert len(seen) == 2
  assert seen[0][0] == "GET"
  assert seen[0][1] == "https://github.com/octocat/Hello-World.git/info/refs?service=git-upload-pack"
  assert seen[0][2]["git-protocol"] == "version=2"
  assert seen[1][0] == "POST"
  assert seen[1][1] == "https://github.com/octocat/Hello-World.git/git-upload-pack"
  assert seen[1][3] == b"0032want 1234567890\n0000"


def test_git_clone_builds_expected_command():
  fake_result = MagicMock()
  with patch("superproxy.client_utils.subprocess.run", return_value=fake_result) as mock_run:
    res = git_clone(
      "http://host.docker.internal:9400/",
      "octocat/Hello-World",
      Path("/tmp/hello"),
      branch="main",
      depth=1,
      extra_args=["--single-branch"],
      capture_output=True,
      text=True,
    )

  assert res is fake_result
  mock_run.assert_called_once_with(
    [
      "git",
      "clone",
      "--branch",
      "main",
      "--depth",
      "1",
      "--single-branch",
      "http://host.docker.internal:9400/github-git/octocat/Hello-World.git",
      "/tmp/hello",
    ],
    capture_output=True,
    text=True,
    check=True,
  )


def test_git_clone_custom_route_and_validation():
  with patch("superproxy.client_utils.subprocess.run") as mock_run:
    git_clone(
      "http://127.0.0.1:9400",
      "octocat/Hello-World.git",
      "/tmp/hello",
      route="/custom-git/",
      check=False,
    )

  mock_run.assert_called_once_with(
    [
      "git",
      "clone",
      "http://127.0.0.1:9400/custom-git/octocat/Hello-World.git",
      "/tmp/hello",
    ],
    check=False,
  )

  with pytest.raises(ValueError):
    git_clone("   ", "octocat/Hello-World", "/tmp/hello")

  with pytest.raises(ValueError):
    git_clone("http://127.0.0.1:9400", " / ", "/tmp/hello")
