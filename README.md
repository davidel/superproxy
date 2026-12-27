# superproxy

<p align="center">
  <img src="https://raw.githubusercontent.com/davidel/superproxy/main/assets/LOGO.png" alt="superproxy" width="600">
</p>

[![CI](https://github.com/davidel/superproxy/actions/workflows/ci.yml/badge.svg)](https://github.com/davidel/superproxy/actions/workflows/ci.yml)
[![PyPI version](https://img.shields.io/pypi/v/superproxy.svg)](https://pypi.org/project/superproxy/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

`superproxy` is a local credential-injecting HTTP proxy for AI agents, indexers,
and sandboxed containers. You keep API keys and cloud credentials on the host;
untrusted code or containers talk to `superproxy` without credentials and
never see the underlying secrets.

---

## Why `superproxy`?

- **Keys stay out of containers and agent prompts**: Secrets live only in the
  proxy's environment.
- **Zero-trust header & redirect handling**: Client headers are stripped by
  default, redirects are not followed (except same-origin hops on Hugging Face),
  and upstream responses are scrubbed if an error echoes a key.
- **Read-only by default for cloud storage**: S3, R2, and GCS allow only `GET`
  and `HEAD` unless you explicitly whitelist write targets via
  `SUPERPROXY_RW_URLS`.
- **Two ways to use it**: Run it as a standalone CLI server (`superproxy` /
  `python3 -m superproxy`) or embed it in Python (`SuperProxy` /
  `create_default_proxy`).

---

## Installation

```bash
pip install superproxy
```

With optional cloud storage signers:

```bash
pip install "superproxy[s3]"    # AWS S3 / Cloudflare R2 (SigV4 via botocore)
pip install "superproxy[gcs]"   # Google Cloud Storage (OAuth2 via google-auth)
pip install "superproxy[all]"   # Both S3/R2 and GCS
```

---

## Quick Start (Standalone CLI)

Export the keys for the services you want to enable and start `superproxy`:

```bash
OPENROUTER_API_KEY="sk-or-..." \
SERPER_API_KEY="..." \
HF_TOKEN="hf_..." \
superproxy
```

Or run directly from a checkout without installing:

```bash
SUPERPROXY_BIND=0.0.0.0 SUPERPROXY_PORT=9400 \
PYTHONPATH=/path/to/superproxy python3 -m superproxy
```

Providers whose environment variables are missing are disabled at startup with
a warning and return `404` if called; all other configured providers keep
working.

Check which handlers are active for your current environment:

```bash
superproxy --list-handlers
```

Query the health endpoint at runtime:

```bash
curl http://127.0.0.1:9400/healthz
# {"handlers": ["hf", "openrouter", "serper"]}
```

---

## Using with Docker Containers

When running sandboxed code inside Docker:

1. Bind `superproxy` on `0.0.0.0` (non-loopback bindings automatically enforce
   `is_allowed_client_ip`, allowing only `127.0.0.1`/`::1` and private Docker
   bridge subnets `10.x`, `172.16-31.x`, `192.168.x`):

   ```bash
   SUPERPROXY_BIND=0.0.0.0 SUPERPROXY_PORT=9400 superproxy
   ```

2. On Linux, pass `--add-host=host.docker.internal:host-gateway` to `docker run`
   and point container SDKs at `http://host.docker.internal:9400/<service>`:

   ```bash
   docker run --rm \
     --add-host=host.docker.internal:host-gateway \
     -e OPENAI_BASE_URL=http://host.docker.internal:9400/openai \
     -e OPENAI_API_KEY=dummy \
     -e HF_ENDPOINT=http://host.docker.internal:9400/hf \
     my-sandbox-image
   ```

   *(Most SDKs require a non-empty dummy key like `OPENAI_API_KEY=dummy` client-side;
   `superproxy` strips it and injects the real key.)*

---

## Using as a Python Module

```python
from superproxy import create_default_proxy

with create_default_proxy() as proxy:
  print("Listening at:", proxy.url)  # http://127.0.0.1:<ephemeral_port>

  # Ready-to-use env vars for Docker containers (OPENAI_BASE_URL, HF_ENDPOINT, etc.)
  container_env = proxy.get_container_env(host_name="host.docker.internal")

  # All active secret strings (>= 4 chars) for scrubbing container stdout/stderr
  secrets = proxy.get_redaction_patterns()
```

You can also pass `rw_urls`, `bind_host="0.0.0.0"`, or `port=0` (ephemeral port),
or manage the lifecycle manually with `proxy.start()` and `proxy.stop()`.

---

## Supported Services & Usage Examples

### LLM APIs

| Route | Required Env Var | Upstream | Allowed Paths / Methods | Container Env Var |
| :--- | :--- | :--- | :--- | :--- |
| `/openrouter` | `OPENROUTER_API_KEY` | `https://openrouter.ai/api/v1` | `chat/completions` (`POST`), `embeddings` (`POST`), `models` (`GET`) | `OPENROUTER_BASE_URL` |
| `/openai` | `OPENAI_API_KEY` | `https://api.openai.com/v1` | `chat/completions`, `responses`, `embeddings` (`POST`), `models` (`GET`); optional leading `v1/` stripped | `OPENAI_BASE_URL` |
| `/anthropic` | `ANTHROPIC_API_KEY` | `https://api.anthropic.com` | Any path (`GET`, `POST`) | `ANTHROPIC_BASE_URL` |

Example with `openai` Python SDK:

```python
from openai import OpenAI

client = OpenAI(base_url="http://127.0.0.1:9400/openai", api_key="dummy")
resp = client.chat.completions.create(
  model="gpt-4o-mini",
  messages=[{"role": "user", "content": "Hello"}],
)
```

#### Inline Model Parameters (`model@VAR[=VALUE]:...`)

For `/openrouter` and `/openai` (`chat/completions` and `responses` `POST` JSON requests), `superproxy` can parse parameter overrides appended to the `model` string, strip the `@...` suffix before forwarding, and inject the corresponding fields into the request body (overriding any matching body fields):

```python
model="deepseek/deepseek-v4-flash:floor@reasoning=high:temp=0.2"
```

- **Syntax:** `base_model@VAR[=VALUE]:...` (bare `VAR` without `=VALUE` defaults to `true`; values are parsed as `bool`, `int`, `float`, or `str`).
- **Common aliases:** `temp` → `temperature`; other `key=value` pairs (e.g. `top_p`, `seed`, `max_tokens`) are set on the JSON payload.
- **Provider / endpoint routing:**
  - `/openrouter` (`chat/completions`): `reasoning=high` → `{"reasoning": {"effort": "high"}}`, `reasoning` / `reasoning=true|false` → `{"reasoning": {"enabled": ...}}`, `reasoning=2048` → `{"reasoning": {"max_tokens": 2048}}`.
  - `/openai` (`chat/completions`): `reasoning=high` → `{"reasoning_effort": "high"}` (`true` → `"medium"`, `false` → `"none"`).
  - `/openai` (`responses`): `reasoning=high` → `{"reasoning": {"effort": "high"}}`, `max_tokens` → `max_output_tokens`.

### Search & Scraping APIs

| Route | Required Env Var | Auth Injection | Allowed Paths / Methods |
| :--- | :--- | :--- | :--- |
| `/serper` | `SERPER_API_KEY` | `X-API-KEY` header | `search` (`POST`) |
| `/tavily` | `TAVILY_API_KEY` | `api_key` field in JSON body | `search` (`POST`) |
| `/brave` | `BRAVE_API_KEY` | `X-Subscription-Token` header | `res/search`, `res/suggest` (`GET`) |
| `/brightdata` | `BRIGHTDATA_API_KEY` | `Authorization: Bearer` | `request` (`POST`) |

```bash
curl -s http://127.0.0.1:9400/tavily/search \
  -H "Content-Type: application/json" \
  -d '{"query": "python httpx streaming"}'
```

### Model Hub & Cloud Storage

| Route | Required Env Vars | Allowed Methods | Container Env Var |
| :--- | :--- | :--- | :--- |
| `/hf` | `HF_TOKEN` or `HUGGING_FACE_HUB_TOKEN` | `GET`, `HEAD` | `HF_ENDPOINT` |
| `/r2` | `CLOUDFLARE_ACCOUNT_ID`, `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY` | `GET`, `HEAD` (+ writes if allowed) | `AWS_ENDPOINT_URL_S3` |
| `/s3` | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` (optional `AWS_DEFAULT_REGION`) | `GET`, `HEAD` (+ writes if allowed) | `AWS_ENDPOINT_URL` |
| `/gcs` | `GOOGLE_APPLICATION_CREDENTIALS` or `ENABLE_GCS_PROXY=1` | `GET`, `HEAD` (+ writes if allowed) | `STORAGE_EMULATOR_HOST` |

### Cloud Compute & Billing (AWS & GCP)

| Route | Required Env Vars | Allowed Methods / Actions | Container Env Var |
| :--- | :--- | :--- | :--- |
| `/ec2` | `AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY` or `AWS_PROFILE` | `Describe*`, `Get*`, `List*` (+ writes if allowed) | `AWS_ENDPOINT_URL_EC2` |
| `/aws-pricing` | `AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY` or `AWS_PROFILE` | `POST` | `AWS_ENDPOINT_URL_PRICING` |
| `/gce` | `GOOGLE_APPLICATION_CREDENTIALS` or `ENABLE_GCE_PROXY=1` | `GET`, `HEAD` (+ writes if allowed) | `GCE_ENDPOINT` |
| `/gcp-billing` | `GOOGLE_APPLICATION_CREDENTIALS` or `ENABLE_GCE_PROXY=1` | `GET`, `HEAD` | `GCP_BILLING_ENDPOINT` |

- **AWS multi-region (`/ec2/<region>`)**: Requests to `/ec2` use `AWS_REGION` / `AWS_DEFAULT_REGION` (default `us-east-1`). Requests to `/ec2/<region>` (e.g. `/ec2/us-west-2`) dynamically route and SigV4-sign for that region.
- **GCP multi-project & multi-region**: `/gce` uses `https://compute.googleapis.com` directly, so project, region, and zone in the URL path work automatically. Note that `google-cloud-*` clients must be configured with `client_options={"api_endpoint": ...}`, `AnonymousCredentials()`, and `transport="rest"` (for `billing_v1`).
- **Multi-profile & multi-account routes**: See [Multi-Profile & Multi-Account Support (AWS & GCP)](#multi-profile--multi-account-support-aws--gcp) below for `SUPERPROXY_AWS_PROFILES` and `SUPERPROXY_GCP_ACCOUNTS`.

### Multi-Profile & Multi-Account Support (AWS & GCP)

When you need to access multiple AWS accounts/roles or multiple GCP service accounts from the same `superproxy` instance, you can expose isolated, per-account route prefixes without putting any credentials inside containers.

#### AWS Multi-Profile (`SUPERPROXY_AWS_PROFILES`)

Set `SUPERPROXY_AWS_PROFILES` to a semicolon-separated list of `alias` or `alias=profile_name` entries:

- **`alias`** (no `=`): uses `alias` as both the route suffix and the AWS profile name in `~/.aws/credentials` / `~/.aws/config`.
- **`alias=profile_name`**: maps a custom route suffix `alias` to a specific AWS profile `profile_name` (useful if your AWS profile names contain dots, spaces, or uppercase letters).
- **Alias normalization**: aliases are lowercased and non-`[a-z0-9_-]` characters are converted to `-`.

Each entry registers three routes:

| Registered Route | Equivalent Default Route | Upstream |
| :--- | :--- | :--- |
| `/ec2-<alias>` | `/ec2` | `https://ec2.<region>.amazonaws.com` (also supports `/ec2-<alias>/<region>`) |
| `/aws-pricing-<alias>` | `/aws-pricing` | `https://api.pricing.us-east-1.amazonaws.com` |
| `/s3-<alias>` | `/s3` | `https://s3.<region>.amazonaws.com` (or `https://s3.amazonaws.com` for `us-east-1`) |

**1. Start `superproxy` on the host** (no default `AWS_ACCESS_KEY_ID` or `AWS_PROFILE` is required if you only want multi-profile routes; `AWS_REGION` / `AWS_DEFAULT_REGION` sets the default region, defaulting to `us-east-1`):

```bash
SUPERPROXY_AWS_PROFILES="dev;team-b=aws-prod" \
AWS_DEFAULT_REGION=eu-west-1 \
superproxy
```

Verify the registered routes:

```bash
superproxy --list-handlers
# Includes: aws-pricing-dev, aws-pricing-team-b, ec2-dev, ec2-team-b, s3-dev, s3-team-b
```

**2. Call a specific profile from a client or container** using dummy AWS credentials and the profile-specific endpoint URL:

```python
import boto3

# Uses host AWS profile "dev"
ec2_dev = boto3.client(
  "ec2",
  region_name="us-west-2",
  endpoint_url="http://127.0.0.1:9400/ec2-dev/us-west-2",
  aws_access_key_id="dummy",
  aws_secret_access_key="dummy",
)

# Uses host AWS profile "aws-prod"
s3_prod = boto3.client(
  "s3",
  region_name="eu-west-1",
  endpoint_url="http://127.0.0.1:9400/s3-team-b",
  aws_access_key_id="dummy",
  aws_secret_access_key="dummy",
)
```

Or via AWS CLI / container environment variables:

```bash
AWS_ENDPOINT_URL_S3=http://host.docker.internal:9400/s3-team-b \
AWS_ACCESS_KEY_ID=dummy AWS_SECRET_ACCESS_KEY=dummy \
aws s3 ls s3://my-prod-bucket
```

#### GCP Multi-Account (`SUPERPROXY_GCP_ACCOUNTS`)

Set `SUPERPROXY_GCP_ACCOUNTS` to a semicolon-separated list of `alias=/path/to/service-account.json` entries (the `=` and path are required for every entry):

Each entry registers three routes authenticated with that service account JSON file:

| Registered Route | Equivalent Default Route | Upstream |
| :--- | :--- | :--- |
| `/gce-<alias>` | `/gce` | `https://compute.googleapis.com` |
| `/gcp-billing-<alias>` | `/gcp-billing` | `https://cloudbilling.googleapis.com` |
| `/gcs-<alias>` | `/gcs` | `https://storage.googleapis.com` |

**1. Start `superproxy` on the host**:

```bash
SUPERPROXY_GCP_ACCOUNTS="alpha=/etc/gcp/alpha-sa.json;beta=/etc/gcp/beta-sa.json" \
superproxy
```

**2. Call a specific account from a client or container**:

```python
from google.auth.credentials import AnonymousCredentials
from google.cloud import compute_v1, storage

# GCS using the "alpha" service account
gcs_alpha = storage.Client(
  project="alpha-project",
  credentials=AnonymousCredentials(),
  client_options={"api_endpoint": "http://127.0.0.1:9400/gcs-alpha"},
)

# GCE using the "beta" service account
gce_beta = compute_v1.InstancesClient(
  credentials=AnonymousCredentials(),
  client_options={"api_endpoint": "http://127.0.0.1:9400/gce-beta"},
)
```

For `google-cloud-billing`, also pass `transport="rest"` alongside `client_options={"api_endpoint": "http://127.0.0.1:9400/gcp-billing-alpha"}`.

#### Write Policy & Container Env Notes

- **Per-alias vs. shared write rules (`SUPERPROXY_RW_URLS`)**: Write rules can target a specific alias (e.g. `s3-dev://scratch-bucket/*`, `ec2-team-b://us-west-2/*`, `gcs-alpha://artifacts/*`, `gce-beta://beta-project/*`) or use the base scheme (`s3://...`, `ec2://...`, `gs://...`, `gce://...`) to allow writes across all aliases matching that pattern.
- **`proxy.get_container_env()`**: Because all profiles for a service share the same standard SDK env var name (e.g. `AWS_ENDPOINT_URL_EC2`), `get_container_env()` can only emit one route per variable. When using multiple profiles in a single container, pass explicit `endpoint_url` / `api_endpoint` values in your code or set the endpoint env var per command.

### Developer & Experiment Tracking

| Route | Required Env Vars | Allowed Methods | Container Env Var |
| :--- | :--- | :--- | :--- |
| `/github` | `GITHUB_TOKEN` or `GH_TOKEN` | `GET`, `HEAD` | `GITHUB_API_URL` |
| `/wandb` | `WANDB_API_KEY` | `GET`, `POST`, `HEAD` | `WANDB_BASE_URL` |

---

## Write Access Policy (`SUPERPROXY_RW_URLS`)

By default, `/s3`, `/r2`, `/gcs`, `/gce` (`GET`, `HEAD`), and `/ec2` (`Describe*`, `Get*`, `List*`) are **read-only**. To allow
writes (`PUT`, `POST`, `DELETE`, `PATCH`, or mutating EC2 actions) to specific buckets, projects, or regions, set
`--rw-urls` or `SUPERPROXY_RW_URLS` (also honors `CHATTY_RW_URLS`) to a
semicolon-separated list of glob patterns:

```bash
SUPERPROXY_RW_URLS="s3://my-outputs/*;r2://scratch-bucket/runs/*;gs://my-gcs-bucket/artifacts/*;gce://my-project/*;ec2://us-west-2/*" \
superproxy
```

Any write targeting a bucket or path not matching the whitelist returns `403`.

---

## CLI Options & Environment Variables

| CLI Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--bind` | `SUPERPROXY_BIND` | `127.0.0.1` | Interface to bind (`0.0.0.0` for Docker) |
| `--port` | `SUPERPROXY_PORT` | `9400` | Port to listen on |
| `--rw-urls` | `SUPERPROXY_RW_URLS` | *(empty)* | Semicolon-separated write-whitelist globs |
| `--log-level` | `SUPERPROXY_LOG_LEVEL` | `info` | `spam`, `verbose`, `debug0..3`, `debug`, `info`, `warning`, `error` |
| `--log-file` | `SUPERPROXY_LOG_FILE` | *(none)* | Optional log file path in addition to stderr |
| `--list-handlers` | — | `false` | Print enabled/disabled handlers and exit |
| — | `SUPERPROXY_CONNECT_TIMEOUT_S` | per-handler (`10.0`) | Override upstream connect/pool timeout (seconds) |
| — | `SUPERPROXY_READ_TIMEOUT_S` | per-handler (`30.0`–`300.0`) | Override upstream read/write timeout (seconds) |
| — | `SUPERPROXY_AWS_PROFILES` | *(empty)* | Semicolon-separated `alias` or `alias=profile` entries for multi-profile AWS routes |
| — | `SUPERPROXY_GCP_ACCOUNTS` | *(empty)* | Semicolon-separated `alias=/path/to/sa.json` entries for multi-account GCP routes |

---

## Troubleshooting

- **`404 {"error": "not found"}`**: Either the handler is disabled (missing env
  var), the route path/method is not in its allowlist, or a JSON body-injecting
  route (`tavily`) received invalid JSON. Run `superproxy --list-handlers` or
  `GET /healthz` to verify enabled handlers.
- **`403 {"error": "write access denied by policy"}`**: A write (`PUT`/`POST`/`DELETE`)
  was sent to `/s3`, `/r2`, or `/gcs` without a matching rule in `SUPERPROXY_RW_URLS`.
- **`403 {"error": "access denied: client IP not allowed"}`**: `superproxy` is bound
  to a non-loopback address and received a request from a non-private IP.
- **`502 {"error": "upstream unreachable"}`**: Upstream connection, TLS, or timeout
  failure. Check network connectivity or increase `SUPERPROXY_READ_TIMEOUT_S`.
