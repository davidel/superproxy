"""CLI entrypoint for standalone superproxy execution."""

import argparse
import os
from typing import Optional, Sequence

from superproxy.handler import build_registry
from superproxy.logging_setup import setup_logging
from superproxy.policy import RWUrlFilter
from superproxy.server import create_default_proxy


def build_arg_parser() -> argparse.ArgumentParser:
  parser = argparse.ArgumentParser(
    prog="superproxy",
    description=(
      "Auth-injecting proxy for LLM, search, and cloud storage APIs. "
      "Keys are read from the environment only, never from argv or files."
    ),
  )
  parser.add_argument(
    "--bind",
    default=os.environ.get("SUPERPROXY_BIND", "127.0.0.1"),
    help="interface to bind (env SUPERPROXY_BIND)",
  )
  parser.add_argument(
    "--port",
    type=int,
    default=int(os.environ.get("SUPERPROXY_PORT", "9400")),
    help="port to bind (env SUPERPROXY_PORT)",
  )
  parser.add_argument(
    "--rw-urls",
    default=os.environ.get("SUPERPROXY_RW_URLS") or os.environ.get("CHATTY_RW_URLS"),
    help="semicolon-separated write whitelist patterns for S3/R2/GCS (env SUPERPROXY_RW_URLS)",
  )
  parser.add_argument(
    "--log-level",
    default=os.environ.get("SUPERPROXY_LOG_LEVEL", "info"),
    help="log level: spam|verbose|debug0..3|debug|info|warning|error (env SUPERPROXY_LOG_LEVEL)",
  )
  parser.add_argument(
    "--log-file",
    default=os.environ.get("SUPERPROXY_LOG_FILE") or None,
    help="optional log file in addition to stderr (env SUPERPROXY_LOG_FILE)",
  )
  parser.add_argument(
    "--list-handlers",
    action="store_true",
    help="print enabled/disabled handlers for the current environment and exit",
  )
  return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
  args = build_arg_parser().parse_args(argv)
  if args.list_handlers:
    rw_filter = RWUrlFilter(args.rw_urls)
    enabled, disabled = build_registry(os.environ, rw_filter=rw_filter)
    for name in sorted(enabled):
      print(f"enabled:  {name}")
    for name, reason in disabled:
      print(f"disabled: {name} ({reason})")
    return 0

  setup_logging(log_level=args.log_level, log_file=args.log_file)
  proxy = create_default_proxy(
    rw_urls=args.rw_urls,
    bind_host=args.bind,
    port=args.port,
  )
  try:
    proxy.serve_forever()
  except KeyboardInterrupt:
    proxy.stop()
  return 0


if __name__ == "__main__":
  raise SystemExit(main())
