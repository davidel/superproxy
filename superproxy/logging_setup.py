"""Logging setup with extended levels and compact alog-style formatting."""

import logging
import math
import os
import sys
import time

__all__ = [
  "SPAM",
  "VERBOSE",
  "DEBUG0",
  "DEBUG1",
  "DEBUG2",
  "DEBUG3",
  "EXTENDED_LEVELS",
  "Formatter",
  "setup_logging",
]

SPAM = 8
VERBOSE = 9
DEBUG0 = 11
DEBUG1 = 12
DEBUG2 = 13
DEBUG3 = 14

EXTENDED_LEVELS = {
  "SPAM": SPAM,
  "VERBOSE": VERBOSE,
  "DEBUG0": DEBUG0,
  "DEBUG1": DEBUG1,
  "DEBUG2": DEBUG2,
  "DEBUG3": DEBUG3,
}

_LEVEL_ALIASES = {
  "spam": SPAM,
  "verbose": VERBOSE,
  "debug0": DEBUG0,
  "debug1": DEBUG1,
  "debug2": DEBUG2,
  "debug3": DEBUG3,
  "debug": logging.DEBUG,
  "info": logging.INFO,
  "warning": logging.WARNING,
  "warn": logging.WARNING,
  "error": logging.ERROR,
  "critical": logging.CRITICAL,
}

_SHORT_LEVEL_IDS = {
  logging.CRITICAL: "CR",
  logging.ERROR: "ER",
  logging.WARNING: "WA",
  logging.INFO: "IN",
  logging.DEBUG: "DE",
  SPAM: "SP",
  VERBOSE: "VB",
  DEBUG0: "D0",
  DEBUG1: "D1",
  DEBUG2: "D2",
  DEBUG3: "D3",
}

_LEVELS_REGISTERED = False


def _add_levels():
  """Register extended levels on the logging module once."""
  global _LEVELS_REGISTERED
  if _LEVELS_REGISTERED:
    return
  for name, level in EXTENDED_LEVELS.items():
    logging.addLevelName(level, name)
  _LEVELS_REGISTERED = True


def resolve_level(level_name):
  """Resolve a string or int log level name to a numeric level."""
  if isinstance(level_name, int):
    return level_name
  key = str(level_name).strip().lower()
  if key not in _LEVEL_ALIASES:
    raise ValueError(f"Unknown log level: {level_name!r}")
  return _LEVEL_ALIASES[key]


class Formatter(logging.Formatter):
  """Compact alog-style formatter: LEVELYYMMDD HH:MM:SS.ffffff;PID;MODULE: msg."""

  def format(self, record):
    short = _SHORT_LEVEL_IDS.get(record.levelno, record.levelname[:2].upper())
    ct = record.created
    frac, whole = math.modf(ct)
    usec = int(round(frac * 1_000_000))
    if usec >= 1_000_000:
      usec -= 1_000_000
      whole += 1
    tm = time.localtime(whole)
    ts = f"{tm.tm_year % 100:02d}{tm.tm_mon:02d}{tm.tm_mday:02d} {tm.tm_hour:02d}:{tm.tm_min:02d}:{tm.tm_sec:02d}.{usec:06d}"
    header = f"{short}{ts};{os.getpid()};{record.module}: "
    msg = record.getMessage()
    if record.exc_info:
      exc_text = self.formatException(record.exc_info)
      msg = f"{msg}\n{exc_text}" if msg else exc_text
    lines = msg.splitlines() or [""]
    return "\n".join(f"{header}{line}" for line in lines)


def setup_logging(log_level="info", log_file=None, logger_name="superproxy"):
  """Configure stderr (and optional file) logging for superproxy."""
  _add_levels()
  level = resolve_level(log_level)
  logger = logging.getLogger(logger_name)
  logger.setLevel(level)
  logger.handlers.clear()
  logger.propagate = False

  fmt = Formatter()
  stderr_handler = logging.StreamHandler(sys.stderr)
  stderr_handler.setLevel(level)
  stderr_handler.setFormatter(fmt)
  logger.addHandler(stderr_handler)

  if log_file:
    file_handler = logging.FileHandler(log_file, encoding="utf-8")
    file_handler.setLevel(level)
    file_handler.setFormatter(fmt)
    logger.addHandler(file_handler)

  return logger
