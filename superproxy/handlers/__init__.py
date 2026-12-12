"""Concrete handlers. Import this package once to populate the registry."""

from superproxy.handlers import dev, llm, search, storage

HANDLERS_LOADED = bool(dev and llm and search and storage)
