"""Concrete handlers. Import this package once to populate the registry."""

from superproxy.handlers import cloud, dev, llm, search, storage

HANDLERS_LOADED = bool(cloud and dev and llm and search and storage)
