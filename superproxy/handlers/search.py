"""Web search and scraping API handlers: Serper, Tavily, Brave, BrightData."""

from superproxy.auth import HeaderAuthProvider, JsonBodyKeyProvider
from superproxy.handler import Handler, register


@register
class Serper(Handler):
  NAME = "serper"
  UPSTREAM = "https://google.serper.dev"
  AUTH_ENV = "SERPER_API_KEY"
  ALLOWED = (("search", ("POST",)),)
  TIMEOUT = (10.0, 30.0)

  def _build_auth_provider(self):
    key = self._key
    return HeaderAuthProvider(
      headers={"X-API-KEY": key},
      secrets=lambda: [key],
      strip_headers=("x-api-key",),
    )


@register
class Tavily(Handler):
  NAME = "tavily"
  UPSTREAM = "https://api.tavily.com"
  AUTH_ENV = "TAVILY_API_KEY"
  ALLOWED = (("search", ("POST",)),)
  TIMEOUT = (10.0, 30.0)

  def _build_auth_provider(self):
    return JsonBodyKeyProvider(self._key, field_name="api_key")


@register
class Brave(Handler):
  NAME = "brave"
  UPSTREAM = "https://api.search.brave.com"
  AUTH_ENV = "BRAVE_API_KEY"
  ALLOWED = (
    ("res/search", ("GET",)),
    ("res/suggest", ("GET",)),
  )
  TIMEOUT = (10.0, 30.0)

  def _build_auth_provider(self):
    key = self._key
    return HeaderAuthProvider(
      headers={"X-Subscription-Token": key},
      secrets=lambda: [key],
      strip_headers=("x-subscription-token",),
    )


@register
class BrightData(Handler):
  NAME = "brightdata"
  UPSTREAM = "https://api.brightdata.com"
  AUTH_ENV = "BRIGHTDATA_API_KEY"
  ALLOWED = (("request", ("POST",)),)
  TIMEOUT = (10.0, 60.0)
