"""Proxy settings, read from the environment."""
import os
from dataclasses import dataclass

from proxy.clientip import parse_trusted

MODES = ("block", "monitor")
DEFAULT_MODE = "block"
DEFAULT_RELOAD_SECONDS = 5.0


@dataclass(frozen=True)
class Settings:
    upstream_url: str
    mode: str = DEFAULT_MODE
    rate_limit: int = 0                                  # requests per minute per IP; 0 is off
    rule_reload_seconds: float = DEFAULT_RELOAD_SECONDS  # 0 loads approved rules only at start
    trusted_proxies: tuple = ()  # networks whose X-Forwarded-For is believed

    def __post_init__(self):
        if not self.upstream_url.startswith(("http://", "https://")):
            raise ValueError(
                f"UPSTREAM_URL must start with http:// or https://, got {self.upstream_url!r}"
            )
        if self.mode not in MODES:
            raise ValueError(f"MODE must be one of {', '.join(MODES)}, got {self.mode!r}")
        if self.rate_limit < 0:
            raise ValueError(f"RATE_LIMIT_PER_MINUTE must not be negative, got {self.rate_limit}")
        if not self.rule_reload_seconds >= 0:
            raise ValueError("RULE_RELOAD_SECONDS must not be negative, "
                             f"got {self.rule_reload_seconds}")


def from_env(environ=None) -> Settings:
    """UPSTREAM_URL is required. MODE is 'block' (default) or 'monitor'.
    Optional: RATE_LIMIT_PER_MINUTE (default 0, off), RULE_RELOAD_SECONDS
    (default 5) and TRUSTED_PROXIES (default none)."""
    environ = os.environ if environ is None else environ
    upstream = environ.get("UPSTREAM_URL", "").strip()
    if not upstream:
        raise ValueError("UPSTREAM_URL is not set; point it at the app to protect")
    mode = environ.get("MODE", DEFAULT_MODE).strip().lower() or DEFAULT_MODE
    return Settings(upstream_url=upstream.rstrip("/"), mode=mode,
                    rate_limit=_number(environ, "RATE_LIMIT_PER_MINUTE", int, 0),
                    rule_reload_seconds=_number(environ, "RULE_RELOAD_SECONDS", float,
                                                DEFAULT_RELOAD_SECONDS),
                    trusted_proxies=parse_trusted(environ.get("TRUSTED_PROXIES", "")))


def _number(environ, name: str, kind, default):
    value = environ.get(name, "").strip()
    if not value:
        return default
    try:
        return kind(value)
    except ValueError:
        raise ValueError(f"{name} must be a number, got {value!r}") from None
