"""Raw transports. Each one sends a request exactly as built, without normalising it."""

from .common import Outcome, Request

__all__ = ["Outcome", "Request"]
