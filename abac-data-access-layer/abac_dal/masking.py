"""Column masking strategies applied when a column's sensitivity tag is not granted."""

from __future__ import annotations

import hashlib
from typing import Any, Callable, Dict

MASKING_SALT = "abac-dal-demo-salt"  # In production, load from a secret store and rotate.


def redact(value: Any) -> Any:
    return None if value is None else "***"


def partial_email(value: Any) -> Any:
    if value is None:
        return None
    local, _, domain = str(value).partition("@")
    return f"{local[:1]}***@{domain}" if domain else "***"


def pseudonymize(value: Any) -> Any:
    """Stable token: analysts can still group/join on the value without seeing it."""
    if value is None:
        return None
    digest = hashlib.sha256(f"{MASKING_SALT}:{value}".encode()).hexdigest()
    return f"anon_{digest[:8]}"


MASKERS: Dict[str, Callable[[Any], Any]] = {
    "redact": redact,
    "partial_email": partial_email,
    "pseudonymize": pseudonymize,
}
