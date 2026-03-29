from __future__ import annotations

import re

_PLACEHOLDER_VALUES = {
    "changeme",
    "example",
    "example-key",
    "example_token",
    "dummy",
    "test",
    "placeholder",
    "your-key-here",
}


def looks_like_placeholder(value: str) -> bool:
    normalized = value.strip().strip('"\'').lower()
    if not normalized:
        return True
    return normalized in _PLACEHOLDER_VALUES or normalized.startswith("<") and normalized.endswith(">")


def mask_value(value: str, *, prefix: int = 4, suffix: int = 2) -> str:
    if value is None:
        return ""
    value = value.strip()
    if len(value) <= prefix + suffix:
        return "*" * max(4, len(value))
    visible_prefix = value[:prefix]
    visible_suffix = value[-suffix:] if suffix else ""
    middle = "*" * max(6, len(value) - len(visible_prefix) - len(visible_suffix))
    return f"{visible_prefix}{middle}{visible_suffix}"


def sanitize_inline_secret(line: str) -> str:
    return re.sub(r"([=:]\s*)([^\s#]+)", lambda m: f"{m.group(1)}{mask_value(m.group(2))}", line, count=1)
