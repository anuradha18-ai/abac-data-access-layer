"""Plain-text rendering helpers for the CLI (no third-party dependencies)."""

from __future__ import annotations

import os
import sys
from typing import Any, Iterable, List, Sequence


class Style:
    """ANSI colours, disabled automatically for pipes, ``NO_COLOR`` or ``--no-color``."""

    CODES = {"green": "32", "red": "31", "yellow": "33", "cyan": "36", "dim": "2", "bold": "1"}

    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    @classmethod
    def auto(cls, disable: bool = False) -> "Style":
        return cls(not disable and sys.stdout.isatty() and "NO_COLOR" not in os.environ)

    def __call__(self, text: str, color: str) -> str:
        return f"\033[{self.CODES[color]}m{text}\033[0m" if self.enabled else text


def _cell(value: Any, width: int) -> str:
    text = "NULL" if value is None else str(value)
    return text if len(text) <= width else text[: width - 1] + "…"


def table(headers: Sequence[str], rows: Iterable[Sequence[Any]], max_width: int = 30) -> str:
    """Render rows as an aligned text table."""
    body: List[List[str]] = [[_cell(v, max_width) for v in row] for row in rows]
    widths = [max([len(h)] + [len(r[i]) for r in body]) for i, h in enumerate(headers)]
    line = lambda cells: "  ".join(c.ljust(w) for c, w in zip(cells, widths)).rstrip()
    return "\n".join([line(headers), line(["-" * w for w in widths])] + [line(r) for r in body])
