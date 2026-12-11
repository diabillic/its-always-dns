"""Small atomic JSON state file so incidents, baselines, and pending alerts survive restarts."""

from __future__ import annotations

import json
import os
import tempfile
from typing import Any


class State:
    SECTIONS = ("incidents", "history", "baselines", "sources", "problems", "pending", "meta")

    def __init__(self, path: str):
        self.path = path
        self.data: dict[str, dict[str, Any]] = {s: {} for s in self.SECTIONS}
        if path != os.devnull and os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as fh:
                    loaded = json.load(fh)
                if isinstance(loaded, dict):
                    for s in self.SECTIONS:
                        val = loaded.get(s, {})
                        self.data[s] = val if isinstance(val, dict) else {}
            except (OSError, ValueError):
                pass  # corrupt state falls back cleanly to empty sections

    def save(self) -> None:
        if self.path == os.devnull:
            return
        directory = os.path.dirname(self.path) or "."
        os.makedirs(directory, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".state-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(self.data, fh, indent=1, sort_keys=True)
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def __getitem__(self, section: str) -> dict[str, Any]:
        return self.data[section]
