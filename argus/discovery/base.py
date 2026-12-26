"""Shared discovery context."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..core.exceptions import ArgusError
from ..core.models import Asset
from ..core.safe_io import parse_json_text, read_text


@dataclass(frozen=True)
class Document:
    """A JSON file as read. ``data`` is None when ``text`` could not be parsed."""

    text: str
    data: Any


@dataclass
class DiscoveryContext:
    """State shared across discoverers and passed on to checks."""

    project_root: Path
    home: Path
    #: When False, user-level locations (~/.claude, Claude Desktop) are skipped so a
    #: scan covers only the directory given by --path. Without this, "audit this
    #: folder of skills" silently also reports the operator's own installed skills.
    user_scope: bool = True
    assets: list[Asset] = field(default_factory=list)
    unreadable: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    scan_roots: list[str] = field(default_factory=list)

    def record_unreadable(self, path: Path, reason: str = "") -> None:
        """Discovered-but-unreadable paths are reported, never silently skipped."""
        entry = str(path) + (f" ({reason})" if reason else "")
        if entry not in self.unreadable:
            self.unreadable.append(entry)

    def load_text(self, path: Path, *, follow_symlink: bool = True) -> str | None:
        """The text of ``path``, or None when there is nothing to scan. Never raises.

        A missing file, or a symlink the caller does not follow, is simply absent. Any
        other failure is recorded, so one hostile file costs only itself and the report
        always says it was not read.
        """
        try:
            if not path.is_file() or (path.is_symlink() and not follow_symlink):
                return None
            return read_text(path)
        except PermissionError:
            self.record_unreadable(path, "permission denied")
        except (OSError, ValueError, ArgusError) as exc:
            self.record_unreadable(path, str(exc))
        return None

    def load_json(self, path: Path, *, follow_symlink: bool = True) -> Document | None:
        """:meth:`load_text`, parsed. Malformed JSON is recorded but its text is kept."""
        text = self.load_text(path, follow_symlink=follow_symlink)
        if text is None:
            return None
        data = parse_json_text(text)
        if data is None:
            self.record_unreadable(path, "could not be parsed as JSON")
        return Document(text, data)

    def record_error(self, message: str) -> None:
        if message not in self.errors:
            self.errors.append(message)

    def record_root(self, path: Path) -> None:
        entry = str(path)
        if entry not in self.scan_roots:
            self.scan_roots.append(entry)
