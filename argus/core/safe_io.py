"""Defensive file access.

Every read in Argus goes through this module. Scanned files are hostile by
assumption: they may be enormous, be symlinks pointing at ``/dev/zero`` or outside
the scan root, contain invalid encodings, or be YAML crafted to instantiate Python
objects. Nothing here executes, deserializes into custom types, or follows a link
out of bounds.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

import yaml

from .exceptions import FileTooLargeError, UnsafePathError

#: Files larger than this are never read into memory.
DEFAULT_MAX_BYTES = 5 * 1024 * 1024

#: Directory names never descended into during project discovery.
SKIP_DIRS = frozenset(
    {
        ".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv",
        ".tox", ".mypy_cache", ".pytest_cache", "dist", "build", ".next",
        "target", "vendor", ".cache",
    }
)


def resolve_within(path: Path, root: Path) -> Path:
    """Resolve ``path`` and assert it stays inside ``root``.

    Resolution happens first so that a symlink pointing outside the root is caught
    by its target, not by its (innocent-looking) name.
    """
    resolved = path.resolve()
    root_resolved = root.resolve()
    if resolved != root_resolved and root_resolved not in resolved.parents:
        raise UnsafePathError(f"{path} resolves outside scan root {root}")
    return resolved


def escapes_root(path: Path, root: Path) -> bool:
    """Non-raising form of :func:`resolve_within`, for symlink reporting (FS-006)."""
    try:
        resolve_within(path, root)
    except (UnsafePathError, OSError):
        return True
    return False


def is_readable(path: Path) -> bool:
    return os.access(path, os.R_OK)


def read_text(path: Path, max_bytes: int = DEFAULT_MAX_BYTES) -> str:
    """Read a file as text, size-capped, never raising on bad encoding."""
    return read_bytes(path, max_bytes).decode("utf-8", errors="replace")


def read_bytes(path: Path, max_bytes: int = DEFAULT_MAX_BYTES) -> bytes:
    """Read a file, size-capped.

    Special files (FIFOs, devices) are rejected outright: ``stat`` on ``/dev/zero``
    reports size 0, so a size check alone would not protect us.
    """
    st = path.stat()
    if not path.is_file():
        raise FileTooLargeError(f"{path} is not a regular file")
    if st.st_size > max_bytes:
        raise FileTooLargeError(f"{path} is {st.st_size} bytes, over the {max_bytes} cap")
    with path.open("rb") as handle:
        raw = handle.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise FileTooLargeError(f"{path} exceeded the {max_bytes} cap while reading")
    return raw


#: ELF, the Mach-O variants, and the value Java classes share with universal Mach-O.
_PROGRAM_MAGIC = (
    b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe",
)
_PROGRAM_SUFFIXES = (
    ".exe", ".dll", ".scr", ".msi", ".sys", ".node", ".pyd", ".so", ".dylib",
)


def is_program(path: Path) -> bool:
    """Whether a file is compiled code, by its name or, if renamed, its first bytes."""
    if path.suffix.lower() in _PROGRAM_SUFFIXES:
        return True
    with path.open("rb") as handle:
        head = handle.read(64)
    # Text can begin with "MZ"; the header of a Windows program always holds null bytes.
    return head.startswith(_PROGRAM_MAGIC) or (head.startswith(b"MZ") and b"\0" in head)


#: Real configuration nests a few levels. Anything past this exists to exhaust the
#: recursive code that later walks it.
MAX_NESTING = 100


def parse_json_text(text: str) -> Any:
    """Parse JSON. Returns ``None`` for malformed input rather than raising.

    Containers past ``MAX_NESTING`` are emptied rather than the file refused: refusing
    would let a line of junk brackets hide everything else in it.
    """
    try:
        parsed = json.loads(text)
    except (ValueError, RecursionError):
        return None
    level = [parsed] if isinstance(parsed, (dict, list)) else []
    for _ in range(MAX_NESTING):
        level = [
            child
            for value in level
            for child in (value.values() if isinstance(value, dict) else value)
            if isinstance(child, (dict, list))
        ]
    for value in level:
        value.clear()
    return parsed


def read_yaml(path: Path, max_bytes: int = DEFAULT_MAX_BYTES) -> Any:
    """Parse YAML with ``safe_load`` only — never ``yaml.load`` (spec 2)."""
    return parse_yaml_text(read_text(path, max_bytes))


def parse_yaml_text(text: str) -> Any:
    """Parse YAML. Returns ``None`` for malformed input rather than raising."""
    try:
        return yaml.safe_load(text)
    except (yaml.YAMLError, ValueError, RecursionError):
        # ValueError is an impossible date such as 2024-13-45, which PyYAML lets escape.
        return None


def iter_files(
    root: Path,
    *,
    max_depth: int = 6,
    suffixes: tuple[str, ...] | None = None,
    max_files: int = 5000,
    skip_dirs: frozenset[str] = SKIP_DIRS,
    on_error: Callable[[Path, str], None] | None = None,
) -> list[Path]:
    """Depth-limited, symlink-safe walk. Never descends outside ``root``.

    ``on_error`` is told of each folder that could not be listed.
    """
    if not root.is_dir():
        return []
    found: list[Path] = []
    root_resolved = root.resolve()
    stack: list[tuple[Path, int]] = [(root_resolved, 0)]
    while stack and len(found) < max_files:
        current, depth = stack.pop()
        if depth > max_depth:
            continue
        try:
            entries = list(current.iterdir())
        except OSError as exc:
            if on_error is not None:
                on_error(current, exc.strerror or str(exc))
            continue
        for entry in entries:
            if entry.is_symlink():
                # Directory symlinks are never traversed: they are the classic route
                # out of the scan root and into a loop.
                continue
            try:
                if entry.is_dir() and entry.name not in skip_dirs:
                    stack.append((entry, depth + 1))
                elif entry.is_file() and (
                    suffixes is None or entry.suffix.lower() in suffixes
                ):
                    found.append(entry)
            except OSError:
                continue
    return found


def file_mode(path: Path) -> int | None:
    """POSIX permission bits, or ``None`` where unavailable (e.g. Windows)."""
    try:
        return path.stat().st_mode & 0o777
    except OSError:
        return None


def locate_key(text: str, key: str) -> int | None:
    """The 1-based line where a dotted config key appears in raw file text.

    Segments are matched in order, so ``permissions.allow`` finds the ``allow`` that
    follows ``permissions`` rather than an unrelated ``allow`` earlier in the file.
    Returns None when any segment is absent — a key Argus derived rather than read
    verbatim has no line, and a guessed one would be worse than none.
    """
    if not text or not key:
        return None
    position = 0
    for segment in key.split("."):
        segment = segment.strip()
        if not segment:
            continue
        found = -1
        for form in (f'"{segment}"', f"'{segment}'", f"{segment}:"):
            index = text.find(form, position)
            if index != -1 and (found == -1 or index < found):
                found = index
        if found == -1:
            return None
        position = found
    return text.count("\n", 0, position) + 1
