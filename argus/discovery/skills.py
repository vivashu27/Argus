"""Skill discovery.

A Skill is a directory containing ``SKILL.md`` with YAML frontmatter. Skills are
read as text and never executed, and bundled scripts are inventoried but not run.
"""

from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path
from typing import Any

from ..core.exceptions import FileTooLargeError
from ..core.models import Asset, Target
from ..core.safe_io import is_program, iter_files, parse_yaml_text, read_bytes
from . import platform as plat
from .base import DiscoveryContext

FRONTMATTER = re.compile(r"^---\s*\n(.*?)\n---\s*\n?", re.DOTALL)

SCRIPT_SUFFIXES = (
    ".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts",
    ".ps1", ".bat", ".cmd", ".rb", ".pl",
)

#: A Skill is installed whole, so unlike in a project nothing in it is a build product or
#: dependency the operator chose: malware has shipped in a Skill's own node_modules.
SKIP_DIRS = frozenset({".git", ".hg", ".svn"})

#: Above these a Skill is reported as not fully analyzed.
MAX_SCRIPTS = 500
MAX_SKILL_FILES = 5000


def parse_frontmatter(text: str) -> tuple[dict[str, Any], str, int]:
    """Split YAML frontmatter from the body.

    Returns ``(frontmatter, body, body_line_offset)``. The offset is how many lines
    the frontmatter consumed, so findings reported against the body can be
    translated back to real file line numbers.
    """
    match = FRONTMATTER.match(text)
    if not match:
        return {}, text, 0
    offset = text[: match.end()].count("\n")
    parsed = parse_yaml_text(match.group(1))
    body = text[match.end() :]
    if not isinstance(parsed, dict):
        return {}, body, offset
    return parsed, body, offset


def _inventory(skill_dir: Path, context: DiscoveryContext) -> dict[str, Any]:
    """What the Skill ships. Contents are read, never run."""
    root = skill_dir.resolve()
    # No depth limit: the walk is iterative, and a limit only says how deep to hide.
    files = sorted(
        skill_dir / path.relative_to(root)
        for path in iter_files(
            skill_dir, max_depth=sys.maxsize, max_files=MAX_SKILL_FILES + 1, skip_dirs=SKIP_DIRS,
            on_error=context.record_unreadable,
        )
    )
    paths = [path for path in files if path.suffix.lower() in SCRIPT_SUFFIXES]
    if len(files) > MAX_SKILL_FILES or len(paths) > MAX_SCRIPTS:
        context.record_unreadable(
            skill_dir,
            f"not fully analyzed: over {MAX_SCRIPTS} scripts or {MAX_SKILL_FILES} files",
        )

    scripts: list[dict[str, Any]] = []
    for path in paths[:MAX_SCRIPTS]:
        content = context.load_text(path)
        if content is None:
            continue
        scripts.append({"path": str(path), "name": path.name, "text": content})

    programs: list[str] = []
    digests: dict[str, str] = {}
    dependencies: set[str] = set()
    for path in files:
        parents = path.relative_to(skill_dir).parts[:-1]
        if "node_modules" in parents:
            depth = parents.index("node_modules") + 1
            dependencies.add(str(skill_dir.joinpath(*parents[:depth])))
        try:
            if is_program(path):
                programs.append(str(path))
            digests[str(path)] = hashlib.sha256(read_bytes(path)).hexdigest()
        except FileTooLargeError:
            continue  # Too big to be a published file; scripts this size are recorded above.
        except OSError as exc:
            if path.suffix.lower() not in SCRIPT_SUFFIXES:  # load_text recorded those
                context.record_unreadable(path, exc.strerror or str(exc))
    return {
        "scripts": scripts,
        "programs": programs,
        "dependency_dirs": sorted(dependencies),
        "sha256": digests,
    }


def _discover_dir(root: Path, scope: str, context: DiscoveryContext) -> list[Asset]:
    if not root.is_dir():
        return []
    context.record_root(root)
    assets: list[Asset] = []
    try:
        entries = sorted(root.iterdir())
    except OSError as exc:
        context.record_unreadable(root, str(exc))
        return []

    for skill_dir in entries:
        if not skill_dir.is_dir() or skill_dir.is_symlink():
            continue
        asset = _discover_skill(skill_dir, scope, context)
        if asset:
            assets.append(asset)
    return assets


def _discover_skill(skill_dir: Path, scope: str, context: DiscoveryContext) -> Asset | None:
    """The Skill in ``skill_dir``, or None when it has no readable ``SKILL.md``."""
    skill_file = skill_dir / "SKILL.md"
    text = context.load_text(skill_file)
    if text is None:
        return None

    frontmatter, body, body_offset = parse_frontmatter(text)
    if body_offset and not frontmatter:
        # The text is still scanned, but the tool grants in the header are unknown.
        context.record_unreadable(skill_file, "frontmatter is empty or could not be parsed")
    name = str(frontmatter.get("name") or skill_dir.name)
    return Asset(
        asset_id=f"skill:{name}",
        target=Target.SKILLS,
        path=skill_file,
        data={
            "name": name,
            "scope": scope,
            "directory": str(skill_dir),
            "frontmatter": frontmatter,
            "allowed_tools": _allowed_tools(frontmatter),
            "body": body,
            "body_offset": body_offset,
            **_inventory(skill_dir, context),
        },
        text=text,
        text_is_verbatim=True,
        source=str(skill_file),
    )


def _allowed_tools(frontmatter: dict[str, Any]) -> list[str]:
    """Normalize ``allowed-tools`` which may be a list or a comma-separated string."""
    raw = frontmatter.get("allowed-tools") or frontmatter.get("allowed_tools") or []
    if isinstance(raw, str):
        return [part.strip() for part in raw.split(",") if part.strip()]
    if isinstance(raw, list):
        return [str(item).strip() for item in raw if str(item).strip()]
    return []


def discover(context: DiscoveryContext) -> list[Asset]:
    """Discover Skills from every plausible layout.

    Beyond the two canonical locations, the scan root itself and ``<root>/skills`` are
    treated as skill roots. That makes ``--path ./some-skills-folder`` work on a plain
    directory of skill packages, which is the natural way to audit skills you have not
    installed — previously such a directory yielded nothing at all, and the report
    quietly showed the operator's own installed skills instead.
    """
    user_skills, project_skills = plat.skills_dirs(context.project_root, context.home)
    roots = [(root, "user") for root in user_skills] if context.user_scope else []
    roots += [(root, "project") for root in project_skills]
    roots += [(context.project_root, "path"), (context.project_root / "skills", "path")]

    found: list[Asset | None] = []
    for root, scope in roots:
        found.extend(_discover_dir(root, scope, context))
    # The scan root may itself be one Skill: a downloaded skill repo has SKILL.md at its top.
    found.append(_discover_skill(context.project_root, "path", context))

    assets: dict[str, Asset] = {}
    for asset in found:
        if asset:
            assets.setdefault(asset.data["directory"], asset)
    return list(assets.values())
