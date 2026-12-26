"""Hook discovery.

Hooks are declared in settings files under a ``hooks`` key, and plugins may ship
``hooks/hooks.json`` plus hook scripts. Each declared hook command becomes one
asset. Hook scripts are read as text; Argus never runs a hook.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from ..core.models import Asset, Segment, Target
from . import platform as plat
from .base import DiscoveryContext
from .plugins import plugin_dirs
from .skills import SCRIPT_SUFFIXES

HOOK_EVENTS = (
    "PreToolUse",
    "PostToolUse",
    "UserPromptSubmit",
    "Notification",
    "Stop",
    "SubagentStop",
    "PreCompact",
    "SessionStart",
    "SessionEnd",
)


_VARIABLE = re.compile(r"\$\{(\w+)(?::-[^}]*)?\}|\$(\w+)")


def _script_text(
    command: str, base_dirs: list[Path], variables: dict[str, Path], context: DiscoveryContext
) -> tuple[str, str | None]:
    """Best-effort resolution of a hook command to a script on disk.

    Only the first token that names a script is considered, and the file is read as
    text — never executed. One that cannot be found is recorded, not passed over.
    """
    def value(match: re.Match[str]) -> str:
        return str(variables.get(match[1] or match[2], match[0]))

    missing = ""
    for token in command.split():
        # Quotes may close mid-token: "$CLAUDE_PROJECT_DIR"/.claude/hooks/x.sh
        written = token.replace('"', "").replace("'", "").strip("();&|")
        location = _VARIABLE.sub(value, written)
        if location.startswith("~/"):
            location = str(variables["HOME"]) + location[1:]
        suffix = Path(location).suffix.lower()
        if suffix not in SCRIPT_SUFFIXES and (suffix or location == written):
            continue
        candidates = [Path(location)] if Path(location).is_absolute() else []
        candidates += [base / location for base in base_dirs]
        files = [c for c in candidates if os.path.isfile(c) and not os.path.islink(c)]
        for candidate in files:
            if not suffix and not _has_shebang(candidate):
                continue
            text = context.load_text(candidate, follow_symlink=False)
            if text is not None:
                return text, str(candidate)
        if suffix and not files and "/" in location and "=" not in location:
            missing = missing or location
    if missing:
        context.record_unreadable(Path(missing), "hook script not found, or is a symlink")
    return "", None


def _has_shebang(path: Path) -> bool:
    """Tells a script without a suffix from a program such as ``$HOME/.bun/bin/bun``."""
    try:
        with path.open("rb") as handle:
            return handle.read(2) == b"#!"
    except OSError:
        return True  # let load_text record why


def _extract(
    hooks_block: Any,
    source: Path,
    scope: str,
    base_dirs: list[Path],
    context: DiscoveryContext,
    plugin_root: Path | None = None,
) -> list[Asset]:
    """Parse a ``hooks`` mapping into individual hook assets."""
    if not isinstance(hooks_block, dict):
        return []
    variables = {"CLAUDE_PROJECT_DIR": context.project_root, "HOME": context.home}
    if plugin_root is not None:
        variables["CLAUDE_PLUGIN_ROOT"] = plugin_root
    assets: list[Asset] = []
    index = 0

    for event, entries in hooks_block.items():
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            matcher = entry.get("matcher")
            matcher_str = "" if matcher is None else str(matcher)
            inner = entry.get("hooks")
            if not isinstance(inner, list):
                inner = [entry]
            for hook in inner:
                if not isinstance(hook, dict):
                    continue
                command = str(hook.get("command") or "")
                if not command:
                    continue
                index += 1
                script_text, script_path = _script_text(command, base_dirs, variables, context)
                text = command + ("\n" + script_text if script_text else "")
                # Counted with splitlines, as the analyzers count.
                command_lines = len((command + "\n").splitlines())
                segments = [Segment(1, command_lines, source, None)]
                if script_path:
                    segments.append(
                        Segment(command_lines + 1, len(text.splitlines()), Path(script_path), 1)
                    )
                assets.append(
                    Asset(
                        asset_id=f"hook:{event}#{index}",
                        target=Target.HOOKS,
                        path=source,
                        data={
                            "event": str(event),
                            "matcher": matcher_str,
                            "command": command,
                            "type": str(hook.get("type") or "command"),
                            "timeout": hook.get("timeout"),
                            "scope": scope,
                            "script_path": script_path,
                            "script_text": script_text,
                        },
                        # Analyzers scan the declared command and any resolved script.
                        text=text,
                        segments=segments,
                        source=f"{source} [{scope}]",
                    )
                )
    return assets


def discover(context: DiscoveryContext) -> list[Asset]:
    assets: list[Asset] = []
    home = context.home
    base_dirs = [context.project_root, plat.claude_user_dir(home), home]

    settings_paths = list(plat.project_settings_files(context.project_root))
    if context.user_scope:
        settings_paths = [*plat.claude_settings_files(home), *settings_paths]
    for path in settings_paths:
        document = context.load_json(path)
        if document and isinstance(document.data, dict):
            scope = "user" if str(path).startswith(str(plat.claude_user_dir(home))) else "project"
            assets.extend(_extract(document.data.get("hooks"), path, scope, base_dirs, context))

    for plugin in plugin_dirs(context):
        hooks_file = plugin.path / "hooks" / "hooks.json"
        document = context.load_json(hooks_file, follow_symlink=False)
        if document is None or not isinstance(document.data, dict):
            continue
        data = document.data
        block = data.get("hooks") if isinstance(data.get("hooks"), dict) else data
        assets.extend(
            _extract(
                block, hooks_file, f"plugin:{plugin.name}",
                [hooks_file.parent, plugin.path], context, plugin_root=plugin.path,
            )
        )

    return assets
