"""Claude Code discovery: settings files and global state."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..core.models import Asset, Target
from . import platform as plat
from .base import DiscoveryContext


def _load_settings(path: Path, scope: str, context: DiscoveryContext) -> Asset | None:
    document = context.load_json(path)
    if document is None:
        return None
    return Asset(
        asset_id=f"claude-code:{scope}-settings",
        target=Target.CLAUDE_CODE,
        path=path,
        # Malformed JSON is itself a finding surface; keep the asset with raw text.
        data={
            "settings": document.data if isinstance(document.data, dict) else {},
            "scope": scope,
            "malformed": document.data is None,
        },
        text=document.text,
        text_is_verbatim=True,
        source=str(path),
    )


def discover(context: DiscoveryContext) -> list[Asset]:
    assets: list[Asset] = []
    home = context.home

    user_dir = plat.claude_user_dir(home)
    if context.user_scope and user_dir.is_dir():
        context.record_root(user_dir)

    user_paths = plat.claude_settings_files(home) if context.user_scope else []
    for path in user_paths:
        scope = "user-local" if path.name.endswith("local.json") else "user"
        asset = _load_settings(path, scope, context)
        if asset:
            assets.append(asset)

    for path in plat.project_settings_files(context.project_root):
        scope = "project-local" if path.name.endswith("local.json") else "project"
        asset = _load_settings(path, scope, context)
        if asset:
            assets.append(asset)

    # ~/.claude.json holds per-project trust state and inline MCP definitions.
    global_state = plat.claude_json(home)
    document = context.load_json(global_state) if context.user_scope else None
    if document and isinstance(document.data, dict):
        projects: dict[str, Any] = document.data.get("projects") or {}
        assets.append(
            Asset(
                asset_id="claude-code:global-state",
                target=Target.CLAUDE_CODE,
                path=global_state,
                data={
                    "projects": projects if isinstance(projects, dict) else {},
                    "install_method": document.data.get("installMethod"),
                    "auto_updates": document.data.get("autoUpdates"),
                },
                source=str(global_state),
            )
        )

    # Agent definitions are Claude Code assets that carry tool grants.
    user_agents, project_agents = plat.agents_dirs(context.project_root, home)
    for agents_dir in [user_agents, project_agents] if context.user_scope else [project_agents]:
        if not agents_dir.is_dir():
            continue
        context.record_root(agents_dir)
        for path in sorted(agents_dir.glob("*.md")):
            text = context.load_text(path, follow_symlink=False)
            if text is None:
                continue
            assets.append(
                Asset(
                    asset_id=f"agent:{path.stem}",
                    target=Target.CLAUDE_CODE,
                    path=path,
                    data={"kind": "agent"},
                    text=text,
                    text_is_verbatim=True,
                    source=str(path),
                )
            )

    return assets
