"""Plugin discovery.

Installed plugins live in ``~/.claude/plugins/cache`` and are listed in
``installed_plugins.json``; marketplace checkouts sit beside them. Each plugin becomes one
asset carrying its manifest, its bundled command and agent files, and the text of any hook
scripts it ships. Nothing is executed.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..core.models import Asset, Target
from ..core.safe_io import iter_files
from . import platform as plat
from .base import DiscoveryContext

BUNDLED_SUFFIXES = (".md", ".json", ".sh", ".py", ".js", ".ts", ".ps1", ".yaml", ".yml")

#: Marketplaces published by Anthropic. Everything else is "unverified" — which is a
#: statement about provenance, not about the plugin being malicious.
FIRST_PARTY_MARKETPLACES = frozenset({"claude-plugins-official", "anthropic-official"})


def _read_manifest(
    plugin_dir: Path, context: DiscoveryContext
) -> tuple[dict[str, Any], Path | None]:
    for candidate in (
        plugin_dir / ".claude-plugin" / "plugin.json",
        plugin_dir / "plugin.json",
        plugin_dir / ".claude-plugin" / "marketplace.json",
    ):
        document = context.load_json(candidate)
        if document and isinstance(document.data, dict):
            return document.data, candidate
    return {}, None


def _bundled_files(plugin_dir: Path, context: DiscoveryContext) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for path in iter_files(plugin_dir, max_depth=4, suffixes=BUNDLED_SUFFIXES, max_files=120):
        text = context.load_text(path)
        if text is None:
            continue
        try:
            relative = str(path.relative_to(plugin_dir))
        except ValueError:
            relative = path.name
        out.append({"path": str(path), "relative": relative, "text": text})
    return out


def _marketplace_trust(marketplace: str, known: dict[str, Any]) -> tuple[str, str]:
    """Classify a marketplace as first-party, known, or unverified."""
    if marketplace in FIRST_PARTY_MARKETPLACES:
        return "first-party", "Published by Anthropic"
    entry = known.get(marketplace)
    if isinstance(entry, dict):
        source = entry.get("source") or entry.get("url") or entry.get("repo") or ""
        return "known", f"Registered marketplace: {source}" if source else "Registered marketplace"
    return "unverified", "Not present in known_marketplaces.json"


@dataclass(frozen=True)
class PluginDir:
    marketplace: str
    name: str
    path: Path
    manifest: dict[str, Any]
    manifest_path: Path | None


def plugin_dirs(context: DiscoveryContext) -> list[PluginDir]:
    """Every plugin on this machine: the installed ones, then those only on offer.

    Claude Code runs the copy under ``plugins/cache``. The marketplace checkout can hold
    another version of the same plugin, so it is left out when an installed copy exists.
    """
    if not context.user_scope:
        return []
    root = plat.plugins_dir(context.home)

    def describe(marketplace: str, name: str, path: Path) -> PluginDir:
        manifest, manifest_path = _read_manifest(path, context)
        return PluginDir(
            marketplace, str(manifest.get("name") or name), path, manifest, manifest_path
        )

    installed = _installed(root, context)
    found = [describe(*entry) for entry in installed]
    taken = {(p.marketplace, p.name) for p in found} | {entry[:2] for entry in installed}

    for marketplace_dir in _subdirectories(root / "marketplaces", context):
        plugin_parent = marketplace_dir / "plugins"
        candidates = (
            _subdirectories(plugin_parent, context) if plugin_parent.is_dir() else [marketplace_dir]
        )
        for path in candidates:
            offered = describe(marketplace_dir.name, path.name, path)
            if (offered.marketplace, offered.name) not in taken:
                found.append(offered)
    return found


def _installed(root: Path, context: DiscoveryContext) -> list[tuple[str, str, Path]]:
    """``(marketplace, name, folder)`` of each installed plugin, once per folder."""
    document = context.load_json(root / "installed_plugins.json")
    registry = document.data.get("plugins") if document and isinstance(document.data, dict) else None
    if not isinstance(registry, dict):
        # No usable list, so every cached copy might be in use.
        return [
            (marketplace.name, plugin.name, version)
            for marketplace in _subdirectories(root / "cache", context)
            for plugin in _subdirectories(marketplace, context)
            for version in _subdirectories(plugin, context)
        ]

    folders: dict[Path, tuple[str, str, Path]] = {}
    for key, entries in registry.items():
        name, _, marketplace = str(key).rpartition("@")
        for entry in entries if isinstance(entries, list) else [entries]:
            location = entry.get("installPath") if isinstance(entry, dict) else None
            if not isinstance(location, str) or not location:
                continue
            path = Path(location)
            if os.path.isdir(location):  # unlike Path.is_dir, never raises
                folders.setdefault(path, (marketplace, name or str(key), path))
            else:
                context.record_unreadable(path, "installed plugin not found")
    return list(folders.values())


def _subdirectories(folder: Path, context: DiscoveryContext) -> list[Path]:
    if not os.path.isdir(folder):
        return []
    try:
        return [p for p in sorted(folder.iterdir()) if p.is_dir() and not p.is_symlink()]
    except OSError as exc:
        context.record_unreadable(folder, str(exc))
        return []


def discover(context: DiscoveryContext) -> list[Asset]:
    if not context.user_scope:
        return []
    root = plat.plugins_dir(context.home)
    if not root.is_dir():
        return []
    context.record_root(root)

    known: dict[str, Any] = {}
    document = context.load_json(root / "known_marketplaces.json")
    if document and isinstance(document.data, dict):
        registry = document.data.get("marketplaces")
        known = registry if isinstance(registry, dict) else document.data

    assets: list[Asset] = []
    for plugin in plugin_dirs(context):
        trust, trust_reason = _marketplace_trust(plugin.marketplace, known)
        document = context.load_json(plugin.path / ".mcp.json")
        mcp_config: dict[str, Any] = (
            document.data if document and isinstance(document.data, dict) else {}
        )
        assets.append(
            Asset(
                asset_id=f"plugin:{plugin.marketplace}/{plugin.name}",
                target=Target.PLUGINS,
                path=plugin.manifest_path or plugin.path,
                data={
                    "name": plugin.name,
                    "marketplace": plugin.marketplace,
                    "trust": trust,
                    "trust_reason": trust_reason,
                    "directory": str(plugin.path),
                    "manifest": plugin.manifest,
                    "files": _bundled_files(plugin.path, context),
                    "mcp": mcp_config,
                    "has_hooks": (plugin.path / "hooks").is_dir(),
                },
                text=json.dumps(plugin.manifest, indent=2, default=str) if plugin.manifest else "",
                source=str(plugin.manifest_path or plugin.path),
            )
        )
    return assets


def plugin_hook_files(plugin_dir: Path) -> list[Path]:
    hooks_dir = plugin_dir / "hooks"
    if not hooks_dir.is_dir():
        return []
    return iter_files(hooks_dir, max_depth=2, max_files=40)
