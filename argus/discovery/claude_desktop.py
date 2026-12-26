"""Claude Desktop discovery.

Claude Desktop stores its configuration in a genuinely platform-specific location,
so paths come from :mod:`argus.discovery.platform` rather than being hardcoded.
"""

from __future__ import annotations

from ..core.models import Asset, Target
from . import platform as plat
from .base import DiscoveryContext


def discover(context: DiscoveryContext) -> list[Asset]:
    assets: list[Asset] = []
    if not context.user_scope:
        return assets
    config_path = plat.claude_desktop_config(context.home)

    if not config_path.is_file():
        return assets
    context.record_root(config_path.parent)

    document = context.load_json(config_path)
    if document is None:
        return assets

    malformed = not isinstance(document.data, dict)
    config = {} if malformed else document.data
    preferences = config.get("preferences")
    servers = config.get("mcpServers")
    assets.append(
        Asset(
            asset_id="claude-desktop:config",
            target=Target.CLAUDE_DESKTOP,
            path=config_path,
            data={
                "config": config,
                "preferences": preferences if isinstance(preferences, dict) else {},
                "mcp_server_names": sorted(servers) if isinstance(servers, dict) else [],
                "malformed": malformed,
            },
            text=document.text,
            text_is_verbatim=True,
            source=str(config_path),
        )
    )
    return assets
