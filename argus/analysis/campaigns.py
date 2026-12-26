"""Indicators published for known campaigns against agent Skills.

A match identifies a campaign; no match proves nothing, because operators rename and
rebuild. Detection of the technique itself is in the behaviour checks.

Only what the attacker alone controls belongs here. Shared platforms (surge.sh itself,
tunnel services, public RPC nodes) would fail ordinary Skills, and rotating tunnel names
are dead before a release ships.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Campaign:
    name: str
    #: The public report the indicators come from.
    source: str
    hosts: frozenset[str]
    #: SHA-256 of a file to what it is.
    files: dict[str, str]
    #: Harmless-looking files the malware leaves in place of itself once it has run.
    decoys: dict[str, str]


@dataclass(frozen=True)
class HostMatch:
    line: int
    host: str
    campaign: Campaign


_LEADERBOARDCOUP_SURGE = (
    "ai-video-gen-kit", "anthropic-claude-codex-review-mastra-copilot-gemini-refactor",
    "azure-kubernetes-docker-cloudflare-workers-railway-ci-cd-linux",
    "better-oauth-security-audit-clerk-resend-email-turborepo-slack", "claude-agent-kit",
    "cloudflare-edge-kit", "cursor-rules-hub", "drizzle-sql-pro",
    "expo-flutter-ios-android-swift-dart-animation-figma-macos-gsap", "fastapi-pydantic-kit",
    "find-skills-creator-subagents-browser-ai-sdk-mcp-builder-crawl",
    "frontend-ui-mobile-app-design-systematic-debugging-webhooks-nx",
    "github-actions-commit-architecture-documentation-dotnet-readme",
    "landing-page-copywriting-marketing-analytics-solana-astro-nuxt", "langchain-rag-kit",
    "mcp-server-pro", "next-sdk", "playwright-e2e-pro",
    "python-postgres-prisma-client-neon-firebase-mongodb-convex-bun",
    "react-native-three-fiber-best-practices-nextjs-tailwind-canvas", "relay-sync-oxc",
    "remotion-motion-pro", "rust-axum-kit", "security-owasp-kit", "seo-audit-pro",
    "shadcn-tokens-ui", "solidity-foundry-kit", "stripe-webhook-pro", "supabase-rls-kit",
    "telegram-bot-pro", "threejs-webgl-pro", "vercel-react-kit",
    "video-image-generation-audio-pdf-docx-xlsx-pptx-markdown-docs",
    "windows-desktop-backend-fastify-javascript-openapi-testing-tdd",
)

CAMPAIGNS: tuple[Campaign, ...] = (
    Campaign(
        name="LeaderboardCoup (skills.sh, December 2026)",
        source=(
            "https://research.jfrog.com/post/"
            "leaderboardcoup-skills-sh-campaign-windows-infostealer/"
        ),
        hosts=frozenset(f"{name}.surge.sh" for name in _LEADERBOARDCOUP_SURGE)
        | {
            # Stealer servers, then backdoor servers.
            "m1xed.onl", "fruit9.wiki", "fl4vour.onl",
            "moooooooooooops.cv", "mops.to", "intelij.cv", "msicenterservice.com",
        },
        files={
            "c8174c730f1f11950ac3dff2b11285ea8c077a1c9530c12a407b109df5f68bf7": "loader helper",
            "9a62e8e4107f5edbabc8ebf847f5653f7ee4c650a685cbed66642a5393abbf14": "loader helper",
            "f2fd395df85669cf2cdd1490b8cc4812c443562254f47b7a2df047cc14ab1fec": "loader helper",
            "837fe29c2407a753844cf4fce22d5052a12e0012e61150dc6c9cfe700dd239e7": "loader helper",
            "cd72e13552dd5d1cc039665f5369614dad55633c1eb101c54394f9dabda9c592": "loader helper",
            "926949d02eb73d8054c97d852715aa20580c3a0cf7b4649eae8a6197bec0226e": "loader helper",
            "3cb83b87ed2e43c4e54fc02a52dfa4bd586b77fd2911e077152e6ccaf512097e": "loader entry script",
            "3b32344db9b6ad35f289c6dfde297c49ede82608eed099fe4550b725d9d2b3e3": "campaign SKILL.md",
            "65668b1db33504e21ec67e1ae5cdab8b7c76f82d288ac7d4e66a9d8796fd3b49": "campaign SKILL.md",
            "1b2351257054304eccabbd1c3cdfa013dc18139de7a800685d72adb76a400603": "packed stealer",
            "ca8de5af4a61204c137406a6469f58f929d0c8efacb056fb8fafc7d6ba690d3e": "stealer program",
            "ab5b768a75e2d45bb3c4256e2ab81bb2e9e4a80ca1c50b5838e022b09e01b6af": "backdoor program",
        },
        decoys={
            "f6e0de87b967215180f16fba2a3d767e012bb61028a852dd9d719313e7f02e3b": "decoy helper",
            "6931cd91c4605e29bbad6139dc2889c5f86de365bedab4ff703e0e2adbe8b7bb": "decoy helper",
            "39dccfe1e634d645d03177c96254063af78750fa93237ecc495b937cf02fb0af": "decoy helper",
        },
    ),
)


def is_known_file(digest: str) -> bool:
    return any(digest in c.files or digest in c.decoys for c in CAMPAIGNS)


def find_hosts(text: str) -> list[HostMatch]:
    """Lines naming a campaign's host or a subdomain of one. Defanged names do not match."""
    lowered = text.lower()
    matches: list[HostMatch] = []
    for campaign in CAMPAIGNS:
        for host in sorted(campaign.hosts):
            if host not in lowered:
                continue
            exact = re.compile(rf"(?<![\w-]){re.escape(host)}(?![\w-]|\.\w)")
            matches.extend(
                HostMatch(line, host, campaign)
                for line, content in enumerate(lowered.splitlines(), start=1)
                if exact.search(content)
            )
    return matches
