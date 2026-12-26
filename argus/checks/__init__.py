"""AASB v1.1 security checks.

Importing this package registers every check with :mod:`argus.core.registry`.
"""

from __future__ import annotations

from . import (  # noqa: F401  (imported for registration side effects)
    claude_checks,
    filesystem_checks,
    hook_checks,
    instruction_checks,
    mcp_checks,
    mcp_code_checks,
    plugin_checks,
    review_checks,
    secret_checks,
    skill_checks,
    skill_loader_checks,
)

__all__ = [
    "claude_checks",
    "mcp_checks",
    "mcp_code_checks",
    "skill_checks",
    "skill_loader_checks",
    "plugin_checks",
    "review_checks",
    "hook_checks",
    "instruction_checks",
    "secret_checks",
    "filesystem_checks",
]
