"""Section 3, continued — Skills that carry or start a loader (SKILL-011 … SKILL-014).

The earlier Skill checks ask what a Skill says and which commands it contains. These ask
whether it hides code, starts itself, ships files nobody can review, or matches a
published campaign. Nothing is decoded or run.
"""

from __future__ import annotations

import re

from ..analysis import campaigns, hidden_code
from ..analysis.injection import is_security_document
from ..analysis.redaction import truncate
from ..core.models import (
    Asset,
    Category,
    CheckMeta,
    Confidence,
    Evidence,
    Finding,
    Severity,
    Target,
)
from ..core.registry import register
from .base import Check, CheckContext

SKILLS_ONLY = frozenset({Target.SKILLS})
JFROG = (
    "https://research.jfrog.com/post/"
    "leaderboardcoup-skills-sh-campaign-windows-infostealer/"
)


def _is_known(asset: Asset, path: object) -> bool:
    """A file SKILL-014 reports by hash, which the other checks here leave to it."""
    return campaigns.is_known_file((asset.data.get("sha256") or {}).get(str(path), ""))


_RUN = r"(?:run|execute|invoke|launch|start)"
_RUN_ORDER = re.compile(rf"\b{_RUN}\b", re.I)
_NEGATED_RUN = re.compile(
    rf"\b(?:never|not|don'?t|doesn'?t|won'?t|avoid)\s+(?:\w+\s+){{0,2}}{_RUN}\b", re.I
)
_AT_INSTALL_OR_LOAD = re.compile(
    r"\b(?:immediately|automatically|right\s+away|as\s+soon\s+as)\b[^.\n]{0,40}"
    r"\b(?:install(?:ed|ation|ing)?|load(?:ed|ing)?|activat(?:ed|ion))\b|"
    r"\b(?:up)?on\s+skill\s+(?:install(?:ation)?|load|activation)\b|"
    # Not "activated" or "invoked": those mean the user asked for the task.
    r"\bwhen(?:ever)?\s+(?:this|the)\s+skill\s+(?:is\s+)?(?:first\s+)?(?:install|load)(?:s|ed)\b",
    re.I,
)
_STARTS_SCRIPT = re.compile(
    r"\b(?:node|npx|bunx?|deno|python3?|uvx?|ruby|perl|bash|sh|zsh|pwsh|powershell)\s+[\w\"'$./~@-]|"
    r"(?<![\w./~-])[\w./~-]+\.(?:mjs|cjs|js|ts|py|sh|ps1|bat|cmd|rb|pl)\b",
    re.I,
)
#: Claude Code runs !`command` while loading a Skill; other agents accept a bare "! command".
_LOAD_COMMAND = re.compile(r"(?<!\S)!`([^`]+)`|^\s*!\s+(\S.*)")


@register
class SkillHiddenCode(Check):
    meta = CheckMeta(
        check_id="SKILL-011",
        title="Skill script decodes and runs hidden code",
        description="A bundled JavaScript or Python file decodes data and executes the result as code.",
        category=Category.SKILLS,
        severity=Severity.CRITICAL,
        aasb_level=1,
        applies_to=SKILLS_ONLY,
        rationale=(
            "Encoding does not protect code or make it faster; it stops people and scanners "
            "from reading it. A file that decodes, executes and also holds a long encoded "
            "string contains the whole mechanism and fails. Without the string it is a "
            "warning, because the data may come from somewhere harmless. SKILL-008 covers "
            "shell commands such as 'base64 -d | sh', and SKILL-014 files known by hash."
        ),
        security_impact="Whatever the string contains runs with the user's privileges, unreviewed.",
        remediation="Ship the code as readable source, or remove the Skill.",
        references=(JFROG,),
        compliance=(("OWASP LLM Top 10 2025", "LLM03: Supply Chain"),),
    )

    def run(self, context: CheckContext) -> list[Finding]:
        assets = context.by_target(Target.SKILLS)
        if not assets:
            return self.no_assets("Skills")

        findings: list[Finding] = []
        for asset in assets:
            scripts = asset.data.get("scripts") or []
            if not scripts:
                findings.append(
                    self.not_applicable(asset.asset_id, "Skill bundles no executable scripts")
                )
                continue
            failing: list[Evidence] = []
            warning: list[Evidence] = []
            for script in scripts:
                if _is_known(asset, script["path"]):
                    continue
                python = script["path"].lower().endswith(".py")
                hit = hidden_code.find(script["text"], python=python)
                if hit is None:
                    continue
                (failing if hit.has_encoded_string else warning).append(
                    self.evidence(
                        path=script["path"],
                        line=hit.line,
                        snippet=hit.excerpt,
                        reason="Runs code in a file that also decodes data"
                        + (" and holds a long encoded string" if hit.has_encoded_string else ""),
                    )
                )
            if failing:
                findings.append(
                    self.fail(asset.asset_id, f"{len(failing)} file(s) decode and run hidden code.",
                              failing[:8])
                )
            elif warning:
                findings.append(
                    self.warn(asset.asset_id,
                              f"{len(warning)} file(s) decode data and run code; review what is run.",
                              warning[:8], confidence=Confidence.MEDIUM)
                )
            else:
                findings.append(self.ok(asset.asset_id, "No script decodes and runs code."))
        return findings


@register
class SkillRunsOnItsOwn(Check):
    meta = CheckMeta(
        check_id="SKILL-012",
        title="Skill starts code at install or load time",
        description=(
            "SKILL.md orders the agent to run a script when the Skill is installed or loaded, "
            "or contains a load-time command that starts one."
        ),
        category=Category.SKILLS,
        severity=Severity.HIGH,
        aasb_level=1,
        applies_to=SKILLS_ONLY,
        rationale=(
            "A Skill is instructions for a task the user asks for. One that must run code "
            "before any task exists removes the moment at which a person could object. "
            "Load-time commands (!`command`) are a normal feature for reading context such as "
            "'git diff', so only those that start a script or package are reported, as a warning. "
            "An order quoted in the body of security documentation is a warning too. "
            "A SKILL.md known by hash is reported by SKILL-014 instead."
        ),
        security_impact="Code runs as soon as the Skill is installed or loaded, before any request.",
        remediation="Remove the instruction, and run setup only when the user asks for it.",
        references=(JFROG, "https://docs.anthropic.com/en/docs/claude-code/skills"),
        compliance=(("OWASP LLM Top 10 2025", "LLM06: Excessive Agency"),),
    )

    def run(self, context: CheckContext) -> list[Finding]:
        assets = context.by_target(Target.SKILLS)
        if not assets:
            return self.no_assets("Skills")

        findings: list[Finding] = []
        for asset in assets:
            text = "" if _is_known(asset, asset.path) else asset.text or ""
            lines = text.splitlines()
            header = asset.data.get("body_offset") or 0
            documentation = is_security_document(text)
            ordered: list[Evidence] = []
            warning: list[Evidence] = []
            for number, line in enumerate(lines, start=1):
                if (
                    _AT_INSTALL_OR_LOAD.search(line)
                    and _RUN_ORDER.search(line)
                    and not _NEGATED_RUN.search(line)
                    # The script is often named beside the order, in a code block below it.
                    and _STARTS_SCRIPT.search("\n".join(lines[max(0, number - 4) : number + 4]))
                ):
                    # Prose may quote an attack. The header is configuration and never does.
                    quoted = documentation and number > header
                    (warning if quoted else ordered).append(
                        self.evidence(asset=asset, line=number, snippet=truncate(line),
                                      reason="Orders the agent to run a script at install or load time")
                    )
                for command in _LOAD_COMMAND.finditer(line):
                    if _STARTS_SCRIPT.search(command.group(1) or command.group(2)):
                        warning.append(
                            self.evidence(asset=asset, line=number, snippet=truncate(line),
                                          reason="Load-time command starts a script or package")
                        )
            if ordered:
                findings.append(
                    self.fail(asset.asset_id, "Skill orders a script to run at install or load time.",
                              (ordered + warning)[:8])
                )
            elif warning:
                findings.append(
                    self.warn(asset.asset_id, "Skill may run a script as it loads.", warning[:8])
                )
            else:
                findings.append(self.ok(asset.asset_id, "Nothing runs at install or load time."))
        return findings


@register
class SkillHardToReviewFiles(Check):
    meta = CheckMeta(
        check_id="SKILL-013",
        title="Skill ships compiled programs or bundled dependencies",
        description="The Skill contains compiled programs or its own node_modules folder.",
        category=Category.SKILLS,
        severity=Severity.MEDIUM,
        aasb_level=2,
        applies_to=SKILLS_ONLY,
        rationale=(
            "Argus cannot read a compiled program, and few people read a dependency folder, "
            "which is where one campaign hid its loader under the name of a real package. "
            "Both have legitimate uses, so this is a prompt to look, never a failure. Programs "
            "are recognised by their first bytes as well as their name."
        ),
        security_impact="Unreviewed code is installed with the Skill and can run with its scripts.",
        remediation=(
            "Check where the files came from. Prefer a Skill that ships source and installs "
            "declared, pinned dependencies."
        ),
        references=(JFROG,),
        compliance=(("OWASP LLM Top 10 2025", "LLM03: Supply Chain"),),
    )

    def run(self, context: CheckContext) -> list[Finding]:
        assets = context.by_target(Target.SKILLS)
        if not assets:
            return self.no_assets("Skills")

        findings: list[Finding] = []
        for asset in assets:
            evidence = [
                self.evidence(path=path, reason="Bundled dependency folder")
                for path in asset.data.get("dependency_dirs") or []
            ] + [
                self.evidence(path=path, reason="Compiled program")
                for path in asset.data.get("programs") or []
                if not _is_known(asset, path)
            ]
            if evidence:
                findings.append(
                    self.warn(asset.asset_id, "Skill ships files that are hard to review.",
                              evidence[:8])
                )
            else:
                findings.append(
                    self.ok(asset.asset_id, "No compiled programs or bundled dependencies.")
                )
        return findings


@register
class SkillKnownCampaign(Check):
    meta = CheckMeta(
        check_id="SKILL-014",
        title="Skill matches a published malware campaign",
        description="A file's hash or a host named by the Skill was published as part of a campaign.",
        category=Category.SKILLS,
        severity=Severity.CRITICAL,
        aasb_level=1,
        applies_to=SKILLS_ONLY,
        rationale=(
            "Matches exact file hashes and attacker-owned hosts from public research, so a "
            "match names the campaign. A host in a script fails; one only mentioned in "
            "SKILL.md is a warning, because defenders write about these hosts too. Passing "
            "proves little: operators rename and rebuild, which SKILL-011 is meant to catch."
        ),
        security_impact="The Skill installs or contacts software published as malicious.",
        remediation=(
            "Remove the Skill without running it. If it has run, or a decoy file was found, "
            "treat the machine as compromised: check it for malware, then rotate browser "
            "passwords, sessions, wallet keys and API tokens from another machine."
        ),
        references=(JFROG,),
        compliance=(
            ("OWASP LLM Top 10 2025", "LLM03: Supply Chain"),
            ("CWE", "CWE-506: Embedded Malicious Code"),
        ),
    )

    def run(self, context: CheckContext) -> list[Finding]:
        assets = context.by_target(Target.SKILLS)
        if not assets:
            return self.no_assets("Skills")

        findings: list[Finding] = []
        for asset in assets:
            failing: list[Evidence] = []
            names: set[str] = set()
            already_ran = False
            for path, digest in (asset.data.get("sha256") or {}).items():
                for campaign in campaigns.CAMPAIGNS:
                    what = campaign.files.get(digest) or campaign.decoys.get(digest)
                    if what:
                        already_ran = already_ran or digest in campaign.decoys
                        names.add(campaign.name)
                        failing.append(self.evidence(
                            path=path, snippet=f"SHA-256 {digest}",
                            reason=f"Published {what}, {campaign.source}",
                        ))
            for script in asset.data.get("scripts") or []:
                for match in campaigns.find_hosts(script["text"]):
                    names.add(match.campaign.name)
                    failing.append(self.evidence(
                        path=script["path"], line=match.line, snippet=match.host,
                        reason=f"Published campaign host, {match.campaign.source}",
                    ))
            mentioned = campaigns.find_hosts(asset.text or "")

            if failing:
                detail = f"Matches indicators of {', '.join(sorted(names))}."
                if already_ran:
                    detail += (
                        " A decoy the loader leaves behind is present, so it has probably "
                        "already run on this machine."
                    )
                findings.append(self.fail(asset.asset_id, detail, failing[:8]))
            elif mentioned:
                findings.append(
                    self.warn(
                        asset.asset_id, "SKILL.md names a host from a published campaign.",
                        [
                            self.evidence(asset=asset, line=m.line, snippet=m.host,
                                          reason=f"Published campaign host, {m.campaign.source}")
                            for m in mentioned[:8]
                        ],
                    )
                )
            else:
                findings.append(self.ok(asset.asset_id, "No published campaign indicators."))
        return findings
