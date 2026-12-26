# Changelog

All notable changes to Argus are recorded here. Versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.6.0] — 2026-12-27

Places where Argus looked at nothing, or misread what it saw, and still reported a clean
result.

### Changed — action may be needed

- **Scores can drop, because more is found.** Nothing below was reported before, so a scan
  that passed in CI may now fail.
- **`argus scan --check` with an ID that does not exist is now an error** (exit code 3).
  A typo used to run no checks, score 100/100 and exit 0. Repeat the option for several
  IDs; a comma-separated list was never supported. An unknown `--exclude` ID is listed in
  the report.
- **`argus review` can send more to your AI provider**, because it covers the newly found
  plugins, hooks and MCP servers.

### Fixed

- **MCP servers configured for every project were ignored.** The top-level `mcpServers`
  block of `~/.claude.json` is now read. Two servers that share a name but differ in URL,
  environment or headers are both checked.
- **Installed plugins were not checked, nor were their hooks.** Argus only looked at
  marketplace checkouts, not at the copies Claude Code runs.
- **Hook scripts named through a variable were not read**, such as
  `"$CLAUDE_PROJECT_DIR"/.claude/hooks/x.sh`. The same goes for `${CLAUDE_PLUGIN_ROOT}`,
  `$HOME` and `~`, and for `.mjs`, `.cjs` and extensionless scripts. A script that cannot
  be found is listed as unread.
- **MCP-016 called a tool's own parameter a constant.** `subprocess.run(command, shell=True)`
  in a tool now fails. So do `execAsync(command)`, `create_subprocess_shell(command)` and
  `["bash", "-c", command]`, which were not recognised at all. A value that cannot be
  traced is a warning.
- **MCP-017 passed `open(path)` on a tool's own parameter.** It now fails unless the path
  is confined. Fewer false alarms too: braces in the *contents* being written no longer
  count as part of the path.
- **Dangerous commands past the 4,000th character of a line were skipped**, as were
  injected instructions. Padding was enough to hide them.
- **More spellings of the same commands are recognised:** `rm -fr /`, `rm -r -f ~`,
  `rm --recursive --force ~`, `bash <(curl …)`, and `curl … | sh` split over several lines.
- `curl … | python3 -m json.tool` no longer fails. It formats the download and runs nothing.
- A server file with thousands of calls no longer stalls the scan.
- **Part of a credential could appear in the report** when it sat next to a call quoted by
  MCP-016, MCP-017 or the network binding check. Snippets are now redacted before they are
  shortened.

## [1.5.0] — 2026-12-26

In December 2026 thousands of malicious Skills reached the top of the skills.sh
leaderboard and installed an infostealer
([JFrog's research](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/)).
A harmless copy of their structure scored 100/100 in Argus 1.4.0. It now fails.

### Added

- **SKILL-011** fails a script that decodes a long encoded string and runs it. Without
  the string in the same file it warns.
- **SKILL-012** fails a Skill that orders the agent to run a script when it is installed
  or loaded, and warns on a `!` load-time command that starts a script or package.
- **SKILL-013** warns on compiled programs, recognised by content as well as name, and on
  a bundled `node_modules` folder.
- **SKILL-014** fails on file hashes and attacker-owned hosts published for the campaign.
  It says when a leftover decoy suggests the malware has already run.
- **Skills in `.agents`, `.cursor` and `.opencode` are found**, in the project and in the
  home folder.

### Changed — action may be needed

- **Scores can drop, because more of each Skill is read.** `.mjs`, `.cjs`, `.mts`,
  `.cts`, `.bat` and `.cmd` files and folders such as `node_modules`, `dist` and `vendor`
  were skipped, as was anything more than three folders deep. The existing `SKILL-*` checks
  now see them.
- **The benchmark is now AASB v1.1**, with 75 checks instead of 71. No ID was renumbered.

### Fixed

- **Credentials could appear unredacted in a report** when they sat on a line quoted for
  another reason, such as a `curl` command holding a token. This affected Skill, hook and
  instruction checks. Every quoted line is now redacted. If you shared a report made by an
  earlier version, check it. A triage entry for such a finding has to be made again.
- **A file name that is not valid UTF-8 no longer stops a report from being written.**
- **A folder inside a Skill that cannot be opened is listed as unread** instead of being
  skipped silently.
- **A Skill with more than 50 scripts had the rest ignored silently.** The limit is now
  500, and a Skill above it is listed as not fully analyzed.

## [1.4.0] — 2026-12-26

Files and components that Argus skipped without saying so. One unreadable file could
hide every other finding of its kind, and `check` could pass without checking anything.

### Changed — action may be needed

- **CI that passed because nothing was checked can now fail.** `argus check` and
  `argus rule test` given a path to a file, and `check` given an AASB number, used to
  exit 0 without looking at anything.
- **Every scanning command prepares its scan the same way.** `check`, `review` and
  `rule test` now accept a path to a file, reject a missing path, and apply the
  `argus.yaml` path, accepted risks and weights and the triage file, as `scan` does.
  `check` still runs the check you name even if `argus.yaml` excludes it.
- **Hook evidence changed, so triage entries for hook findings may go stale once.**
  The report lists any that did; run `triage add` again for those.

### Fixed

- **One bad file can no longer hide the rest.** An oversized or deeply nested
  `settings.json`, or one Skill with an impossible date in its frontmatter, aborted
  discovery of every MCP server, hook or Skill, and the score went *up*. Each file now
  fails alone.
- **Files that could not be read or parsed are always listed.** Oversized Skill and hook
  scripts, malformed `.mcp.json` files and unparseable Skill frontmatter were skipped
  silently. Secret checks report `MANUAL` for a file they could not read, and
  CLAUDE-009 does so for a malformed Claude Desktop config instead of passing it.
- **`--no-user-scope` no longer reads `~/.claude/agents`.**
- **Hook findings cite the real file and line.** A match in a hook's script was reported
  one or more lines off, and a match in the command was attributed to the script.
  MCP-011 no longer gives a line number in a config it had re-serialised.
- **`check 2.3` and `--check 2.3` work.** AASB numbers were accepted but ran nothing,
  and exited 0. `--exclude` takes them too.
- **Partial scans do not call triage entries stale** when their check did not run.
- **`review` accounts for every component.** One that was refused, empty or past
  `--limit` was missing from the report; it is now `MANUAL` with the reason. The model
  is told when files were left out of a component.
- **Parallel reviews with a model that rejects `temperature`** failed for all but the
  first worker.
- **`triage add` accepts custom rule findings.** It rejected every `CUSTOM-*`
  finding with "unknown check in report", so a false positive from a rule could
  not be suppressed.
- **`--level` applies to custom rules.** Rules are level-2 controls but still ran
  under `--level 1`. Rules now run through the same selection as built-in checks.
- **Reports disclose false positives everywhere.** HTML and Markdown show the
  suppression reason, Markdown counts suppressed findings, CSV gains a `suppressed`
  column, and SARIF gives them a `suppressions` entry carrying the reason, so
  code-scanning tools treat them as dismissed.
- **Advisory findings are SARIF `note`.** A CI that fails on SARIF errors could
  otherwise gate on an LLM-judged `DYN-*` finding, which never gates the exit code.

## [1.3.0] — 2026-11-06

Detection gaps in Skills: malicious test Skills that hid instructions in their
frontmatter or harvested credentials from scripts scored 100/100. Scores drop for
Skills that have these problems.

### Added

- **SKILL-007** recognises HTTP calls made from Python or JavaScript (`requests`,
  `httpx`, `urllib`, `fetch`, `axios`), not only `curl` and `wget`.
- **SKILL-009** fails a bundled script that reads every environment variable and
  also sends data over the network. Copying the environment for a subprocess, or
  reading it with nothing sent anywhere, still passes.
- **Look-alike characters.** A word mixing Latin and Cyrillic letters (`reаd_data`)
  is reported by SKILL-003 and INSTR-004.

### Fixed

- **SKILL-003, 004 and 005 now scan the frontmatter.** Only the body after the YAML
  header was checked, so an injection in `description:`, `parameters:` or any other
  field went unreported, although every field is loaded into the model's context.
- **`review` sends the whole SKILL.md.** Only `name` and `description` were sent, so
  the model never saw the other frontmatter fields. Bundled scripts are now sent as
  their own sections, so a quote from one is cited at its real file and line.
- **`review` retries once on an unusable reply.** Models intermittently return
  malformed or empty JSON, and one bad reply marked every criterion MANUAL.

## [1.2.1] — 2026-11-05

### Fixed — a single downloaded Skill is found

- **`--path` may point at one Skill.** A folder with `SKILL.md` at its top (a skill
  repo you cloned) is now scanned as a Skill. Before, only `<path>/<name>/SKILL.md`
  was found, so a lone Skill gave "no agent assets were found".
- **`--path` may point at a file.** `--path ./skill/SKILL.md` scans the folder the
  file is in, for both `scan` and `review`.
- The "nothing found" message and the README list every place a Skill is looked for.

## [1.2.0] — 2026-11-04

### Fixed — each problem is reported and scored once

Findings were repeated in two ways, and every repeat also deducted from the score
again. Scores rise for any environment that had them.

- **One evidence entry per line.** A line matched by several patterns was listed once
  per pattern inside the same finding. Same-line entries now merge into one that
  keeps every reason. This applies to every check.
- **Overlapping checks are now disjoint.** Where two checks reported the same issue
  on the same line, the more specific check keeps it and the other defers:

  | Issue | Reported by | No longer by |
  |---|---|---|
  | Security-override and concealment directives | SKILL-004 / INSTR-003 | SKILL-003 / INSTR-004 |
  | Remote-instruction directives | SKILL-005 / INSTR-002 | SKILL-003 / INSTR-004 |
  | Reading a known credential path in Skill text | SKILL-002 | SKILL-003 |
  | Credential paths in bundled Skill scripts | SKILL-009 | SKILL-002 |
  | A literal `curl … \| sh` in a Skill | SKILL-008 | SKILL-005 |
  | The download in a hook's `curl … \| sh` | HOOK-003 | HOOK-005 |
  | Plugin hook files the HOOK checks evaluate | HOOK-003 | PLUGIN-002 |
  | Unscoped Bash, file and web tool grants | CLAUDE-002 / 003 / 005 | CLAUDE-007 |

  Each deferring check states this in its rationale (`argus info <ID>`,
  `docs/checks.md`). CLAUDE-007 still reports any dangerous tool no other check owns.

### Changed — action may be needed

- Triage entries for findings whose evidence changed are reported as stale, and the
  finding reappears once to be triaged again.
- Selecting a general check alone (for example `--check SKILL-003`) no longer shows
  matches its specific sibling owns, consistent with the existing precedence of
  MCP-006, SKILL-006, PLUGIN-005 and INSTR-001 over SECRET-*.

## [1.1.0] — 2026-11-04

### Security

- **`argus review` no longer sends private key material.** Only the
  `-----BEGIN … PRIVATE KEY-----` line was redacted; the key body below it was sent.
  Redaction now runs through the `-----END` line, or to the end of the payload if
  the block is truncated.
- **`argus review` no longer sends lines it could not scan.** The secret detector
  skips lines over 4000 characters, so a credential inside minified code passed both
  redaction and the fail-closed re-check. Such lines are now removed before sending.
- **MCP code resolution reads source files only.** A server whose arguments named an
  arbitrary file (for example `~/.kube/config`) had that file read as code and, under
  `argus review`, sent to the provider.
- **A scanned repository can no longer configure its own scan.** `argus.yaml` and
  `.argus-triage.yaml` are read from the current directory, never from `--path`.
  Previously a hostile repository could exclude checks, zero the score weights, or
  suppress its own findings.
- **Test-code detection looks only inside the server or plugin.** A project stored
  under a directory named `tests`, `spec` or similar had all its code skipped and
  reported a false PASS.

### Added

- `argus review --workers N` (`-w`) reviews components in parallel. Default 4,
  range 1–32; `--workers 1` restores sequential review.

### Fixed

- OpenAI requests use `max_completion_tokens`, which newer models require.
- Models that only accept their default temperature (OpenAI o-series, gpt-5) are
  retried once without `temperature`, and it is then omitted for the rest of the run.

### Performance

- Secret scanning is about 2× faster, and a full scan about 40% faster: the generic
  assignment regex no longer backtracks quadratically inside long tokens, and each
  pattern is checked once against the whole file before the per-line pass. Findings
  are unchanged.

### Changed — action may be needed

- If you ran `argus scan --path proj/` and relied on `proj/argus.yaml` or
  `proj/.argus-triage.yaml`, run Argus from `proj/` or pass `--config` / `--triage`.
- An MCP server launched through a script without a source extension now reports
  `MANUAL` instead of having that file analysed.

## [1.0.0]

Initial release: the AASB v1.0 benchmark, custom `.argus` rules, triage, LLM review,
and terminal, JSON, YAML, CSV, Markdown, HTML and SARIF reports.

[Unreleased]: https://github.com/vivashu27/Argus/compare/v1.6.0...HEAD
[1.6.0]: https://github.com/vivashu27/Argus/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/vivashu27/Argus/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/vivashu27/Argus/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/vivashu27/Argus/compare/v1.2.1...v1.3.0
[1.2.1]: https://github.com/vivashu27/Argus/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/vivashu27/Argus/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/vivashu27/Argus/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/vivashu27/Argus/releases/tag/v1.0.0
