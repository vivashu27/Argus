# Argus

A read-only security auditor for AI-agent configuration. These are the words it uses for how something gets judged.

## Language

**Check**:
A built-in, offline test that every scan applies to what it discovered. Identified by an ID such as `SKILL-003`.
_Avoid_: Linter, lint rule, static review

**Rule**:
A test the operator writes or generates, reported under a `CUSTOM-*` ID.
_Avoid_: Custom check, plugin

**Review**:
An LLM's opinion of a component, requested separately from a scan. Advisory: it never decides whether a scan passes.
_Avoid_: AI scan, dynamic check

**Behaviour**:
What a component does or tells the agent to do, whatever its files, packages or hosts are called.
_Avoid_: Heuristic, signature

**Indicator**:
An exact host or file hash tied to one known campaign. A match identifies the campaign; the absence of one proves nothing.
_Avoid_: IoC, signature, blocklist entry

**Campaign**:
A set of malicious components published by one operator and documented by a named public source.
_Avoid_: Attack, malware family
