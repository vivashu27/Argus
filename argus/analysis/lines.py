"""Searching lines of any length.

Patterns are run on at most ``PIECE`` characters at a time, which bounds what a hostile
line can cost. Longer lines used to be skipped, so padding was enough to hide a command.
"""

from __future__ import annotations

import re

PIECE = 4000
#: Longer than any single match the patterns allow, so none falls between two pieces.
OVERLAP = 500


def search(regex: re.Pattern[str], line: str) -> re.Match[str] | None:
    if len(line) <= PIECE:
        return regex.search(line)
    for start in range(0, len(line), PIECE - OVERLAP):
        # Not a slice: the match keeps its place in the line, and ^ means its real start.
        match = regex.search(line, start, start + PIECE)
        if match:
            return match
    return None


def around(line: str, match: re.Match[str], margin: int = 300) -> str:
    """What to judge a match by: the line, or its surroundings when the line is long."""
    if len(line) <= PIECE:
        return line
    return line[max(0, match.start() - margin) : match.end() + margin]


def quote(line: str, match: re.Match[str]) -> str:
    """What to show: the line, or from the match on when its start could be far away."""
    return line if len(line) <= PIECE else line[match.start() :]
