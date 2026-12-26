"""Code that a script hides from its reader: decoded at run time, then executed.

Malicious Skills have shipped a small, plain script that unpacks one long encoded string
and runs it. Package names, file names and hosts change with every copy; the need to
decode the string and run the result does not, so that is what is matched here.

This is pattern matching on one file at a time. A script that builds the function name
out of pieces, or decodes in one file and runs in another, will not be caught.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .redaction import truncate

_B64 = r"[A-Za-z0-9+/_-]"

#: At least 1,000 encoded characters, on one line or wrapped over a dozen. The lookbehind
#: gives each run a single starting point, which keeps a hostile file linear to scan.
#: AGFzbQ is a WebAssembly header: parsers embed modules this way beside an eval().
_ENCODED_STRING = re.compile(
    rf"(?<!{_B64})(?!AGFzbQ){_B64}{{1000,}}"
    rf"|(?:^[^\S\n]*['\"`]?{_B64}{{60,}}={{0,2}}['\"`]?[^\S\n]*[+,\\]?[^\S\n]*\n){{12,}}",
    re.M,
)

#: A single literal argument, such as Function('return this'), hides nothing.
_NOT_LITERAL = r"(?!\s*(['\"`])[^'\"`\n]*\1\s*\))"
_NOT_DEFINITION = r"(?<!\bdef )(?<!\bfunction )"
#: ``{ Function(path) { … } }`` defines a method; ``/Function(?:…)/`` is a regex.
_NOT_METHOD_OR_REGEX = r"(?!\?)(?![\w$,\s]*\)\s*\{)"

#: A module imported from a data: URL is decoded and run by the one statement.
_DATA_MODULE = r"data:(?:text|application)/(?:java|ecma)script;base64"

_JS_RUNS = re.compile(
    r"\brunIn(?:This|New)Context\b|\bvm\.runInContext\b|\bnew\s+(?:vm\.)?Script\s*\(|\bcompileFunction\s*\(|"
    rf"\._compile\s*\(|\(0,\s*eval\)\s*\(|{_DATA_MODULE}|"
    rf"{_NOT_DEFINITION}(?:(?<![.\w$])|(?<=\bglobalThis\.)|(?<=\bwindow\.)|(?<=\bglobal\.))"
    rf"(?:eval|Function)\s*\({_NOT_METHOD_OR_REGEX}{_NOT_LITERAL}"
)
_JS_DECODES = re.compile(
    r"\batob\b|,\s*['\"`](?:base64|base64url|hex)['\"`]\s*\)|\bDecompressionStream\b|"
    rf"\b(?:inflate|inflateRaw|gunzip|unzip|brotliDecompress)(?:Sync)?\b|{_DATA_MODULE}"
)

_PY_RUNS = re.compile(
    rf"{_NOT_DEFINITION}(?:(?<![.\w])|(?<=\bbuiltins\.))(?:eval|exec)\s*\({_NOT_LITERAL}|"
    r"\bFunctionType\s*\("
)
_PY_DECODES = re.compile(
    r"\b(?:b64decode|urlsafe_b64decode|b32decode|a85decode|b85decode|decodebytes|unhexlify|"
    r"fromhex|decompress)\b|\bmarshal\.loads\b|\bcodecs\.decode\b"
)

_COMMENT = ("#", "//", "*", "/*")


@dataclass(frozen=True)
class HiddenCode:
    line: int
    excerpt: str
    #: The encoded string is in this file too, so the file holds the whole mechanism.
    has_encoded_string: bool


def find(text: str, *, python: bool = False) -> HiddenCode | None:
    """Where ``text`` runs code, if it also decodes some. JavaScript unless ``python``."""
    runs, decodes = (_PY_RUNS, _PY_DECODES) if python else (_JS_RUNS, _JS_DECODES)
    if not decodes.search(text):
        return None
    for match in runs.finditer(text):
        start = text.rfind("\n", 0, match.start()) + 1
        if text[start : start + 200].lstrip().startswith(_COMMENT):
            continue
        end = text.find("\n", match.start())
        # From the call, not the line's start: the line may open with the whole string.
        excerpt = text[match.start() : end if end >= 0 else None][:400]
        return HiddenCode(
            line=text.count("\n", 0, match.start()) + 1,
            excerpt=truncate(excerpt),
            has_encoded_string=bool(_ENCODED_STRING.search(text)),
        )
    return None
