"""Dangerous sinks in MCP server source.

:mod:`argus.analysis.commands` answers "is this command string dangerous". This module
answers a different question: "does this code hand attacker-reachable input to a
dangerous API". Every parameter of an MCP tool is attacker-reachable, because the model
chooses those values and the model can be steered by injected text.

The distinction that matters is interpolation. ``os.system("clear")`` is a constant and
uninteresting; ``os.system(f"convert {path}")`` is command injection with the tool's own
parameter as the payload. Sinks are therefore reported only when input flows into them,
which is what keeps this from firing on every server that shells out at all.

A bare variable, ``os.system(command)``, is traced one step: to a parameter of the tool
it sits in, or to the assignment before it. When that does not settle where the value
comes from, the match says so instead of calling it constant.

This is pattern matching, not dataflow analysis. It finds the shapes that appear in real
advisories; a server that launders input through several helpers will not be caught, and
the checks say so rather than implying the absence of a finding is a clean bill.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from .lines import PIECE
from .redaction import truncate

#: How much of a call to read when deciding whether input flows into it.
CALL = 2000
#: How far back to look for the function a call is in, and for assignments.
SCOPE = 20_000
#: Calls traced per file. Real servers have a few dozen; the rest count as untraced.
MAX_CALLS = 200


@dataclass(frozen=True)
class SinkMatch:
    sink_id: str
    kind: str  # shell | eval | path | bind
    description: str
    line: int
    excerpt: str
    #: Input flows in: the argument is built from values, or is a tool's own parameter.
    interpolated: bool
    #: The argument is a fixed value. Neither flag set means it could not be traced.
    constant: bool = False


#: Markers that a call argument is built at runtime rather than being a literal.
_INTERPOLATION = re.compile(
    r"""\b[rR]?[fF][rR]?["']|["'][^"']*\{[^}]*\}|\$\{|\.format\s*\(|%\s*[\(a-zA-Z_]|["']\s*\+\s*\w|\w\s*\+\s*["']"""
)

#: Command execution that goes through a shell. ``subprocess`` is only a shell sink
#: when ``shell=True``, so it is matched separately against its own window.
_SHELL_DIRECT: tuple[tuple[str, str, str], ...] = (
    ("os-system", r"\bos\.system\s*\(", "os.system() runs its argument through a shell"),
    ("os-popen", r"\bos\.popen\s*\(", "os.popen() runs its argument through a shell"),
    ("commands-getoutput", r"\bcommands\.get(status)?output\s*\(", "commands.getoutput() uses a shell"),
    ("subprocess-getoutput", r"\bsubprocess\.get(status)?output\s*\(", "subprocess.getoutput() uses a shell"),
    ("asyncio-shell", r"\bcreate_subprocess_shell\s*\(", "create_subprocess_shell() runs a shell"),
    ("shell-argv", r"[\"'](?:/(?:usr/)?bin/)?(?:ba|z|k|da)?sh[\"']\s*,\s*\[?\s*[\"']-l?c[\"']\s*,",
     "a shell is started with -c and a command string"),
    # execAsync and execPromise are the usual names for promisify(exec).
    ("node-exec", r"\b(child_process\.)?exec(Sync|Async|Promise)?\s*\(", "child_process.exec() runs a shell"),
    ("shelljs", r"\bshelljs?\.exec\s*\(", "shelljs.exec() runs a shell"),
    ("popen-shell", r"\bPopen\s*\((?=\s*[rbf]{0,2}[\"'])", "Popen() called with a command string"),
)

_SUBPROCESS = re.compile(
    r"\b(?:subprocess\.)?(?:run|call|check_call|check_output|Popen|spawn(?:Sync)?|execFile(?:Sync)?)\s*\("
)
_SHELL_TRUE = re.compile(r"shell\s*[=:]\s*(True|true)")

_EVAL: tuple[tuple[str, str, str], ...] = (
    ("python-eval", r"\beval\s*\(", "eval() executes its argument as code"),
    ("python-exec", r"\bexec\s*\(", "exec() executes its argument as code"),
    ("js-function-ctor", r"\bnew\s+Function\s*\(", "new Function() compiles a string as code"),
    ("vm-run", r"\bvm\.run(InNewContext|InThisContext|InContext)\s*\(", "vm.run*() executes a string"),
)

#: Filesystem entry points that take a caller-supplied path.
_PATH_SINKS: tuple[tuple[str, str, str], ...] = (
    ("open", r"\bopen\s*\(", "open() with a caller-supplied path"),
    ("path-join", r"\bos\.path\.join\s*\(", "os.path.join() with a caller-supplied segment"),
    ("path-read", r"\bPath\s*\((?=[^()\n]{1,200}\)\s*\.(?:read_|write_|open\b|unlink\b))",
     "Path opened with a caller-supplied path"),
    ("pathlib", r"\bPath\s*\([^)]{0,120}\)\s*/", "Path joined with a caller-supplied segment"),
    ("readfile", r"\b(readFile|readFileSync|writeFile|writeFileSync|createReadStream)\s*\(",
     "fs read/write with a caller-supplied path"),
    ("shutil", r"\bshutil\.(copy|copy2|move|rmtree)\s*\(", "shutil operation on a caller-supplied path"),
)

#: Evidence that a path is confined before use. Any of these in the file is treated as
#: the author having thought about traversal, which downgrades the finding.
_CONTAINMENT = re.compile(
    r"\.resolve\s*\(|\.is_relative_to\s*\(|\.relative_to\s*\(|os\.path\.realpath|"
    r"os\.path\.commonpath|os\.path\.commonprefix|\.startswith\s*\(|path\.normalize|"
    r"\.startsWith\s*\(|sanitiz|is_safe_path|_safe_join|secure_filename"
)

#: Binding to every interface exposes the server beyond localhost. MCP defines no
#: mandatory authentication, so an exposed stdio-style server is usually unauthenticated.
#: Only the addresses that actually mean "every interface". A bare "*" was matched
#: here once and fired on `cors({ origin: "*" })` and on glob patterns — quoted
#: asterisks are everywhere in real code and almost never a bind address.
_BIND = re.compile(r"""["'](0\.0\.0\.0|::)["']|--host[= ]+0\.0\.0\.0|host\s*[=:]\s*["']0\.0\.0\.0["']""")

_AUTH = re.compile(
    r"Authorization|Bearer\b|api[_-]?key|access[_-]?token|authenticate|verify_token|"
    r"oauth|jwt|session[_-]?token|X-API-Key",
    re.I,
)

_SHELL_COMPILED = tuple((i, re.compile(p), d) for i, p, d in _SHELL_DIRECT)
_EVAL_COMPILED = tuple((i, re.compile(p), d) for i, p, d in _EVAL)
_PATH_COMPILED = tuple((i, re.compile(p), d) for i, p, d in _PATH_SINKS)


#: Methods that share a name with a shell or file function: pattern.exec(), model.eval().
_AMBIGUOUS = frozenset({"node-exec", "python-eval", "python-exec", "open"})
_RECEIVER = re.compile(r"([\w$]*)\s*\??\.\s*\Z")
_REAL_RECEIVERS = frozenset(
    {"child_process", "childProcess", "cp", "shell", "builtins", "io", "os", "codecs", "aiofiles",
     "fs", "fsp", "promises"}
)
#: Calls where any argument can carry the path or the code, not only the first.
_ALL_ARGUMENTS = frozenset({"path-join", "shutil", "js-function-ctor"})

_STRING = re.compile(
    r"""(?:\b[rbufRBUF]{1,2})?(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)"""
)
_PLAIN = re.compile(r"""[^"'`()\[\]{},]+""")
_PLACEHOLDER = re.compile(r"\{([^{}]*)\}")
_KEYWORD = re.compile(r"\s*[A-Za-z_]\w*\s*=(?!=)")
_NAME = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)(\s*\(|\s*\.\s*\w+|)")
#: Words that carry no value of their own. A call to anything else is a value of its own.
_NOT_VALUES = frozenset({
    "True", "False", "None", "null", "undefined", "true", "false", "new", "await", "async",
    "typeof", "if", "else", "for", "in", "not", "and", "or", "lambda", "str", "int", "String",
    "Path", "PurePath", "len", "os", "sys", "__file__", "__dirname",
})
_PATH_MODULE = re.compile(r"\.\s*(?:join|resolve|normalize|dirname|basename|sep)\b")

_DEFINED_AFTER = re.compile(r"\s*(?::\s*[\w<>\[\]|. ]{1,80})?\s*\{")
_DEFINED_BEFORE = re.compile(r"\b(?:def|function)\s*\*?\s*\Z")

_PY_FUNCTION = re.compile(r"^([ \t]*)(?:async[ \t]+)?def[ \t]+\w+[ \t]*\(", re.M)
_PY_TOOL = re.compile(r"^[ \t]*@[\w.]*(?:tool|resource|prompt)\w*\b", re.M)
_JS_FUNCTION = re.compile(r"=>|\bfunction\b[^(\n]{0,80}\(")
_JS_TOOL = re.compile(r"\.(?:tool|resource|prompt|registerTool|addTool|setRequestHandler)\s*\(")
#: A statement ended at the margin, so what came before it is another handler.
_JS_ENDED = re.compile(r"^\}", re.M)


def _arguments(text: str, start: int) -> tuple[list[str], int]:
    """The arguments of the call whose bracket opens just before ``start``, and its end."""
    arguments: list[str] = []
    depth, begin, index = 0, start, start
    limit = min(len(text), start + CALL)
    while index < limit:
        plain = _PLAIN.match(text, index, limit)
        if plain:
            index = plain.end()
            continue
        char = text[index]
        if char in "\"'`":
            literal = _STRING.match(text, index, limit)
            if literal:
                index = literal.end()
                continue
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif char == "," and depth == 0:
            arguments.append(text[begin:index])
            begin = index + 1
        index += 1
    arguments.append(text[begin:index])
    return arguments, index + 1


def _values(expression: str) -> set[str]:
    """Names an expression takes its value from. Empty when it is fixed."""
    def inside(literal: re.Match[str]) -> str:
        formatted = literal.group()[0] in "fFrR`" and literal.group()[:2].lower() not in ("r'", 'r"')
        return f"({','.join(_PLACEHOLDER.findall(literal.group()))})" if formatted else "''"

    expression = _KEYWORD.sub("", _STRING.sub(inside, expression), count=1)
    names: set[str] = set()
    for match in _NAME.finditer(expression):
        name, after = match.group(1), match.group(2).strip()
        if name in _NOT_VALUES or (name == "path" and _PATH_MODULE.match(after)):
            continue
        names.add(name + "()" if after == "(" else name)
    return names


def _is_tool_parameter(text: str, offset: int, name: str) -> bool:
    """Whether ``name`` is a parameter of the MCP tool the code at ``offset`` is in."""
    start = max(0, offset - SCOPE)
    word = re.compile(rf"(?<![\w$.]){re.escape(name)}(?![\w$])")

    line = text.rfind("\n", 0, offset) + 1
    indent = len(text[line:offset]) - len(text[line:offset].lstrip())
    for match in reversed(list(_PY_FUNCTION.finditer(text, start, offset))):
        if len(match.group(1)) >= indent:
            continue
        if word.search(", ".join(_arguments(text, match.end())[0])):
            before = text[max(0, match.start() - 1500) : match.start()]
            decorators = list(_PY_TOOL.finditer(before))
            return bool(decorators) and not _PY_FUNCTION.search(before, decorators[-1].end())

    for match in reversed(list(_JS_FUNCTION.finditer(text, start, offset))):
        if match.group() == "=>":
            head = text[max(0, match.start() - 600) : match.start()].rstrip()
            parameters = head[_opening(head) :] if head.endswith(")") else head[-40:].split()[-1:]
        else:
            parameters = _arguments(text, match.end())[0]
        if word.search("".join(parameters)):
            before = text[max(0, match.start() - CALL) : match.start()]
            tools = list(_JS_TOOL.finditer(before))
            return bool(tools) and not _JS_ENDED.search(before, tools[-1].end())
    return False


def _opening(head: str) -> int:
    """Where the bracket closed by the last character of ``head`` opens."""
    depth = 0
    for index in range(len(head) - 1, -1, -1):
        depth += (head[index] == ")") - (head[index] == "(")
        if depth == 0:
            return index
    return 0


def _assigned(text: str, offset: int, name: str) -> str | None:
    """The right-hand side last given to ``name`` before ``offset``, in the same function."""
    start = max(0, offset - CALL)
    functions = list(_PY_FUNCTION.finditer(text, start, offset))
    if functions:
        start = _arguments(text, functions[-1].end())[1]
    assignment = re.compile(
        rf"^[^\n=]*(?<![\w$.]){re.escape(name)}(?![\w$(.\[])[^\n=(]*=(?![=>])([^\n]+)", re.M
    )
    found = list(assignment.finditer(text, start, offset))
    return found[-1].group(1) if found else None


def _trace(
    text: str, offset: int, arguments: list[str], *, built_before: bool
) -> tuple[bool, bool]:
    """``(input flows in, the value is fixed)`` for the arguments of a call at ``offset``.

    ``built_before`` counts a string put together on an earlier line as input, whatever it
    was made from. Right for commands; for paths it is how every backup file is named.
    """
    def is_input(name: str) -> bool:
        return _is_tool_parameter(text, offset, name)

    def varying(expression: str) -> set[str]:
        # BASE_DIR is a constant by custom, unless it is the parameter itself.
        return {n for n in _values(expression) if n.upper() != n or is_input(n)}

    fixed = True
    for argument in arguments:
        names = varying(argument)
        if names and _INTERPOLATION.search(argument):
            return True, False
        for name in names:
            source = _assigned(text, offset, name)
            origins = {name} if source is None else varying(source)
            built = built_before and source is not None and _INTERPOLATION.search(source)
            if any(map(is_input, origins)) or (built and origins):
                return True, False
            fixed = fixed and not origins
    return False, fixed


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _excerpt(text: str, start: int) -> str:
    # Starts at the call and is cut by truncate: a slice could halve a credential, and
    # half of one is not recognised as something to redact.
    return truncate(text[start : start + PIECE], 160)


#: Lines either side of a sink searched for a containment idiom. Wide enough to cover
#: the function a path is validated in, narrow enough that an unrelated check
#: elsewhere in the file does not vouch for it.
CONTAINMENT_LINES = 25


def _neighbourhood(text: str, offset: int) -> str:
    """The lines surrounding an offset, where a guard for it would plausibly live.

    Commented lines are dropped. A commented-out guard is not a guard — vulnerable
    code routinely carries the secure version alongside it as documentation, and
    accepting that would let the code vouch for the very check it omits.
    """
    lines = text.splitlines()
    index = text.count("\n", 0, offset)
    window = lines[max(0, index - CONTAINMENT_LINES) : index + CONTAINMENT_LINES]
    return "\n".join(
        line for line in window if not line.lstrip().startswith(("#", "//", "*", "/*"))
    )


def _is_comment(text: str, offset: int) -> bool:
    """Whether the match sits on a commented-out line.

    Advisory text and disabled code both appear in real servers, and reporting a
    commented-out ``os.system`` as command injection would be a false positive.
    """
    line_start = text.rfind("\n", 0, offset) + 1
    prefix = text[line_start:offset].lstrip()
    return prefix.startswith(("#", "//", "*", "/*"))


def _calls(
    text: str, sinks: Iterable[tuple[str, re.Pattern[str], str]]
) -> Iterator[tuple[str, str, re.Match[str], list[str] | None]]:
    """Live calls as ``(sink, description, match, arguments)``.

    Comments, definitions and namesakes are left out. After MAX_CALLS the arguments are
    None, once, so that a file cannot bury a call under hundreds of harmless ones.
    """
    count = 0
    for sink_id, expression, description in sinks:
        for match in expression.finditer(text):
            if _is_comment(text, match.start()):
                continue
            arguments, end = _arguments(text, match.end())
            if sink_id in _AMBIGUOUS:
                before = text[max(0, match.start() - 60) : match.start()]
                receiver = _RECEIVER.search(before)
                namesake = receiver and receiver.group(1) not in _REAL_RECEIVERS
                if (
                    before.endswith("$")  # Playwright's page.$eval()
                    or _DEFINED_BEFORE.search(before)
                    or _DEFINED_AFTER.match(text, end)
                    # A string built for db.exec() or ssh.exec() is an injection all the same.
                    or (namesake and not _INTERPOLATION.search(arguments[0]))
                ):
                    continue
            # Without shell=True the argument vector is passed directly to execve,
            # which is the safe form and must not be reported.
            if sink_id == "subprocess-shell" and not any(map(_SHELL_TRUE.search, arguments[1:])):
                continue
            count += 1
            if count > MAX_CALLS:
                yield sink_id, description, match, None
                return
            yield sink_id, description, match, arguments


def shell_sinks(text: str) -> list[SinkMatch]:
    """Shell and code-evaluation sinks, with whether input flows into them."""
    sinks = [*_SHELL_COMPILED, *_EVAL_COMPILED]
    if _SHELL_TRUE.search(text):
        sinks.append(("subprocess-shell", _SUBPROCESS, "process started with shell=True"))
    evaluators = {sink_id for sink_id, _, _ in _EVAL_COMPILED}

    out: list[SinkMatch] = []
    for sink_id, description, match, arguments in _calls(text, sinks):
        interpolated = constant = False
        if arguments is not None:
            used = arguments if sink_id in _ALL_ARGUMENTS else arguments[:1]
            interpolated, constant = _trace(text, match.start(), used, built_before=True)
        out.append(
            SinkMatch(
                sink_id=sink_id,
                kind="eval" if sink_id in evaluators else "shell",
                description=description,
                line=_line_of(text, match.start()),
                excerpt=_excerpt(text, match.start()),
                interpolated=interpolated,
                constant=constant,
            )
        )
    return sorted(out, key=lambda m: m.line)


def path_sinks(text: str) -> list[SinkMatch]:
    """Filesystem sinks whose path is not fixed, where nothing confines it.

    Containment is looked for near the sink rather than anywhere in the file. A server
    that confines one path and not another would otherwise clear itself entirely: a
    single ``startswith`` in an unrelated function was enough to suppress every sink in
    the file, which is the shape of a real vulnerable server rather than a rare one.
    """
    out: list[SinkMatch] = []
    for sink_id, description, match, arguments in _calls(text, _PATH_COMPILED):
        interpolated = False
        if arguments is not None:
            if sink_id == "pathlib":  # Path(a) / b: both sides are the path
                arguments = [match.group(), text[match.end() :].split("\n", 1)[0].split(")")[0]]
            elif sink_id not in _ALL_ARGUMENTS:
                arguments = arguments[:1]
            interpolated, constant = _trace(text, match.start(), arguments, built_before=False)
            if constant or _CONTAINMENT.search(_neighbourhood(text, match.start())):
                continue
        out.append(
            SinkMatch(
                sink_id=sink_id,
                kind="path",
                description=description,
                line=_line_of(text, match.start()),
                excerpt=_excerpt(text, match.start()),
                interpolated=interpolated,
            )
        )
    return sorted(out, key=lambda m: m.line)


def network_binds(text: str) -> list[SinkMatch]:
    """Binds to every interface. Reported with whether the file shows any auth at all."""
    authenticated = bool(_AUTH.search(text))
    out: list[SinkMatch] = []
    for match in _BIND.finditer(text):
        if _is_comment(text, match.start()):
            continue
        out.append(
            SinkMatch(
                sink_id="bind-all-interfaces",
                kind="bind",
                description=(
                    "Server binds to every interface"
                    + ("" if authenticated else " and the file shows no authentication")
                ),
                line=_line_of(text, match.start()),
                excerpt=_excerpt(text, match.start()),
                interpolated=not authenticated,
            )
        )
    return sorted(out, key=lambda m: m.line)
