# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Lark-based bash-subset parser that turns a command line into a list
# ABOUTME: of statements (token lists, subshells, syntax errors) for the shell.

"""
A small Lark grammar and evaluator that tokenises a command line and resolves
its quoting, redirection, command substitution and subshells for the shell in
``honeypot.py``.

The parser produces a list of :class:`Statement` objects -- simple commands and
the compound commands ``for`` / ``if`` / ``while`` / ``until`` / ``case``, brace
groups, subshells and function definitions -- each carrying the operator that
joins it to the previous one (``;`` / ``&&`` / ``||``) and still-unevaluated word
trees. Words are expanded only when a statement is about to run (see
:meth:`BashParser.evaluate`), so the shell can interleave parsing and execution
like a real shell. The control operators a real shell cares about — ``|`` and
the redirection operators — pass through as their own string tokens so the
existing ``CommandParser`` / ``runCommand`` machinery consumes the result
unchanged.

There is a single tokeniser for the whole language: the Lark grammar lexes a
line (or a whole multi-line script) into word trees and control tokens, and the
recursive descent in :meth:`BashParser._parse_list` recognises reserved words
only at a command position to build the compound structure, exactly as a real
shell parses. The one clause the grammar recognises itself is ``case``: its
pattern close is the only ``)`` bash allows without a matching ``(``, and
keeping every paren paired is what makes a line parse in linear time.
Newlines separate statements like ``;`` so a script is parsed directly rather
than line-by-line.

The grammar models the subset of bash that Cowrie emulates: lists separated by
``;`` / newline / ``&&`` / ``||``, pipelines, simple redirections, single/double
quoting, ``$VAR`` / ``${VAR}`` expansion, command substitution (``$(...)`` and
backticks), subshells (``(...)``), the compound commands above, and function
definitions.

Known deviations from standard bash (none are emulated yet):

* A trailing ``&`` is treated as a literal argument, not a background job.
* Tilde (``~``), brace (``{a,b}`` / ``{1..3}``) and ANSI-C quoting
  (``$'...'``) are passed through literally.
* Of the parameter expansion operators, the length (``${#x}``), the prefix
  and suffix removals (``${x#p}``, ``${x##p}``, ``${x%p}``, ``${x%%p}``) and
  the default and alternate values (``${x:-w}``, ``${x-w}``, ``${x:+w}``,
  ``${x+w}``), substrings (``${x:1:2}``, ``${@:3}``) and pattern
  substitution (``${x/a/b}``) are emulated, each with a literal operand: one
  holding a quote, a backslash or another expansion is a syntax error, as
  are the remaining operators (``${x:=w}``, ``${x:?w}``, ``${a[@]:1}`` ...).
* Indexed and associative arrays (``a=(x y)``, ``a+=(z)``, ``a[i]=v``,
  ``${a[@]}``, ``${!a[@]}``) are kept by the shell; ``declare`` / ``local``
  attributes other than ``-a -A -i -l -u -r -x`` are accepted and ignored.
* Arithmetic expansion (``$((...))``, see ``arithmetic``) has no assignment,
  increment or comma operators, and nests parentheses at most three deep.
  A rejected expression fails only its own statement, where bash also
  discards the rest of the line.
* Word splitting always uses the default ``IFS`` (space, tab, newline); an
  assigned ``IFS`` is ignored.
* Pathname expansion (globbing of ``*`` / ``?`` / ``[...]``) is performed on
  unquoted words when ``split`` is set (matching bash's order after variable
  and command substitution); unmatched patterns stay literal and ``case``
  patterns are matched with fnmatch.
* A compound command nested inside ``$(...)`` is not captured (its output is
  empty); command substitution captures simple commands and subshells only.
* ``$@`` / ``$#`` / ``$*`` expand to the positional parameters of the running
  function or script; with none set they are empty (``$#`` is 0). ``$?`` is
  the last exit status and ``$$`` the shell's process ID; ``$!`` is kept
  literally.

Here-documents are lifted out of the input before the grammar sees it, by the
pre-scanner in ``prescan`` (the body of ``<<EOF`` depends on an earlier word,
which a context-free grammar cannot express): each rides on its command as a
:class:`HereDoc` item and is expanded with the command's words.

Incomplete input -- an open quote, ``$(``, ``${`` or backtick, a trailing
backslash, a compound command still missing its closing word, a line ending
in ``|`` / ``&&`` / ``||``, or a here-document body without its delimiter --
comes back as a single trailing :class:`SyntaxError_` with ``incomplete``
set. A shell reading line by line keeps the text and asks for more (the
``> `` prompt); one given the whole text at once reports it the way bash
does at end of file. Any other input the grammar cannot parse surfaces as a
plain syntax error.
"""

from __future__ import annotations

import contextlib
import fnmatch
import gc
import posixpath
import re
import signal
import threading
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Protocol, Self

if TYPE_CHECKING:
    from collections.abc import Awaitable, Generator

from lark import Lark, Token, Tree
from lark.exceptions import LarkError, UnexpectedCharacters, UnexpectedEOF
from twisted.logger import Logger

from cowrie.core.config import CowrieConfig
from cowrie.shell import arithmetic, matching
from cowrie.shell.parser import ArrayAssignment, Field, HereDocBody
from cowrie.shell.prescan import HereDoc, scan

# Grammar for the supported bash subset. Whitespace is significant as a word
# separator, so it is matched explicitly rather than ignored: adjacent atoms
# with no whitespace between them form a single word ("a"$x'b' -> one word).
#
# The grammar is a single tokeniser for the whole language: it emits a flat
# stream of word trees, "(...)" and case groups, and control tokens
# (separators, pipes, redirections, newlines). The structure above a simple
# command -- &&/|| lists, pipelines, and the compound commands
# for/if/while/until, brace groups and function definitions -- is recognised
# by the recursive descent in :meth:`BashParser._parse_list`, which reads
# reserved words only at a command position, exactly as a real shell does.
# Keeping one tokeniser means the script-level constructs reuse the same
# quoting, expansion and redirection lexing as a single interactive line.
#
# The grammar is unambiguous: every line has exactly one parse. That is what
# keeps the Earley parse linear in the input size (issue #40597), and
# test_bashparse asserts it with an explicit-ambiguity parse of sample lines.


def _balanced(depth: int) -> str:
    """A regex for text whose parentheses balance, nested up to ``depth``."""
    group = r"\((?:[^()])*\)"
    for _ in range(depth - 1):
        group = r"\((?:[^()]|" + group + r")*\)"
    return r"(?:[^()]|" + group + r")*"


# The text between "$((" and "))": balanced parentheses up to three deep,
# which also holds a nested $((...)) or $(...)
_ARITH_BODY = _balanced(3)

_GRAMMAR = r"""
// A line is contents (words, groups, comments) and operators in any order.
// Whitespace is REQUIRED between two contents, so a run of atoms with no
// spaces is a single word (a"b"$c -> one word) while operators stay
// self-delimiting (echo a|b is three tokens); it is optional around an
// operator. Two left-recursive sequences -- _after_content and _after_op,
// named for what they end in -- give every whitespace run exactly one place
// to attach. (Left recursion: Earley handles it in linear time where a
// right-recursive list is quadratic.)
start: _WS? _seq?
_seq: (_after_content | _after_op) _WS?
_after_content: _content | _after_content _WS _arg | _after_op _WS? _content
// After another word, "esac" is an ordinary argument ("echo esac"). In command
// position it only ever closes a case (LITERAL never matches it), so a case
// body without a final ";;" cannot absorb the next "esac" as a command.
_arg: _content | esac_arg
esac_arg: ESAC -> word
_after_op: _op | _after_content _WS? _op | _after_op _WS? _op
_content: subshell | word | _funcdef | case_clause | array_assign | _COMMENT
// A compound array assignment, "name=(a b c)" / "name+=(d)": one token up to
// the "(", which a LITERAL never starts with, so "a=()" is an empty array
// and never a function named "a=". The elements are words separated by
// blanks and newlines; a comment only follows one ("a#b" is a word).
array_assign: ARRAY_OPEN _asep? (_aitems _asep?)? RPAR
_aitems: word | _aitems _asep word
_asep: _agap+
_agap: _WS _COMMENT? | NEWLINE _COMMENT?
ARRAY_OPEN: /[_a-zA-Z][_a-zA-Z0-9]*\+?=\(/
// A function definition's "()" is one token, so "f()", "f ()" and "f ( )"
// all read the same way, and the body may follow it directly ("f(){ ...; }").
_funcdef: word _WS? FUNC_PARENS _content?
FUNC_PARENS: /\([ \t]*\)/
_op: SEP | PIPE | AMP | IO_REDIR | REDIR | NEWLINE

// "(" only ever opens a group and ")" only ever closes one: a "(...)" is a
// subshell, a "(" that never closes is a syntax error, and the one ")" bash
// allows without a matching "(" -- the close of a case pattern like "x86*)"
// -- is recognised by the case_clause rule below. Keeping the parens out of
// _op matters for parse cost: Earley builds every reading of the input, and
// if either could stand alone, every "(...)" and "$(...)" could close at any
// later ")" on the line (issue #40597). A subshell has at least one command:
// "( )" is a syntax error in bash, and an empty "()" is FUNC_PARENS.
subshell: LPAR body RPAR
body: _WS? _seq

// "case WORD in [(]PAT[|PAT]...) BODY ;; ... esac". The keywords are only
// keywords here: elsewhere "case", "in" and "esac" lex as ordinary words.
case_clause: CASE _WS word _WS IN _blank* case_item* ESAC
case_item: (LPAR _WS?)? case_patterns _WS? RPAR start (DSEMI _blank*)?
case_patterns: word (_WS? PIPE _WS? word)*
_blank: _WS | NEWLINE
CASE: /case(?=\s)/
IN: /in(?=\s)/
ESAC: /esac(?![^\s;&|<>()])/

// A "#" starts a comment only at a word start (see _COMMENT), so a LITERAL
// never begins with one; inside a word ("a#b", "''#x") it is ordinary text.
word: _atom (_atom | HASH_LITERAL)*
_atom: sq | dq | arith | cmdsub | backtick | dollar_brace | param_op | dollar_var | ESC | BARE_DOLLAR | LITERAL
HASH_LITERAL: /#[^ \t\r\n|&;<>()$`'"\\]*/

// An explicit "$(" terminal: BARE_DOLLAR never matches before a "(". A
// "$((" that a "))" closes is arithmetic, so "$(" never starts one; any other
// "$((", such as "$((echo a); (echo b))", is a substitution of a subshell.
cmdsub: CMDSUB_OPEN start ")"
CMDSUB_OPEN: /\$\((?!\(@ARITH_BODY@\)\))/
arith: ARITH
ARITH: /\$\(\(@ARITH_BODY@\)\)/

backtick: "`" _bq_atom* "`"
_bq_atom: dollar_var | dollar_brace | param_op | BQ_LITERAL
BQ_LITERAL: /[^`]+/

dq: "\"" _dq_part* "\""
_dq_part: arith | cmdsub | backtick | dollar_brace | param_op | dollar_var | DQ_ESC | DQ_TEXT | BARE_DOLLAR
DQ_TEXT: /[^"$`\\]+/
// A lone backslash is literal only where it escapes nothing, so "\\" has
// exactly one reading: one escaped backslash, never two literal ones. The
// backslash comes last in each class: Lark reads \\" as an escaped quote and
// would drop it from the class.
DQ_ESC: /\\[$`"\\]/ | /\\(?![$`"\\])/

sq: SQ
SQ: /'[^']*'/

dollar_brace: "${" BRACE_NAME "}"
BRACE_NAME: /[_a-zA-Z0-9]+|[?@$#!*]/

// A parameter expansion with an operator: the length "${#x}", or a name, an
// operator and an operand ("${x##*/}", "${x%% *}", "${1:-default}"). The
// operand of "-" / "+" may also hold "$x", "${y}", "${y:-z}" (two levels deep)
// and a simple "$(cmd)", expanded like a double-quoted word.
// One token, so the operand may hold spaces and "#"; it ends at the first
// "}". An operator always follows the name, which a dollar_brace never has,
// so a "${...}" has one reading.
param_op: PARAM_OP
PARAM_OP: /\$\{(?:[#!]?[_a-zA-Z][_a-zA-Z0-9]*\[(?:[@*]|(?:[^\]}$`'"\\\s]|\$[_a-zA-Z0-9]+)+)\]|#[_a-zA-Z0-9]+|[_a-zA-Z0-9]+(?:##?|%%?)[^}$`'"\\]*|[_a-zA-Z0-9]+:?[-+](?:[^}$`'"\\]|\$(?:[_a-zA-Z0-9]+|[?@$#!*])|\$\([^()`'"\\]*\)|\$\{[_a-zA-Z0-9]+(?::?[-+](?:[^}$`'"\\]|\$(?:[_a-zA-Z0-9]+|[?@$#!*])|\$\([^()`'"\\]*\)|\$\{[_a-zA-Z0-9]+(?::?[-+](?:[^}$`'"\\]|\$(?:[_a-zA-Z0-9]+|[?@$#!*])|\$\([^()`'"\\]*\))*)?\})*)?\})*|[_a-zA-Z0-9]+\/[\/#%]?(?:\\\/|[^}$`'"\\])*|(?:[_a-zA-Z0-9]+|[@*]):(?![-+=?])(?:[^}$`'"\\]|\$[_a-zA-Z0-9]+)+)\}/

dollar_var: DOLLAR_NAME | DOLLAR_SPECIAL
DOLLAR_NAME: /\$[_a-zA-Z0-9]+/
DOLLAR_SPECIAL: /\$[?@$#!*]/

ESC: /\\./

// A single-character operator never matches where a longer one starts
// (";;", "&&", "||", "&>"), so each operator has exactly one reading.
DSEMI: ";;"
SEP: "&&" | "||" | /;(?!;)/
PIPE: /\|(?!\|)/
AMP: /&(?![&>])/
// A redirection with a file descriptor directly attached to it ("2>", "2>&",
// "1>>"): one token, so the digit is a file descriptor, not an argument (a
// LITERAL never matches digits directly before "<" or ">"). A digit separated
// by whitespace ("2 >") stays an ordinary word, which is how bash tells the
// two apart. The here-document operators "<<" and "<<-" and the here-string
// "<<<" are tokens of their own, longest first, and "<" / "<<" never match
// where a longer one starts, so each has exactly one reading. The body of a
// here-document is not in the input the grammar sees: the pre-scanner lifted
// it out (see prescan.py), leaving the operator and its delimiter word.
IO_REDIR: /\d+(?:>>|>&|>|<<<|<<-|<<(?![<-])|<(?!<))/
REDIR: />>|>&|&>>|&>|>(?![>&])|<<<|<<-|<<(?![<-])|<(?!<)/

LPAR: "("
RPAR: ")"
// A newline separates statements like ";" (so a multi-line script is parsed
// directly); a backslash-newline is a line continuation and counts as
// whitespace (see _WS below).
NEWLINE: /\r?\n/

// A "$" that does not start an expansion: never where DOLLAR_NAME,
// DOLLAR_SPECIAL, "${" or "$(" would match, so a "$x" has one reading.
BARE_DOLLAR: /\$(?![_a-zA-Z0-9{(?@$#!*])/
// Not a "#" first (that is a comment), and not digits directly before a
// redirection operator (that is an IO_REDIR file descriptor, "2>&1").
LITERAL: /(?!#|\d+[<>]|esac(?=[ \t\r\n|&;<>()]|$)|[_a-zA-Z][_a-zA-Z0-9]*\+?=\()[^ \t\r\n|&;<>()$`'"\\]+/

// A "#" at a word start begins a comment.
_COMMENT: /#[^\r\n]*/

// Inline whitespace and line continuations only; a bare newline is NEWLINE.
_WS: /([ \t]|\\\r?\n)+/

// Second start rule: the body of a here-document with an unquoted delimiter.
// It reads like the inside of double quotes -- parameter and command
// substitution, no quoting -- except that a backslash escapes only $ ` \
// and a newline (a line continuation); before anything else it is literal.
heredoc_body: _hd_part*
_hd_part: arith | cmdsub | backtick | dollar_brace | param_op | dollar_var | HD_ESC | HD_TEXT | BARE_DOLLAR
HD_TEXT: /[^$`\\]+/
HD_ESC: /\\[$`\\]/ | /\\\r?\n/ | /\\(?![$`\\\r\n])/
""".replace("@ARITH_BODY@", _ARITH_BODY)

_parser = Lark(
    _GRAMMAR,
    start=["start", "heredoc_body"],
    parser="earley",
    lexer="dynamic",
    propagate_positions=True,
)


def max_input_size() -> int:
    """Maximum size of shell input fed to the parser in one call
    ([shell] max_input_size). The Earley parse cost grows superlinearly with
    input size, so unbounded attacker-controlled input (e.g. an HTML error
    page downloaded in place of a payload and run with ``sh x``) could block
    the reactor for hours and exhaust memory."""
    return CowrieConfig.getint("shell", "max_input_size", fallback=16384)


def max_heredoc_size() -> int:
    """Maximum characters kept of one here-document body ([shell]
    max_heredoc_size). A body is attacker data that never reaches the Earley
    parser unexpanded (an unquoted body larger than max_input_size is used
    literally), so this is a memory cap only: lines beyond it are dropped
    while the delimiter is still awaited, and the input is still logged."""
    return CowrieConfig.getint("shell", "max_heredoc_size", fallback=1048576)


def gc_collect_threshold() -> int:
    """Input length in characters that triggers post-parse garbage collection.

    Lark's Earley parser builds cyclic intermediate structures. CPython's
    reference counting cannot reclaim those structures promptly, so collect
    after larger inputs instead of allowing a busy honeypot to accumulate
    them until a later generation-two collection.
    """
    return CowrieConfig.getint("shell", "gc_collect_threshold", fallback=512)


class ParseTimeoutError(Exception):
    """Raised when a shell parse exceeds ``parse_timeout_seconds``."""


def parse_timeout_seconds() -> float:
    """Maximum wall-clock time for one shell parse; zero disables the limit."""
    return CowrieConfig.getfloat("shell", "parse_timeout_seconds", fallback=10.0)


_HAS_PARSE_ALARM = all(
    hasattr(signal, name)
    for name in ("SIGALRM", "ITIMER_REAL", "getitimer", "setitimer")
)


def _raise_parse_timeout(signum: int, frame: object) -> None:
    raise ParseTimeoutError


@contextlib.contextmanager
def _parse_alarm(seconds: float) -> Generator[None, None, None]:
    """Apply a POSIX wall-clock limit without disturbing an embedding app.

    Signals are process-global and Python only permits changing their handlers
    in the main thread. Cowrie uses the alarm only when SIGALRM has its default
    handler and no real-time alarm is already pending; otherwise the caller's
    signal handling takes precedence and parsing proceeds normally.
    """
    if (
        seconds <= 0
        or not _HAS_PARSE_ALARM
        or threading.current_thread() is not threading.main_thread()
    ):
        yield
        return

    if signal.getsignal(signal.SIGALRM) is not signal.SIG_DFL:
        yield
        return
    delay, interval = signal.getitimer(signal.ITIMER_REAL)
    if delay or interval:
        yield
        return

    previous_handler = signal.signal(signal.SIGALRM, _raise_parse_timeout)
    try:
        signal.setitimer(signal.ITIMER_REAL, seconds)
        try:
            yield
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
    finally:
        signal.signal(signal.SIGALRM, previous_handler)


class ShellContext(Protocol):
    """What the evaluator needs from the live shell to evaluate words."""

    def get_variable(self, name: str) -> str | None:
        """Return the value of a shell variable, or None if unset."""
        ...

    def get_status(self) -> str:
        """Return ``$?`` -- the last command's exit status, as a string."""
        ...

    def get_pid(self) -> str:
        """Return ``$$`` -- the shell's process ID, as a string."""
        ...

    def command_substitution(self, source: str) -> Awaitable[str]:
        """Execute ``source``; the awaitable completes with its captured stdout
        (trailing newlines stripped) once every command in it has finished."""
        ...


@dataclass
class Command:
    """A simple command, structure only.

    ``items`` keeps the ordered word trees (still unevaluated) interleaved with
    the redirection operator strings (``>``, ``2>`` ...) and any here-document
    (a :class:`HereDoc`, standing for its ``<<WORD`` operator and delimiter).
    Words are expanded against the live shell by :meth:`BashParser.evaluate`
    only when the command is about to run, so a same-line ``x=hi; echo $x``
    sees the assignment. ``op`` is the operator that joins this statement to
    the previous one (``None`` / ``;`` / ``&&`` / ``||``); ``line`` is the
    source the word trees point into, and ``lineno`` the 1-based line of that
    source it starts on.
    """

    items: list[str | Tree[Token] | HereDoc] = field(default_factory=list)
    line: str = ""
    op: str | None = None
    # Followed by "&": runs as an asynchronous list.
    background: bool = False
    lineno: int = 0


@dataclass
class Pipeline:
    """``cmd | cmd ...``: two or more stages, each any kind of command (a simple
    command, a ``(...)`` or ``{ ...; }`` group, a loop ...), as in a real
    shell. ``op`` joins the pipeline to the previous statement; the stages
    themselves carry no join operator.
    """

    stages: list[Statement] = field(default_factory=list)
    op: str | None = None
    # Followed by "&": runs as an asynchronous list.
    background: bool = False
    negate: bool = False


@dataclass
class Subshell:
    """A ``(...)`` group, holding its parsed (still unevaluated) inner statements.

    Cowrie does not emulate a subshell's isolated environment, so the caller
    runs these statements in order with the surrounding line. ``op`` joins this
    group to the previous statement.
    """

    statements: list[Statement] = field(default_factory=list)
    op: str | None = None
    # Followed by "&": runs as an asynchronous list.
    background: bool = False
    redirections: Command | None = None


@dataclass
class BraceGroup:
    """A ``{ ...; }`` command group: its statements run in the current shell."""

    statements: list[Statement] = field(default_factory=list)
    op: str | None = None
    # Followed by "&": runs as an asynchronous list.
    background: bool = False
    redirections: Command | None = None


@dataclass
class ForClause:
    """``for VAR in WORDS; do BODY; done``.

    ``items`` is a :class:`Command` whose words are the (unevaluated) ``in``
    list, expanded against the live shell when the loop runs.
    """

    var: str = ""
    items: Command | None = None
    body: list[Statement] = field(default_factory=list)
    op: str | None = None
    # Followed by "&": runs as an asynchronous list.
    background: bool = False
    redirections: Command | None = None


@dataclass
class IfClause:
    """``if COND; then BODY; [elif COND; then BODY;]* [else BODY;] fi``.

    ``branches`` pairs each condition statement-list with its body; ``else_body``
    is the optional trailing ``else`` arm.
    """

    branches: list[tuple[list[Statement], list[Statement]]] = field(
        default_factory=list
    )
    else_body: list[Statement] | None = None
    op: str | None = None
    # Followed by "&": runs as an asynchronous list.
    background: bool = False
    redirections: Command | None = None


@dataclass
class WhileClause:
    """``while COND; do BODY; done`` (or ``until`` when ``until`` is True)."""

    condition: list[Statement] = field(default_factory=list)
    body: list[Statement] = field(default_factory=list)
    until: bool = False
    op: str | None = None
    # Followed by "&": runs as an asynchronous list.
    background: bool = False
    redirections: Command | None = None


@dataclass
class CaseClause:
    """``case WORD in PATTERN[|PATTERN]) BODY ;; ... esac``.

    ``word`` is a :class:`Command` carrying the (unevaluated) word to match;
    ``items`` pairs each list of raw glob patterns with its body.
    """

    word: Command | None = None
    items: list[tuple[list[str], list[Statement]]] = field(default_factory=list)
    op: str | None = None
    # Followed by "&": runs as an asynchronous list.
    background: bool = False
    redirections: Command | None = None


@dataclass
class FunctionDef:
    """``name() { BODY; }`` -- registers ``name`` for later invocation."""

    name: str = ""
    body: list[Statement] = field(default_factory=list)
    op: str | None = None
    # Followed by "&": runs as an asynchronous list.
    background: bool = False


@dataclass
class SyntaxError_:
    """A bash-style syntax error to report verbatim.

    TODO: the trailing underscore avoids shadowing the builtin SyntaxError.
    Consider renaming to ParseError for clarity (touches honeypot.py and the
    tests).
    """

    token: str
    # The 1-based line of the parsed input the error is on, and that line's
    # text, which a non-interactive bash quotes after the message.
    lineno: int = 0
    source: str = ""
    # The input ended before the construct did. ``opener`` names what is
    # still open: the closing quote, backtick, ``)`` or ``}`` bash reports in
    # "unexpected EOF while looking for matching `X'", ``\\`` for a trailing
    # backslash, ``heredoc`` for a body without its delimiter (``heredocs``
    # lists them, for the warning), or empty for a compound command or
    # operator still waiting for more words ("unexpected end of file").
    incomplete: bool = False
    opener: str = ""
    heredocs: list[HereDoc] = field(default_factory=list)


class SourceText(str):
    """The stripped input the parser's trees point into, when the pre-scanner
    cut here-document bodies out of it. A plain str otherwise: this subclass
    remembers the original text and the cuts, so a span of a substitution or
    subshell can be sliced from the original with its bodies intact (see
    :meth:`BashParser._slice`)."""

    original: str
    cuts: list[tuple[int, int]]

    def __new__(cls, stripped: str, original: str, cuts: list[tuple[int, int]]) -> Self:
        text = super().__new__(cls, stripped)
        text.original = original
        text.cuts = cuts
        return text

    def to_original(self, pos: int) -> int:
        """The position in the original text of ``pos`` in the stripped one."""
        return pos + sum(removed for at, removed in self.cuts if at <= pos)


Statement = (
    Command
    | Pipeline
    | Subshell
    | BraceGroup
    | ForClause
    | IfClause
    | WhileClause
    | CaseClause
    | FunctionDef
    | SyntaxError_
)

# The compound commands a redirection can follow ("(...) > f", "done 2>&1"),
# carrying it in their ``redirections`` field.
REDIRECTABLE = (Subshell, BraceGroup, ForClause, IfClause, WhileClause, CaseClause)

# Reserved words recognised only at a command position (the start of a
# statement). Anywhere else they are ordinary arguments, so ``echo done`` still
# prints "done", exactly as in bash.
_RESERVED = frozenset(
    {
        "for",
        "in",
        "do",
        "done",
        "if",
        "then",
        "elif",
        "else",
        "fi",
        "while",
        "until",
        "case",
        "esac",
        "function",
        "{",
        "}",
    }
)

# Reserved words that only ever close a construct: at the start of a statement
# that is not the one closing the construct being parsed, each is a syntax
# error, never a command name.
_CLOSERS = frozenset({"then", "elif", "else", "fi", "do", "done", "esac", "}"})

# Tokens that end a statement, and those that end one pipeline stage.
_STATEMENT_END = frozenset({"SEP", "NEWLINE", "AMP"})
_STAGE_END = _STATEMENT_END | {"PIPE"}

_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
# A word whose leading literal is NAME= is an assignment.
_ASSIGNMENT_PREFIX = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?\+?=")
# Builtins whose NAME=value arguments are assignments, so not split.
_DECLARATION_BUILTINS = frozenset({"declare", "export", "local", "readonly", "typeset"})
# The characters an unquoted expansion splits on: bash's default IFS.
_IFS_WHITESPACE = " \t\n"
# The special parameters a ``$x`` / ``${x}`` reference can name.
_SPECIAL_PARAMS = frozenset("?@$#!*")

_UNQUOTED_EXPANSIONS = frozenset(
    {"dollar_var", "dollar_brace", "param_op", "cmdsub", "backtick"}
)
# A subscripted PARAM_OP ("${a[1]}", "${PIPESTATUS[@]}", "${#a[@]}") apart
# from its "${" and "}": an optional "#" (length), the name and the subscript.
_SUBSCRIPT = re.compile(r"([#!]?)([_a-zA-Z][_a-zA-Z0-9]*)\[(.+)\]", re.DOTALL)
_SUBSCRIPT_VAR = re.compile(r"\$([_a-zA-Z0-9]+)")
# A PARAM_OP token apart from its "${" and "}": the name, the operator and
# the operand (the length form "${#x}" is handled before this is used).
_PARAM_OP = re.compile(
    r"([_a-zA-Z0-9]+|[@*])(##?|%%?|:?[-+]|/[\/#%]?|:)(.*)", re.DOTALL
)

# Caps on wildcard pattern substitution to avoid catastrophic backtracking on
# attacker-controlled values. Matching runs under a tight MatchBudget timeout
# and bounded wildcard/output limits on the reactor thread.
_PARAM_SUB_MAX_WILDCARD_LEN = 16384
_PARAM_SUB_MAX_MULTI_STAR_LEN = 4096
_PARAM_SUB_MAX_STARS = 8
_PARAM_SUB_TIMEOUT_SECONDS = 0.05
_PARAM_OP_MAX_LEN = 4096
# One expanded word may carry a whole `$(top -b -n 1)` capture; matches the
# per-variable cap (honeypot.MAX_VAR_VALUE_LEN).
_MAX_WORD_EXPANSION_LEN = 1024 * 1024
_MAX_PARSE_DEPTH = 64


class _ParseDepthError(Exception):
    """Internal signal when compound statement nesting exceeds _MAX_PARSE_DEPTH."""

    def __init__(self, lineno: int) -> None:
        super().__init__(lineno)
        self.lineno = lineno


def _split_sub_operand(operand: str) -> tuple[str, str]:
    """Split ``pat/rep`` (or ``pat``) at the first unescaped ``/``."""
    pat_chars: list[str] = []
    i = 0
    n = len(operand)
    while i < n:
        ch = operand[i]
        if ch == "\\" and i + 1 < n and operand[i + 1] == "/":
            pat_chars.append("/")
            i += 2
            continue
        if ch == "/":
            return "".join(pat_chars), operand[i + 1 :].replace(r"\/", "/")
        pat_chars.append(ch)
        i += 1
    return "".join(pat_chars), ""


def _glob_to_regex(pattern: str) -> tuple[str, int]:
    """Translate a shell glob pattern to a Python regex (without anchors).

    Returns ``(regex_source, star_count)`` with consecutive ``*`` collapsed.
    """
    out: list[str] = []
    stars = 0
    i = 0
    n = len(pattern)
    while i < n:
        c = pattern[i]
        i += 1
        if c == "*":
            while i < n and pattern[i] == "*":
                i += 1
            stars += 1
            out.append(".*")
        elif c == "?":
            out.append(".")
        elif c == "[":
            j = i
            if j < n and pattern[j] in ("!", "^"):
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                j += 1
            if j >= n:
                out.append(r"\[")
            else:
                stuff = pattern[i:j]
                # Bash negates a bracket expression with "!" or "^".
                negate = stuff[:1] in ("!", "^")
                if negate:
                    stuff = stuff[1:]
                stuff = stuff.replace("\\", r"\\").replace("[", r"\[")
                out.append("[" + ("^" if negate else "") + stuff + "]")
                i = j + 1
        else:
            out.append(re.escape(c))
    return "".join(out), stars


def _expand_param_sub(value: str, operator: str, operand: str) -> str:
    """Apply bash ``${var/pat/rep}``, ``//``, ``/#``, ``/%`` substitution."""
    pattern, rep = _split_sub_operand(operand)
    if not pattern:
        return value[:_MAX_WORD_EXPANSION_LEN]

    # Fast O(n) path for literal patterns (no glob metacharacters).
    if not any(ch in pattern for ch in "*?["):
        if operator == "/":
            res = value.replace(pattern, rep, 1)
        elif operator == "//":
            if len(rep) > len(pattern):
                max_count = max(1, _MAX_WORD_EXPANSION_LEN // max(len(rep), 1))
                res = value.replace(pattern, rep, max_count)
            else:
                res = value.replace(pattern, rep)
        elif operator == "/#":
            res = rep + value[len(pattern) :] if value.startswith(pattern) else value
        else:
            # "/%"
            res = value[: -len(pattern)] + rep if value.endswith(pattern) else value
        return res[:_MAX_WORD_EXPANSION_LEN]

    regex_src, stars = _glob_to_regex(pattern)
    # Cap wildcard star count and subject length to avoid pathological regex
    # backtracking even before the MatchBudget timeout triggers.
    if stars > _PARAM_SUB_MAX_STARS:
        return value[:_MAX_WORD_EXPANSION_LEN]
    # A leading "*" is matched once, anchored at the start (linear), except
    # for "/%", which searches every start position.
    linear = pattern.startswith("*") and operator != "/%"
    if (stars > 1 and len(value) > _PARAM_SUB_MAX_MULTI_STAR_LEN) or (
        len(value) > _PARAM_SUB_MAX_WILDCARD_LEN and not linear
    ):
        return value[:_MAX_WORD_EXPANSION_LEN]

    budget = matching.MatchBudget()
    budget.remaining = min(budget.remaining, _PARAM_SUB_TIMEOUT_SECONDS)

    try:
        compiled = budget.compile(regex_src, matching.DOTALL)
    except matching.error:
        # An invalid bracket expression such as [z-a] matches nothing in
        # bash, so the value is left unchanged.
        return value[:_MAX_WORD_EXPANSION_LEN]

    if operator == "/#":
        m = compiled.match(value)
        res = (rep + value[m.end() :]) if m else value
        return res[:_MAX_WORD_EXPANSION_LEN]

    if operator == "/%":
        try:
            compiled_end = budget.compile(regex_src + r"\Z", matching.DOTALL)
        except matching.error:
            return value[:_MAX_WORD_EXPANSION_LEN]
        m = compiled_end.search(value)
        res = (value[: m.start()] + rep) if m else value
        return res[:_MAX_WORD_EXPANSION_LEN]

    if operator == "/":
        m = compiled.match(value) if pattern.startswith("*") else compiled.search(value)
        if m is None:
            return value[:_MAX_WORD_EXPANSION_LEN]
        return (value[: m.start()] + rep + value[m.end() :])[:_MAX_WORD_EXPANSION_LEN]

    # operator == "//"
    if pattern.startswith("*"):
        m = compiled.match(value)
        if m is None:
            return value[:_MAX_WORD_EXPANSION_LEN]
        return (rep + value[m.end() :])[:_MAX_WORD_EXPANSION_LEN]

    out: list[str] = []
    out_len = 0
    pos = 0
    n = len(value)
    while pos < n and out_len < _MAX_WORD_EXPANSION_LEN:
        if budget.remaining <= 0:
            out.append(value[pos:])
            break
        m = compiled.search(value, pos)
        if m is None:
            out.append(value[pos:])
            break
        prefix = value[pos : m.start()]
        out.append(prefix)
        out.append(rep)
        out_len += len(prefix) + len(rep)
        if m.end() == pos:
            out.append(value[pos])
            out_len += 1
            pos += 1
        else:
            pos = m.end()
    return "".join(out)[:_MAX_WORD_EXPANSION_LEN]


class _Cursor:
    """A forward cursor over the grammar's flat child stream."""

    def __init__(self, tokens: list[Tree[Token] | Token]) -> None:
        self.tokens = tokens
        self.pos = 0

    def peek(self, ahead: int = 0) -> Tree[Token] | Token | None:
        index = self.pos + ahead
        return self.tokens[index] if 0 <= index < len(self.tokens) else None

    def next(self) -> Tree[Token] | Token:
        token = self.tokens[self.pos]
        self.pos += 1
        return token


class BashParser:
    """Parse a command line into a list of statements for the shell to run."""

    _log = Logger()

    def __init__(self, context: ShellContext) -> None:
        self.context = context
        # Per-parse state: the number to add to every 1-based line of the
        # text being parsed (its first line in the shell's input), and the
        # here-documents the pre-scanner lifted out of it, by the position
        # of their "<<" in the stripped text.
        self._line_offset = 0
        self._heredocs: dict[int, HereDoc] = {}
        self._depth = 0

    # -- public API ---------------------------------------------------------

    def parse(self, text: str, *, first_line: int = 1) -> list[Statement]:
        """
        Parse ``text`` into ordered statements. Raises nothing for input the
        grammar rejects: it returns a single :class:`SyntaxError_` with an
        empty token so the caller can emit the generic message, matching the
        previous "unexpected end of file" fallback. Input that merely ends
        too early comes back with a trailing :class:`SyntaxError_` whose
        ``incomplete`` flag is set (see the module docstring). ``first_line``
        is the line number of the text's first line, so a shell fed line by
        line can number its errors from the start of its input.
        """
        self._line_offset = first_line - 1
        scanned = scan(text, max_heredoc=max_heredoc_size())
        if scanned.incomplete in ('"', "'", "`", ")", "}"):
            return [
                SyntaxError_(
                    token="",
                    lineno=scanned.incomplete_line + self._line_offset,
                    incomplete=True,
                    opener=scanned.incomplete,
                )
            ]
        if scanned.incomplete == "(":
            # bash reports an open "(" group like any unfinished compound.
            return [
                SyntaxError_(token="", lineno=self._end_line(text), incomplete=True)
            ]
        if scanned.truncated:
            self._log.info(
                "here-document body truncated to {limit} characters",
                limit=max_heredoc_size(),
            )
        line: str = scanned.stripped
        if scanned.cuts:
            line = SourceText(scanned.stripped, text, scanned.cuts)
        self._heredocs = scanned.heredocs
        try:
            tree = self._lark_parse(line, "start")
        except UnexpectedCharacters as error:
            return [
                SyntaxError_(
                    token=self._unexpected_char(line, error),
                    lineno=error.line + self._line_offset,
                )
            ]
        except UnexpectedEOF:
            # The grammar ran out of input mid-construct (a case item with no
            # esac after it): the backstop for anything the descent below
            # does not see.
            return [
                SyntaxError_(token="", lineno=self._end_line(line), incomplete=True)
            ]
        except (LarkError, ParseTimeoutError, RecursionError):
            return [SyntaxError_(token="", lineno=self._end_line(line))]
        self._depth = 0
        try:
            statements = self._split_statements(line, tree)
        except _ParseDepthError as error:
            return [SyntaxError_(token="", lineno=error.lineno)]
        except RecursionError:
            return [SyntaxError_(token="", lineno=self._end_line(line))]
        if statements and isinstance(statements[-1], SyntaxError_):
            return statements
        if scanned.incomplete in ("heredoc", "\\"):
            # A here-document body runs to the end of the input, or the last
            # line continues onto one not yet read: the statements stand, and
            # a line-fed shell reads on while a whole-text one runs them.
            statements.append(
                SyntaxError_(
                    token="",
                    lineno=self._end_line(line),
                    incomplete=True,
                    opener=scanned.incomplete,
                    heredocs=[h for h in self._heredocs.values() if not h.terminated],
                )
            )
        return statements

    def _lark_parse(self, text: str, start: str) -> Tree[Token]:
        """Run the grammar from ``start`` over ``text`` under the parse time
        limit, collecting the Earley garbage afterwards for larger input.
        Raises the Lark error or :class:`ParseTimeoutError`."""
        timed_out = False
        try:
            with _parse_alarm(parse_timeout_seconds()):
                return _parser.parse(text, start=start)
        except ParseTimeoutError:
            timed_out = True
            self._log.warn(
                "Shell parse exceeded {timeout}s (input: {length} characters)",
                timeout=parse_timeout_seconds(),
                length=len(text),
            )
            raise
        finally:
            if timed_out or len(text) >= gc_collect_threshold():
                gc.collect()

    def _end_line(self, line: str) -> int:
        """The line bash reports an unexpected end of input on: the one after
        the last."""
        return len(line.rstrip("\n").split("\n")) + 1 + self._line_offset

    def _node_line(self, node: Tree[Token] | Token | None) -> int:
        """The 1-based source line a grammar node starts on, or 0."""
        if isinstance(node, Token):
            return node.line + self._line_offset if node.line else 0
        if isinstance(node, Tree) and not node.meta.empty:
            return node.meta.line + self._line_offset
        return 0

    @staticmethod
    def _unexpected_char(line: str, error: UnexpectedCharacters) -> str:
        """The token bash names for input the grammar rejects outright: a
        ")", ";;" or "esac" with nothing to close. Anything else gets the
        generic "unexpected end of file"."""
        rest = line[error.pos_in_stream :]
        for token in (";;", ")"):
            if rest.startswith(token):
                return token
        if re.match(r"esac(?=[ \t\r\n|&;<>()]|$)", rest):
            return "esac"
        return ""

    # -- statement splitting ------------------------------------------------

    def _split_statements(self, line: str, tree: Tree[Token]) -> list[Statement]:
        """Recursive-descent parse of the flat token stream into statements."""
        cursor = _Cursor(list(tree.children))
        return self._parse_list(line, cursor, stop=frozenset())

    @staticmethod
    def _token_type(node: Tree[Token] | Token | None) -> str | None:
        return node.type if isinstance(node, Token) else None

    def _is_separator(self, node: Tree[Token] | Token | None) -> bool:
        return self._token_type(node) in ("SEP", "NEWLINE", "AMP")

    def _separator_op(self, node: Tree[Token] | Token) -> str:
        """The join operator a separator implies: && / || keep their meaning;
        ``;``, a newline and ``&`` all sequence without gating."""
        if self._token_type(node) == "SEP":
            assert isinstance(node, Token)
            return str(node.value)
        return ";"  # NEWLINE

    def _word_literal(self, node: Tree[Token] | Token | None) -> str | None:
        """Return the text of a word that is a single unquoted literal atom, else
        None. Keywords are recognised only through this, so a quoted or expanded
        word (``'for'``, ``$kw``) is never treated as reserved."""
        if not isinstance(node, Tree) or node.data != "word":
            return None
        if len(node.children) != 1:
            return None
        atom = node.children[0]
        if isinstance(atom, Token) and atom.type == "LITERAL":
            return str(atom.value)
        return None

    def _keyword(self, node: Tree[Token] | Token | None) -> str | None:
        text = self._word_literal(node)
        return text if text in _RESERVED else None

    def _parse_list(
        self, line: str, cursor: _Cursor, stop: frozenset[str]
    ) -> list[Statement]:
        """Parse statements separated by ``;`` / newline / ``&&`` / ``||`` until a
        reserved stop word or the end of input."""
        if self._depth >= _MAX_PARSE_DEPTH:
            raise _ParseDepthError(
                self._node_line(cursor.peek()) or self._end_line(line)
            )
        self._depth += 1
        try:
            return self._parse_list_body(line, cursor, stop)
        finally:
            self._depth -= 1

    def _parse_list_body(
        self, line: str, cursor: _Cursor, stop: frozenset[str]
    ) -> list[Statement]:
        statements: list[Statement] = []
        pending_op: str | None = None
        seen = False
        # Index of the first statement on the current input line: bash rejects
        # a line with a syntax error as a whole, but has run the lines before.
        line_start = 0

        while True:
            # Consume the separators between statements, tracking the operator
            # that will join the next statement to the previous one.
            while self._is_separator(cursor.peek()):
                separator = cursor.next()
                if self._token_type(separator) == "NEWLINE":
                    line_start = len(statements)
                if self._token_type(separator) == "AMP":
                    # "&" ends the statement before it and runs it
                    # asynchronously; what follows starts a new statement.
                    # With nothing before it, or straight after another
                    # operator, it is a syntax error.
                    previous = statements[-1] if statements else None
                    if (
                        previous is None
                        or pending_op is not None
                        or isinstance(previous, SyntaxError_)
                        or getattr(previous, "background", False)
                    ):
                        statements.append(
                            SyntaxError_(token="&", lineno=self._node_line(separator))
                        )
                        return statements
                    previous.background = True
                    pending_op = ";"
                    continue
                value = self._separator_op(separator)
                if value in ("&&", "||"):
                    if not seen:
                        # A leading && / || is a bash syntax error.
                        statements.append(
                            SyntaxError_(token=value, lineno=self._node_line(separator))
                        )
                        return statements
                    pending_op = value
                elif pending_op not in ("&&", "||"):
                    pending_op = ";"

            node = cursor.peek()
            if node is None:
                if seen and pending_op in ("&&", "||"):
                    # The input ends after && / ||: bash reads on for the
                    # command the operator needs.
                    statements.append(
                        SyntaxError_(
                            token="", lineno=self._end_line(line), incomplete=True
                        )
                    )
                break
            keyword = self._keyword(node)
            if keyword in stop:
                break
            if keyword in _CLOSERS:
                del statements[line_start:]
                statements.append(
                    SyntaxError_(token=keyword, lineno=self._node_line(node))
                )
                return statements

            statement = self._parse_statement(
                line, cursor, pending_op if seen else None
            )
            statements.append(statement)
            seen = True
            pending_op = None
            if isinstance(statement, SyntaxError_):
                if statement.incomplete:
                    # bash reports an unexpected end of file after the
                    # last line.
                    statement.lineno = self._end_line(line)
                elif not statement.lineno:
                    # The token found, or, for a `newline' with the input
                    # run out, the line that ended.
                    statement.lineno = (
                        self._node_line(cursor.peek())
                        or self._node_line(cursor.peek(-1))
                        or self._end_line(line)
                    )
                return statements

        return statements

    def _parse_statement(self, line: str, cursor: _Cursor, op: str | None) -> Statement:
        """One statement: a command, or a pipeline of commands joined by ``|``.

        A newline may follow a ``|`` (bash keeps reading the pipeline on the
        next line); a ``|`` with no command on either side is a syntax error.
        """
        negate = False
        saw_bang = False
        while self._word_literal(cursor.peek()) == "!":
            cursor.next()
            negate = not negate
            saw_bang = True
        node = cursor.peek()
        if self._token_type(node) == "PIPE":
            return SyntaxError_(token="|", lineno=self._node_line(node))
        if saw_bang and (node is None or self._is_separator(node)):
            if node is None:
                return SyntaxError_(token="", lineno=self._end_line(line))
            if self._token_type(node) == "NEWLINE":
                return SyntaxError_(token="newline", lineno=self._node_line(node))
            assert isinstance(node, Token)
            return SyntaxError_(token=str(node.value), lineno=self._node_line(node))
        stages = [self._parse_command(line, cursor, op)]
        while self._token_type(cursor.peek()) == "PIPE":
            if isinstance(stages[-1], SyntaxError_):
                break
            cursor.next()  # "|"
            while self._token_type(cursor.peek()) == "NEWLINE":
                cursor.next()
            node = cursor.peek()
            if node is None:
                # The input ends after the "|": bash reads on for the stage.
                return SyntaxError_(token="", incomplete=True)
            if self._token_type(node) in ("PIPE", "SEP", "AMP"):
                assert isinstance(node, Token)
                return SyntaxError_(
                    token=str(node.value), lineno=self._node_line(node)
                )
            stages.append(self._parse_command(line, cursor, None))
        if len(stages) == 1 and not negate:
            return stages[0]
        if isinstance(stages[-1], SyntaxError_):
            return stages[-1]
        first = stages[0]
        assert not isinstance(first, SyntaxError_)
        first.op = None  # the join operator belongs to the pipeline
        return Pipeline(stages=stages, op=op, negate=negate)

    def _parse_command(self, line: str, cursor: _Cursor, op: str | None) -> Statement:
        """One command: a simple command or a compound command, with any
        redirection that follows a compound (`(...) > f`, `done 2>&1`)
        attached to it so the runtime can apply it to the whole group."""
        statement = self._parse_command_head(line, cursor, op)
        if isinstance(statement, REDIRECTABLE):
            redirections = self._collect_redirections(line, cursor)
            if redirections is not None:
                statement.redirections = redirections
        return statement

    def _parse_command_head(
        self, line: str, cursor: _Cursor, op: str | None
    ) -> Statement:
        node = cursor.peek()

        if isinstance(node, Tree) and node.data == "subshell":
            cursor.next()
            after = cursor.peek()
            if isinstance(after, Tree):
                # A word or another group directly after ")" -- bash reports
                # a syntax error near that token. A redirection ("(a) > f")
                # is a REDIR/IO_REDIR token, not a Tree, and is collected by
                # _parse_command instead.
                if after.data == "subshell":
                    return SyntaxError_(token=self._error_token(line, after))
                return SyntaxError_(token=self._word_source(line, after))
            return Subshell(statements=self._subshell_statements(line, node), op=op)

        if isinstance(node, Tree) and node.data == "case_clause":
            cursor.next()
            return self._case_clause(line, node, op)

        keyword = self._keyword(node)
        if keyword == "for":
            return self._parse_for(line, cursor, op)
        if keyword == "if":
            return self._parse_if(line, cursor, op)
        if keyword in ("while", "until"):
            return self._parse_while(line, cursor, op, until=keyword == "until")
        if keyword == "case":
            # The grammar did not recognise a complete case clause here: with
            # no "esac" anywhere after it the clause is still being written
            # ("case x in"), otherwise something after "case" is misplaced.
            cursor.next()
            if cursor.peek() is not None and not self._esac_ahead(cursor):
                return SyntaxError_(token="", incomplete=True)
            return SyntaxError_(token=self._unexpected(line, cursor))
        if keyword == "{":
            return self._parse_brace_group(line, cursor, op)
        if keyword == "function":
            return self._parse_function_keyword(line, cursor, op)
        if self._looks_like_funcdef(cursor):
            return self._parse_function(line, cursor, op)

        return self._parse_simple(line, cursor, op)

    def _collect_redirections(self, line: str, cursor: _Cursor) -> Command | None:
        """Gather the redirections that follow a compound command as a
        :class:`Command` of operator strings and target words, or None if
        there are none. The runtime evaluates and applies them like a simple
        command's own redirections."""
        items: list[str | Tree[Token] | HereDoc] = []
        while self._token_type(cursor.peek()) in ("REDIR", "IO_REDIR"):
            operator = cursor.next()
            assert isinstance(operator, Token)
            target = cursor.peek()
            heredoc = self._heredoc_for(operator)
            if heredoc is not None and isinstance(target, Tree):
                cursor.next()
                items.append(heredoc)
                continue
            items.append(str(operator.value))
            if isinstance(target, Tree) and target.data == "word":
                items.append(cursor.next())
        if not items:
            return None
        return Command(items=items, line=line)

    def _heredoc_for(self, operator: Token) -> HereDoc | None:
        """The here-document a ``<<`` / ``<<-`` operator token (with or
        without a leading fd) introduces, with its fd filled in; None for any
        other redirection, or when the pre-scanner found no delimiter word
        after it (the grammar then reports the syntax error)."""
        value = str(operator.value)
        op = value.lstrip("0123456789")
        if op not in ("<<", "<<-") or operator.start_pos is None:
            return None
        heredoc = self._heredocs.get(operator.start_pos + len(value) - len(op))
        if heredoc is not None:
            heredoc.fd = int(value[: len(value) - len(op)] or 0)
        return heredoc

    def _parse_simple(self, line: str, cursor: _Cursor, op: str | None) -> Statement:
        """Gather one simple command up to the next ``|`` or statement end."""
        units: list[Tree[Token] | Token] = []
        while True:
            node = cursor.peek()
            if node is None or self._token_type(node) in _STAGE_END:
                break
            # A "(...)" that survived as a unit here is a subshell in the middle
            # of a command -- a bash syntax error reported on the "(" token.
            if isinstance(node, Tree) and node.data == "subshell":
                return SyntaxError_(token=self._error_token(line, node))
            # Likewise a case clause, which bash rejects at the pattern's ")",
            # and a "()" after an argument ("echo f()"), rejected at the "(".
            if isinstance(node, Tree) and node.data == "case_clause":
                return SyntaxError_(token=")")
            if self._token_type(node) == "FUNC_PARENS":
                return SyntaxError_(token="(")
            units.append(cursor.next())
        if not units:
            if isinstance(node, Token) and node.type != "NEWLINE":
                return SyntaxError_(token=str(node.value), lineno=self._node_line(node))
            return SyntaxError_(token="newline")
        if units and self._token_type(units[-1]) in ("REDIR", "IO_REDIR"):
            # A redirection with an operator where its target should be:
            # bash names it ("|", ";", "&&" ...), or `newline'.
            if isinstance(node, Token) and node.type != "NEWLINE":
                return SyntaxError_(token=str(node.value))
            return SyntaxError_(token="newline")
        return self._make_command(line, units, op)

    def _make_command(
        self, line: str, units: list[Tree[Token] | Token], op: str | None
    ) -> Statement:
        if not units:
            return SyntaxError_(token="newline")
        # A redirection operator must be followed by a target word. A redirect at
        # the end of a statement, or directly before another operator, is a bash
        # syntax error (e.g. `echo >` reports the unexpected token `newline').
        # Keep the structure; words are evaluated later by evaluate(). An
        # operator token (PIPE / AMP / REDIR / IO_REDIR) is a fixed string,
        # except "<<WORD", which the pre-scanner's HereDoc stands in for.
        items: list[str | Tree[Token] | HereDoc] = []
        skip = False
        for i, unit in enumerate(units):
            if skip:
                skip = False
                continue
            if isinstance(unit, Token) and unit.type in ("REDIR", "IO_REDIR"):
                target = units[i + 1] if i + 1 < len(units) else None
                if target is None:
                    return SyntaxError_(token="newline")
                if isinstance(target, Token):
                    return SyntaxError_(token=target.value)
                heredoc = self._heredoc_for(unit)
                if heredoc is not None:
                    items.append(heredoc)
                    skip = True
                    continue
            items.append(unit.value if isinstance(unit, Token) else unit)
        return Command(items=items, line=line, op=op, lineno=self._node_line(units[0]))

    # -- compound commands --------------------------------------------------

    def _parse_for(self, line: str, cursor: _Cursor, op: str | None) -> Statement:
        cursor.next()  # "for"
        name = self._word_literal(cursor.peek())
        if name is None or not _NAME_RE.match(name):
            return SyntaxError_(token=self._unexpected(line, cursor))
        cursor.next()  # NAME

        words: list[Tree[Token]] = []
        if self._keyword(cursor.peek()) == "in":
            cursor.next()  # "in"
            while True:
                node = cursor.peek()
                if node is None or self._is_separator(node):
                    break
                if self._keyword(node) == "do":
                    break
                if isinstance(node, Tree) and node.data == "word":
                    cursor.next()
                    words.append(node)
                    continue
                break

        self._skip_separators(cursor)
        if self._keyword(cursor.peek()) != "do":
            return self._unexpected_error(line, cursor)
        cursor.next()  # "do"
        body = self._parse_list(line, cursor, stop=frozenset({"done"}))
        error = self._expect(cursor, "done")
        if error is not None:
            return error
        items = Command(items=list(words), line=line)
        return ForClause(var=name, items=items, body=body, op=op)

    def _parse_if(self, line: str, cursor: _Cursor, op: str | None) -> Statement:
        cursor.next()  # "if"
        branches: list[tuple[list[Statement], list[Statement]]] = []
        while True:
            condition = self._parse_list(line, cursor, stop=frozenset({"then"}))
            error = self._expect(cursor, "then")
            if error is not None:
                return error
            body = self._parse_list(
                line, cursor, stop=frozenset({"elif", "else", "fi"})
            )
            branches.append((condition, body))
            if self._keyword(cursor.peek()) == "elif":
                cursor.next()
                continue
            break

        else_body: list[Statement] | None = None
        if self._keyword(cursor.peek()) == "else":
            cursor.next()
            else_body = self._parse_list(line, cursor, stop=frozenset({"fi"}))

        error = self._expect(cursor, "fi")
        if error is not None:
            return error
        return IfClause(branches=branches, else_body=else_body, op=op)

    def _parse_while(
        self, line: str, cursor: _Cursor, op: str | None, until: bool
    ) -> Statement:
        cursor.next()  # "while" / "until"
        condition = self._parse_list(line, cursor, stop=frozenset({"do"}))
        error = self._expect(cursor, "do")
        if error is not None:
            return error
        body = self._parse_list(line, cursor, stop=frozenset({"done"}))
        error = self._expect(cursor, "done")
        if error is not None:
            return error
        return WhileClause(condition=condition, body=body, until=until, op=op)

    def _case_clause(self, line: str, tree: Tree[Token], op: str | None) -> Statement:
        """Build a :class:`CaseClause` from the grammar's ``case_clause`` tree."""
        word: Tree[Token] | None = None
        items: list[tuple[list[str], list[Statement]]] = []
        for child in tree.children:
            if not isinstance(child, Tree):
                continue  # the case / in / esac keywords
            if child.data == "word":
                word = child
            elif child.data == "case_item":
                items.append(self._case_item(line, child))
        assert word is not None
        return CaseClause(word=Command(items=[word], line=line), items=items, op=op)

    def _case_item(
        self, line: str, item: Tree[Token]
    ) -> tuple[list[str], list[Statement]]:
        """The raw pattern strings and parsed body of one ``pat[|pat]*) body ;;``."""
        patterns: list[str] = []
        body: list[Statement] = []
        for child in item.children:
            if not isinstance(child, Tree):
                continue  # "(", ")" and ";;"
            if child.data == "case_patterns":
                patterns = [
                    self._word_source(line, node)
                    for node in child.children
                    if isinstance(node, Tree) and node.data == "word"
                ]
            elif child.data == "start":
                body = self._split_statements(line, child)
        return patterns, body

    def _parse_brace_group(
        self, line: str, cursor: _Cursor, op: str | None
    ) -> Statement:
        cursor.next()  # "{"
        body = self._parse_list(line, cursor, stop=frozenset({"}"}))
        error = self._expect(cursor, "}")
        if error is not None:
            return error
        return BraceGroup(statements=body, op=op)

    def _looks_like_funcdef(self, cursor: _Cursor) -> bool:
        """Detect ``name ()`` at command position."""
        name = self._word_literal(cursor.peek())
        if name is None or not _NAME_RE.match(name):
            return False
        return self._token_type(cursor.peek(1)) == "FUNC_PARENS"

    def _parse_function(self, line: str, cursor: _Cursor, op: str | None) -> Statement:
        name = self._word_literal(cursor.next())
        assert name is not None
        self._consume_empty_parens(cursor)
        return self._finish_function(line, cursor, name, op)

    def _parse_function_keyword(
        self, line: str, cursor: _Cursor, op: str | None
    ) -> Statement:
        cursor.next()  # "function"
        name = self._word_literal(cursor.peek())
        if name is None or not _NAME_RE.match(name):
            return SyntaxError_(token=self._unexpected(line, cursor))
        cursor.next()  # NAME
        self._consume_empty_parens(cursor)
        return self._finish_function(line, cursor, name, op)

    def _consume_empty_parens(self, cursor: _Cursor) -> None:
        if self._token_type(cursor.peek()) == "FUNC_PARENS":
            cursor.next()

    def _finish_function(
        self, line: str, cursor: _Cursor, name: str, op: str | None
    ) -> Statement:
        self._skip_separators(cursor)
        if self._keyword(cursor.peek()) != "{":
            return self._unexpected_error(line, cursor)
        group = self._parse_brace_group(line, cursor, None)
        if isinstance(group, SyntaxError_):
            return group
        assert isinstance(group, BraceGroup)
        return FunctionDef(name=name, body=group.statements, op=op)

    # -- parser helpers -----------------------------------------------------

    def _skip_separators(self, cursor: _Cursor) -> None:
        while self._is_separator(cursor.peek()):
            cursor.next()

    def _expect(self, cursor: _Cursor, keyword: str) -> Statement | None:
        if self._keyword(cursor.peek()) != keyword:
            return self._unexpected_error("", cursor)
        cursor.next()
        return None

    def _unexpected_error(self, line: str, cursor: _Cursor) -> SyntaxError_:
        """The error for a construct that needed another word here: a
        syntax error naming the token found, or, with the input run out, an
        incomplete marker (bash reads on: `for i` and `f() {` wait for more,
        `for` alone does not -- its callers report that themselves)."""
        if cursor.peek() is None:
            return SyntaxError_(token="", incomplete=True)
        return SyntaxError_(token=self._unexpected(line, cursor))

    def _esac_ahead(self, cursor: _Cursor) -> bool:
        """Whether an ``esac`` is still to come: the grammar only lexes one
        as ESAC (bare, or an ``esac_arg`` word), never as a LITERAL."""
        for node in cursor.tokens[cursor.pos :]:
            if isinstance(node, Token) and node.type == "ESAC":
                return True
            if (
                isinstance(node, Tree)
                and node.data == "word"
                and any(
                    isinstance(child, Token) and child.type == "ESAC"
                    for child in node.children
                )
            ):
                return True
        return False

    def _unexpected(self, line: str, cursor: _Cursor) -> str:
        node = cursor.peek()
        if node is None or self._token_type(node) == "NEWLINE":
            return "newline"
        if isinstance(node, Token):
            return str(node.value)
        if node.data == "word":
            return self._word_source(line, node) or "newline"
        return "newline"

    def _word_source(self, line: str, word: Tree[Token]) -> str:
        """The raw source text of a word, for keywords and case patterns."""
        if not line or word.meta.empty:
            literal = self._word_literal(word)
            return literal if literal is not None else ""
        return self._slice(line, word.meta.start_pos, word.meta.end_pos)

    @staticmethod
    def _slice(line: str, start: int, end: int) -> str:
        """``line[start:end]`` in the text the trees point into -- taken from
        the original input, here-document bodies included, when the parser
        worked on a stripped copy (see :class:`SourceText`), so a ``$(cat
        <<EOF ...)`` re-parses with its body."""
        if isinstance(line, SourceText):
            return line.original[line.to_original(start) : line.to_original(end)]
        return line[start:end]

    # -- word evaluation ----------------------------------------------------

    async def evaluate(self, command: Command, *, split: bool = True) -> list[str]:
        """Expand a command's words against the live context, now.

        Operator strings pass through; each word tree is evaluated against the
        current shell (variables, command substitution) into its fields. An
        unquoted expansion splits on whitespace and vanishes when empty, as in
        bash. Leading assignments, ``NAME=value`` arguments of declaration
        builtins (``export`` ...) and redirection targets stay one field, as
        does every word when ``split`` is false (a ``case`` word). A command
        substitution suspends the expansion until its subshell finishes, as
        bash blocks on the substitution pipe; substitutions therefore run left
        to right, each to completion before the next. A here-document, and a
        here-string's word with a newline appended, become a
        :class:`HereDocBody` token carrying the fd it feeds.
        """
        tokens: list[str] = []
        leading = True  # still in the NAME=value words before the command
        declaration = False
        redirect_target = False
        here_string_fd: int | None = None  # a "<<<" awaiting its word
        for item in command.items:
            if isinstance(item, HereDoc):
                tokens.append(await self._eval_heredoc(item))
                continue
            if isinstance(item, str):
                op = item.lstrip("0123456789")
                if op == "<<<":
                    here_string_fd = int(item[: len(item) - len(op)] or 0)
                else:
                    tokens.append(item)
                redirect_target = "<" in item or ">" in item
                continue
            if item.data == "array_assign":
                redirect_target = False
                tokens.append(await self._eval_array_assign(command.line, item))
                continue
            assignment = self._is_assignment(item)
            whole = (
                not split
                or redirect_target
                or (assignment and (leading or declaration))
            )
            redirect_target = False
            fields = await self._eval_word(command.line, item, split=not whole)
            if here_string_fd is not None:
                tokens.append(HereDocBody("".join(fields) + "\n", fd=here_string_fd))
                here_string_fd = None
                continue
            if leading and not assignment and fields:
                leading = False
                declaration = fields[0] in _DECLARATION_BUILTINS
            tokens.extend(Field(value) for value in fields)
        return tokens

    async def _eval_array_assign(
        self, line: str, node: Tree[Token]
    ) -> ArrayAssignment:
        """Expand ``name=(...)``: each element word is expanded, split and
        globbed like a command argument, except one written ``[key]=value``,
        whose value stays one field (an explicit index, or an associative
        array's key)."""
        opener = str(node.children[0])
        name, append = opener[:-2].rstrip("+"), opener[:-2].endswith("+")
        elements: list[tuple[str | None, str]] = []
        for word in node.children[1:]:
            if not isinstance(word, Tree) or word.data != "word":
                continue
            first = word.children[0] if word.children else None
            keyed = (
                isinstance(first, Token)
                and first.type == "LITERAL"
                and str(first).startswith("[")
                and "]=" in self._word_source(line, word)
            )
            fields = await self._eval_word(line, word, split=not keyed)
            if keyed and fields:
                key, _, value = fields[0][1:].partition("]=")
                elements.append((key, value))
                continue
            elements.extend((None, value) for value in fields)
        return ArrayAssignment(name, append, elements)

    async def _eval_heredoc(self, heredoc: HereDoc) -> HereDocBody:
        """The body a here-document feeds its command: literal under a quoted
        delimiter, otherwise expanded like the inside of double quotes (a
        body past max_input_size is kept literal rather than parsed)."""
        text = heredoc.body
        if heredoc.expand and len(text) <= max_input_size():
            text = await self._expand_heredoc(text)
        elif heredoc.expand:
            self._log.info(
                "here-document body of {length} characters left unexpanded",
                length=len(text),
            )
        return HereDocBody(text, fd=heredoc.fd)

    async def _expand_heredoc(self, text: str) -> str:
        """Parameter and command substitution over a here-document body, by
        the grammar's ``heredoc_body`` rule. A backslash is removed before
        ``$``, `````, ``\\`` and a newline (a line continuation) and kept
        before anything else."""
        try:
            tree = self._lark_parse(text, "heredoc_body")
        except (LarkError, ParseTimeoutError):
            # An unbalanced "$(" in the body: bash would report it, Cowrie
            # feeds the body as written.
            return text
        parts: list[str] = []
        total_len = 0
        for part in tree.children:
            if total_len >= _MAX_WORD_EXPANSION_LEN:
                break
            if isinstance(part, Token):
                if part.type == "HD_ESC":
                    escaped = str(part.value)[1:]
                    if escaped in ("$", "`", "\\"):
                        piece = escaped
                    elif escaped.endswith("\n"):
                        continue
                    else:
                        piece = str(part.value)
                else:  # HD_TEXT, BARE_DOLLAR
                    piece = str(part.value)
            elif part.data == "dollar_var" or part.data == "dollar_brace":
                piece = self._expand_embedded(part)
            elif part.data == "param_op":
                piece = await self._expand_param_op_async(part)
            elif part.data == "arith":
                piece = await self._eval_arith(part)
            elif part.data == "cmdsub":
                piece = await self.context.command_substitution(
                    self._group_source(text, part)
                )
            elif part.data == "backtick":
                piece = await self.context.command_substitution(
                    self._backtick_source(text, part)
                )
            else:
                continue
            rem = _MAX_WORD_EXPANSION_LEN - total_len
            if len(piece) > rem:
                piece = piece[:rem]
            parts.append(piece)
            total_len += len(piece)
        return "".join(parts)

    @staticmethod
    def _is_assignment(word: Tree[Token]) -> bool:
        """Whether a word is NAME=value: its first atom is a literal NAME=."""
        first = word.children[0] if word.children else None
        return (
            isinstance(first, Token)
            and first.type == "LITERAL"
            and _ASSIGNMENT_PREFIX.match(first) is not None
        )

    async def _eval_word(
        self, line: str, word: Tree[Token], *, split: bool
    ) -> list[str]:
        """Evaluate a word to its fields.

        Literal and quoted text joins the field it is in; an unquoted
        expansion's result is split on whitespace when ``split`` is set. A
        word made only of empty unquoted expansions yields no field at all,
        like ``echo $unset`` or ``$(true)``, while a quoted empty string
        (``""``) is a field. A ``"$@"`` ends a field at each boundary between
        positional parameters; where the word stays one field, those
        boundaries become spaces, as in ``x="$@"``.
        """
        pieces: list[tuple[str, bool, bool] | None] = []
        atoms = list(word.children)
        tilde = self._tilde_expand(atoms)
        if tilde is not None:
            # The expanded home prefix is neither split nor globbed, while any
            # unquoted suffix (e.g. ``~/.ssh/*``) remains globbable.
            prefix_text, suffix_text, used = tilde
            pieces.append((prefix_text, False, False))
            if suffix_text:
                pieces.append((suffix_text, False, True))
            atoms = atoms[used:]
        total_len = 0
        for atom in atoms:
            if total_len >= _MAX_WORD_EXPANSION_LEN:
                break
            if isinstance(atom, Tree) and atom.data == "dq":
                segments = await self._eval_dquoted(line, atom)
                if not segments:
                    # A "$@" with no positional parameters: no text at all,
                    # like an empty unquoted expansion.
                    pieces.append(("", True, False))
                for i, segment in enumerate(segments):
                    if i:
                        pieces.append(None)
                    rem = _MAX_WORD_EXPANSION_LEN - total_len
                    if rem <= 0:
                        break
                    if len(segment) > rem:
                        segment = segment[:rem]
                    pieces.append((segment, False, False))
                    total_len += len(segment)
                continue
            unquoted = isinstance(atom, Tree) and atom.data in _UNQUOTED_EXPANSIONS
            globbable = unquoted or (isinstance(atom, Token) and atom.type == "LITERAL")
            text = await self._eval_atom(line, atom)
            rem = _MAX_WORD_EXPANSION_LEN - total_len
            if len(text) > rem:
                text = text[:rem]
            pieces.append((text, unquoted, globbable))
            total_len += len(text)
        if not split:
            if all(piece is not None and piece[1] and not piece[0] for piece in pieces):
                return []
            return ["".join(" " if piece is None else piece[0] for piece in pieces)]
        fields = self._split_fields_with_glob(pieces)
        if not any(has_glob for _, _, has_glob in fields):
            return [literal for literal, _, _ in fields]
        expanded: list[str] = []
        for literal, pattern, has_glob in fields:
            if has_glob:
                matches = self._glob_expand(pattern)
                if matches:
                    expanded.extend(matches)
                    continue
            expanded.append(literal)
        return expanded

    def _tilde_expand(
        self, atoms: list[Tree[Token] | Token]
    ) -> tuple[str, str, int] | None:
        """Tilde expansion of a word's leading unquoted text.

        A word starting with ``~`` has its tilde-prefix -- up to the first
        ``/`` -- replaced: ``~`` by $HOME, ``~+`` by $PWD, ``~-`` by $OLDPWD
        and ``~name`` by that user's home directory. In a word shaped like an
        assignment (``NAME=...``) bash also expands a tilde-prefix right after
        the ``=`` and after each ``:``, as in ``PATH=$PATH:~/bin``. A prefix
        with any quoted or expanded character in it is left alone, as is a
        name that is not a user. Returns ``(expanded_prefix, unquoted_suffix,
        atoms_used)``, or None when nothing expands.
        """
        used = 0
        lead = ""
        while (
            used < len(atoms)
            and isinstance(atoms[used], Token)
            and atoms[used].type == "LITERAL"
        ):
            lead += str(atoms[used])
            used += 1
        if not lead:
            return None
        more = used < len(atoms)  # quoted or expanded text follows the run

        def expand_segment(segment: str, last: bool) -> tuple[str, str]:
            if not segment.startswith("~"):
                return segment, ""
            slash = segment.find("/")
            if slash < 0 and last and more:
                return segment, ""  # the prefix runs into quoted/expanded text
            prefix = segment if slash < 0 else segment[:slash]
            home = self._tilde_home(prefix[1:])
            if home is None:
                return segment, ""
            return home, segment[len(prefix) :]

        assignment = _ASSIGNMENT_PREFIX.match(lead)
        if assignment is None:
            head_exp, tail = expand_segment(lead, True)
            if head_exp + tail == lead:
                return None
            return head_exp, tail, used
        head = lead[: assignment.end()]
        segments = lead[assignment.end() :].split(":")
        expanded = head + ":".join(
            "".join(expand_segment(seg, i == len(segments) - 1))
            for i, seg in enumerate(segments)
        )
        if expanded == lead:
            return None
        return expanded, "", used

    def _tilde_home(self, name: str) -> str | None:
        """The directory a tilde-prefix ``~name`` names, or None."""
        if name == "":
            return self.context.get_variable("HOME")
        if name == "+":
            return self.context.get_variable("PWD")
        if name == "-":
            return self.context.get_variable("OLDPWD")
        from cowrie.shell.pwd import Passwd

        try:
            return str(Passwd().getpwnam(name)["pw_dir"])
        except (KeyError, SystemExit):
            return None

    @staticmethod
    def _escape_glob_char(ch: str) -> str:
        return f"[{ch}]" if ch in ("*", "?", "[") else ch

    @classmethod
    def _split_fields_with_glob(
        cls, pieces: list[tuple[str, bool, bool] | None]
    ) -> list[tuple[str, str, bool]]:
        """Join a word's pieces into ``(literal, glob_pattern, has_glob)`` fields."""
        fields: list[tuple[str, str, bool]] = []
        lit: list[str] = []
        pat: list[str] = []
        has_glob = False
        started = False
        for piece in pieces:
            if piece is None:
                fields.append(("".join(lit), "".join(pat), has_glob))
                lit, pat, has_glob, started = [], [], False, False
                continue
            text, unquoted_exp, globbable = piece
            if not unquoted_exp:
                lit.append(text)
                if globbable:
                    pat.append(text)
                    if any(c in text for c in ("*", "?", "[")):
                        has_glob = True
                else:
                    pat.append("".join(cls._escape_glob_char(c) for c in text))
                started = True
                continue
            for char in text:
                if char in _IFS_WHITESPACE:
                    if started:
                        fields.append(("".join(lit), "".join(pat), has_glob))
                        lit, pat, has_glob, started = [], [], False, False
                else:
                    lit.append(char)
                    if globbable:
                        pat.append(char)
                        if char in ("*", "?", "["):
                            has_glob = True
                    else:
                        pat.append(cls._escape_glob_char(char))
                    started = True
        if started:
            fields.append(("".join(lit), "".join(pat), has_glob))
        return fields

    def _glob_expand(self, pattern: str, max_matches: int = 2000) -> list[str]:
        """Expand a POSIX pathname glob against the emulated filesystem."""
        proto = getattr(self.context, "protocol", None)
        fs = getattr(proto, "fs", None)
        if fs is None:
            return []
        cwd = getattr(self.context, "cwd", "/") or "/"
        is_abs = pattern.startswith("/")
        trailing_slash = len(pattern) > 1 and pattern.endswith("/")
        raw_parts = [part for part in pattern.split("/") if part]
        if not raw_parts:
            return []

        candidates: list[tuple[str, str]] = [("", "/" if is_abs else cwd)]
        for seg in raw_parts:
            next_cands: list[tuple[str, str]] = []
            has_meta = any(c in seg for c in ("*", "?", "["))
            if not has_meta or seg in (".", ".."):
                for disp, fspath in candidates:
                    next_fs = posixpath.normpath(posixpath.join(fspath, seg))
                    try:
                        if not fs.exists(next_fs):
                            continue
                    except Exception:
                        continue
                    next_disp = f"{disp}/{seg}" if disp else (f"/{seg}" if is_abs else seg)
                    next_cands.append((next_disp, next_fs))
                    if len(next_cands) >= max_matches:
                        break
            else:
                match_dot = seg.startswith(".") or seg.startswith("[.]")
                for disp, fspath in candidates:
                    try:
                        if not fs.isdir(fspath):
                            continue
                        entries = sorted(fs.listdir(fspath))
                    except Exception:
                        continue
                    for name in entries:
                        if name.startswith(".") and not match_dot:
                            continue
                        if fnmatch.fnmatchcase(name, seg):
                            next_fs = posixpath.normpath(posixpath.join(fspath, name))
                            next_disp = f"{disp}/{name}" if disp else (f"/{name}" if is_abs else name)
                            next_cands.append((next_disp, next_fs))
                            if len(next_cands) >= max_matches:
                                break
                    if len(next_cands) >= max_matches:
                        break
            candidates = next_cands
            if not candidates:
                return []

        if trailing_slash:
            result: list[str] = []
            for disp, fspath in candidates:
                try:
                    if fs.isdir(fspath):
                        result.append(disp + "/")
                except Exception:
                    continue
            return result
        return [disp for disp, _ in candidates]

    @staticmethod
    def _split_fields(pieces: list[tuple[str, bool] | None]) -> list[str]:
        """Join a word's pieces into fields, splitting unquoted expansions.

        ``pieces`` pairs each atom's text with whether it came from an unquoted
        expansion; ``None`` marks a ``"$@"`` parameter boundary, which always
        ends the current field. Whitespace inside unquoted text ends the
        current field; other text, and any quoted text even when empty,
        extends it.
        """
        fields: list[str] = []
        current = ""
        started = False
        for piece in pieces:
            if piece is None:
                fields.append(current)
                current = ""
                started = False
                continue
            text, unquoted = piece
            if not unquoted:
                current += text
                started = True
                continue
            for char in text:
                if char in _IFS_WHITESPACE:
                    if started:
                        fields.append(current)
                        current = ""
                        started = False
                else:
                    current += char
                    started = True
        if started:
            fields.append(current)
        return fields

    async def _eval_atom(self, line: str, atom: Tree[Token] | Token) -> str:
        if isinstance(atom, Token):
            if atom.type == "ESC":
                # Unquoted backslash escape: the backslash is removed.
                return str(atom.value)[1:]
            return str(atom.value)

        if atom.data == "sq":
            return self._leaf_value(atom)[1:-1]  # strip surrounding quotes
        if atom.data == "dollar_var" or atom.data == "dollar_brace":
            return self._expand_embedded(atom)
        if atom.data == "param_op":
            return await self._expand_param_op_async(atom)
        if atom.data == "arith":
            return await self._eval_arith(atom)
        if atom.data == "cmdsub":
            return await self.context.command_substitution(
                self._group_source(line, atom)
            )
        if atom.data == "backtick":
            return await self.context.command_substitution(
                self._backtick_source(line, atom)
            )
        return ""

    async def _eval_dquoted(self, line: str, dq: Tree[Token]) -> list[str]:
        """Evaluate a double-quoted string to its segments.

        It is one segment, except that ``$@`` expands each positional
        parameter to a segment of its own (as do ``${a[@]}``, ``${!a[@]}``
        and ``${@:n}``, see :meth:`_multi_fields`): text before it joins the
        first parameter, text after it the last. A string of only such
        expansions with nothing to expand has no segments at all, so
        ``"$@"`` then yields no word.
        """
        segments = [""]
        only_at = True
        any_fields = False
        total_len = 0
        for part in dq.children:
            if total_len >= _MAX_WORD_EXPANSION_LEN:
                break
            params = (
                self._multi_fields(part) if isinstance(part, Tree) else None
            )
            if params is not None:
                if params:
                    any_fields = True
                    rem = _MAX_WORD_EXPANSION_LEN - total_len
                    first = params[0][:rem]
                    segments[-1] += first
                    total_len += len(first)
                    for param in params[1:]:
                        if total_len >= _MAX_WORD_EXPANSION_LEN:
                            break
                        rem = _MAX_WORD_EXPANSION_LEN - total_len
                        seg = param[:rem]
                        segments.append(seg)
                        total_len += len(seg)
                continue
            only_at = False
            piece = await self._eval_dquoted_part(line, part)
            rem = _MAX_WORD_EXPANSION_LEN - total_len
            if len(piece) > rem:
                piece = piece[:rem]
            segments[-1] += piece
            total_len += len(piece)
        if only_at and dq.children and not any_fields:
            return []
        return segments

    def _multi_fields(self, part: Tree[Token]) -> list[str] | None:
        """The fields a double-quoted ``$@``, ``${name[@]}``, ``${!name[@]}``
        or ``${@:offset[:length]}`` expands to, one per element as bash
        gives them; None for any other part (a single field)."""
        if self._is_at(part):
            return self._positional_params()
        if part.data != "param_op":
            return None
        body = self._leaf_value(part)[2:-1]
        subscript = _SUBSCRIPT.fullmatch(body)
        if subscript is not None:
            flag, name, index = subscript.groups()
            if index != "@" or flag == "#":
                return None
            elements = self._array_elements(name)
            return self._array_indices(name, elements) if flag == "!" else elements
        match = _PARAM_OP.fullmatch(body)
        if match is not None and match.group(1) == "@" and match.group(2) == ":":
            return self._positional_slice(match.group(3))
        return None

    def _array_elements(self, name: str) -> list[str]:
        get_array = getattr(self.context, "get_array", None)
        if get_array is not None:
            return get_array(name) or []
        value = self.context.get_variable(name)
        return [] if value is None else [value]

    def _array_indices(self, name: str, elements: list[str]) -> list[str]:
        """The set indices of an array, for ``${!name[@]}``."""
        get_indices = getattr(self.context, "get_array_indices", None)
        indices = get_indices(name) if get_indices is not None else None
        if indices is None:
            return [str(i) for i in range(len(elements))]
        return indices

    def _arith_operand(self, expression: str) -> int:
        """An offset or length of ``${x:offset:length}``: arithmetic, with
        ``$name`` references expanded first; a rejected one counts as 0."""
        expression = _SUBSCRIPT_VAR.sub(
            lambda m: self.context.get_variable(m.group(1)) or "0", expression
        )
        if not expression.strip():
            return 0
        try:
            return int(arithmetic.evaluate(expression, self.context.get_variable))
        except Exception:
            return 0

    def _slice_bounds(self, operand: str, size: int) -> tuple[int, int] | None:
        """Start and end of ``offset[:length]`` over ``size`` items, as bash
        computes them: a negative offset counts from the end, a negative
        length is an end position counted from the end. None when bash
        expands to nothing."""
        offset_text, sep, length_text = operand.partition(":")
        start = self._arith_operand(offset_text)
        if start < 0:
            start += size
            if start < 0:
                return None
        start = min(start, size)
        if not sep:
            return start, size
        length = self._arith_operand(length_text)
        end = start + length if length >= 0 else size + length
        if end < start:
            return None
        return start, min(end, size)

    def _substring(self, value: str, operand: str) -> str:
        """``${x:offset}`` / ``${x:offset:length}`` of a scalar."""
        bounds = self._slice_bounds(operand, len(value))
        return "" if bounds is None else value[bounds[0] : bounds[1]]

    def _positional_slice(self, operand: str) -> list[str]:
        """``${@:offset[:length]}``: offset 0 is $0, 1 is $1, and so on."""
        params = [self.context.get_variable("0") or "", *self._positional_params()]
        bounds = self._slice_bounds(operand, len(params))
        if bounds is None:
            return []
        start, end = bounds
        if start == 0 and operand.partition(":")[0].strip().startswith("-"):
            start = 1  # a negative offset never reaches $0
        return params[start:end]

    async def _eval_dquoted_part(self, line: str, part: Tree[Token] | Token) -> str:
        if isinstance(part, Token):
            if part.type in ("DQ_TEXT", "BARE_DOLLAR"):
                return str(part.value)
            if part.type == "DQ_ESC":
                return self._unescape_dq(part.value)
            return ""
        if part.data == "dollar_var" or part.data == "dollar_brace":
            return self._expand_embedded(part)
        if part.data == "param_op":
            return await self._expand_param_op_async(part)
        if part.data == "arith":
            return await self._eval_arith(part)
        if part.data == "cmdsub":
            return await self.context.command_substitution(
                self._group_source(line, part)
            )
        if part.data == "backtick":
            return await self.context.command_substitution(
                self._backtick_source(line, part)
            )
        return ""

    async def _eval_arith(self, node: Tree[Token]) -> str:
        """Evaluate a ``$((...))``: expand the ``$name`` references and
        command substitutions in it, as inside double quotes, then compute
        it. A rejected expression raises
        :class:`~cowrie.shell.arithmetic.ArithmeticExpansionError`."""
        expression = await self._expand_heredoc(self._leaf_value(node)[3:-2])
        return str(arithmetic.evaluate(expression, self.context.get_variable))

    def _is_at(self, node: Tree[Token]) -> bool:
        """Whether a node is the ``$@`` special parameter."""
        return (
            node.data in ("dollar_var", "dollar_brace")
            and self._var_name(node)[1] == "@"
        )

    def _positional_params(self) -> list[str]:
        """The positional parameters $1..$#, in order."""
        count = self.context.get_variable("#")
        if count is None or not count.isdigit():
            return []
        return [
            self.context.get_variable(str(i)) or "" for i in range(1, int(count) + 1)
        ]

    def _unescape_dq(self, text: str) -> str:
        # Inside double quotes a backslash is literal unless it precedes one of
        # \ " $ ` ; only then is it removed.
        if len(text) == 2 and text[1] in '\\"$`':
            return text[1]
        return text

    def _expand_embedded(self, node: Tree[Token]) -> str:
        """Expand a ``$VAR`` reference that is embedded in a larger word.

        A set variable expands to its value (empty included); an unset
        reference expands to the empty string, as bash does for an unquoted or
        double-quoted reference. A single-quoted reference is kept literal by
        the grammar (it never reaches here), so quoted awk/sed field references
        still survive.
        """
        special = self._special_param(node)
        if special is not None:
            return special
        value = self.context.get_variable(self._var_name(node)[0])
        if value is None:
            return ""
        return value

    def _expand_subscript(self, length: str, name: str, index: str) -> str:
        """Expand ``${name[index]}`` (or with ``#``, its length). ``@`` and
        ``*`` select every element; any other index is arithmetic, negative
        counting from the end. An element past the end is empty, as an unset
        one is in bash. A context without arrays sees every set variable as
        a one-element array."""
        get_array = getattr(self.context, "get_array", None)
        if get_array is not None:
            elements = get_array(name)
        else:
            value = self.context.get_variable(name)
            elements = None if value is None else [value]
        elements = elements or []
        if index in ("@", "*"):
            if length == "!":
                return " ".join(self._array_indices(name, elements))
            return str(len(elements)) if length else " ".join(elements)
        array_key = getattr(self.context, "array_key", None)
        get_element = getattr(self.context, "get_array_element", None)
        if array_key is not None and get_element is not None:
            # The live shell knows sparse and associative arrays: an
            # associative key is a string, with only $name expanded.
            key = array_key(
                name,
                _SUBSCRIPT_VAR.sub(
                    lambda m: self.context.get_variable(m.group(1)) or "", index
                ),
            )
            element = (get_element(name, key) if key is not None else None) or ""
            return str(len(element)) if length else element
        expression = _SUBSCRIPT_VAR.sub(
            lambda m: self.context.get_variable(m.group(1)) or "0", index
        )
        try:
            position = int(arithmetic.evaluate(expression, self.context.get_variable))
        except Exception:
            position = 0
        if position < 0:
            position += len(elements)
        element = elements[position] if 0 <= position < len(elements) else ""
        return str(len(element)) if length else element

    async def _expand_param_op_async(self, node: Tree[Token]) -> str:
        """``_expand_param_op``, plus the expansions a ``-`` / ``+`` operand
        may hold ("${a:-${b:-c}}", "${a:-$HOME}", "${a:-$(cmd)}"), which bash
        expands like a double-quoted word only when the operand is used."""
        body = self._leaf_value(node)[2:-1]
        match = None if body.startswith("#") or _SUBSCRIPT.fullmatch(body) else _PARAM_OP.fullmatch(body)
        if match is not None:
            name, operator, operand = match.groups()
            if operator[-1] in "-+" and ("$" in operand or "`" in operand):
                value = self.context.get_variable(name)
                is_set = bool(value) if operator[0] == ":" else value is not None
                if is_set == (operator[-1] == "+"):
                    return await self._expand_heredoc(operand)
        return self._expand_param_op(node)

    def _expand_param_op(self, node: Tree[Token]) -> str:
        """Expand a ``${...}`` that carries an operator (see PARAM_OP).

        ``${#x}`` is the length of the value. ``#`` / ``##`` remove the
        shortest / longest prefix matching the operand, ``%`` / ``%%`` the
        shortest / longest suffix; the operand is a pattern, matched like a
        ``case`` pattern. ``-`` gives the operand for an unset parameter and
        ``+`` for a set one; with a colon an empty value counts as unset.
        """
        body = self._leaf_value(node)[2:-1]
        subscript = _SUBSCRIPT.fullmatch(body)
        if subscript is not None:
            return self._expand_subscript(*subscript.groups())
        if body.startswith("#"):
            return str(len(self.context.get_variable(body[1:]) or ""))
        match = _PARAM_OP.fullmatch(body)
        assert match is not None
        name, operator, operand = match.groups()
        if operator == ":":
            if name in ("@", "*"):
                return " ".join(self._positional_slice(operand))
            return self._substring(self.context.get_variable(name) or "", operand)
        value = self.context.get_variable(name)
        if operator[-1] in "-+":
            is_set = bool(value) if operator[0] == ":" else value is not None
            wanted = (not is_set) if operator[-1] == "-" else is_set
            if not wanted:
                return (value or "") if operator[-1] == "-" else ""
            return operand
        value = value or ""
        if operator[0] == "/":
            return _expand_param_sub(value, operator, operand)
        # Fast O(n) path for literal prefix/suffix removal (no glob wildcards).
        if not any(ch in operand for ch in "*?["):
            if operator[0] == "#":
                return value[len(operand) :] if value.startswith(operand) else value
            return (
                value[: -len(operand)]
                if operand and value.endswith(operand)
                else value
            )
        # ``${x##*/}``, ``${x%%.*}``: one star on the outer side of a literal
        # is a plain search, linear on a value of any length.
        literal = operand[1:] if operator[0] == "#" else operand[:-1]
        outer = operand[0] if operator[0] == "#" else operand[-1]
        if outer == "*" and literal and not any(ch in literal for ch in "*?[\\"):
            if operator[0] == "#":
                at = value.find(literal) if operator == "#" else value.rfind(literal)
                return value if at < 0 else value[at + len(literal) :]
            at = value.rfind(literal) if operator == "%" else value.find(literal)
            return value if at < 0 else value[:at]
        # Cap value length and wildcard star count to avoid O(N^2) or ReDoS in
        # prefix/suffix glob trimming on attacker-controlled values.
        if len(value) > _PARAM_OP_MAX_LEN:
            return value
        regex_src, stars = _glob_to_regex(operand)
        if stars > _PARAM_SUB_MAX_STARS:
            return value
        budget = matching.MatchBudget()
        budget.remaining = min(budget.remaining, _PARAM_SUB_TIMEOUT_SECONDS)
        try:
            compiled = budget.compile(r"\A" + regex_src + r"\Z", matching.DOTALL)
        except matching.error:
            return value
        cuts = range(len(value) + 1)
        if operator[0] == "#":
            # Prefix: the shortest match is the first cut that matches.
            for cut in cuts if operator == "#" else reversed(cuts):
                if budget.remaining <= 0:
                    return value
                if compiled.match(value[:cut]) is not None:
                    return value[cut:]
            return value
        for cut in reversed(cuts) if operator == "%" else cuts:
            if budget.remaining <= 0:
                return value
            if compiled.match(value[cut:]) is not None:
                return value[:cut]
        return value

    def _special_param(self, node: Tree[Token]) -> str | None:
        """Expand a special parameter ($?, $@, $#, ...) to its string value, or
        None for an ordinary ``$name`` reference the caller should look up.

        ``$?`` is the last exit status and ``$$`` the shell's process ID.
        ``$@`` / ``$#`` / ``$*`` resolve to the positional parameters the shell
        sets while running a function or script; with none set, ``$@`` /
        ``$*`` are empty and ``$#`` is 0. ``$!`` is the PID of the last
        background job. Other specials are kept verbatim.
        """
        _, special = self._var_name(node)
        if special is None:
            return None
        if special == "?":
            return self.context.get_status()
        if special == "$":
            return self.context.get_pid()
        if special in ("@", "#", "*"):
            value = self.context.get_variable(special)
            if value is None:
                return "0" if special == "#" else ""
            return value
        if special == "!":
            # The PID of the last job started with "&"; empty before one.
            return self.context.get_variable("!") or ""
        if node.data == "dollar_brace":
            return "${" + self._leaf_value(node) + "}"
        return self._leaf_value(node)

    def _leaf_value(self, node: Tree[Token]) -> str:
        """Return the string value of a node's single leaf token."""
        token = node.children[0]
        assert isinstance(token, Token)
        return str(token)

    def _var_name(self, node: Tree[Token]) -> tuple[str, str | None]:
        """Return (name, special) for a dollar_var/dollar_brace node."""
        if node.data == "dollar_brace":
            name = self._leaf_value(node)
            return name, name if name in _SPECIAL_PARAMS else None
        tok = node.children[0]
        assert isinstance(tok, Token)
        text = str(tok)
        if tok.type == "DOLLAR_SPECIAL":
            return text, text[1:]
        return text[1:], None  # DOLLAR_NAME: strip leading $

    # -- source slicing for substitution / subshells ------------------------

    def _subshell_statements(self, line: str, subshell: Tree[Token]) -> list[Statement]:
        """Parse the ``body`` tree of a ``(...)`` group into statements."""
        for child in subshell.children:
            if isinstance(child, Tree) and child.data == "body":
                return self._split_statements(line, child)
        return []

    def _group_source(self, line: str, node: Tree[Token]) -> str:
        """Raw source of the inner ``start`` tree of a ``$(...)`` or ``(...)``."""
        for child in node.children:
            if isinstance(child, Tree) and child.data == "start":
                if child.meta.empty:
                    return ""
                return self._slice(line, child.meta.start_pos, child.meta.end_pos)
        return ""

    def _backtick_source(self, line: str, node: Tree[Token]) -> str:
        if node.meta.empty:
            return ""
        # Drop the surrounding backtick delimiters from the matched span.
        return self._slice(line, node.meta.start_pos + 1, node.meta.end_pos - 1)

    def _error_token(self, line: str, subshell: Tree[Token]) -> str:
        """Reconstruct bash's reported token for a misplaced ``(``.

        bash points at the ``(`` together with the run of non-space characters
        that follow it, e.g. ``(echo`` for ``( echo middle )`` written as
        ``(echo middle)``.
        """
        start = subshell.meta.start_pos
        end = start + 1
        while end < len(line) and not line[end].isspace() and line[end] != ")":
            end += 1
        return line[start:end]
