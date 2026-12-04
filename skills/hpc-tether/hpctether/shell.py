"""Shell parsing for the payload guard: text in, commands out. No policy.

This module reads a bash payload the way the guard needs it read: logical
lines (backslash continuations joined), segments split at ``;``, ``&&``,
``||``, ``|`` and ``&`` outside quotes, ``$(...)``/backtick/process
substitutions masked in the outer line and returned as bodies of their own,
words tokenized, and the prefixes that introduce a command (keywords,
assignments, wrappers such as ``timeout`` or ``env``) stepped over to find
the command itself. It also tracks the shell state the guard relies on:
the directory a ``cd DIR &&`` puts the next command in, and what the payload
makes certain for the lines after it (:func:`line_states`).

It decides nothing. What a command is allowed to do is in
hpctether/rules.py and hpctether/commands.py; hpctether/guard.py joins
the two. The parser is lexical and best-effort: it reads text, it does not
evaluate the shell. Where it cannot tell, it errs toward exposing more
text to the rules (an unbalanced substitution is scanned to the end of the
line; a line with a comment is never joined to the next).
"""

from __future__ import annotations

import posixpath
import re
import shlex
from dataclasses import dataclass, field

from hpctether.commands import (
    WRAPPERS,
    WRAPPER_POSITIONALS,
    WRAPPER_VALUE_FLAGS,
)

#: A function name in a header, with `()` or `(){` glued on or not.
_FUNC_WORD_RE = re.compile(r"^([^\s()=$`'\"<>|&;{}\\]+)(\((\))?(\{)?)?$")

#: What may follow a header: bash takes only a compound command as a body.
_BODY_STARTS = frozenset({"{", "[[", "if", "for", "while", "until", "case", "select"})


class QuotedWord(str):
    """A word written with quotes or a backslash in it. It compares equal to
    its text, so every rule reads it as before; it is never shell syntax, so
    ``grep "()" f`` and ``rm \\( \\) x`` hold no function header."""


def function_header(tokens: list[str], i: int = 0) -> "tuple[str, int] | None":
    """``(name, end)`` when ``tokens[i:]`` opens a function definition, or None.

    Every spelling bash accepts: ``f()``, ``f(){``, ``f ()``, ``f ( )``,
    ``f( )``, ``function f``, ``function f()``, each with or without the
    ``{`` that follows. ``end`` indexes the first token of the body. This is
    the one place headers are recognized: :func:`strip_wrappers` steps over
    exactly these, and :func:`defined_functions` collects exactly their
    names, so a name the guard treats as a call to a payload function is
    always one whose body it classified.

    Stepping over a header drops its words from the command, so only what
    bash itself parses as a header counts: no quoted word in it, and a
    compound command or the end of the line after it. ``rm "()" x`` and
    ``tool () x`` are commands, not headers.
    """
    def syntax(k):
        return k < len(tokens) and not isinstance(tokens[k], QuotedWord)

    j = i
    keyword = syntax(j) and tokens[j] == "function"
    if keyword:
        j += 1
    m = _FUNC_WORD_RE.match(tokens[j]) if syntax(j) else None
    if not m:
        return None
    name, parens, closed, brace = m.groups()
    j += 1
    if parens and not closed:
        # `f( )`: the `)` is its own word.
        if syntax(j) and tokens[j] == ")":
            j += 1
        else:
            return None
    elif not parens:
        if syntax(j) and tokens[j] == "()":
            j += 1
        elif syntax(j) and syntax(j + 1) and tokens[j] == "(" and tokens[j + 1] == ")":
            j += 2
        elif not keyword:
            return None
    if brace:
        return name, j
    if j == len(tokens):
        return name, j
    if not syntax(j) or not (tokens[j] in _BODY_STARTS or tokens[j].startswith("(")):
        return None
    return name, j + 1 if tokens[j] == "{" else j

#: Shell keywords that introduce a command without being one. Splitting
#: `if true; then rm -rf /x; fi` on `;` leaves a segment that STARTS with
#: `then` -- so `then` was read as the command and the `rm` behind it was
#: never classified. Control flow is exactly where a destructive command hides
#: under context pressure, so these must be stepped over, not stopped on.
LOOP_HEADERS = frozenset({"for", "select", "case"})

SHELL_KEYWORDS = frozenset(
    {
        "if", "then", "else", "elif", "fi", "while", "until", "for", "do",
        "done", "case", "esac", "in", "select", "function", "{", "}", "!",
    }
)

SEGMENT_SPLIT_RE = re.compile(r"\|\||&&|;|\|")


def split_segments(line: str) -> list[str]:
    """Split a line on shell separators, ignoring separators inside quotes.
    See :func:`split_segments_ops`, which also reports each separator."""
    return [s for s, _ in split_segments_ops(line) if s.strip()]


def split_segments_ops(line: str) -> list[tuple[str, str]]:
    """``(segment, separator_after)`` pairs; the last separator is ``""``.

    Empty segments are kept, so a separator always belongs to the segment
    written before it -- :func:`cd_dirs` needs to know that a ``cd`` and the
    command after it are joined by ``&&`` and by nothing else.

    A naive ``SEGMENT_SPLIT_RE.split`` shatters a quoted grep alternation such
    as ``grep -n "rm -rf\\|if \\[ -d" f.sh`` into fragments like
    ``grep -n "rm -rf\\`` — an unterminated quote whose ``-rf`` then reads as
    short flags, so the pattern text is misclassified as a recursive grep.
    That refused a read-only command repeatedly in real use.

    Splitting is quote-aware here. This only ever REMOVES false segments; a
    real separator outside quotes still splits, so genuinely dangerous
    commands after ``;`` or ``|`` are still classified. Verified by
    test_quoted_separator_does_not_hide_real_command.
    """
    segments: list[tuple[str, str]] = []
    buf: list[str] = []
    quote: str | None = None
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if quote:
            buf.append(ch)
            # Inside double quotes a backslash escapes the next character;
            # inside single quotes bash treats backslash literally.
            if ch == "\\" and quote == '"' and i + 1 < n:
                buf.append(line[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        # `&` inside a redirection -- `2>&1`, `>&2`, `<&0`, `&>file` -- is
        # part of the redirect, not a separator. Splitting there left a
        # "command" named `1` or `2`, which became a false refusal once
        # unknown commands stopped passing as reads. What follows such an `&`
        # is a redirect target, never a command, so nothing is hidden.
        if ch == "&" and not line.startswith("&&", i) and (
            (i > 0 and line[i - 1] in "<>") or line.startswith("&>", i)
        ):
            buf.append(ch)
            i += 1
            continue
        if ch in ("|", "&", ";"):
            # Consume a two-character operator as one separator.
            if line.startswith("||", i) or line.startswith("&&", i):
                op = line[i:i + 2]
                i += 2
            else:
                op = ch
                i += 1
            segments.append(("".join(buf), op))
            buf = []
            continue
        buf.append(ch)
        i += 1
    segments.append(("".join(buf), ""))
    return segments


def mask_quoted(text: str) -> str:
    """``text`` with every character inside quotes replaced by ``_``.

    The quote characters stay and the length does not change, so a match
    found on the result can be read back from ``text`` at the same span.
    Shell syntax is never inside quotes: ``printf "<date> sets"``, ``grep
    '[^>]*'``, ``awk 'NR>1'`` hold no redirect. Substitutions are masked
    before this runs (:func:`mask_substitutions`) and scanned on their own,
    so ``"$(cmd > f)"`` is still seen. An unterminated quote returns ``text``
    unchanged: a scan that lost track of the quoting reads everything.
    """
    out: list[str] = []
    quote: str | None = None
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if quote:
            if ch == quote:
                quote = None
                out.append(ch)
            elif ch == "\\" and quote == '"' and i + 1 < n:
                out.append("__")
                i += 1
            else:
                out.append("_")
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            out.append(text[i:i + 2])
            i += 2
            continue
        if ch in ("'", '"'):
            quote = ch
        out.append(ch)
        i += 1
    return text if quote else "".join(out)


def cd_target(segment: str, paths: dict[str, str], home: str | None = None) -> str | None:
    """The absolute directory ``segment`` changes into, if it is exactly
    ``cd <absolute-path>``, ``cd <role>[/sub]`` or ``cd ~[/sub]`` (with a
    ``home``); None for anything else.

    Deliberately narrow. A variable other than a site role, ``cd -``,
    ``~user``, a relative target, a glob, extra arguments or any ``..`` all
    return None:
    this scan does not evaluate shell state, and a directory it cannot name
    with certainty must not be used to resolve a trusted path.
    """
    tokens = tokenize(segment)
    if len(tokens) != 2 or tokens[0] != "cd":
        return None
    from .trust import expand_tilde

    target = expand_tilde(tokens[1], home)
    for role, root in (paths or {}).items():
        var = f"HPC_{role.upper()}"
        for prefix in (f"${{{var}}}", f"${var}"):
            if target == prefix or target.startswith(prefix + "/"):
                target = root.rstrip("/") + target[len(prefix):]
                break
        else:
            continue
        break
    if (not target.startswith("/") or "$" in target or "~" in target
            or any(c in target for c in "*?[")
            or ".." in target.split("/")):
        return None
    return posixpath.normpath(target)


def cd_dirs(
    pairs: list[tuple[str, str]], paths: dict[str, str], home: str | None = None,
) -> list[str | None]:
    """For each segment, the directory a relative trusted path resolves in.

    Only the pipeline IMMEDIATELY after ``cd <dir> &&`` gets one. ``&&`` is
    the whole point: if the ``cd`` fails the command never runs, so it cannot
    run from some other directory where the same relative name is a different
    file. ``|`` binds tighter than ``&&``, so ``cd X && echo yes | python f.py``
    is ``cd X && (echo yes | python f.py)``: every stage runs only after the
    ``cd`` succeeded, each in a subshell started in X, and no stage can move
    another. So every stage of that pipeline gets the directory. ``;``,
    ``||``, a background ``&``, or another command chained with ``&&`` in
    between (a ``source`` or ``eval`` there could ``cd``) leaves the directory
    unknown and the invocation at interpreter tier.

    The ``cd`` must itself run unconditionally in the current shell: first on
    the line, or after ``;`` or ``&&``. After ``||`` it is skipped whenever the
    command before it succeeds (``a || cd X && python f.py`` is
    ``(a || cd X) && python f.py``); after ``|`` it runs in a pipeline
    subshell and changes nothing. Either way the ``&&`` would still fire from
    the old directory.
    """
    out: list[str | None] = [None] * len(pairs)
    for k in range(1, len(pairs)):
        prev_seg, prev_op = pairs[k - 1]
        before_cd = pairs[k - 2][1] if k >= 2 else ""
        if prev_op == "&&" and before_cd in ("", ";", "&&"):
            out[k] = cd_target(prev_seg.strip(), paths, home)
        elif prev_op == "|" and k >= 2 and out[k - 1] is not None:
            # A later stage of the pipeline that follows the cd. `|&` splits
            # as `|` then an empty segment ending in `&`, so it never gets here.
            out[k] = out[k - 1]
        if out[k] is not None and _segment_command(pairs[k][0])[0]:
            out[k] = None   # a function body runs where it is called from
    return out


def chain_dirs(
    pairs: list[tuple[str, str]], paths: dict[str, str], home: str | None = None,
    movers: frozenset = frozenset(),
) -> list[str | None]:
    """For each segment, the directory it runs in, for write confinement.

    Wider than :func:`cd_dirs`, which trusts a script only directly after
    its ``cd``: here a ``cd <dir> &&`` holds for the whole chain that
    follows, as long as every link is ``&&`` or ``|`` and none changes
    directory. ``cd X && git log && git pull`` writes the repository in X.
    ``;``, ``||`` or a background ``&`` ends it: past one of those the ``cd``
    may not have run. The ``cd`` itself must run unconditionally in this
    shell, exactly as in ``cd_dirs``.

    A function defined on the chain runs where it is called from, so its
    header and body get no directory. A call to one of ``movers`` (payload
    functions whose body may change directory, see :func:`line_states`)
    runs in the chain's directory but ends it: a function runs in the
    caller's shell, and its ``cd`` moves the caller.
    """
    out: list[str | None] = [None] * len(pairs)
    cur: str | None = None
    for k, (seg, op) in enumerate(pairs):
        defines, called = _segment_command(seg)
        if defines:
            cur = None
        out[k] = cur
        prev_op = pairs[k - 1][1] if k else ""
        target = cd_target(seg.strip(), paths, home)
        if target is not None and prev_op in ("", ";", "&&"):
            cur = target if op == "&&" else None
        elif (CD_WORD_RE.match(seg) or op not in ("&&", "|")
              or called in movers):
            cur = None
    return out


def _segment_command(seg: str) -> "tuple[str | None, str]":
    """The function ``seg`` opens, if any, and the command it runs."""
    found: set = set()
    command = strip_wrappers(tokenize(seg), headers=found)
    return (min(found) if found else None), (command[0] if command else "")


CD_WORD_RE = re.compile(r"\s*\(?\s*(?:cd|pushd|popd)(?:\s|$)")

#: Any change of directory anywhere in a payload. With none, a relative
#: write target is relative to the login directory; with one, it is relative
#: only to a directory the parser tracked (see :func:`line_states`).
ANY_CD_RE = re.compile(r"(?:^|[\s;&|(`])(?:cd|pushd|popd)(?:\s|$|;)", re.M)

#: A payload that defines its own ``cd`` (function or alias) makes every
#: ``cd <dir> &&`` a claim the scan cannot check, so relative trusted paths
#: are not resolved anywhere in it.
CD_REDEFINED_RE = re.compile(
    r"(^|[\s;&|(])(function\s+cd\b|cd\s*\(\s*\)|alias\s+cd=)"
)
BACKTICK_RE = re.compile(r"`([^`]*)`")

#: ``HOME`` anywhere except as a ``$HOME`` / ``${HOME}`` read: an assignment,
#: ``export``, ``read``, ``declare`` ... Tilde expansion reads ``$HOME``, so
#: once a payload may have changed it, ``~`` is not resolved anywhere in it.
HOME_TOUCHED_RE = re.compile(r"(?<![$\w{])HOME\b")


def substitutions(line: str) -> list[str]:
    """Contents of every ``$(...)`` and backtick substitution in ``line``.

    ``$(...)`` is extracted by balancing parentheses rather than by regex: a
    non-greedy ``[^()]*`` stops at the first inner paren, so
    ``$(python -c 'print(1)')`` would yield nothing and its contents would
    never be scanned at all. Substituted text runs, so anything missed here is
    unclassified execution.

    Extraction recurses: ``$(echo $(sbatch j.sh))`` yields the outer body and
    the inner one, so a construct cannot be hidden by one more layer of
    nesting.

    Process substitution -- ``<(cmd)`` and ``>(cmd)`` -- is extracted the same
    way. ``diff <(ls a) <(rm -rf b)`` runs the ``rm`` exactly as ``$(...)``
    would, and it reached read tier because only ``$(`` was searched for
   .
    """
    found: list[str] = []
    i = 0
    while True:
        candidates = [
            k for k in (line.find(op, i) for op in ("$(", "<(", ">(")) if k != -1
        ]
        if not candidates:
            break
        start = min(candidates)
        depth = 0
        for j in range(start + 1, len(line)):
            if line[j] == "(":
                depth += 1
            elif line[j] == ")":
                depth -= 1
                if depth == 0:
                    body = line[start + 2 : j]
                    found.append(body)
                    found.extend(substitutions(body))
                    i = j + 1
                    break
        else:
            # Unbalanced: scan the remainder rather than silently dropping it.
            remainder = line[start + 2 :]
            found.append(remainder)
            found.extend(substitutions(remainder))
            break
    for match in BACKTICK_RE.finditer(line):
        body = match.group(1)
        found.append(body)
        found.extend(substitutions(body))
    return found


#: What a substitution becomes in the outer line (see mask_substitutions):
#: ``__HPC_SUBST_<n>__`` — one token, no quotes, no separators, never a valid
#: command or path. This prefix is what the command-name rule looks for.
SUBST_PLACEHOLDER = "__HPC_SUBST_"


def mask_substitutions(line: str) -> "tuple[str, list[str]]":
    """``line`` with every top-level ``$(...)``, ``<(...)``, ``>(...)`` and
    backtick substitution replaced by :data:`SUBST_PLACEHOLDER`.

    The bodies are scanned on their own (:func:`substitutions`, same extents,
    same unbalanced-remainder rule), so the OUTER line must not also carry
    their text: splitting and tokenizing it with the text in place misreads
    the command. ``x=$(echo y) rm -rf /x`` tokenized as ``x=$(echo`` (an
    assignment, skipped), ``y)`` (taken as the command) — and the ``rm`` was
    never classified: read tier, no token. The same misreading refused the
    read-only ``n=$(ls $d | grep -c x)`` as "``$d`` runs a file", after
    splitting the substitution's own pipe. Masked, an
    assignment prefix is one token and the verb behind it is the command.

    Returns ``(masked, originals)``: placeholder ``n`` stands for
    ``originals[n]``, so what is recorded about the line (a trusted script's
    arguments in the audit) can name the text that actually runs.
    """
    originals: list[str] = []

    def hold(text: str) -> str:
        originals.append(text)
        return f"{SUBST_PLACEHOLDER}{len(originals) - 1}__"

    out: list[str] = []
    i = 0
    while True:
        candidates = [
            k for k in (line.find(op, i) for op in ("$(", "<(", ">(")) if k != -1
        ]
        if not candidates:
            out.append(line[i:])
            break
        start = min(candidates)
        out.append(line[i:start])
        depth = 0
        for j in range(start + 1, len(line)):
            if line[j] == "(":
                depth += 1
            elif line[j] == ")":
                depth -= 1
                if depth == 0:
                    out.append(hold(line[start:j + 1]))
                    i = j + 1
                    break
        else:
            out.append(hold(line[start:]))
            break
    masked = BACKTICK_RE.sub(lambda m: hold(m.group(0)), "".join(out))
    return masked, originals


def unmask(text: str, originals: "list[str]") -> str:
    """Put the original substitution text back in place of its placeholders."""
    return re.sub(re.escape(SUBST_PLACEHOLDER) + r"(\d+)__",
                  lambda m: originals[int(m.group(1))], text)


def tokenize(segment: str) -> list[str]:
    """Best-effort shell tokenization; fall back to whitespace on bad quoting.

    A ``)`` closing a subshell is dropped from the last word. ``(seq 3 |
    head -1)`` left ``head`` with the option ``-1)``, refused as unknown
   , and ``(touch $HPC_SCRATCH/x)`` named the file ``x)``.
    Substitutions are masked before this runs, so an unquoted ``)`` ending
    a segment can only close a group.
    """
    try:
        tokens = shlex.split(segment, comments=False, posix=True)
    except ValueError:
        tokens = segment.split()
    else:
        words = _raw_words(segment)
        if len(words) == len(tokens):
            tokens = [QuotedWord(t) if any(c in w for c in "'\"\\") else t
                      for t, w in zip(tokens, words)]
        else:
            # Can't pair the words with their source: no word is syntax.
            tokens = [QuotedWord(t) for t in tokens]
    raw = segment.rstrip()
    # The `)` of a function header's `()` closes nothing: `f()`, `f ( )`.
    header_parens = tokens and not isinstance(tokens[-1], QuotedWord) and (
        tokens[-1].endswith("()") or (
            tokens[-1] == ")" and len(tokens) > 1 and tokens[-2].endswith("(")))
    if tokens and not header_parens and raw.endswith(")") and tokens[-1].endswith(")"):
        last = tokens[-1]
        closing = min(len(raw) - len(raw.rstrip(")")), len(last) - len(last.rstrip(")")))
        if last[:-closing]:
            tokens[-1] = type(last)(last[:-closing])
        else:
            tokens.pop()
    return tokens


def _raw_words(segment: str) -> list[str]:
    """The source text of each word ``shlex.split`` makes of ``segment``."""
    words, cur, quote, word = [], [], None, False
    i, n = 0, len(segment)
    while i < n:
        ch = segment[i]
        if quote:
            cur.append(ch)
            if ch == quote:
                quote = None
            elif ch == "\\" and quote == '"' and i + 1 < n:
                cur.append(segment[i + 1])
                i += 1
        elif ch in "'\"":
            quote, word = ch, True
            cur.append(ch)
        elif ch == "\\":
            cur.append(segment[i:i + 2])
            word = True
            i += 1
        elif ch in " \t\r\n":
            if word:
                words.append("".join(cur))
                cur, word = [], False
        else:
            cur.append(ch)
            word = True
        i += 1
    if word:
        words.append("".join(cur))
    return words


def strip_wrappers(tokens: list[str], headers: "set | None" = None) -> list[str]:
    """Drop leading keywords, env assignments and wrappers to find the real verb.

    Everything skipped here is a *prefix* -- it does not itself act, it
    introduces the command that does. Stopping early is the dangerous failure:
    the token we stop on is treated as the command, so the real verb behind it
    is never classified and the whole segment defaults to read tier. Four such
    prefixes each let a bare ``rm`` through:

    ==========================  ================  ==============================
    payload                     stopped on        now
    ==========================  ================  ==============================
    ``if ...; then rm -rf /x``  ``then``          keyword skipped
    ``command -- rm -rf /x``    ``--``            end-of-options skipped
    ``env -i rm -rf /x``        ``-i``            wrapper flag skipped
    ``xargs -n 1 rm /x``        ``1``             flag *and its value* skipped
    ``f () { rm -rf /x; }``     ``f``             header skipped
    ==========================  ================  ==============================

    Wrapper flags are skipped along with their arguments; the previous code
    handled the ``FOO=bar`` assignment form but not the flag form, which is why
    ``env FOO=1 rm`` was caught and ``env -i rm`` was not.

    ``headers``, when given, collects the name of each function header
    stepped over (see :func:`defined_functions`).
    """
    tokens = list(tokens)
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        # `for x in a b`, `select x in ...`, `case $x in`: a header names a
        # variable and a word list, and runs nothing. Without this the loop
        # variable was read as the command (`for c in ...` -> command `c`).
        # Substitutions inside the words are scanned separately by the guard.
        if tok in LOOP_HEADERS:
            return []
        # A subshell: `(cd /x && ls)`. The `(` opens a group; the command is
        # what follows it. `$(` is a substitution, masked before this runs.
        if tok == "(":
            i += 1
            continue
        if tok.startswith("(") and not tok.startswith("$("):
            tokens[i] = tok[1:]
            continue
        # A case label followed by its command: `pt01) echo a`. A label alone
        # on its line is not recognized and is refused as unknown below
        # improvise; put the label and its command on one line.
        if (tok.endswith(")") and "(" not in tok and i + 1 < len(tokens)
                and not tok.startswith("-")):
            i += 1
            continue
        # A function header, in any spelling (`f() {`, `f () {`,
        # `function f {`). The body follows on the same segment and must
        # still be classified: stopping on the name read it as a call.
        header = function_header(tokens, i)
        if header:
            if headers is not None:
                headers.add(header[0])
            i = header[1]
            continue
        # `then rm ...`, `do rm ...` -- a keyword introduces, it does not act.
        if tok in SHELL_KEYWORDS:
            i += 1
            continue
        # `--` ends option parsing; the verb is whatever follows.
        if tok == "--":
            i += 1
            continue
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tok):
            i += 1
            continue
        if tok in WRAPPERS or tok == "xargs":
            i += 1
            i = skip_wrapper_args(tokens, i, tok)
            continue
        break
    return tokens[i:]


def skip_wrapper_args(tokens: list[str], i: int, wrapper: str) -> int:
    """Advance past a wrapper's own flags (and their values) to the real verb."""
    positionals_left = WRAPPER_POSITIONALS.get(wrapper, 0)
    while i < len(tokens):
        tok = tokens[i]
        if tok == "--":
            return i + 1
        if tok.startswith("-"):
            # `--opt=value` carries its value; a bare value-taking flag eats
            # the next token. `xargs -n 1` is the live case.
            takes_value = WRAPPER_VALUE_FLAGS.get(wrapper, frozenset())
            if "=" not in tok and tok in takes_value:
                i += 2
            else:
                i += 1
            continue
        # timeout's duration precedes the command and is not a flag.
        if wrapper == "timeout" and re.match(r"^\d+(\.\d+)?[smhd]?$", tok):
            i += 1
            continue
        # `flock LOCKFILE cmd`: the lock path is an operand, not the verb.
        if positionals_left:
            positionals_left -= 1
            i += 1
            continue
        break
    return i


def path_args(tokens: list[str]) -> list[str]:
    """Non-flag arguments after the command token."""
    return [t for t in tokens[1:] if not t.startswith("-") and t != "--"]


def short_flags(tokens: list[str]) -> str:
    """All single-dash flag letters after the command, concatenated."""
    letters = []
    for t in tokens[1:]:
        if t.startswith("-") and not t.startswith("--"):
            letters.append(t.lstrip("-"))
    return "".join(letters)


def continues(line: str) -> bool:
    """True if ``line`` ends in a backslash that joins it to the next line.

    An odd run of trailing backslashes continues the line; an even run is
    literal. A backslash inside a comment does not continue anything, and
    joining across one would hide the next line inside the comment. So a line
    with any ``#`` in it is never joined: its continuation is then checked as
    a line of its own, which can only refuse more, never less.
    """
    stripped = line.rstrip()
    run = len(stripped) - len(stripped.rstrip("\\"))
    return run % 2 == 1 and "#" not in stripped


def logical_lines(script: str):
    """``(first_lineno, text)`` per logical line, joining ``\\``-continued lines.

    ``cd $HPC_REPO && \\`` followed by ``python x.py`` is one command to bash.
    Classified as two lines, the second's first word stood alone and the
    first ended in a stray ``\\`` read as a command.
    """
    lines = script.splitlines()
    i = 0
    while i < len(lines):
        start = i
        text = lines[i]
        while continues(text) and i + 1 < len(lines):
            i += 1
            text = text.rstrip()[:-1] + " " + lines[i].lstrip()
        yield start + 1, text
        i += 1


def command_lines(script: str):
    """``(lineno, raw, line)`` for every logical line that holds commands.

    Blank lines and comment lines are skipped. ``line`` is ``raw`` stripped,
    with a trailing comment dropped when the line has no quotes it could be
    hiding in.
    """
    for lineno, raw in logical_lines(script):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "'" not in line and '"' not in line:
            line = re.sub(r"\s+#.*$", "", line)
        yield lineno, raw, line


@dataclass
class Segment:
    """One command as the guard sees it.

    ``text`` is the segment's source (substitutions masked, for a top-level
    segment). ``cd_dir`` is the directory a relative trusted-script path
    resolves in (only directly after ``cd DIR &&``); ``write_dir`` the
    directory a relative write lands in (a ``cd DIR &&`` chain). Both are
    None when the parser cannot name the directory, and always None for a
    substitution body.
    """

    text: str
    cd_dir: str | None = None
    write_dir: str | None = None


@dataclass
class Line:
    """One logical line: its segments, then the substitution bodies' segments."""

    lineno: int
    raw: str
    text: str
    masked: str
    originals: list[str] = field(default_factory=list)
    segments: list[Segment] = field(default_factory=list)


def parse_line(
    lineno: int, raw: str, line: str, paths: dict[str, str],
    trusted_home: str | None, write_home: str | None,
    track_trusted: bool, cd_redefined: bool, start_dirs: "list | None" = None,
    movers: frozenset = frozenset(),
) -> Line:
    """Split one command line into segments with their directories.

    ``track_trusted`` resolves ``cd_dir`` (only when trusted scripts are in
    play); a payload that redefines ``cd`` resolves no directory at all.
    ``trusted_home`` and ``write_home`` are what ``~`` means for each.
    ``start_dirs`` (from :func:`line_states`) is the directory each segment
    starts in when no ``cd DIR &&`` on the line says otherwise. ``movers``
    are the payload functions a call to which may change directory.
    """
    masked, originals = mask_substitutions(line)
    pairs = split_segments_ops(masked)
    dirs = (cd_dirs(pairs, paths, trusted_home)
            if track_trusted and not cd_redefined else [None] * len(pairs))
    write_dirs = (chain_dirs(pairs, paths, write_home, movers)
                  if not cd_redefined else [None] * len(pairs))
    if start_dirs and len(start_dirs) == len(pairs):
        if track_trusted:
            dirs = [d or s for d, s in zip(dirs, start_dirs)]
        write_dirs = [w or s for w, s in zip(write_dirs, start_dirs)]
    segments = [Segment(s, d, w) for (s, _), d, w in zip(pairs, dirs, write_dirs)
                if s.strip()]
    # Substitutions run too: their bodies are segments of their own, and a
    # body may itself be a pipeline.
    for inner in substitutions(line):
        if inner.strip():
            segments.extend(Segment(s) for s in split_segments(inner))
    return Line(lineno, raw, line, masked, originals, segments)


# ---------------------------------------------------------------------------
# Shell state carried from line to line.
#
# One rule: what the payload itself makes certain holds for the lines after
# it. Every payload runs under `set -e` (transport.py), so a `cd DIR` that is
# a command of its own stops the payload if it fails, and the lines after it
# run in DIR. A variable assigned once, unconditionally, to a literal path
# holds that path from then on. A `for` loop over literal words runs its body
# once per word, so the body is checked once per word. Anything this pass
# cannot follow -- a heredoc, `eval` or `source`, `set +e`, a `trap`,
# `${X:=...}`, a subshell over several lines -- turns it off, and the payload is read as
# before: only site roles expand, only `cd DIR &&` places a command.

#: Most loop words checked; a longer loop is read unexpanded.
LOOP_MAX = 32
#: Variables the shell or the loader give a meaning of their own.
_SHELL_OWNED = frozenset({"PATH", "HOME", "PWD", "OLDPWD", "CDPATH", "IFS",
                          "SHELL", "ENV", "BASH_ENV", "LD_PRELOAD",
                          "LD_LIBRARY_PATH", "PYTHONPATH", "PYTHONHOME"})
_STATE_OFF_RE = re.compile(
    r"<<|\$\{\w+:?=|(?:^|[\s;&|(])(?:set\s+\+(?:[A-Za-z]*e|o\s+errexit)|trap\s)"
    r"|(?:^|[;&|(`]|\b(?:do|then|else))\s*(?:eval|source|\.)\s", re.M)
_NAME_RE = re.compile(r"[A-Za-z_]\w*")
_PLAIN_RE = re.compile(r"[\w.+,:@%/-]+")
_OPENERS = frozenset({"if", "while", "until", "case", "select", "{", "function"})
_BODY_OPENERS = _OPENERS | {"for", "("}
_CLOSERS = frozenset({"done", "fi", "esac", "}"})


@dataclass
class LineState:
    """What the payload has made certain at one logical line.

    ``text`` is the line with the payload's own variables expanded;
    ``loops`` the literal loops it runs in (variable -> words); ``dirs`` the
    directory each segment of ``split_segments_ops`` runs in, or None.
    ``movers`` are the payload functions a call to which may change
    directory, as of the end of the line; None when the pass is off, and
    then every payload function may.
    """

    text: str
    loops: dict = field(default_factory=dict)
    dirs: list = field(default_factory=list)
    movers: "frozenset | None" = None


def _set_once(name: str, script: str) -> bool:
    """True if ``name`` appears exactly once where a word can start: the one
    assignment or loop header. ``$name`` and ``${name}`` are uses."""
    pattern = (r"(?:^|(?<=[\s;&|(`{!\"']))(?<!\$\{)" + re.escape(name)
               + r"(?!\w)")
    return len(re.findall(pattern, script, re.M)) == 1


def _expand(text: str, known: dict) -> str:
    """``$NAME`` and ``${NAME}`` for each known name, outside single quotes."""
    if not known:
        return text
    out, i, n, quote = [], 0, len(text), None
    while i < n:
        ch = text[i]
        if ch == "'" and quote != '"':
            quote = None if quote == "'" else "'"
        elif ch == '"' and quote != "'":
            quote = None if quote == '"' else '"'
        elif ch == "\\" and quote != "'":
            out.append(text[i:i + 2])
            i += 2
            continue
        elif ch == "$" and quote != "'":
            m = re.match(r"\$(?:\{(\w+)\}|(\w+))", text[i:])
            name = m and (m.group(1) or m.group(2))
            if name in known:
                out.append(known[name])
                i += m.end()
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _literal_path(value: str, loop_vars) -> bool:
    """An absolute path with no expansion but enclosing loop words."""
    bare = re.sub(r"\$(?:\{(\w+)\}|(\w+))",
                  lambda m: "x" if (m.group(1) or m.group(2)) in loop_vars else "$",
                  value)
    return (bare.startswith("/") and bool(_PLAIN_RE.fullmatch(bare))
            and ".." not in bare.split("/"))


def line_states(lines: list, paths: dict, home: str | None,
                script: str, cd_redefined: bool,
                functions: frozenset = frozenset()) -> list[LineState]:
    """One :class:`LineState` per ``(lineno, raw, line)`` of ``lines``.

    A function runs in the caller's shell, so a ``cd`` in its body moves the
    caller. A payload function counts as staying put only once its whole
    definition has been read with no ``cd``, ``pushd`` or ``popd`` and no
    call to a payload function that is not itself known to stay put. A call
    to any other (``functions``, from :func:`defined_functions`) leaves the
    directory unknown.
    """
    if cd_redefined or _STATE_OFF_RE.search(script):
        return [LineState(line) for _, _, line in lines]
    known: dict[str, str] = {}
    roles = {f"HPC_{r.upper()}": v.rstrip("/") for r, v in (paths or {}).items()}
    # Open blocks: ("for", var, words), ("func", name) or ("other",).
    stack: list = []
    stays: set = set()        # functions read whole that never change directory
    moving: set = set()       # open definitions whose body may change it
    pending: str | None = None  # `f()` or `function f` whose body opens next
    cwd: str | None = None
    broken = False
    carry = ""                # an operator ending the previous line
    out = []
    for _, _, line in lines:
        text = _expand(line, known)
        masked, _subs = mask_substitutions(text)
        pairs = split_segments_ops(masked)
        if mask_quoted(masked).count("(") != mask_quoted(masked).count(")"):
            broken = True     # a subshell or case pattern over several lines
        loops = {e[1]: e[2] for e in stack if e[0] == "for"}
        # A subshell's assignments end with it; a line with one sets none.
        settable = not _subs and "(" not in mask_quoted(masked)
        dirs: list = []
        k = -1
        while k + 1 < len(pairs):
            k += 1
            seg, op = pairs[k]
            in_func = any(e[0] == "func" for e in stack)
            dirs.append(None if broken or in_func else cwd)
            prev = pairs[k - 1][1] if k else carry
            tokens = tokenize(seg)
            while tokens and tokens[0] in ("do", "then", "else", "elif", "!"):
                tokens = tokens[1:]
            head = tokens[0] if tokens else ""
            if broken or not head:
                continue
            called = (strip_wrappers(tokens) or [""])[0]
            calls_mover = called in functions and called not in stays
            moves = bool(ANY_CD_RE.search(seg)) or calls_mover
            if moves:
                moving.update(e[1] for e in stack if e[0] == "func" and e[1])
            if head == "for":
                m = re.fullmatch(r"for\s+(\w+)\s+in\s+(.+?)\s*", " ".join(tokens))
                words = m.group(2).split() if m else []
                if (m and words and len(words) <= LOOP_MAX
                        and SUBST_PLACEHOLDER not in seg
                        and all(_PLAIN_RE.fullmatch(w) and w not in (".", "..")
                                and ".." not in w.split("/") for w in words)
                        and _set_once(m.group(1), script)):
                    stack.append(("for", m.group(1), tuple(words)))
                    loops[m.group(1)] = tuple(words)
                else:
                    stack.append(("other",))
                continue
            header = function_header(tokens)
            if header and header[1] == len(tokens) and not tokens[-1].endswith("{"):
                # `f()` alone: the body is the block that opens next.
                pending = header[0]
                stays.discard(pending)
                dirs[-1] = None
                continue
            if header or head in _OPENERS:
                # A function body runs wherever it is called from.
                if header:
                    frame = ("func", header[0])
                elif pending:
                    frame = ("func", pending)
                else:
                    frame = ("func", None) if head == "function" else ("other",)
                pending = None
                if frame[0] == "func":
                    dirs[-1] = None
                    stays.discard(frame[1])
                    moving.discard(frame[1])
                    if moves:
                        moving.add(frame[1])
                stack.append(frame)
                # `f() { if ...`: the block the body opens closes first.
                if header and header[1] < len(tokens) and tokens[header[1]] in _BODY_OPENERS:
                    stack.append(("other",))
                # `if f; then`, `{ f; }`: the opener's own command runs now.
                if ANY_CD_RE.search(seg) or (
                        calls_mover and not in_func and frame[0] != "func"):
                    cwd = None
                continue
            pending = None
            if head in _CLOSERS:
                if not stack:
                    broken = True
                else:
                    done = stack.pop()
                    if done[0] == "func" and done[1] and done[1] not in moving:
                        stays.add(done[1])
                continue
            alone = prev in ("", ";") and op in ("", ";")
            if head in ("cd", "pushd", "popd") or CD_WORD_RE.match(seg):
                target = cd_target(" ".join(tokens), paths, home)
                cwd = target if (alone and not stack and target) else None
                continue
            if ANY_CD_RE.search(seg) or (calls_mover and not in_func):
                cwd = None
            name_value = tokens[1:] if head == "export" else tokens
            if (len(name_value) == 1 and "=" in name_value[0] and settable
                    and prev in ("", ";") and op not in ("|", "&")
                    and all(e[0] == "for" for e in stack)):
                name, value = name_value[0].split("=", 1)
                value = _expand(value, roles)
                if (_NAME_RE.fullmatch(name) and name not in _SHELL_OWNED
                        and not name.startswith("HPC_") and name not in loops
                        and _literal_path(value, loops)
                        and _set_once(name, script)):
                    known[name] = value
                    # The rest of the line reads the new value. With no
                    # substitution on the line, masked text is the text.
                    cut = sum(len(a) + len(b) for a, b in pairs[:k + 1])
                    text = text[:cut] + _expand(text[cut:], known)
                    pairs = pairs[:k + 1] + split_segments_ops(text[cut:])
        carry = next((op for seg, op in reversed(pairs) if seg.strip()), "")
        out.append(LineState(text, {} if broken else loops, dirs,
                             None if broken else frozenset(functions - stays)))
    return out


def defined_functions(script: str) -> frozenset:
    """The names the payload defines as functions. Every definition's body
    is classified where it is written, so a call to one adds nothing.

    A name counts only where :func:`strip_wrappers` stepped over its header,
    so the name is never also read as a command whose body went unchecked.
    """
    names: set = set()
    for _, _, line in command_lines(script):
        for seg in split_segments(mask_substitutions(line)[0]):
            strip_wrappers(tokenize(seg), headers=names)
    return frozenset(names)


def loop_variants(state: LineState) -> list[str]:
    """The line once per combination of the loop words it uses, or as is."""
    used = [v for v in state.loops
            if re.search(r"\$(?:\{" + v + r"\}|" + v + r"(?!\w))", state.text)]
    if not used:
        return [state.text]
    combos = [()]
    for v in used:
        combos = [c + (w,) for c in combos for w in state.loops[v]]
        if len(combos) > LOOP_MAX:
            return [state.text]
    return [_expand(state.text, dict(zip(used, combo))) for combo in combos]
