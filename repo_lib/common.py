"""Shared bits every subcommand needs: leveled output and the state-log path.

Three levels, all on stderr so a redirected stdout stays exactly the
command's own result:

- `error` -- a failure the user must see; prefixed `error:`.
- `warn`  -- a caveat or fallback the command carries on past; `warning:`.
- `info`  -- routine progress or a result note; no level prefix.

Only `error`/`warn` carry a prefix: the program name led every line before,
which buried the one word that said whether a line was a problem.
"""

import os
import re
import sys


def error(message):
    print(f"error: {message}", file=sys.stderr)


def warn(message):
    print(f"warning: {message}", file=sys.stderr)


def info(message):
    """Routine progress or a result note. Not gated on isatty -- it is one
    line, and a fleet loop's log is better for having it."""
    print(message, file=sys.stderr)


# What a finding's "Temporary:" line says when nothing but a change will
# clear it.
STAYS = "no, it stays until fixed."


def finding(what, fix, temporary=STAYS):
    """A problem as the three things its reader needs: what is wrong,
    whether it clears without them, and what fixes it. Every message about a
    repository's state is built here, so none can leave one out."""
    return f"{what}\n  Temporary: {temporary}\n  To fix: {fix}"


def indented(prefix, text):
    """`text` as plan lines under `prefix`, its later lines aligned with the
    first."""
    pad = prefix[: len(prefix) - len(prefix.lstrip())]
    first, *rest = text.splitlines()
    return [prefix + first, *(pad + line for line in rest)]


_SERVER_ERROR = re.compile(r"\bHTTP 5\d\d\b")


def is_server_error(text):
    """Whether gh's `text` reports a fault at GitHub's end."""
    return bool(_SERVER_ERROR.search(text or ""))


def failure_advice(text):
    """Whether the failed GitHub call `text` describes clears by itself, and
    what fixes it, or None where the text doesn't tell."""
    low = (text or "").lower()
    if "rate limit" in low or "http 429" in low:
        return "Temporary: yes, GitHub's request limit. Run the same command again in an hour."
    if is_server_error(text):
        return "Temporary: yes, a fault at GitHub's end. Run the same command again."
    if any(s in low for s in ("error connecting to", "timeout", "timed out", "connection re", "no such host")):
        return "Temporary: probably, the connection to GitHub failed. Run the same command again."
    if "http 401" in low:
        return "Temporary: no. Run `gh auth login`, then run the same command again."
    if "http 403" in low:
        return (
            "Temporary: no, GitHub refused it. Check that the account and token gh uses may do this "
            "(`gh auth status` shows both), then run the same command again."
        )
    return None


def _relay(text):
    for line in (text or "").splitlines():
        print(f"  {line}", file=sys.stderr)
    advice = failure_advice(text)
    if advice:
        print(f"  {advice}", file=sys.stderr)


def warn_lines(headline, text):
    """warn() + the same indented relay error_lines gives an error: for a
    failure the run carries on past, whose own wording still matters."""
    warn(headline)
    _relay(text)


def error_lines(headline, text):
    """`headline` as an error, then each line of `text` indented under it --
    for relaying a gh error message without losing its own line breaks. Only
    the headline carries the level prefix. Ends with `failure_advice`."""
    error(headline)
    _relay(text)


def default_log_path(command, repo, now):
    """A timestamped file under the XDG state directory -- state, not
    cache: a run's record of what it changed is not something another
    program is entitled to clear.

    Shared so `repo cleanup` and `repo setup` write to one directory with
    one naming convention, rather than each inventing its own.
    """
    base = os.environ.get("XDG_STATE_HOME") or os.path.join(
        os.path.expanduser("~"), ".local", "state"
    )
    stamp = now.strftime("%Y%m%dT%H%M%SZ")
    return os.path.join(base, "repo", f"{command}-{repo.replace('/', '-')}-{stamp}.log")
