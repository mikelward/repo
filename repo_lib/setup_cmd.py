"""`repo setup` -- compose rules, secrets, App membership, fleet credentials,
auto-merge, delete-branch-on-merge, and the fleet CI scaffold's gaps.

Port of mikelward/scripts's repo-setup (see its own header comment for the
full reasoning; repeated here only where the port changes something). A
thin composer, not a reimplementation: the ruleset step calls rules.py's
apply_ruleset directly and each secret step calls secrets_cmd.py's own
plan/write functions directly -- neither's real logic (the never-reported-
check guard, the confirm/diff machinery, the sealed-box secret write) is
duplicated here. Only the App-installation step is native (see apps.py),
because there is no sibling implementation to port from yet.

Every requested step runs its own dry-run/plan first, and the combined
plan is confirmed ONCE for the whole repository -- not once per step.
Once confirmed, each step is applied for real with its own force=True,
since this function's own confirmation already stands in for that
step's. The plan is also PRINTED once, but only when there's an actual
question to show it for (needs_confirmation and not --force) or under
--verbose; otherwise this stays quiet by default and Apply reports only
what actually changed -- see show_plan and _progress.

Every step is attempted regardless of whether an earlier one failed -- a
secret write failing must not also skip fixing the ruleset, or vice versa.
Failures are named at the end; the exit status is nonzero if any step
failed, whatever else succeeded.

One shell idiom from the porting source is deliberately NOT carried over,
because Python already removes the problem it existed to guard against
(see AGENTS.md: "don't port shell idioms that exist only because shell
has no better option"): reject_newline(), which existed because bash's
RULES/SECRETS/APPS arrays, once handed to a separately-invoked script,
relied on a newline as the between-entries delimiter, so a literal
newline WITHIN one entry was indistinguishable from two entries. Nothing
here is delimited that way -- args reach `gh` as a real argv list
(repo_lib.gh.run/try_run never goes through a shell), and every value
that reaches a --jq program's own text is already restricted, upstream,
to a character class that cannot contain a newline
(secrets_cmd.NAME_CHARS_RE / apps.SLUG_RE), so nothing downstream can
misread one as a second, unintended entry.

The shell's OTHER staleness idiom -- comparing two dry-run TEXT snapshots
byte-for-byte immediately before applying, to catch the ruleset having
changed since it was shown -- was ALSO dropped initially, on the
reasoning that rules.apply_ruleset()'s own "re-read and re-validate
immediately before writing" already covered the same ground since it's
called directly here, not spawned. That reasoning was wrong, in more
than one way, across several rounds of review: a same-call-only recheck
cannot catch the ruleset having been deleted and a DIFFERENT one created
under the same name in the window between an earlier PREVIEW call and a
later real apply's own start; the SAME ruleset id can need a write at
real-apply time its own preview never showed, with no identity change to
catch; and the SAME id, still needing the SAME write in the "yes/no"
sense, can have its actual MANAGED CONTENT edited by something else in
that same window -- a required check re-pointed at a different
integration, say -- so the write that actually happens differs from what
was shown and confirmed even though nothing about "does this need a
write" ever flagged it. See TODO.md's "Decisions needing review" for how
each of those was found and what finally replaced the dropped check.

What replaced it, after those rounds, is not a revival of the shell's
byte-for-byte TEXT comparison (which would also trip on cosmetic
differences having nothing to do with what actually gets written) but a
structural equivalent: apply_ruleset() computes a `fingerprint` --
`(existing_id, adopted_legacy, needs_write, target_body, deletions)`,
everything it has decided to do: the ruleset it's acting on, whether it
would actually write anything, the exact API body it's about to send if
so, and any superseded duplicate it will delete afterwards -- once per
pass, exposes the preview's via
`report["fingerprint"]`, and takes that back as an optional
expected_fingerprint on a later call, refusing if a freshly recomputed
fingerprint (right before the real write) doesn't match. One check
replaces what had grown to four narrower ones (an id-only comparison, a
needs-write-only comparison, and two hand-written "still resolves by
name" rechecks) because a fingerprint mismatch is exactly "the write
about to happen differs from the one that was shown and confirmed",
however that came about -- see apply_ruleset's own docstring for the
full reasoning and why ownership/scope validation stay as their own,
separately-worded rechecks rather than folding into it too.

The equivalent snapshot-before-showing-the-plan protection remains
needed, unchanged, for a --secret's file (see _validate_secret_specs
below): unlike the ruleset step, nothing else in this run re-reads that
file, so without a snapshot an edit during the confirmation prompt would
silently change what gets written.
"""

import argparse
import copy
import datetime
import io
import json
import os
import re
import subprocess
import sys
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import dataclass, field, replace
from typing import Optional

from repo_lib import apps, common, config, credentials, event_policy, gh, rules, scaffold, secrets_cmd, tag_rules
from repo_lib.common import error, error_lines, finding, indented, info, warn

# The lookaheads reject `.` and `..` components: made of allowed
# characters, but as path segments spliced into `repos/{repo}/...` they
# would address a different endpoint than the one that was validated.
OWNER_REPO_RE = re.compile(r"^(?!\.\.?/)[A-Za-z0-9._-]+/(?!\.\.?$)[A-Za-z0-9._-]+$")


def _progress(args, message):
    """A one-line "still working" marker for a step that's about to make
    a handful of gh calls -- shown only under --verbose. Run over a fleet
    of repositories with nothing printed in between, a step that takes a
    few seconds looks identical to one that's hung; this is what makes
    the difference visible without also dumping the full plan by default
    (see show_plan, on the combined-plan dump below, for that split)."""
    if args.verbose:
        info(message)


def add_arguments(parser):
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument(
        "--force",
        action=argparse.BooleanOptionalAction,
        default=None,
        help=(
            "apply without confirming; --no-force always confirms, overriding "
            "a config file's force: true for a one-off run"
        ),
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="show the full plan (not just what changed) and per-step progress",
    )
    parser.add_argument(
        "--log",
        metavar="FILE",
        help=(
            "where to write this run's full record -- every step's plan, "
            "including the parts the terminal leaves out, and what each one "
            "actually did (default: a timestamped file under "
            "$XDG_STATE_HOME/repo, or ~/.local/state/repo). Appended to, "
            "never truncated. Not written by --dry-run, which prints its "
            "plan and changes nothing"
        ),
    )
    parser.add_argument(
        "--no-log", action="store_true", help="do not write a record of this run to a file"
    )
    parser.add_argument(
        "--config",
        metavar="FILE",
        help=(
            "fleet config file with the stable flags (credentials, rules, "
            "apps, force), so they need not be retyped every run; a flag "
            "given on the command line overrides it (default: "
            "$XDG_CONFIG_HOME/repo/config.yaml, or ~/.config/repo/config.yaml)"
        ),
    )
    parser.add_argument(
        "--no-config", action="store_true", help="ignore the fleet config file"
    )
    parser.add_argument(
        "--rotate",
        action="store_true",
        help=(
            "rewrite every supplied credential, even one already in its environment "
            "(without it, a credential already there is left as it is)"
        ),
    )
    parser.add_argument(
        "--no-app",
        action="store_true",
        help="ignore the config file's apps for this run (skips the App step)",
    )
    parser.add_argument(
        "--no-rules", action="store_true", help="skip the ruleset steps (the branch's and release tags')"
    )
    parser.add_argument(
        "--no-bootstrap",
        action="store_true",
        help="skip adding any missing fleet CI scaffold file (codex-review, zizmor, lanes)",
    )
    parser.add_argument("--rule", action="append", default=[], help="a required check (repeatable)")
    parser.add_argument(
        "--secret", action="append", default=[], metavar="NAME[@ENV]=PATH", help="repeatable"
    )
    parser.add_argument(
        "--credential",
        action="append",
        default=[],
        metavar="NAME=PATH",
        help=(
            "a fleet credential's value (one of "
            + ", ".join(credentials.FLEET_CREDENTIALS)
            + "), set in the environment it belongs in when this repository uses it (repeatable)"
        ),
    )
    parser.add_argument("--app", action="append", default=[], help="a GitHub App slug (repeatable)")
    parser.add_argument(
        "repos",
        nargs="+",
        metavar="OWNER/REPO",
        help="a repository to set up (several are done one after another)",
    )


# Each value this command read, by where it came from. A run over several
# repositories reads each source once: `<(...)` and /dev/stdin are empty the
# second time, and a `command:` may be slow, paid or interactive. run() sets
# this up and drops it on every exit, so no value outlives the command.
_values = None


def _read_once(source, read):
    if _values is None:
        return read()
    if source not in _values:
        _values[source] = read()
    return _values[source]


def _read_file(path):
    with open(os.path.expanduser(path), "rb") as f:
        return f.read()


@dataclass
class SecretSpec:
    name: str
    env: Optional[str]
    path: str
    raw: str
    value: bytes = b""


def _parse_secret_spec(raw):
    """NAME[@ENV]=PATH -> SecretSpec (value unset). A malformed spec is a
    usage error before anything else runs."""
    if "=" not in raw:
        error(f"'--secret {raw}' is not NAME[@ENV]=PATH (missing '=')")
        raise SystemExit(2)
    left, path = raw.split("=", 1)
    if "@" in left:
        name, env = left.split("@", 1)
        if not env:
            # An @ present, but nothing after it, is a malformed spec, not
            # "no environment" -- the caller wrote the @, meaning they
            # wanted an environment scope.
            error(f"'--secret {raw}' has an empty ENV after '@'")
            raise SystemExit(2)
    else:
        name, env = left, None
    if not name:
        error(f"'--secret {raw}' has an empty NAME")
        raise SystemExit(2)
    if not path:
        error(f"'--secret {raw}' has an empty PATH")
        raise SystemExit(2)
    return SecretSpec(name=name, env=env, path=path, raw=raw)


def _validate_secret_specs(raw_specs):
    """Parses and fully validates every --secret spec up front -- shape,
    name/env validity (reusing secrets_cmd's own rules rather than
    re-deriving a looser copy of them), and two specs colliding on the
    same NAME+ENV scope (case-insensitively, since both GitHub secret
    names and environment names are) -- as a usage error before any gh
    call runs. Each file's bytes are read right here too: one read serves
    both as the readability check and as the snapshot the porting source's
    own repo-setup takes for exactly this reason (a file edited during the
    later confirmation prompt must not ship different content than what
    was shown and confirmed) -- there's no reason to check readability
    once and then read the bytes again later from the same path."""
    specs = []
    seen = {}
    for raw in raw_specs:
        spec = _parse_secret_spec(raw)
        name_err = secrets_cmd.validate_name(spec.name)
        if name_err:
            error(name_err)
            raise SystemExit(2)
        if spec.env:
            env_err = secrets_cmd.validate_env(spec.env)
            if env_err:
                error(env_err)
                raise SystemExit(2)
        key = (spec.name.lower(), (spec.env or "").lower())
        if key in seen:
            error(f"'--secret {raw}' repeats an earlier --secret's NAME[@ENV]")
            label = spec.name + (f"@{spec.env}" if spec.env else "")
            error(f"({label}) -- the second would silently overwrite the first")
            error("with no warning; drop one of them.")
            raise SystemExit(2)
        seen[key] = True
        try:
            # Expand a leading `~`/`~user` so a path carried from config, or a
            # quoted one the shell left alone, resolves the same as a bare
            # command-line path (see _validate_credential_specs). Inside the
            # try because a `~user` segment with an embedded NUL raises
            # ValueError in expanduser itself; caught here as the same exit 2.
            spec.value = _read_once(("file", spec.path), lambda: _read_file(spec.path))
        except (OSError, ValueError):
            error(f"cannot read '{spec.path}' (from --secret {raw})")
            raise SystemExit(2)
        if not spec.value:
            error(f"the value at '{spec.path}' (from --secret {raw}) is empty")
            raise SystemExit(2)
        specs.append(spec)
    return specs


@dataclass
class CredentialSpec:
    name: str
    path: str
    raw: str
    value: bytes = b""


def _validate_credential_specs(raw_specs):
    """NAME=PATH -> CredentialSpec, every one validated up front as a usage
    error: the name must be a fleet credential (there is no other kind
    setup knows where to put), spelled in any case since GitHub matches
    secret names case-insensitively; two specs for one name would silently
    have the second win; and the file is read here, once, as both the
    readability check and the snapshot -- see _validate_secret_specs."""
    specs = []
    seen = set()
    for raw in raw_specs:
        if "=" not in raw:
            error(f"'--credential {raw}' is not NAME=PATH (missing '=')")
            raise SystemExit(2)
        name, path = raw.split("=", 1)
        name = name.upper()
        if not name:
            error(f"'--credential {raw}' has an empty NAME")
            raise SystemExit(2)
        if not path:
            error(f"'--credential {raw}' has an empty PATH")
            raise SystemExit(2)
        _require_fleet_credential(name, f"from --credential {raw}")
        if name in seen:
            error(f"'--credential {raw}' repeats an earlier --credential's NAME ({name})")
            error("-- the second would silently win; drop one of them.")
            raise SystemExit(2)
        seen.add(name)
        spec = CredentialSpec(name=name, path=path, raw=raw)
        try:
            # Expand a leading `~`/`~user` so a config credential path can use
            # it: the shell expands it on the command line before setup sees
            # it, but a path read from config.yaml never passes through a
            # shell, so `~/x` would otherwise be opened literally
            # (mikelward/repo, config-tilde). expanduser is inside the try
            # because a `~user` segment with an embedded NUL raises ValueError
            # in expanduser itself, before open() -- caught here as the same
            # contextual exit 2 rather than escaping as a traceback (Codex).
            spec.value = _read_once(("file", spec.path), lambda: _read_file(spec.path))
        except (OSError, ValueError):
            # ValueError too: a path with a NUL ("embedded null byte") or a
            # lone surrogate (UnicodeEncodeError, a ValueError subclass) can't
            # be expanded or opened, and neither is an OSError, so both would
            # otherwise escape as a traceback. `!r` keeps such a path printable
            # -- a raw surrogate would make error()'s own write raise (Codex,
            # mikelward/repo#62).
            error(f"cannot read {spec.path!r} (from --credential {raw!r})")
            raise SystemExit(2)
        if not spec.value:
            error(f"the value at '{spec.path}' (from --credential {raw}) is empty")
            raise SystemExit(2)
        specs.append(spec)
    return specs


def _require_fleet_credential(name, source):
    """Exit 2 unless `name` (already upper-cased) is a fleet credential -- the
    only kind setup knows where to place. `source` names where it came from, for
    the message. Shared by the path form (--credential / config path) and the
    config `command` form."""
    if name not in credentials.FLEET_CREDENTIALS:
        error(f"'{name}' ({source}) is not a fleet credential; those are:")
        for known in credentials.FLEET_CREDENTIALS:
            error(f"  {known} (environment '{credentials.home_environment(known)}')")
        error("For any other secret, --secret NAME[@ENV]=PATH sets it where you say.")
        raise SystemExit(2)


def _validate_credential_command_names(commands, already_supplied):
    """Exit 2 for a config `command` credential whose name is empty or not a fleet
    credential. Run up front, with the path/CLI name checks -- a malformed config
    is a usage error that must report itself before the gh preflight, not surface
    later as an auth failure or a rate-limit retry while resolving (Codex,
    mikelward/repo#68). The command itself still runs only once the run is viable
    (see _resolve_credential_commands). A name the command line already supplied is
    skipped -- it wins, and its command never runs."""
    for name in commands:
        upper = name.upper()
        if upper not in already_supplied:
            _require_fleet_credential(upper, f"config credential {name!r}")


def _resolve_credential_commands(commands, already_supplied):
    """Config `{ command: argv }` credentials resolved to CredentialSpecs by
    running each argv and taking its stdout as the value -- the command form of
    reading a file, done once up front so a failed fetch stops the run before it
    touches a repository (same as an unreadable path). `commands` is NAME -> argv
    list; a NAME in `already_supplied` (a --credential or config path won it) is
    skipped, so the command line still overrides the file.

    argv is exec'd directly (no shell), so nothing quotes or injects. A trailing
    newline is stripped: `op read` / `pass` / `bw` print `value\\n`, and a secret
    must not carry it (a PAT with a `\\n` fails auth) -- the same as `$(...)`. A
    nonzero exit, a command that will not start, or empty output is a usage error:
    the credential the run needs is not available, so it fails once here rather
    than per repository."""
    specs = []
    for name, argv in commands.items():
        upper = name.upper()
        if upper in already_supplied:
            continue  # a --credential on the command line won it: the CLI overrides the file
        _require_fleet_credential(upper, f"config credential {name!r}")
        try:
            # Capture stdout (the secret) but leave stderr inherited, so an
            # interactive resolver's unlock prompt (`op`/`bw`) and any warning
            # reach the terminal live -- capture_output would pipe stderr too and
            # a prompt behind it would look like a hang, since stdin is inherited
            # and the command is waiting on input the operator can't see. The
            # value is on stdout, so it never lands on the terminal (Codex,
            # mikelward/repo#68).
            proc = _read_once(
                ("command", *argv), lambda: subprocess.run(argv, stdout=subprocess.PIPE)
            )
        except (OSError, ValueError) as e:
            # OSError: the command could not start (not found, not executable).
            # ValueError: an argv item with an embedded NUL -- the path reader
            # catches it the same way (setup_cmd:318). Both are malformed input, a
            # usage error, not a traceback out of the run (Codex, mikelward/repo#68).
            error(f"could not run the command for credential '{name}' ({argv[0]!r}): {e}")
            raise SystemExit(2)
        if proc.returncode != 0:
            # The command's own stderr already streamed to the terminal; just name
            # which credential's fetch failed and its exit status.
            error(
                f"the command for credential '{name}' ({argv[0]!r}) failed "
                f"(exit {proc.returncode})"
            )
            raise SystemExit(2)
        value = proc.stdout.rstrip(b"\r\n")
        if not value:
            error(f"the command for credential '{name}' ({argv[0]!r}) produced no value")
            raise SystemExit(2)
        spec = CredentialSpec(name=upper, path=f"<command: {argv[0]}>", raw=f"{upper}=<command>")
        spec.value = value
        specs.append(spec)
    return specs


def _lanes_app_keys(credential_specs):
    """{numeric App id: private-key PEM bytes} from a supplied LANES_APP_ID +
    LANES_APP_PRIVATE_KEY pair, or {} when either half is absent or the id is not a
    positive integer. Both halves are required: the id names which App the key
    signs for, and a key with no id (or an id with no key) cannot mint a JWT. A
    malformed id is dropped silently here -- _plan_credentials reports it as an
    unusable pair against the repository (setup_cmd:724), which is where the
    operator sees it -- so this simply falls back to user/installations."""
    by_name = {spec.name: spec for spec in credential_specs}
    id_spec = by_name.get(credentials.LANES_APP_ID)
    key_spec = by_name.get(credentials.LANES_APP_PRIVATE_KEY)
    if not (id_spec and key_spec and id_spec.value and key_spec.value):
        return {}
    text = id_spec.value.decode(errors="replace").strip()
    if not (text.isascii() and text.isdigit() and int(text) > 0):
        return {}
    return {int(text): key_spec.value}


@dataclass
class CredentialMove:
    """One reusable workflow's credential brought into line: the
    environment writes, then -- only once every write has landed -- the
    deletions of the copies that write makes redundant. A delete never
    runs ahead of the write it depends on, or after one that failed: the
    repository copy is what keeps the workflow working until the
    environment holds the credential. `recheck` re-reads the caller
    immediately before the deletes and answers None when the plan still
    holds, else why it no longer does -- the confirmation prompt can sit
    for an arbitrary time, and a caller that went back to naming its
    secrets in that window would be left with nothing (Codex,
    mikelward/repo#13)."""

    label: str
    writes: list  # (name, environment, value, environment already exists)
    deletes: list  # (name, environment or None for the repository level)
    recheck: object = None  # () -> None | str
    # (environment, default branch) to restrict the environment to, BEFORE
    # this move's writes and deletes -- the lanes environment, when any
    # branch can reach it. Before, because a restriction that fails after
    # the write leaves the credential somewhere every branch can read it.
    # Re-read at apply time; a policy someone set meanwhile is left alone.
    restrict: object = None
    # (environment, default branch) whose policy is confirmed once more
    # AFTER the writes and before the deletes. Everything else about this
    # move is checked before the writes, which leaves the writes' own
    # window: an administrator reopening the environment there had the
    # pair written into it and the repository copies deleted behind it,
    # and the run exited 0 with the credential reachable from an untrusted
    # branch (Codex, mikelward/repo#36). The deletes are the irreversible
    # half, so they are what this gates -- the copies stay, and the run
    # says why. Never a re-restriction: a policy someone set meanwhile is
    # theirs, and this rewrites nobody's.
    shut: object = None


@dataclass
class CredentialsPlan:
    lines: list  # what the combined plan shows, one per action or fact
    moves: list  # CredentialMove, in order
    unfixed: list  # what this run cannot fix, each reason a failure at the end
    # A subset of `lines`: a --credential value the caller supplied that
    # this run did nothing with (nothing here uses it). Never gated behind
    # --verbose or a confirmation, unlike the rest of `lines` -- a
    # supplied value going nowhere, with no move to apply and so no
    # Apply-time print of its own, is exactly the silent-drop this exists
    # to prevent (Codex, mikelward/repo#13).
    always_report: list = field(default_factory=list)
    failed: bool = False  # a read failed; `lines` carries the error
    # The numeric App id to bind the `lanes` required check to, or None to
    # leave it unbound. Set only when the default branch actually publishes the
    # `lanes` status as the App AND this run was handed the App id (as the
    # LANES_APP_ID credential value), so the ruleset step can require the check
    # from that App rather than any producer of the name.
    lanes_binding: Optional[int] = None
    # Findings in `unfixed` that do not stop the `lanes` binding: a
    # credential-less `gate` step is fixed BY the binding (once `lanes` is
    # required from the App, that step's ambient check-run no longer
    # satisfies it), so holding the binding for it deadlocked the two-step
    # migration -- the pull request dropping the step waits on the binding,
    # and the binding waited on the step being gone (maintainer, 2026-12-02).
    binding_safe: list = field(default_factory=list)


def _move_signature(move):
    """What a CredentialMove changes, without the recheck that guards it."""
    return (
        move.label,
        [(name, env, value) for name, env, value, _exists in move.writes],
        list(move.deletes),
        move.restrict,
        move.shut,
    )


def _replan_credentials_after_scaffold(repo, confirmed, specs, rotate):
    """`confirmed` with its rechecks re-anchored to the default branch as
    this run's own scaffold left it.

    Only a move the fresh plan makes identically is replaced: that is the
    move the operator agreed to, now guarded against what the branch holds
    after the push rather than before it. A move that would differ keeps
    its old recheck, which then reports the change and holds the move --
    nothing runs that was not shown. A failed read or a different `lanes`
    binding keeps the whole confirmed plan for the same reason, except one
    the scaffold itself made possible: see below. New
    findings are added, so a clean exit still means a clean repository."""
    fresh = _plan_credentials(repo, specs, rotate=rotate)
    if fresh.failed:
        warn(f"{repo}: could not re-read the fleet credentials after adding the scaffold, so "
             "the plan read before it stands:")
        for line in fresh.lines:
            warn(f"  {line}")
        return confirmed
    if fresh.lanes_binding != confirmed.lanes_binding:
        # The scaffold's ci.yml publishes as the App, so its push is what
        # makes a binding possible. That one is a later run's step -- this
        # run's plan showed none, and `replace` below keeps it that way --
        # but the pair the plan did show still goes in, unless `lanes` is
        # already required from another App, or that cannot be read.
        if confirmed.lanes_binding is not None:
            return confirmed
        if _lanes_repoint_state(repo, fresh.lanes_binding) != (None, False):
            return confirmed
    by_label = {move.label: move for move in fresh.moves}
    moves = []
    for move in confirmed.moves:
        again = by_label.get(move.label)
        same = again is not None and _move_signature(again) == _move_signature(move)
        moves.append(again if same else move)
    unfixed = confirmed.unfixed + [r for r in fresh.unfixed if r not in confirmed.unfixed]
    return replace(confirmed, moves=moves, unfixed=unfixed)


def _plan_credentials(repo, specs, rotate=False):
    """Where each fleet credential is on `repo`, against where it belongs
    (repo_lib.credentials has the reasoning), and what closes the gap:

    - a credential supplied by --credential is set in its environment when
      the repository uses the workflow that reads it -- a batch, by the
      caller file `<hub>.yml`; the commit-back and screenshot workflows,
      by a job calling them -- and is otherwise left unset, with a line saying so;
    - a repository-level copy is deleted once the environment holds a
      usable credential (the PAT, or both halves of a batch's App pair),
      whether it already did or this run's write puts it there;
    - a copy for a workflow the repository does not use is deleted, at the
      repository level and in the environment alike;
    - neither a write nor a delete happens while the caller still passes
      its secrets by name: an environment secret reaches a called
      workflow only through `secrets: inherit`, so moving the credential
      out from under such a caller hands the workflow nothing -- and a
      credential the environment already holds is idle under such a
      caller, which is the same finding. That, and a credential this run
      was not given a value for, are reported as not fixed, and fail the
      run -- the point of this step is that a clean exit means the
      repository is in shape;
    - every delete is re-validated immediately before it runs (the caller
      re-read, the workflows re-listed), since the confirmation prompt can
      sit for an arbitrary time; a plan that no longer holds keeps the
      copy and fails the step;
    - the lanes App pair follows the same rules with one substitution: the
      action reads it from the job's own `environment:` declaration, not
      through `secrets: inherit`, so a publishing job (one handing the
      action `app-id`) that does not declare the `lanes` environment is
      what holds a move back; and the environment itself, when any branch
      can reach it, is restricted to the default branch after the write --
      a policy someone set by hand is reported, never rewritten;
    - "unused" is decided from the text, not from what the reader could
      parse: a credential is deleted as unused only when no workflow
      mentions its reader at all. A mention with no readable job-level
      caller (flow style, a shape the fleet does not write) is reported as
      not fixed and nothing is deleted -- the same fail-closed direction as
      the rest of this step.

    GitHub never returns a secret's value, which is why a move needs the
    value handed in: setup can delete a copy it can see, but cannot copy
    it."""
    plan = CredentialsPlan(lines=[], moves=[], unfixed=[])
    given = {spec.name: spec for spec in specs}
    try:
        repo_secrets = credentials.repository_secrets(repo)
        environments = credentials.environments(repo)
        default, texts = credentials.workflow_snapshot(repo, default_only=True)
        held = {
            env: credentials.environment_secrets(repo, environments, env)
            for env in (
                credentials.UPDATE_ENV,
                *credentials.BATCH_HUBS,
                credentials.COMMIT_ARTIFACT_ENV,
                credentials.SCREENSHOTS_ENV,
                credentials.LANES_ENV,
            )
        }
    except credentials.ReadError as e:
        plan.failed = True
        plan.lines.append(e.message)
        plan.lines += [f"  {line}" for line in (e.detail or "").splitlines()]
        return plan

    def reread():
        """The default branch's workflow texts as they are now, for a
        recheck -- default branch only, matching the plan read above: setup
        reasons about the repository and its default branch alone (see
        credentials.workflow_texts). Callers pair this with a fresh
        default-branch read to catch a repoint since the plan (the lanes
        recheck does; `now` does for the batch/commit path)."""
        return credentials.workflow_texts(repo, default_only=True)

    def guarded(check):
        """Wraps a recheck so a failed read reads as "no longer holds"
        rather than an exception out of the apply loop: a delete this
        step cannot re-validate does not happen."""

        def run():
            try:
                return check()
            except credentials.ReadError as e:
                return f"{e.message.rstrip(':')} (the plan could not be re-validated)"

        return run

    def unused(label, names, listed, env_secrets, why, recheck):
        move = CredentialMove(label=label, writes=[], deletes=[], recheck=guarded(recheck))
        for name in names:
            if name in repo_secrets:
                move.deletes.append((name, None))
                plan.lines.append(f"{label}: delete repository secret {name} -- {why}")
            if name in env_secrets:
                move.deletes.append((name, listed))
                plan.lines.append(f"{label}: delete {name} from environment '{listed}' -- {why}")
            if name in given:
                line = f"{label}: {name} not set -- {why}"
                plan.lines.append(line)
                plan.always_report.append(line)
        if move.deletes:
            plan.moves.append(move)

    def move(
        label, names, listed, env_secrets, env, caller_desc, inherits, usable, suggest, recheck,
        how=None, hint="merge a pull request that gives the calling job `secrets: inherit`", keep=True,
        superseded=lambda held: (),
    ):
        at_repo = [name for name in names if name in repo_secrets]
        in_env = [name for name in names if name in env_secrets]
        # A supplied value whose credential the environment already holds
        # is left there unless this run rotates: GitHub never returns a
        # secret's value, so rewriting it on every run would make every
        # run a change -- a prompt, a log and a line per credential on a
        # repository already in shape (SPEC.md). It still counts as held,
        # since the environment has it either way.
        kept = [
            name for name in names if name in given and name in in_env and keep and not rotate
        ]
        supplied = [name for name in names if name in given and name not in kept]
        # A credential another one replaces -- a batch hub's PAT once the
        # App pair is held -- is neither written nor kept: the hubs try the
        # App first, so the PAT only sits there until it expires, and a
        # config still listing it would otherwise rewrite it on every pass.
        drop = set(superseded(set(in_env) | set(supplied)))
        dropped_supplied = [name for name in supplied if name in drop]
        supplied = [name for name in supplied if name not in drop]
        kept = [name for name in kept if name not in drop]
        held_after = (set(in_env) | set(supplied)) - drop
        # A caller that names its secrets is a problem whenever there is
        # something the environment holds or would hold: a value to set, a
        # repository copy to delete, or a credential already sitting there
        # that such a caller can never read. `how` and `hint` name the
        # shape for a reader that is not a reusable-workflow caller.
        if inherits is not True and (supplied or at_repo or usable(set(in_env))):
            if how is None:
                how = (
                    f"{caller_desc} passes its secrets by name"
                    if inherits is False
                    else f"{caller_desc} does not call the workflow"
                )
            left = ", ".join(dict.fromkeys(supplied + at_repo))
            plan.unfixed.append(
                finding(
                    f"{label}: {how}, so a credential in the '{env}' environment would never reach it."
                    + (f" {left} left as is." if left else ""),
                    f"{hint}, then run `repo setup` again.",
                )
            )
            return
        def recheck_all():
            reason = recheck()
            if reason is not None:
                return reason
            # The destination is re-read too, whenever usability rests on
            # what the environment already holds: a delete justified by a
            # credential already there has to find it still there, since
            # the confirmation prompt can have sat while an administrator
            # removed it (Codex, mikelward/repo#13). A value supplied on
            # the command line is about to be written, so it counts; the
            # environment's own copy is what has to be re-seen.
            #
            # Not gated on the deletes: completing a half already in the
            # environment queues a write and no delete at all, so that
            # gate skipped the read for exactly the case where the other
            # half is the thing that might be gone -- setup then wrote one
            # secret, restricted the environment and exited 0 with a
            # credential that cannot authenticate (Codex,
            # mikelward/repo#36). `usable(set(supplied))` is the real
            # question either way: false means this run is relying on the
            # destination.
            if not usable(set(supplied)):
                _listed, env_now = credentials.environment_secrets(repo, credentials.environments(repo), env)
                # Without the dropped names: a PAT deleted because the App
                # replaces it must find the App still there, not itself.
                if not usable((set(env_now) | set(supplied)) - drop):
                    return f"the '{env}' environment no longer holds the credential"
            return None

        step = CredentialMove(label=label, writes=[], deletes=[], recheck=guarded(recheck_all))
        if usable(held_after):
            # Only a credential that WORKS after this run is written. Half a
            # pair does nothing in the environment except sit there, and for
            # the lanes App it sits there exposed: the caller returns early
            # on the unfixed line below, so the environment is never
            # restricted, and the supplied half lands somewhere any branch
            # can read it beside the other half still at repository level
            # (Codex, mikelward/repo#36).
            for name in supplied:
                state = "OVERWRITES an existing value" if name in in_env else "new"
                step.writes.append((name, env, given[name].value, listed is not None))
                plan.lines.append(f"{label}: set {name} in environment '{env}' ({state})")
            for name in at_repo:
                step.deletes.append((name, None))
                plan.lines.append(
                    f"{label}: delete repository secret {name} -- the '{env}' environment holds "
                    f"the credential{' once set' if supplied else ''}"
                )
            for name in kept:
                plan.lines.append(
                    f"{label}: {name} already in environment '{env}'; kept (--rotate rewrites it)"
                )
            for name in sorted(drop & set(in_env)):
                step.deletes.append((name, listed))
                plan.lines.append(
                    f"{label}: delete {name} from environment '{listed}' -- the App credential replaces it"
                )
            for name in dropped_supplied:
                line = f"{label}: {name} not set -- the App credential replaces it"
                plan.lines.append(line)
                plan.always_report.append(line)
            if not supplied and not at_repo and not kept and not (drop & set(in_env)):
                plan.lines.append(f"{label}: the credential lives in the '{env}' environment")
        else:
            flags = " ".join(f"--credential {name}=PATH" for name in suggest(held_after))
            stays = f" {', '.join(at_repo)} stays a repository secret until then." if at_repo else ""
            plan.unfixed.append(
                finding(
                    f"{label}: environment '{env}' holds no credential, so the workflow that needs it "
                    f"fails.{stays}",
                    f"run `repo setup {repo} {flags}`, or list "
                    f"{'it' if flags.count('--credential') == 1 else 'them'} in the config file "
                    f"(README) and run `repo setup` again.",
                )
            )
            for name in supplied:
                # Said whatever the verbosity, like every other supplied
                # value this run declined to use: a --credential that
                # silently did nothing is the one a reader assumes landed.
                line = (
                    f"{label}: {name} not set -- half a credential is not one, and the rest of it "
                    f"has to arrive in the same run"
                )
                plan.lines.append(line)
                plan.always_report.append(line)
        if step.writes or step.deletes:
            plan.moves.append(step)

    def settle_environment(
        label, listed, moves_before, lines_before, still_holds, usable, credential, merge_ref=()
    ):
        """Restricts the environment a credential was just planned into to the
        default branch, as part of the moves queued since `moves_before`: the
        writes and deletes run only once the environment is known to admit no
        other branch. `still_holds` re-reads the workflows for a restriction
        that is the only action; `merge_ref` names the callers a restricted
        environment would refuse. Answers False when the policy could not be
        read, which fails the plan."""

        def hold_moves(why):
            """Drops the moves queued for this credential and the plan lines
            that offered them, returning the copies that consequently stay. A
            run that cannot put the environment's door in a state it vouches
            for must not write the credential into it or delete the copies
            keeping the workflows going (Codex, mikelward/repo#36)."""
            held = plan.moves[moves_before:]
            stays = [name for step in held for name, _scope in step.deletes]
            if held:
                del plan.moves[moves_before:]
                del plan.lines[lines_before:]
            for name in [write[0] for step in held for write in step.writes]:
                # Said whatever the verbosity, like every other supplied value
                # this run declined to use: a --credential that silently did
                # nothing is the one a reader assumes landed.
                line = f"{label}: {name} not set -- {why}"
                plan.lines.append(line)
                plan.always_report.append(line)
            return stays

        written_here = any(m.writes for m in plan.moves[moves_before:])
        if listed is None and not written_here:
            # No environment, and this run creates none: the missing
            # credential is already reported above, and there is nothing to
            # restrict yet.
            return True
        if listed is None:
            policy = "open"  # an environment this run creates admits every branch
            env = label
        else:
            env = listed
            try:
                policy = credentials.environment_branch_policy(repo, listed)
            except credentials.ReadError as e:
                # A door this run cannot read is one it cannot vouch for, and
                # `plan.failed` is only reported at the END of the apply -- the
                # moves run first, so a forced run wrote the pair into an
                # environment nobody had established was shut and deleted the
                # repository copies behind it (Codex, mikelward/repo#36).
                stays = hold_moves(
                    f"the '{env}' environment's branch policy could not be read, so this run cannot "
                    f"tell which branches reach it"
                )
                plan.failed = True
                plan.lines.append(e.message)
                plan.lines += [f"  {line}" for line in (e.detail or "").splitlines()]
                if stays:
                    plan.lines.append(
                        f"{label}: {', '.join(stays)} stays a repository secret until the policy can be read"
                    )
                return False
        wrong = credentials.branch_policy_verdict(policy, default)

        def still_trusted(recheck):
            """`recheck`, and then the environment's branch policy again. The
            policy is the one input a run whose policy was already right never
            reads twice: a restriction carries its own apply-time re-read, and
            `move`'s destination read asks what the environment holds, not who
            may enter it. So an administrator opening the environment while
            the prompt sat let the apply write the pair in and delete the
            repository copies, exiting 0 with the credential reachable from an
            untrusted branch (Codex, mikelward/repo#36). Composed onto the
            move's own recheck rather than folded into `still_holds`, which
            answers for the workflows and is asked on paths that touch no
            environment; `recheck` runs first, so the default branch this
            compares against is one it has already confirmed."""

            def run():
                reason = recheck()
                if reason is not None:
                    return reason
                wrong_now = credentials.branch_policy_verdict(
                    credentials.environment_branch_policy(repo, env), default
                )
                return None if wrong_now is None else f"environment '{env}' now {wrong_now}"

            return guarded(run)

        def still_open(recheck):
            """`recheck`, and then that the environment still admits every
            branch: a merge-ref caller's credential moves only into one that
            does, and is stranded if someone restricts it meanwhile."""

            def run():
                reason = recheck()
                if reason is not None:
                    return reason
                if listed is None:
                    return None
                if credentials.environment_branch_policy(repo, env) != "open":
                    return f"environment '{env}' changed its branch policy since the plan was built"
                return None

            return guarded(run)

        if merge_ref:
            # A caller that runs on a pull request's merge ref is refused by an
            # environment that admits only the default branch, its job failing
            # before a step runs -- so the restriction waits until the caller
            # moves off that event, and the credential is not taken away from
            # it meanwhile.
            ran = (
                f"{credentials.workflow_labels(merge_ref)} runs on {credentials.MERGE_REF_RUNS}, which an "
                f"environment restricted to '{default}' refuses"
            )
            if policy == "open":
                for step in plan.moves[moves_before:]:
                    step.recheck = still_open(step.recheck)
                plan.unfixed.append(
                    finding(
                        f"{label}: environment '{env}' not restricted to '{default}': {ran}.",
                        "merge a pull request that runs it on another event, then run `repo setup` again.",
                    )
                )
                return True
            if wrong is not None and policy != []:
                # Whether the caller's ref is among the ones someone let in
                # is not told apart here, so nothing moves behind it.
                stays = hold_moves(f"the '{env}' environment's policy may not admit the workflow that reads it")
                plan.unfixed.append(
                    finding(
                        f"{label}: environment '{env}' {wrong}, and {ran}."
                        + (f" {', '.join(stays)} stays as is until this is fixed." if stays else ""),
                        f"merge a pull request that runs it on another event, restrict the environment "
                        f"to '{default}' in the repository's settings (setup doesn't change a policy "
                        f"someone set), then run `repo setup` again.",
                    )
                )
                return True
            stays = hold_moves(f"{ran}, so it would never read the credential there")
            plan.unfixed.append(
                finding(
                    f"{label}: {ran}, so a credential in '{env}' never reaches it."
                    + (f" {', '.join(stays)} stays as is." if stays else ""),
                    "merge a pull request that runs it on another event, then run `repo setup` again.",
                )
            )
            return True

        if wrong is None:
            plan.lines.append(f"{label}: environment '{env}' admits only the trusted base branch")
            for step in plan.moves[moves_before:]:
                step.recheck = still_trusted(step.recheck)
                step.shut = (env, default)
        elif credentials.restrictable(policy):
            plan.lines.append(
                f"{label}: restrict environment '{env}' to branch '{default}' -- it {wrong}, so a "
                f"same-repo pull request's push-triggered workflow reads {credential} too"
            )
            # Re-validated like a delete: when the environment already holds
            # the pair, this is the only apply-time action, and a workflow that
            # stopped publishing while the prompt sat would leave it restricting
            # an environment nothing justifies any more (Codex, mikelward/repo#36).
            #
            # Carried by THIS run's own move where it made one, rather than
            # appended beside it. The apply loop runs moves in order and
            # restricts before a move's writes and deletes, so two moves cannot
            # express "shut the environment first": the writes move would run
            # first, and a restriction that then failed would leave the pair in
            # an environment any branch can enter -- the exposure this
            # placement exists to close, created by the run closing it (Codex,
            # mikelward/repo#36).
            mine = plan.moves[moves_before:]
            for step in mine:
                step.shut = (env, default)
            if mine:
                mine[-1].restrict = (env, default)
            else:

                def still_holds_the_pair():
                    # The standalone move writes and deletes nothing, so
                    # `move`'s own destination re-read never runs for it -- and
                    # a recheck that asks only what the workflows say would
                    # restrict an environment an administrator emptied while
                    # the prompt sat, then exit 0 while a fresh plan and audit
                    # both report no usable credential (Codex,
                    # mikelward/repo#36). The restriction itself is harmless;
                    # reporting the repository as in shape is not.
                    reason = still_holds()
                    if reason is not None:
                        return reason
                    _listed, env_now = credentials.environment_secrets(
                        repo, credentials.environments(repo), env
                    )
                    if not usable(set(env_now)):
                        return f"the '{env}' environment no longer holds the credential"
                    return None

                plan.moves.append(
                    CredentialMove(
                        label=label,
                        writes=[],
                        deletes=[],
                        recheck=guarded(still_holds_the_pair),
                        restrict=(env, default),
                        shut=(env, default),
                    )
                )
        else:
            # The environment is shut before the credential goes into it, and
            # this one cannot be shut at all: the policy is somebody's choice
            # and is not rewritten, so it keeps admitting a branch this cannot
            # trust. So the move this run queued is dropped rather than applied
            # beside the finding -- writing the pair here would put the whole
            # App credential where such a branch reads it, which is the
            # exposure the placement exists to close, and the deletes would
            # then leave it only there. The same hold as a restriction that
            # fails; the difference is only that this one is known at plan
            # time, so the plan never offers the writes at all (Codex,
            # mikelward/repo#36).
            stays = hold_moves(
                f"the '{env}' environment admits a branch this cannot trust, and the credential is "
                f"not placed where such a branch reads it"
            )
            plan.unfixed.append(
                finding(
                    f"{label}: environment '{env}' {wrong}."
                    + (f" {', '.join(stays)} stays a repository secret until this is fixed." if stays else ""),
                    f"restrict it to '{default}' in the repository's environment settings (setup "
                    f"doesn't change a policy someone set), then run `repo setup` again.",
                )
            )
        return True

    def settle(label, names, prefix, listed, env_secrets, env, usable, suggest, superseded=lambda held: ()):
        """Plans one reusable workflow's credentials from every workflow that
        calls it from a job, whatever the file is named -- the fleet names a
        batch's caller `<hub>.yml`, but GitHub runs any name, and a second
        caller under another name would be stranded by a delete the named
        one justifies (Codex, mikelward/repo#13). A workflow that mentions
        it in a shape the reader cannot resolve is "cannot tell", and holds
        everything back."""
        found = credentials.callers(texts, prefix)
        unread = credentials.unread_mentions(texts, prefix)
        mentioned = prefix if isinstance(prefix, str) else credentials.workflow_name(prefix)
        if unread:
            plan.unfixed.append(
                finding(
                    f"{label}: {credentials.workflow_labels(unread)} mentions {mentioned} in a shape "
                    f"this cannot read as a caller, so whether it uses the credential cannot be told. "
                    f"Nothing is set or deleted.",
                    "merge a pull request that calls it with a job-level `uses:`, then run `repo "
                    "setup` again. If it doesn't use the credential, delete the mention instead.",
                )
            )
            return

        merge_ref = credentials.merge_ref_callers(texts, prefix)

        def now():
            """(reason, callers, merge-ref callers) as the workflows read now,
            for a recheck."""
            texts_now = reread()
            # reread reads the default branch only, so a repoint since the plan
            # would leave this recheck reading the FORMER default and missing a
            # caller on the NEW one -- deleting a credential it uses. Confirm
            # the default has not moved, the same check the lanes recheck makes
            # (Codex, mikelward/repo#55).
            default_now = credentials.default_branch(repo)
            if default_now != default:
                return f"the default branch is now '{default_now}', not '{default}'", {}, []
            callers_now = credentials.callers(texts_now, prefix)
            merge_ref_now = credentials.merge_ref_callers(texts_now, prefix)
            if credentials.unread_mentions(texts_now, prefix):
                return (
                    f"a workflow now mentions {mentioned} in a shape this cannot read as a caller",
                    callers_now,
                    merge_ref_now,
                )
            return None, callers_now, merge_ref_now

        if not found:
            # Nothing calls the workflow, but one that reads a secret itself
            # still uses it: this neither deletes nor places it.
            naming = credentials.workflows_naming(texts, names)
            if naming:
                reads = f"{credentials.workflow_labels(naming)} reads the credential directly"
                for name in names:
                    if name in given:
                        line = f"{label}: {name} not set -- {reads}, so it is left as is"
                        plan.lines.append(line)
                        plan.always_report.append(line)
                    elif name in repo_secrets or name in env_secrets:
                        plan.lines.append(f"{label}: {name} kept -- {reads}")
                return

            def still_unused():
                naming_now = credentials.workflows_naming(reread(), names)
                if naming_now:
                    return f"{credentials.workflow_labels(naming_now)} now reads one of them"
                reason, callers_now, _merge_ref_now = now()
                if reason is None and callers_now:
                    reason = (
                        f"{credentials.workflow_labels(sorted(callers_now))} "
                        "appeared since the plan was built"
                    )
                return reason

            unused(
                label,
                names,
                listed,
                env_secrets,
                f"no workflow here calls {credentials.workflow_name(prefix)}, so nothing uses it",
                still_unused,
            )
            return

        def still_inherits():
            reason, callers_now, merge_ref_now = now()
            if reason is not None:
                return reason
            if set(callers_now) != set(found):
                return (
                    f"the callers changed since the plan was built "
                    f"({credentials.workflow_labels(sorted(callers_now)) or 'none'} now)"
                )
            naming = sorted(name for name, inherits in callers_now.items() if not inherits)
            if naming:
                return (
                    f"{credentials.workflow_labels(naming)} no longer passes "
                    "`secrets: inherit`"
                )
            if merge_ref_now != merge_ref:
                return (
                    f"the callers running on {credentials.MERGE_REF_RUNS} changed since the plan was built "
                    f"({credentials.workflow_labels(merge_ref_now) or 'none'} now)"
                )
            return None

        failing = sorted(name for name, inherits in found.items() if not inherits)
        moves_before, unfixed_before, lines_before = len(plan.moves), len(plan.unfixed), len(plan.lines)
        move(
            label,
            names,
            listed,
            env_secrets,
            env,
            credentials.workflow_labels(failing or sorted(found)),
            not failing,
            usable,
            suggest,
            still_inherits,
            superseded=superseded,
        )
        if len(plan.unfixed) > unfixed_before:
            # Nothing usable is in the environment after this run, or no
            # caller could read it there: settled with the credential.
            return
        settle_environment(
            label, listed, moves_before, lines_before, still_inherits, usable, "the credential", merge_ref
        )

    # The batches' shared pair. Missing, it is a finding only where a batch
    # that reads it runs: elsewhere the hub's own names still serve.
    label = credentials.UPDATE_ENV
    listed, env_secrets = held[label]
    in_reach = {*given, *repo_secrets, *env_secrets}
    if credentials.update_required(texts) or in_reach & set(credentials.UPDATE_CREDENTIALS):
        settle(
            label,
            credentials.UPDATE_CREDENTIALS,
            credentials.UPDATE_WORKFLOWS,
            listed,
            env_secrets,
            listed or label,
            credentials.update_usable,
            lambda held_after: [n for n in credentials.UPDATE_CREDENTIALS if n not in held_after],
        )

    for hub in credentials.BATCH_HUBS:
        pat, app_id, app_key = names = credentials.batch_credentials(hub)
        listed, env_secrets = held[hub]

        if hub in credentials.SHARED_HUBS:
            # The hub reads the shared pair, so its own names are strays --
            # unless a workflow here reads one directly.
            def still_unnamed(names=names):
                naming_now = credentials.workflows_naming(reread(), names)
                default_now = credentials.default_branch(repo)
                if default_now != default:
                    return f"the default branch is now '{default_now}', not '{default}'"
                return f"{credentials.workflow_labels(naming_now)} now reads one of them" if naming_now else None

            naming = credentials.workflows_naming(texts, names)
            if not naming:
                why = f"{hub} reads {' and '.join(credentials.UPDATE_CREDENTIALS)} instead"
                unused(hub, names, listed, env_secrets, why, still_unnamed)
            elif any(name in repo_secrets or name in env_secrets or name in given for name in names):
                plan.unfixed.append(
                    finding(
                        f"{hub}: {credentials.workflow_labels(naming)} still reads the hub's own "
                        f"credential. {', '.join(names)} left as is.",
                        f"merge a pull request that makes it read "
                        f"{' and '.join(credentials.UPDATE_CREDENTIALS)} from the "
                        f"'{credentials.UPDATE_ENV}' environment, then run `repo setup` again.",
                    )
                )
            continue

        # One pair for every batch: the shared one stands in for this hub's
        # own names, unless the operator still supplies any of those: an id
        # and a key from two Apps authenticate as neither, so the pair is
        # never half filled. A half the environment already holds stays
        # there without --rotate, so it holds the pair back the same way.
        if (
            credentials.callers(texts, credentials.hub_workflow(hub))
            and credentials.update_usable(given)
            and not any(name in given for name in names)
            and (rotate or (app_id in env_secrets) == (app_key in env_secrets))
        ):
            given[app_id] = given[credentials.UPDATE_APP_ID]
            given[app_key] = given[credentials.UPDATE_APP_PRIVATE_KEY]

        def suggest(held_after, app_id=app_id, app_key=app_key):
            # The other half of a pair the environment already holds half
            # of; otherwise the shared pair, which serves every batch.
            if app_id in held_after and app_key not in held_after:
                return [app_key]
            if app_key in held_after and app_id not in held_after:
                return [app_id]
            return list(credentials.UPDATE_CREDENTIALS)

        settle(
            hub,
            names,
            credentials.hub_workflow(hub),
            listed,
            env_secrets,
            listed or hub,
            lambda held_after, hub=hub: credentials.usable(held_after, hub),
            suggest,
            lambda held, pat=pat, app_id=app_id, app_key=app_key: (
                (pat,) if app_id in held and app_key in held else ()
            ),
        )

    token = credentials.COMMIT_ARTIFACT_TOKEN
    label = credentials.COMMIT_ARTIFACT_ENV
    listed, env_secrets = held[label]
    settle(
        label,
        (token,),
        credentials.COMMIT_ARTIFACT_WORKFLOW,
        listed,
        env_secrets,
        listed or label,
        lambda held_after: token in held_after,
        lambda held_after: [token],
    )

    label = credentials.SCREENSHOTS_ENV
    listed, env_secrets = held[label]
    settle(
        label,
        credentials.SCREENSHOTS_CREDENTIALS,
        credentials.SCREENSHOTS_WORKFLOW,
        listed,
        env_secrets,
        listed or label,
        credentials.screenshots_usable,
        lambda held_after: [n for n in credentials.SCREENSHOTS_CREDENTIALS if n not in held_after],
    )

    # The lanes App pair. An action step, not a called workflow: the
    # secret reaches it through the job's `environment:` declaration, so
    # a publishing job without one is the equivalent of a caller naming
    # its secrets, and holds the move back the same way. The environment
    # is settled too -- see CredentialMove.restrict.
    app_id, app_key = credentials.LANES_APP_ID, credentials.LANES_APP_PRIVATE_KEY
    label = credentials.LANES_ENV
    action = credentials.LANES_ACTION
    listed, env_secrets = held[label]
    # A supplied App id must be a positive integer -- it is both the secret
    # value the pair authenticates with and the `integration_id` the check is
    # bound to. A non-decimal one (a mis-pointed --credential file, say), or 0
    # (which `_bind_checks` would drop as falsey), would otherwise be written
    # as the credential while the binding is silently omitted, exiting 0 with
    # `lanes` unbound (Codex, mikelward/repo#52). Refuse the pair instead, so
    # the malformed value is neither placed nor allowed to skip the binding.
    if app_id in given and given[app_id].value:
        _supplied_app_id = given[app_id].value.decode(errors="replace").strip()
        if not (_supplied_app_id.isascii() and _supplied_app_id.isdigit() and int(_supplied_app_id) > 0):
            plan.unfixed.append(
                finding(
                    f"{label}: the supplied {app_id} is not a positive integer App id, so the pair "
                    f"cannot authenticate as the App or bind the `{credentials.LANES_CHECK}` check. "
                    f"{app_id}, {app_key} left as is.",
                    f"correct {app_id} where you supply it (--credential or the config file), then run "
                    f"`repo setup` again.",
                )
            )
            return plan
    publishers = credentials.lanes_publishers(texts)
    unread = credentials.lanes_unread(texts)
    incomplete = credentials.lanes_incomplete(texts)
    foreign = credentials.lanes_foreign(texts)
    if foreign:
        # The step authenticates as an App this tool does not manage: the
        # fleet pair is not what publishes here, so moving it would claim
        # a placement that changes nothing, and deleting it as unused is
        # the destructive half of the same misreading (Codex,
        # mikelward/repo#36).
        plan.unfixed.append(
            finding(
                f"{label}: {credentials.workflow_labels(foreign)} hands {action} `app-id` and "
                f"`app-private-key` from secrets that are not {app_id} and {app_key}, so it publishes "
                f"as an App this tool does not manage. {app_id}, {app_key} left as is.",
                f"merge a pull request that hands it {app_id} and {app_key}, then run `repo setup` again.",
            )
        )
        return plan
    if incomplete:
        # A step handing the action half the pair publishes nothing and is
        # not the ambient pattern: the pair is neither unused nor safely
        # moved for it. Held as is until the step takes both inputs.
        plan.unfixed.append(
            finding(
                f"{label}: {credentials.workflow_labels(incomplete)} hands {action} one of `app-id` and "
                f"`app-private-key` without the other, so the step cannot authenticate as the App. "
                f"{app_id}, {app_key} left as is.",
                "merge a pull request that hands it both, then run `repo setup` again.",
            )
        )
        return plan
    if unread:
        plan.unfixed.append(
            finding(
                f"{label}: {credentials.workflow_labels(unread)} mentions {action} in a shape this "
                f"cannot read as a step, so whether it uses the App credential cannot be told. Nothing "
                f"is set or deleted.",
                "merge a pull request that writes it as a step-level `uses:`, then run `repo setup` "
                "again. If it doesn't use the credential, delete the mention instead.",
            )
        )
        return plan
    indirect = credentials.lanes_indirect(texts)
    if indirect:
        # The pair is named where no step this reader can see takes it --
        # a local composite action is the shape that does it, and its own
        # `action.yml` is a file this reads none of. Cannot tell, so
        # nothing moves: deleting all four copies as unused broke the
        # publisher and lost the values, which GitHub never gives back
        # (Codex, mikelward/repo#36).
        plan.unfixed.append(
            finding(
                f"{label}: {credentials.workflow_labels(indirect)} names {app_id} or {app_key} with no "
                f"{action} step this can read taking them (a local composite action's own `action.yml` "
                f"isn't read), so whether the credential is used there cannot be told. Nothing is moved "
                f"or deleted.",
                f"merge a pull request that hands them to a {action} step in the workflow itself, then "
                f"run `repo setup` again.",
            )
        )
        return plan

    rested_state = credentials.lanes_state(texts, repo)
    # How each field of that state reads when it is the one that moved. The
    # comparison is wholesale (see `credentials.lanes_state`); this is only
    # the wording, so a reason names what changed rather than "something".
    changed_reason = {
        "unread": lambda now: f"a workflow now mentions {action} in a shape this cannot read as a step",
        "indirect": lambda now: (
            f"a workflow now names {app_id} or {app_key} with no {action} step this can read taking them"
        ),
        "called workflows": lambda now: (
            f"{credentials.workflow_labels(list(now)) or 'a workflow'} now calls a reusable workflow "
            f"this cannot read"
        ),
        "incomplete": lambda now: (
            f"a workflow now hands {action} one of the two App inputs without the other"
        ),
        "foreign": lambda now: (
            f"{credentials.workflow_labels(list(now))} now hands {action} an App credential that is "
            f"not {app_id} and {app_key}"
        ),
        "publishers": lambda now: (
            f"the publishing workflows changed since the plan was built "
            f"({credentials.workflow_labels([name for name, _ in now]) or 'none'} now)"
        ),
        "status publishers": lambda now: (
            f"the workflows publishing the `{label}` status as the App changed since the plan was "
            f"built ({credentials.workflow_labels(list(now)) or 'none'} now)"
        ),
        "ambient gate": lambda now: (
            f"the workflows running {action} in `gate` mode with no App credential changed since "
            f"the plan was built ({credentials.workflow_labels(list(now)) or 'none'} now)"
        ),
    }

    def lanes_changed():
        """Why the workflows no longer say what the plan rested on, or None.

        Every fact either command reads, compared as one value. Enumerating
        them by hand is what has to be got right every time, and twice was
        not: a mode that stopped publishing, then a step wired to another
        App, each passed a recheck that only asked after the names (Codex,
        mikelward/repo#36).

        The default branch is confirmed AFTER that read rather than before,
        so the two are one snapshot. Which branch's copies count as the
        default's is what a rename moves -- and a name checked FIRST then
        agreed while the state came from the new branch, so the run went on
        to restrict the environment to the old name: the real default shut
        out, the stale one let in. Confirming the name last catches the
        rename whichever side of the read it lands on, since a rename
        before it is what this read then reports (Codex,
        mikelward/repo#36). `workflow_texts` also names the branch it was
        given rather than letting the API resolve "the default", so a
        rename before the read is a 404 there too rather than another
        branch's copies filed as this one's. A rename after every read is
        nobody's to catch without a transaction, and the next run
        replans."""
        state_now = credentials.lanes_state(reread(), repo)
        default_now = credentials.default_branch(repo)
        if default_now != default:
            return f"the default branch is now '{default_now}', not '{default}'"
        for field, rested in rested_state.items():
            if state_now[field] != rested:
                return changed_reason[field](state_now[field])
        return None

    # A pair handed in on this run via --credential is an explicit instruction
    # to place it, even where nothing publishes as the App yet: provisioning
    # ahead of a consumer's workflow migration, since the init/finalize jobs
    # cannot authenticate until the pair is already in the environment. So a
    # supplied pair does not take the unused path below -- that path deletes env
    # copies and declines to set a supplied value, and would turn
    # `repo setup --credential` into a no-op or a delete of a value GitHub never
    # returns. The unused path is for a stray the operator did NOT supply
    # (Codex, mikelward/repo#50).
    supplied_pair = [name for name in (app_id, app_key) if name in given]
    if not publishers:
        # Only where there is something to lose. Every repository here
        # calls some reusable workflow, so raising this wherever one
        # appears would report a credential that is not present on most of
        # them -- noise on the many to protect the few, and `unused` has
        # nothing to delete when no copy exists anyway.
        at_repo = [n for n in (app_id, app_key) if n in repo_secrets]
        at_stake = [n for n in (app_id, app_key) if n in repo_secrets or n in env_secrets or n in given]
        called = credentials.lanes_called_workflows(texts, repo) if at_stake else []
        if called and (not supplied_pair or at_repo):
            # A job-level `uses:` this reader cannot follow can hold the
            # lanes step that publishes: the caller names neither the
            # action nor either secret, so every reader came back empty and
            # the pair was deleted as unused -- the called workflow broken
            # and the values gone (Codex, mikelward/repo#36).
            #
            # For an UNSUPPLIED pair, hold whatever copies exist: the unused
            # path below would otherwise delete a provisioned environment
            # pair too, the irreversible foot-gun this change exists to close.
            # For a SUPPLIED pair, hold only when a REPOSITORY copy exists to
            # be stranded: such a call forwards this repository's repo/org
            # secrets (via `secrets: inherit` or a secrets mapping), which is
            # where an external workflow reads them, so writing the pair into
            # the environment and deleting those copies would strand it. With
            # no repository copy, placement strands nothing, so a supplied
            # pair provisions freely even beside a forwarding call (Codex,
            # mikelward/repo#51).
            plan.unfixed.append(
                finding(
                    f"{label}: {credentials.workflow_labels(called)} calls a reusable workflow this "
                    f"cannot read, which may be what publishes. {app_id}, {app_key} left as is.",
                    f"merge a pull request that runs {action} in a workflow of this repository, then "
                    f"run `repo setup` again. If nothing here uses {app_id} and {app_key}, delete them "
                    f"in the repository's settings.",
                )
            )
            for name in supplied_pair:
                extra = (
                    f"{label}: {name} not set -- a reusable workflow this cannot read may forward "
                    f"the pair, so the repository copies are kept rather than moved"
                )
                plan.lines.append(extra)
                plan.always_report.append(extra)
            return plan

        if not supplied_pair:
            # The same whole-state comparison, the default branch included:
            # the plan rested on there being no publisher AND nothing held
            # back by a finding, and a delete is what it authorizes, so any
            # of those moving refuses -- a rename among them, since which
            # copies count as the default's is what "no publisher" was read
            # from.
            still_no_publisher = lanes_changed

            unused(
                label,
                (app_id, app_key),
                listed,
                env_secrets,
                f"no workflow here publishes the lanes status as the App (a {action} step taking "
                f"`app-id`), so nothing uses it",
                still_no_publisher,
            )
            return plan
        # Supplied, no reusable-call risk: fall through to the placement and
        # environment-restriction path below, provisioning ahead of the
        # workflow migration.

    # Only the default branch's publishers hold the move back. A branch copy
    # of a publishing workflow runs from its branch, which the restricted
    # environment shuts out whether or not the job declares it -- so it
    # loses the credential either way, and keeping the repository copy for
    # its sake leaves the pair exposed to exactly that branch's
    # push-triggered run, the hole the move closes (Codex,
    # mikelward/repo#36). The publishing that the credential exists for
    # runs under `pull_request_target` from the default branch's copy.
    on_default = credentials.on_default_branch

    undeclared = sorted(name for name, declares in on_default(publishers).items() if not declares)
    if not publishers:
        # Reached only with a supplied pair (the guard above returns for an
        # unsupplied one): nothing publishes as the App yet, and the operator
        # has handed the credential in to provision ahead of the consumer's
        # workflow migration. Place and restrict it now so the init/finalize
        # jobs can authenticate once that workflow lands; `move` below writes
        # the supplied value because `undeclared` is empty, so `inherits` is
        # True and no by-name-caller objection applies.
        plan.lines.append(
            f"{label}: no workflow here publishes the lanes status as the App yet; placing the "
            f"supplied credential in the '{listed or label}' environment for the migration"
        )
    elif not on_default(publishers):
        # A publisher only on a branch -- the pull request adopting lanes,
        # ordinarily -- keeps the pair, as a branch-only batch caller keeps
        # its credential (Codex, mikelward/repo#13): the move and the
        # restriction are what it needs once merged, and until then nothing
        # publishes. Said, so a success here is not read as a publisher
        # already reaching the credential (Codex, mikelward/repo#36).
        plan.lines.append(
            f"{label}: no workflow on the default branch publishes the lanes status as the App; "
            f"{credentials.workflow_labels(sorted(publishers))} does from a branch, which reaches "
            f"the environment once merged -- the pair is kept for it"
        )

    # Everything the workflows say and the branch they were read against,
    # compared whole: what a run applies has to be the plan it showed, and
    # each fact left out of this comparison was one the run went on to
    # apply over. Held back rather than fixed up in place -- the next run
    # replans against what is there now, places what it can, and says the
    # rest.
    still_declares = lanes_changed

    def suggest(held_after):
        return [name for name in (app_id, app_key) if name not in held_after] or [app_id, app_key]

    moves_before = len(plan.moves)
    unfixed_before = len(plan.unfixed)
    lines_before = len(plan.lines)
    move(
        label,
        (app_id, app_key),
        listed,
        env_secrets,
        listed or label,
        credentials.workflow_labels(undeclared or sorted(on_default(publishers)) or sorted(publishers)),
        not undeclared,
        credentials.lanes_usable,
        suggest,
        guarded(still_declares),
        how=(
            f"{credentials.workflow_labels(undeclared)} publishes the lanes status as the App "
            f"from a job that does not declare `environment: {label}`"
        ),
        hint=f"merge a pull request that gives every job taking `app-id` `environment: {label}`",
        # The supplied id is also what `lanes` gets bound to, so a pair the
        # environment holds is kept only when the binding already names
        # that App: the binding then already agrees with whatever pair is
        # there. Anywhere else, keeping it could leave the environment
        # authenticating as one App while the ruleset requires another --
        # every merge blocked (Codex, mikelward/repo#107) -- so the pair is
        # written as before and the binding follows it.
        #
        # With no publisher at all the pair is kept too: nothing reads it,
        # and nothing binds `lanes` to the App until a workflow publishes
        # as it. The first run after one does finds the check unbound, so
        # it writes the supplied pair before the binding follows. Without
        # this, a repository waiting on that migration rewrote the pair on
        # every run and never settled at "nothing to change".
        keep=not publishers or _lanes_bound_to(repo, given.get(app_id)),
    )
    if len(plan.unfixed) > unfixed_before:
        # The move refused -- a publisher without the environment, or no
        # value to set: the credential is stranded or missing, and the
        # environment's policy is settled with it, not around it.
        return plan
    if not settle_environment(
        label,
        listed,
        moves_before,
        lines_before,
        still_declares,
        credentials.lanes_usable,
        "the App credential",
    ):
        return plan
    if on_default(publishers) and rested_state["ambient gate"]:
        for ambient in credentials.ambient_gate_findings(on_default(texts)):
            plan.unfixed.append(ambient)
            plan.binding_safe.append(ambient)
    if on_default(publishers) and not rested_state["status publishers"]:
        # The pair reaches only `classify` steps: the generated lane has
        # its credential, and the required `lanes` status is still posted
        # by the ambient check-run -- the fallback mikelward/lanes's README
        # calls "defeating the whole mechanism with no error to notice it
        # by". The credential is placed and the environment settled either
        # way, since classify needs both; what is left is the caller's own
        # (Codex, mikelward/repo#36).
        plan.unfixed.append(credentials.classify_only_finding(sorted(on_default(publishers))))

    # Bind the `lanes` required check to the App once the default branch
    # actually publishes the status as the App -- until then any producer of
    # the name counts, so that a same-repo pull request cannot mint its own
    # `lanes` status via the ambient token and satisfy the gate. The id comes
    # from the LANES_APP_ID value this run was handed (the same number the
    # workflow authenticates with); without it a NEW binding cannot be
    # established -- an existing one is preserved by the ruleset step -- so the
    # bind waits for a run that supplies the credential.
    #
    # This only records the id to bind to; the binding itself is written by a
    # SECOND ruleset update, after this run's credential move has settled the
    # pair (see _run). Binding in the ruleset step, which runs before the
    # moves, would leave `lanes` required from an App the workflow cannot
    # authenticate as if a later move failed -- blocking every merge (Codex,
    # mikelward/repo#52). The App can only have published after an earlier run
    # placed the pair, so requiring the App to have reported (apply_ruleset's
    # never-reported guard) also keeps this to the natural two-run cadence:
    # one run places the pair, a later one binds.
    # Accepted, rerun-converging window (maintainer, 2026-09-10; see TODO
    # "Accepted: rerun-converging windows in the split credential/binding
    # mechanism"). If a run supplies only LANES_APP_ID (not the key) while the
    # environment already holds both names, the move overwrites just the id and
    # keeps the old key, and this still records a binding to the new App -- a
    # mismatched pair the App cannot authenticate with until a rerun supplies
    # both halves. setup cannot detect it: GitHub never returns a secret's
    # value, so it cannot tell whose key the environment holds. Left as an
    # operator-slip window a rerun with the full pair converges; the class-
    # deleting fix (atomic credential+binding, or a two-write design that never
    # leaves publisher != required) is a tracked follow-up (Codex,
    # mikelward/repo#52).
    status_pubs = credentials.lanes_status_publishers(credentials.on_default_branch(texts))
    if status_pubs and app_id in given and given[app_id].value:
        supplied_id = given[app_id].value.decode(errors="replace").strip()
        if supplied_id.isdigit():
            # A GitHub App id is numeric; the ruleset's integration_id is a
            # number, so bind to the int, not the file's text.
            plan.lanes_binding = int(supplied_id)

    return plan


def _lanes_bound_to(repo, spec):
    """Whether the default branch's effective rules already require `lanes`
    from the App whose id `spec` (a supplied LANES_APP_ID) holds. False when
    nothing was supplied, the id is not a number, or the rules cannot be
    read: each of those falls back to writing the pair, which is what every
    run did before a kept credential existed."""
    if spec is None or not spec.value:
        return False
    text = spec.value.decode(errors="replace").strip()
    if not text.isdigit():
        return False
    try:
        for rule in rules.effective_rules(repo, credentials.default_branch(repo)):
            if rule.get("type") != "required_status_checks":
                continue
            for entry in (rule.get("parameters") or {}).get("required_status_checks") or []:
                if (
                    entry.get("context") == credentials.LANES_CHECK
                    and str(entry.get("integration_id")) == text
                ):
                    return True
    except (rules.RulesetError, credentials.ReadError):
        return False
    return False


def _bind_checks(checks, lanes_binding):
    """`checks` with the `lanes` entry bound to the App when lanes_binding is
    a numeric id, else the names untouched. Only the ruleset step reads this;
    every other step in setup_cmd keeps reasoning over the bare names, since a
    scaffold pull request publishes a check by name regardless of what App the
    ruleset binds it to."""
    if not lanes_binding:
        return list(checks)
    return [
        (credentials.LANES_CHECK, lanes_binding) if c == credentials.LANES_CHECK else c
        for c in checks
    ]


def _binding_app_will_cover(repo, repo_owner, app_id, app_plans):
    """`(covers, rests_on_slug)`: whether the App `app_id` covers `repo` --
    now, or by the time the binding is written -- and, when the answer
    rests on a planned `--app` ADD rather than on coverage it already has,
    that plan's slug. A caller applying the plan re-checks THAT step alone:
    the coverage it was promised is the one that step delivers, and an
    unrelated `--app` slug failing says nothing about it (Codex,
    mikelward/repo#70). The binding's coverage precondition (see the Apply
    section) is enforced AFTER the --app step, so an App this run is about to
    add to the repo (`app_plans`) will cover it by then even if it does not
    yet. The dry-run previews this so `--dry-run`'s exit status matches the
    real run rather than pessimistically flagging a plan that would succeed
    (Codex, mikelward/repo#52). Raises gh.GhError (can't-tell) rather than
    guessing on a read failure, exactly as app_covers_repo does."""
    if apps.app_covers_repo(repo_owner, app_id, repo):
        return True, None
    # A planned --app step covers it too, but only a fresh ADD: this run adds
    # the repo to an existing (active) installation, so it covers by binding
    # time. An ALREADY_MEMBER/ALREADY_ALL verdict is NOT taken as coverage here
    # -- app_covers_repo above already returned False for this App, so an
    # "already covers" plan can only mean the installation is suspended (or a
    # read raced), which does not cover (Codex, mikelward/repo#52). Match plans
    # by slug: an App not installed on the owner at all has no slug (and --app
    # only adds a repo to an existing installation, never creates one).
    # use_known=False: coverage is ground truth to read, not the operator's
    # config assertion -- a mis-paired app_logins slug must not make a planned
    # --app ADD for a different App look like coverage here (Codex,
    # mikelward/repo#63).
    slug = apps.app_slug_for_id(repo_owner, app_id, use_known=False)
    if slug is None:
        return False, None
    if any(plan.slug == slug and plan.verdict == "ADD" for plan in app_plans):
        return True, slug
    return False, None


def _lanes_repoint_state(repo, target_binding, superseded_in_ruleset_id=None):
    """Read `lanes`'s current required-check binding and classify it against
    `target_binding` (the App this run would switch the credential to).
    Returns `(repoint_from, repoint_unknown)`: `repoint_from` is the App id
    `lanes` is already bound to when that is a DIFFERENT App than the target
    (a re-point), else None; `repoint_unknown` is True when the binding could
    not be read. A first bind (unbound) and an idempotent rerun (already
    bound to the target App) yield `(None, False)`.

    `superseded_in_ruleset_id` is the id of the ruleset this run is about to
    write a real binding into. An entry bound to GitHub Actions THERE is not
    a re-point: it is the ambient producer, and that write replaces it
    (rules.ACTIONS_APP_ID, rules._build_update_body). One anywhere else is
    -- an inherited or organization ruleset, or any ruleset this run does
    not write, and every one of them under `--no-rules` or with no binding
    write planned. Nothing will replace those, the App cannot satisfy them,
    and switching the credential under one wedges every merge; the exemption
    has to name the requirement this run actually supersedes, not the App id
    alone (Codex, mikelward/repo#70).

    Shared by the plan-time snapshot and the apply-time recheck right before
    the credential move, so a re-point that appears only after the plan is
    built is still refused -- the credential switch is otherwise unprotected
    while the binding it depends on is fingerprinted only against the computed
    target, not the source (Codex J, mikelward/repo#52)."""
    repoint_from = None
    try:
        # The rules as GitHub sends them, not the flattened
        # (context, App) set: which RULESET an entry sits in is what says
        # whether this run's write can replace it, and the flattened form
        # drops it.
        for rule in rules.effective_rules(repo, credentials.default_branch(repo)):
            if rule.get("type") != "required_status_checks":
                continue
            for entry in (rule.get("parameters") or {}).get("required_status_checks") or []:
                if entry.get("context") != credentials.LANES_CHECK:
                    continue
                integration_id = entry.get("integration_id") or None
                if not integration_id or integration_id == target_binding:
                    continue
                if (
                    integration_id == rules.ACTIONS_APP_ID
                    and superseded_in_ruleset_id is not None
                    # str on both sides: GitHub sends a number, and a
                    # caller's id has been through JSON of its own.
                    and str(rule.get("ruleset_id")) == str(superseded_in_ruleset_id)
                ):
                    continue
                repoint_from = integration_id
    except (rules.RulesetError, credentials.ReadError):
        return None, True
    return repoint_from, False


def _bootstrap_default_branch(repo):
    """`repo`'s default branch name for the bootstrap step, or None (with
    the failure already reported) if the read fails. Reuses
    credentials.default_branch rather than re-deriving the same `gh api
    repos/{repo} --jq .default_branch` call setup_cmd already reaches for
    via that module -- only the error handling differs, since credentials
    raises ReadError and the other steps here report-and-return-None."""
    try:
        return credentials.default_branch(repo)
    except credentials.ReadError as e:
        error_lines(e.message, e.detail or "")
        return None


def _plan_auto_merge(repo):
    """Whether the repository allows auto-merge: ("allowed" | "enable" |
    "error", the plan lines). The weekly batches arm auto-merge on the pull
    requests they open, so a repository with the setting off leaves them
    parked. Always on, like the fleet-credentials step: there is nothing to
    request, only a setting with one right value."""
    try:
        value = gh.run(["api", f"repos/{repo}", "--jq", ".allow_auto_merge"]).strip()
    except gh.GhError as e:
        lines = [f"could not read whether {repo} allows auto-merge:"]
        lines += [f"  {line}" for line in (e.stderr or "").splitlines()]
        return "error", lines
    if value == "true":
        return "allowed", ["already allowed"]
    return "enable", ["enable auto-merge on the repository (the weekly batches arm it on their pull requests)"]


def _plan_delete_branch_on_merge(repo):
    """Whether the repository deletes a pull request's head branch once it
    merges: ("allowed" | "enable" | "error", the plan lines). Same shape as
    _plan_auto_merge, and for the same reason -- there is nothing to
    request, only a setting with one right value. This is GitHub's own
    sweep, so it fires from the merge event itself: unlike an ancestry
    check, it is unaffected by this fleet rebase-merging (which rewrites a
    branch's commits, so the branch is never an ancestor of the default
    branch after merge -- see mikelward/repo's own `repo cleanup`, written
    to sweep up everything this setting being off left behind)."""
    try:
        value = gh.run(["api", f"repos/{repo}", "--jq", ".delete_branch_on_merge"]).strip()
    except gh.GhError as e:
        lines = [f"could not read whether {repo} deletes branches on merge:"]
        lines += [f"  {line}" for line in (e.stderr or "").splitlines()]
        return "error", lines
    if value == "true":
        return "allowed", ["already allowed"]
    return "enable", ["delete a pull request's head branch automatically once it merges"]


def _plan_pull_request_creation_policy(repo):
    """Who may open a pull request: ("restricted" | "restrict" | "error",
    the plan lines). Same shape as the two settings above, and always on
    for the same reason -- there is nothing to request, only a setting
    with one right value.

    `all` lets anyone with a fork open a pull request against the
    repository; `collaborators_only` limits it to people who already have
    access, and unlike an interaction limit it does not expire. Anything
    else is an error rather than a pass: a null field or a value added
    after this was written reads exactly like a correctly configured
    repository, and reporting one as "already restricted" is the only way
    this step can quietly claim a boundary that is not there."""
    try:
        value = gh.run(
            ["api", f"repos/{repo}", "--jq", ".pull_request_creation_policy"]
        ).strip()
    except gh.GhError as e:
        lines = [f"could not read who may open a pull request on {repo}:"]
        lines += [f"  {line}" for line in (e.stderr or "").splitlines()]
        return "error", lines
    if value == "collaborators_only":
        return "restricted", ["already restricted to collaborators"]
    if value == "all":
        return "restrict", ["restrict opening a pull request to collaborators (anyone may today)"]
    return "error", [
        f"could not tell who may open a pull request on {repo} -- GitHub reported "
        f"'{value}', which this tool does not recognize"
    ]


def _plan_watch_subscription(repo):
    """Whether the authenticated user is watching only participating/@mentions:
    ("unsubscribed" | "unsubscribe" | "error", the plan lines). Deleting the
    repository-wide subscription stops pull request noise while keeping
    @mentions and assigned threads (paired with auto-assign-issues.yml so every
    new issue still emails). A 404 on GET /repos/{repo}/subscription is the
    converged state."""
    ok, output = gh.try_run(["api", f"repos/{repo}/subscription"])
    if not ok:
        if "404" in output or "Not Found" in output:
            return "unsubscribed", ["already participating and @mentions only"]
        lines = [f"could not read watch subscription on {repo}:"]
        lines += [f"  {line}" for line in output.splitlines()]
        if "403" in output or "notifications" in output.lower():
            lines.append("  hint: run `gh auth refresh -s notifications`")
        return "error", lines
    try:
        data = json.loads(output)
    except ValueError:
        return "error", [
            f"could not parse watch subscription on {repo}: unexpected response"
        ]
    if data.get("subscribed") is True:
        return "unsubscribe", [
            "unsubscribe from all activity (keep participating and @mentions only)"
        ]
    if data.get("ignored") is True:
        return "unsubscribe", [
            "stop ignoring notifications (keep participating and @mentions only)"
        ]
    return "unsubscribed", ["already participating and @mentions only"]


def _plan_dependabot(repo):
    """Whether Dependabot opens its own security update pull requests:
    ("off" | "turn off" | "error", the plan lines). The weekly batches
    (gradle-update, npm-update, rust-update, go-update) are the fleet's one source of
    dependency pull requests. Vulnerability alerts are a separate setting
    and stay as they are. A 404 is GitHub's answer where Dependabot is not
    enabled at all, so it is the converged state too."""
    ok, output = gh.try_run(["api", f"repos/{repo}/automated-security-fixes"])
    if not ok:
        if "404" in output or "Not Found" in output:
            return "off", ["already off"]
        lines = [f"could not read Dependabot security updates on {repo}:"]
        lines += [f"  {line}" for line in output.splitlines()]
        return "error", lines
    try:
        enabled = json.loads(output)["enabled"]
    except (ValueError, KeyError, TypeError):
        enabled = None
    if enabled is False:
        return "off", ["already off"]
    if enabled is True:
        return "turn off", ["turn off Dependabot's pull requests (the weekly batches update dependencies)"]
    return "error", [f"could not parse Dependabot security updates on {repo}: unexpected response"]


ACTIONS_ARTIFACT_RETENTION_DAYS = 2


def _plan_artifact_retention(repo):
    """Actions artifact and log retention period: ("set" | "update" | "error",
    the plan lines). Standardizing on 2 days (48 hours) caps new artifacts and
    logs across the fleet so workflows omitting `retention-days` do not fall
    back to GitHub's 90-day default and accumulate billed artifact storage."""
    endpoint = f"repos/{repo}/actions/permissions/artifact-and-log-retention"
    try:
        output = gh.run(["api", endpoint])
    except gh.GhError as e:
        lines = [f"could not read Actions artifact and log retention on {repo}:"]
        lines += [f"  {line}" for line in (e.stderr or "").splitlines()]
        return "error", lines
    try:
        data = json.loads(output)
    except ValueError:
        return "error", [
            f"could not parse Actions artifact and log retention on {repo}: unexpected response"
        ]
    if not isinstance(data, dict):
        return "error", [
            f"could not parse Actions artifact and log retention on {repo}: unexpected response"
        ]
    days = data.get("days")
    if not isinstance(days, int) or isinstance(days, bool) or days < 1:
        return "error", [
            f"could not tell Actions artifact and log retention on {repo} -- GitHub reported "
            f"{days!r}, which this tool does not recognize"
        ]
    if days == ACTIONS_ARTIFACT_RETENTION_DAYS:
        return "set", [f"already {ACTIONS_ARTIFACT_RETENTION_DAYS} days"]
    max_days = data.get("maximum_allowed_days")
    if (
        isinstance(max_days, int)
        and not isinstance(max_days, bool)
        and max_days < ACTIONS_ARTIFACT_RETENTION_DAYS
    ):
        return "error", [
            f"cannot set Actions artifact and log retention to {ACTIONS_ARTIFACT_RETENTION_DAYS} "
            f"days on {repo} -- maximum allowed is {max_days}"
        ]
    unit = "day" if days == 1 else "days"
    return "update", [
        f"set Actions artifact and log retention to {ACTIONS_ARTIFACT_RETENTION_DAYS} days "
        f"(currently {days} {unit})"
    ]


_AUTO_ASSIGN_WORKFLOW_PATH = ".github/workflows/auto-assign-issues.yml"


def _auto_assign_workflow_on_default_branch(repo, bootstrap_plan, no_bootstrap):
    """Whether `.github/workflows/auto-assign-issues.yml` is already live on
    `repo`'s default branch (True, False, or None if unreadable). GitHub only
    runs `issues` workflows from the default branch, so unsubscribing before it
    lands would drop new-issue notifications with no way to recover them."""
    if not no_bootstrap and bootstrap_plan is not None and not bootstrap_plan.error:
        return _AUTO_ASSIGN_WORKFLOW_PATH not in bootstrap_plan.missing
    ok, output = gh.try_run(["api", f"repos/{repo}/contents/{_AUTO_ASSIGN_WORKFLOW_PATH}"])
    if ok:
        return True
    if "404" in output or "Not Found" in output:
        return False
    return None


def _reject_fleet_credentials_under_secret(secret_specs):
    """A fleet credential has one place, and --credential is the flag that
    puts it there; a --secret naming one is refused whatever scope it
    names. At repository level, or in any environment but its own, it
    would write exactly the copy the fleet-credentials step exists to
    remove, and since that step plans from what it read before any write,
    the copy would survive the run with a clean exit. In its own
    environment it is a write that plan does not know about either: the
    step still reports the credential missing and keeps the repository
    copy, so the run does the right write and exits 1 for it (Codex,
    mikelward/repo#13, both). A usage error, before any gh call."""
    for spec in secret_specs:
        home = credentials.home_environment(spec.name)
        if home is None:
            continue
        name = spec.name.upper()
        error(f"'--secret {spec.raw}' names the fleet credential {name}, which `repo setup` places")
        error(f"itself: in the '{home}' environment and nowhere else, deleting the repository copy.")
        error(f"Use --credential {name}=PATH instead.")
        raise SystemExit(2)


def _validate_app_slugs(slugs):
    for slug in slugs:
        if not slug:
            error("--app needs a non-empty slug")
            raise SystemExit(2)
        if not apps.SLUG_RE.match(slug):
            error(f"'{slug}' contains characters this tool does not handle in an App slug")
            raise SystemExit(2)


def _secret_label(spec):
    return spec.name + (f" --env {spec.env}" if spec.env else "")


class _Log:
    """The run's record, opened on the first thing worth recording.

    Lazy on purpose. Over a fleet, most runs find their repository already
    in shape and print nothing; eagerly opening a file would leave a
    directory of empty logs, one per repository per sweep, and a "full
    record: ..." line on a run whose whole point was to say nothing
    (maintainer, 2026-09-07). No output, no file, no line.

    A failure to open does NOT stop the run, unlike `repo cleanup`'s log:
    that one holds the only command that restores a deleted branch, so
    writing nowhere means deleting with no way back. This one records
    changes GitHub itself still shows, and refusing to configure a
    repository because a file could not be opened would be the worse
    trade. It is reported once and then left alone.
    """

    def __init__(self, path, header):
        self.path = path
        self._header = header
        self._handle = None
        self._buffer = []
        self._armed = False
        self.truncated = False

    @property
    def written(self):
        return self._handle is not None

    def arm(self):
        """Start writing for real. Called once this run is going to change
        something.

        Everything before that is buffered rather than written, because a
        run can print a whole plan and then be declined -- or refused for
        want of a terminal -- and change nothing at all. Opening the file
        while printing that plan would leave a log, and a "full record"
        line, for a run whose answer was no (Codex review,
        mikelward/repo#45).
        """
        if self._armed:
            return
        self._armed = True
        buffered, self._buffer = self._buffer, []
        for text in buffered:
            self._write_through(text)

    def write(self, text):
        if not text:
            return
        if not self._armed:
            self._buffer.append(text)
            return
        self._write_through(text)

    def write_now(self, text):
        """Write `text` and get it onto disk, raising OSError if it did
        not land.

        `write` deliberately swallows a failure -- a record that stopped
        short must not take the run with it. That is exactly wrong for the
        one caller whose write is a precondition rather than a note:
        rules.py records a ruleset's body here before deleting it, and
        GitHub hands back no copy afterwards, so a silently skipped write
        would turn "recorded, therefore reversible" into an irreversible
        delete (Codex review, mikelward/repo#46).

        Arms the log first: this is only ever called from a run that is
        mutating, and buffering the record would leave it unwritten if the
        process died between here and the delete. Flushed for the same
        reason -- what makes the deletion safe is the bytes being down,
        not the call having returned.
        """
        self.arm()
        if self.truncated:
            raise OSError(f"the log at {self.path} is not being written")
        self._write_through(text)
        # _write_through reports and sets `truncated` rather than raising;
        # for this caller that flag IS the failure signal.
        if self.truncated or self._handle is None:
            raise OSError(f"could not write to the log at {self.path}")
        try:
            self._handle.flush()
            os.fsync(self._handle.fileno())
        except (OSError, ValueError) as e:
            self.truncated = True
            raise OSError(f"could not flush the log at {self.path}: {e}") from e

    def _write_through(self, text):
        if self.truncated:
            return
        if self._handle is None:
            try:
                directory = os.path.dirname(self.path)
                if directory:
                    os.makedirs(directory, exist_ok=True)
                self._handle = open(self.path, "a", encoding="utf-8")
                self._handle.write(self._header)
            except OSError as e:
                # Recoverable: setup carries on and can still succeed, so this
                # is a warning, not an error -- like the short-write and close
                # failures below.
                self.truncated = True
                warn(f"could not open the log at {self.path}: {e}")
                warn("Carrying on without one -- pass --log FILE to choose another")
                warn("path, or --no-log to stop asking for one.")
                return
        try:
            self._handle.write(text)
        except (OSError, ValueError) as e:
            # A record that stopped short must not take the run with it:
            # the terminal already has this line, and this log is a record
            # to read later rather than the only copy of anything. It must
            # not go unsaid either -- the run advertises a full record, and
            # this one is short of it (Codex review, mikelward/repo#45).
            self.truncated = True
            warn(f"the log at {self.path} stopped short: {e}")

    def close(self):
        """Closing is where buffered bytes actually reach the file, so it
        is a place a write can still fail -- a full filesystem, or a path
        like /dev/full. Swallowing that would leave `truncated` false and
        the run announcing a full record for an incomplete file (Codex
        review, mikelward/repo#45)."""
        if self._handle is None:
            return
        try:
            self._handle.close()
        except (OSError, ValueError) as e:
            self.truncated = True
            warn(f"the log at {self.path} stopped short: {e}")


class _Tee:
    """Writes to the terminal and to the run's log at once.

    The log is a fuller record than the terminal, not a different one: the
    terminal shows what changed, the log shows that plus the full plan and
    every progress marker and refusal. `isatty` is delegated because the
    confirmation prompt and the progress markers ask it what they are
    talking to.
    """

    def __init__(self, stream, log):
        self._stream = stream
        self._log = log

    def write(self, text):
        written = self._stream.write(text)
        self._log.write(text)
        return written

    def flush(self):
        self._stream.flush()

    def isatty(self):
        return self._stream.isatty()

    def fileno(self):
        return self._stream.fileno()


def _apply_config(args, cfg):
    """Fill the stable flags from `cfg` where the command line did not.

    Credentials merge by name, the command line winning: config entries for
    names no --credential set are prepended, so _validate_credential_specs
    still sees one entry per name (and still catches a real duplicate within
    the command line's own args). rules/apps/force are defaults the command
    line replaces when given -- an empty list or a false flag reads as "not
    given", which is what a repeated append flag and a store_true leave.
    Config rules are skipped under --no-rules: the step is off, so its
    default is moot and must not trip the contradiction check.
    """
    cli_cred_names = {
        raw.split("=", 1)[0].upper() for raw in args.credential if "=" in raw
    }
    from_config = [
        f"{name}={path}"
        for name, path in cfg.credentials.items()
        if name.upper() not in cli_cred_names
    ]
    args.credential = from_config + args.credential
    if not args.no_rules:
        args.rule = args.rule or (cfg.rules or [])
    args.app = [] if args.no_app else (args.app or (cfg.apps or []))
    if args.force is None:
        args.force = cfg.force


def run(args):
    """Sets up each repository in turn, as if by a command of its own: its own
    plan, confirmation and record. One that fails or is declined doesn't stop
    the rest. A usage error (exit 2) does: it is about the command line, the
    config or the credentials, which every repository shares."""
    global _values
    seen = {}
    for repo in args.repos:
        if not OWNER_REPO_RE.match(repo):
            error(f"'{repo}' is not OWNER/REPO")
            raise SystemExit(2)
        seen.setdefault(repo.lower(), repo)
    unfinished = []
    _values = {}
    try:
        for repo in seen.values():
            # A copy, because the config is merged into it.
            one = copy.deepcopy(args)
            one.repo = repo
            try:
                _run_one(one)
            except SystemExit as e:
                if len(seen) == 1 or e.code == 2:
                    raise
                unfinished.append(repo)
    finally:
        _values = None
    if unfinished:
        error("not finished: " + " ".join(unfinished) + " (each is explained above)")
        raise SystemExit(1)
    return 0


def _run_one(args):
    rules.reset_evidence_cache()  # one run's evidence, never an earlier one's
    try:
        return _run_logged(args)
    finally:
        # The App id->slug pairing and the App id->key pairing _run registers are
        # both process-global; clear them on every exit so they are scoped to this
        # invocation and can never be read by a later command (an `audit` after a
        # `setup`) sharing the interpreter (Codex, mikelward/repo#63).
        apps.register_known_slugs({})
        apps.register_app_keys({})


def _run_logged(args):
    if args.dry_run or args.no_log:
        # A dry run changes nothing, so there is nothing to record.
        return _run(args)
    now = datetime.datetime.now(datetime.timezone.utc)
    log = _Log(
        args.log or common.default_log_path("setup", args.repo, now),
        f"# repo setup {args.repo} at {now.isoformat()}\n",
    )
    try:
        with redirect_stdout(_Tee(sys.stdout, log)), redirect_stderr(_Tee(sys.stderr, log)):
            return _run(args, log=log)
    finally:
        log.close()
        if log.written:
            if log.truncated:
                warn(f"partial record (it stopped short): {log.path}")
            else:
                info(f"full record: {log.path}")


def _run(args, log=None):
    # Contradictions are checked against the COMMAND LINE, before the config
    # merge below can rewrite args.rule/args.app -- otherwise --no-app would
    # clear a --app given beside it and the contradiction would go unseen.
    if args.no_rules and args.rule:
        error("--no-rules and --rule are contradictory")
        raise SystemExit(2)

    if args.no_app and args.app:
        error("--no-app and --app are contradictory")
        raise SystemExit(2)

    # The fleet config supplies the stable flags so they need not be
    # retyped every run; the command line overrides it (see SPEC.md).
    config_app_logins = {}
    config_credential_commands = {}
    if not args.no_config:
        try:
            cfg = config.load(args.config)
        except config.ConfigError as e:
            error(str(e))
            raise SystemExit(2)
        if cfg is not None:
            _apply_config(args, cfg)
            config_app_logins = cfg.app_logins
            config_credential_commands = cfg.credential_commands
    if args.force is None:
        args.force = False
    # Operator-supplied App id -> slug pairings let a bound check's status
    # creator be verified without user/installations (see
    # apps.register_known_slugs). Always set -- {} when there is no config --
    # so a prior run's pairings never leak into this one.
    apps.register_known_slugs(config_app_logins)

    secret_specs = _validate_secret_specs(args.secret)
    credential_specs = _validate_credential_specs(args.credential)
    _reject_fleet_credentials_under_secret(secret_specs)
    _validate_app_slugs(args.app)
    # Validate config `command` credential NAMES now, with the other usage checks;
    # their EXECUTION is postponed until after the gh preflight (below). A config
    # typo should report its own error before any network request.
    _validate_credential_command_names(
        config_credential_commands, {spec.name for spec in credential_specs}
    )

    gh.require_gh()
    gh.wait_for_hourly_limit()
    # Before any repository read or write: a run with no usable credentials
    # can only fail, and failing per step buries the one line that explains
    # every one of those failures. `--app` gets its own check because the
    # endpoint it needs is refused to the tokens gh issues, which no amount
    # of rerunning fixes. Both are usage errors -- invariant 1's one
    # exception (SPEC.md) -- so they stop the run rather than a step.
    gh.require_auth()
    if args.app:
        apps.require_installations_readable(args.app)

    # An archived repository refuses every write, so a run against it can
    # only plan changes it cannot make -- and open a scaffold pull request
    # nobody can merge. Checked before anything else touches the
    # repository, a `command:` credential included (it may be slow or
    # paid). A failed read is not a verdict either way: the steps below
    # read the same repository and each reports its own failure.
    ok, archived = gh.try_run(["api", f"repos/{args.repo}", "--jq", ".archived"])
    if ok and archived.strip() == "true":
        info(f"{args.repo}: archived, so nothing to set up")
        return 0

    # A config `{ command: [...] }` credential resolves its value by running the
    # command -- only NOW, once the invocation is validated and gh is
    # authenticated, so a possibly paid, slow, or interactive fetch is never spent
    # on a run a usage error or a refused token would abort (Codex,
    # mikelward/repo#68). A path credential is read up front instead
    # (_validate_credential_specs, above): that read is local and free. A
    # --credential of the same NAME wins, so config commands run only for names
    # the command line did not already supply.
    credential_specs += _resolve_credential_commands(
        config_credential_commands, {spec.name for spec in credential_specs}
    )

    # When the lanes App's own id and private key are supplied, setup can
    # authenticate AS the App (a signed JWT) to read its slug and repo coverage --
    # the two reads gh's own token is refused (user/installations, APP_TOKEN_HINT) --
    # which is what lets a `lanes` binding be established and verified on a plain
    # gh-auth token. Registered here, cleared on every exit path (see run()).
    app_keys = _lanes_app_keys(credential_specs)
    if app_keys:
        missing = apps.app_jwt_tooling_missing()
        if missing:
            names = " and ".join(missing)
            # NOT a usage error that stops the run: the App-JWT path has a
            # fallback (user/installations), so a missing signer holds only the
            # lanes binding, which defers exactly as it did before this path
            # existed -- every other step still makes its progress (SPEC.md,
            # invariant 1). Warned, not silent, so the operator can install the
            # tool and a later run binds; the credentials themselves are still
            # placed. The pair is left unregistered so coverage takes the
            # fallback rather than a signer that is not there.
            warn(
                f"{names} is not installed, so the lanes App credentials cannot be used to sign a "
                "JWT and read coverage as the App; falling back to user/installations for the "
                f"`lanes` binding (which a gh-auth token is refused -- install {names} so a later "
                "run can bind it)"
            )
            app_keys = {}
    apps.register_app_keys(app_keys)

    repo = args.repo
    repo_owner = repo.split("/", 1)[0]
    checks = args.rule if args.rule else list(rules.DEFAULT_CHECKS)

    # Always on: the fleet credentials have
    # one right place each, so there is nothing to request -- this step
    # reads where they are and plans the difference. It reads before the
    # early return below so that a run requesting nothing else still
    # closes a gap it found; a repository already in shape costs the reads
    # and nothing more.
    _progress(args, f"{repo}: checking fleet credentials")
    credentials_plan = _plan_credentials(repo, credential_specs, rotate=args.rotate)
    # The main ruleset step requires `checks` with `lanes` UNBOUND (an existing
    # App binding is preserved, never stripped). When the credential step found
    # the default branch publishes `lanes` as the App and was handed the id, a
    # SECOND ruleset update binds it -- run only after this run's credential
    # move has settled the pair, so a failed move can never leave `lanes`
    # required from an App the workflow cannot authenticate as (Codex,
    # mikelward/repo#52).
    bound_checks = _bind_checks(checks, credentials_plan.lanes_binding)
    want_binding = (
        credentials_plan.lanes_binding is not None
        and credentials.LANES_CHECK in checks
    )
    credentials_idle = not (
        credentials_plan.moves
        or credentials_plan.unfixed
        or credentials_plan.failed
        # A --credential the caller supplied that this run does nothing
        # with has no move, so the step reads idle -- and dropping its
        # section takes the "not set" line saying why with it. A --dry-run
        # returns before the Apply section that otherwise prints it, so
        # the section is the only place it appears there (Codex review,
        # mikelward/repo#45). Deliberately not part of needs_confirmation,
        # which asks about writes: there is nothing here to agree to.
        or credentials_plan.always_report
    )
    _progress(args, f"{repo}: checking auto-merge")
    auto_merge_state, auto_merge_lines = _plan_auto_merge(repo)
    _progress(args, f"{repo}: checking delete-branch-on-merge")
    delete_branch_state, delete_branch_lines = _plan_delete_branch_on_merge(repo)
    _progress(args, f"{repo}: checking who may open a pull request")
    pr_policy_state, pr_policy_lines = _plan_pull_request_creation_policy(repo)
    _progress(args, f"{repo}: checking watch subscription")
    watch_state, watch_lines = _plan_watch_subscription(repo)
    _progress(args, f"{repo}: checking Dependabot security updates")
    dependabot_state, dependabot_lines = _plan_dependabot(repo)
    _progress(args, f"{repo}: checking Actions artifact and log retention")
    retention_state, retention_lines = _plan_artifact_retention(repo)
    # Like the three settings above, nothing waits on it and it gates
    # nothing, so it lands on the first run. A ruleset, so --no-rules skips
    # it with the branch's.
    tag_plan = None
    if not args.no_rules:
        _progress(args, f"{repo}: checking the release tag ruleset")
        tag_plan = tag_rules.plan(repo)
    # Always on, like auto-merge: it gates nothing and waits on nothing, and
    # without it GitHub blocks codex-review's pull_request_target runs, so
    # the required `codex` status stops reporting.
    _progress(args, f"{repo}: checking the pull_request_target Actions policy")
    event_plan = event_policy.plan(repo)

    # Always on, like credentials and auto-merge: there is nothing to
    # request here either, only one right state (the fleet's scaffold
    # files present) and a diff against it. Unlike those two, --no-
    # bootstrap can skip it outright -- a repository can have a genuine
    # reason to carry no CI at all, and unlike a credential or a setting,
    # there's no way to represent "leave this alone" other than not
    # running the step.
    bootstrap_plan = None
    bootstrap_default_branch = None
    if not args.no_bootstrap:
        _progress(args, f"{repo}: checking the fleet CI scaffold")
        bootstrap_default_branch = _bootstrap_default_branch(repo)
        if bootstrap_default_branch is None:
            bootstrap_plan = scaffold.GapPlan(error=True)
        else:
            bootstrap_plan = scaffold.plan_gaps(repo, bootstrap_default_branch)
    bootstrap_idle = args.no_bootstrap or (
        not bootstrap_plan.error
        and not bootstrap_plan.changes
        and not bootstrap_plan.leftover_pull_requests
    )
    if watch_state == "unsubscribe":
        has_auto_assign = _auto_assign_workflow_on_default_branch(
            repo, bootstrap_plan, args.no_bootstrap
        )
        if has_auto_assign is False:
            watch_state = "deferred"
            watch_lines = [
                f"deferred: waiting for {_AUTO_ASSIGN_WORKFLOW_PATH} to land on the "
                "default branch before unsubscribing"
            ]
        elif has_auto_assign is None:
            watch_state = "error"
            watch_lines = [
                f"could not verify whether {_AUTO_ASSIGN_WORKFLOW_PATH} is on "
                f"{repo}'s default branch; refusing to unsubscribe"
            ]

    # Independent of every step below and of --no-rules/--dry-run: a real
    # branch named main or master beside the default is worth flagging on
    # its own, and the ruleset step holds itself on the same finding
    # (rules.py). Read-only, once per run, here rather than at the top so
    # it reuses the default branch the bootstrap step just read instead
    # of reading it again; with --no-bootstrap it reads it itself. Skipped
    # when that read already failed above: the failure is reported once.
    if args.no_bootstrap or bootstrap_default_branch is not None:
        rules.check_sibling_branch(repo, bootstrap_default_branch)

    # A check the branch ALREADY requires whose publisher GitHub reads from
    # the BASE branch, where it is missing, cannot report on any pull
    # request here -- nothing on this repository can merge. Read here, at
    # plan time, so the preview says it too: --dry-run returns long before
    # the Apply section, and a preview that tells someone to open or merge
    # a scaffold pull request without mentioning that the branch's own
    # gate makes it unmergeable is the preview leaving out the one thing
    # they need (Codex review, mikelward/repo#42).
    #
    # It describes a condition that predates this run rather than anything
    # this run would do, so one read serves both surfaces; Apply reports
    # this same answer rather than paying for a second.
    #
    # Base-published only: a head-published check's workflow runs from the
    # pull request's own head, so a pull request adding ci.yml does
    # publish `lanes` and does merge. Advisory, so a failed read is
    # reported and skipped rather than failing the step.
    stuck_checks = []
    if (
        bootstrap_plan is not None
        and not bootstrap_plan.error
        and bootstrap_plan.missing
        # Only where a pull request is what this ends up with. A branch
        # with no commits bootstraps directly, and has no rules to be
        # wedged by yet.
        and bootstrap_plan.base_commit_sha is not None
    ):
        try:
            # Every context the branch enforces, not just the ones this run
            # would write: `--rule lanes` does not make a `codex`
            # requirement from another ruleset stop blocking. Unbound
            # entries only -- a requirement bound to a specific App may be
            # some other App's, and silence beats a wrong claim in an
            # advisory.
            already_required = rules.effective_required_checks(repo, bootstrap_default_branch)
        except rules.RulesetError as e:
            error_lines(
                f"{repo}: could not check which checks '{bootstrap_default_branch}' already "
                "requires, so cannot say whether a scaffold pull request can merge on its own:",
                e.detail,
            )
        else:
            stuck_checks = scaffold.checks_no_pull_request_can_report(
                bootstrap_plan.missing,
                sorted(name for name, app_id in already_required if app_id is None),
            )

    def wedged_branch_warning():
        """The advisory as one line, or None. Same words in the preview and
        in the run, because it is the same fact in both."""
        if not stuck_checks:
            return None
        publishers = (
            "the workflows that publish them are"
            if len(stuck_checks) > 1
            else "the workflow that publishes it is"
        )
        return (
            f"this branch already requires {rules.quoted(stuck_checks)}, and {publishers} "
            f"missing from '{bootstrap_default_branch}'. GitHub reads a workflow like that "
            "from the base branch, not from a pull request's own head, so nothing can report "
            f"{'them' if len(stuck_checks) > 1 else 'it'} on any pull request here. Every pull "
            f"request on this repository is stuck until that workflow lands on "
            f"'{bootstrap_default_branch}', which needs someone who can bypass the rule."
        )

    would_skip_everything = (
        args.no_rules
        and not secret_specs
        and not args.app
        # A supplied credential is never dropped silently: with nothing to
        # move it still shows the "not set" line saying why (Codex,
        # mikelward/repo#13).
        and not credential_specs
        and credentials_idle
        and auto_merge_state == "allowed"
        and delete_branch_state == "allowed"
        and pr_policy_state == "restricted"
        and watch_state == "unsubscribed"
        and dependabot_state == "off"
        and retention_state == "set"
        and event_plan.state in ("allowed", "private")
        and bootstrap_idle
    )
    if would_skip_everything and bootstrap_plan is not None and not bootstrap_plan.error:
        # About to report "nothing to do" on bootstrap_idle's word alone --
        # but that reflects plan_gaps's own read from a moment ago, and
        # this path returns before the Apply section's own rename recheck
        # ever runs, so an administrative rename since then would exit 0
        # having never inspected the new default branch (Codex review,
        # mikelward/repo#14). Re-verify here too; a mismatch or failed
        # read falls through into the normal flow as a bootstrap failure
        # instead of exiting early.
        current_default_branch = _bootstrap_default_branch(repo)
        if current_default_branch is None:
            bootstrap_plan = scaffold.GapPlan(error=True)  # already reported
            would_skip_everything = False
        elif current_default_branch != bootstrap_default_branch:
            error(
                f"{repo}: default branch changed from '{bootstrap_default_branch}' to "
                f"'{current_default_branch}' while this was waiting; refusing to report "
                "nothing to do. Rerun to gap-fill the real default branch."
            )
            bootstrap_plan = scaffold.GapPlan(error=True)
            would_skip_everything = False
        elif scaffold.apply_gaps(repo, bootstrap_default_branch, bootstrap_plan).error:
            # Same branch name, but has ITS TIP moved -- a concurrent
            # push could have deleted or replaced a scaffold file since
            # plan_gaps read the tree (Codex review, mikelward/repo#14).
            # bootstrap_idle guarantees plan.missing is empty here, so
            # this call only re-verifies the tip; it writes nothing.
            # apply_gaps already reported why it failed.
            bootstrap_plan = scaffold.GapPlan(error=True)
            would_skip_everything = False

    if would_skip_everything:
        # Nothing requested actually mutates anything -- no ruleset step,
        # no secrets, no apps -- so there's nothing to build a plan for or
        # confirm. Codex review: reaching the confirmation gate below for
        # an empty request meant a non-interactive, no-force invocation of
        # e.g. `repo setup --no-rules OWNER/REPO` (a legitimate way to run
        # just the sibling-branch check across a fleet) refused outright
        # ("stdin is not a terminal") over a question with no actual
        # mutation behind it to confirm. Nothing is said about an
        # Actions-bound check here either: this return is reached only
        # under --no-rules, where no ruleset was read at all.
        return 0

    # ---- Preview: every step's own dry-run/plan, before anything is shown ----

    # Checks the ruleset step must not NEWLY require this run, whatever
    # they have reported, because their publishing workflow will not be on
    # the branch when the ruleset takes effect: the bootstrap step is
    # putting it there through a pull request, or could not (SPEC.md, *The
    # ladder*). Asked of the BRANCH, never of the pending pull request: a
    # publisher among the missing paths is one this branch has no way to
    # report from, and whether some pull request would supply it is not a
    # question with a durable answer -- a pull request is editable by
    # anyone at any moment (Codex review, mikelward/repo#42). A gap of
    # only AGENTS.md contains no publisher and defers nothing. Only two
    # shapes defer nothing at all: nothing missing, and a branch with no
    # commits, which the bootstrap step writes directly. A plan that
    # failed cannot say what is missing, so it defers every check the
    # ruleset does not already require -- the only safe reading of an
    # unknown gap. Deferred is not skipped: everything else in the ruleset
    # is written now, and apply_ruleset joins these with the checks that
    # have not passed here yet.
    defer = {}
    if bootstrap_plan is not None and not args.no_rules:
        if bootstrap_plan.error:
            defer = {
                check: f"'{check}' waits until the fleet CI scaffold can be planned (see the "
                "bootstrap step), since whether its workflow is on the branch is unknown"
                for check in checks
            }
        elif bootstrap_plan.changes and bootstrap_plan.base_commit_sha is not None:
            # Every path the pull request carries: a publisher missing from
            # the branch, and one present but outdated -- a pinned copy
            # that differs from the template is one this tool does not
            # vouch for, and a check required on the strength of what it
            # once published could block the very pull request replacing
            # it (Codex review, mikelward/repo#56).
            unpublished = scaffold.checks_a_gap_leaves_unpublished(bootstrap_plan.changes, checks)

            def where_for(path):
                verb = "adding" if path in bootstrap_plan.missing else "replacing"
                if bootstrap_plan.missing_workflow_scope:
                    return "this gh token cannot write it (see the bootstrap step)"
                if bootstrap_plan.open_pull_request is not None:
                    return f"pull request #{bootstrap_plan.open_pull_request.number} is {verb} it"
                return f"the pull request this run opens is {verb} it"

            defer = {
                check: (
                    f"'{check}' waits for {scaffold.CHECK_PUBLISHERS[check][0]} to be on "
                    f"'{bootstrap_default_branch}' -- {where_for(scaffold.CHECK_PUBLISHERS[check][0])}"
                )
                for check in unpublished
            }

    # A Vercel project requires its deployment too: whatever Vercel's App
    # posts on the default branch, bound to that App (SPEC.md, *The
    # standard*). Read from the repository, not named by a flag, and added
    # to the main ruleset write only -- the binding write after it re-reads
    # the ruleset and keeps what this one added. Not in `defer`'s reach:
    # no scaffold file publishes it. A read that cannot tell holds back this
    # addition alone; the rest of the ruleset still lands.
    ruleset_checks = list(checks)
    vercel_unreadable = False
    if not args.no_rules:
        _progress(args, f"{repo}: checking whether Vercel deploys it")
        try:
            vercel = dict(rules.vercel_checks(repo))
        except rules.RulesetError as e:
            error_lines(
                f"{repo}: could not tell whether Vercel deploys this repository, so its "
                "check is not added this run:",
                e.detail,
            )
            vercel_unreadable = True
        else:
            # A name --rule already gives is bound in place, as _bind_checks
            # binds `lanes`: the bare name and the bound entry side by side
            # wrote the binding twice, on every run.
            ruleset_checks = [(c, vercel[c]) if c in vercel else c for c in checks]
            ruleset_checks += sorted(item for item in vercel.items() if item[0] not in checks)

    ruleset_lines = []
    ruleset_preview_failed = False
    ruleset_report = {}
    if not args.no_rules:
        _progress(args, f"{repo}: checking rules")
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = rules.apply_ruleset(
                repo,
                ruleset_checks,
                dry_run=True,
                force=args.force,
                report=ruleset_report,
                defer=defer,
            )
        if code == 2:
            # A usage error (an empty or control-character check/ruleset
            # name), validated by apply_ruleset before any gh call it
            # makes -- propagate directly rather than folding it into
            # "the preview failed", which would misreport a usage problem
            # as a remote-state one.
            raise SystemExit(2)
        ruleset_lines = buf.getvalue().splitlines()
        if code != 0 and not ruleset_report.get("held"):
            ruleset_preview_failed = True
    ruleset_deferred = ruleset_report.get("deferred") or []
    # The ruleset step is HELD for a person (a widening that would enforce
    # on the branch what nothing here can tell it satisfies): this step is
    # skipped and says so, and every other step still runs -- a held
    # ruleset is no reason to leave the scaffold unopened or a credential
    # in the wrong place (SPEC.md, invariant 1; Codex review,
    # mikelward/repo#56).
    ruleset_held = ruleset_report.get("held")

    # The lanes App binding is a SECOND ruleset update, previewed here as its
    # own action and written (see the Apply section) only after this run's
    # credential move has settled the pair. Its deferral is the same one
    # every required check gets: an App that has not published `lanes` yet
    # leaves the check required unbound, and the plan says a later run
    # binds it once it has.
    binding_lines = []
    binding_report = {}
    binding_needs_write = False
    binding_deferred = None
    binding_preview_failed = False
    if want_binding and not args.no_rules:
        bbuf = io.StringIO()
        with redirect_stdout(bbuf):
            # advisories=False: the preview above already raised them for
            # these same rulesets, and this call's copy can contradict it
            # (see apply_ruleset). Only stdout is captured, so gh's
            # secondary-rate-limit warnings and any error still reach the
            # terminal as they happen rather than after a 480s sleep.
            bcode = rules.apply_ruleset(
                repo,
                bound_checks,
                dry_run=True,
                force=args.force,
                report=binding_report,
                defer=defer,
                # Never the write that drops a leftover check: the main write
                # above does that, under the plan it showed (see apply_ruleset).
                drop_leftovers=False,
                advisories=False,
            )
        if bcode == 2:
            raise SystemExit(2)
        binding_lines = bbuf.getvalue().splitlines()
        binding_deferred = dict(binding_report.get("deferred") or []).get(credentials.LANES_CHECK)
        # A write this preview plans while the binding itself is deferred
        # is the main ruleset step's own (a scope widening, say), not a
        # binding write: the body carries no binding, and the main step
        # makes that write first.
        binding_needs_write = (
            bcode == 0 and bool(binding_report.get("needs_write")) and not binding_deferred
        )
        if bcode != 0 and not binding_report.get("held"):
            binding_preview_failed = True
        # The binding preview is the same ruleset step, so a hold it reports
        # -- the main preview found nothing to write, the binding's write
        # met a sibling branch -- holds the step exactly as the main
        # preview's would: said in the plan, the step skipped and counted
        # failed, every other step still run. Otherwise the binding was
        # silently skipped and the run exited 0 forever (Codex review,
        # mikelward/repo#56).
        if binding_report.get("held") and not ruleset_held:
            ruleset_held = binding_report["held"]

    # setup does not re-point an existing `lanes` binding to a DIFFERENT App
    # (descope, maintainer 2026-09-10). The ruleset step preserves any existing
    # binding, so moving it would take a second write here -- but switching the
    # credential to App B while the ruleset still requires App A leaves the
    # publisher and the requirement disagreeing until a later run rebinds, a
    # window that a failed capture or an over-optimistic `--app` coverage
    # preview can turn into wedged merges (Codex E/F/H, mikelward/repo#52).
    # Automating a re-point safely means coupling the switch and the binding so
    # the publisher never leads the requirement -- a tracked follow-up (see TODO
    # "Re-point / rotate the lanes App binding"). For now, when `lanes` is
    # already bound to another App -- or its current binding can't be read --
    # this run REFUSES: it does not switch the credential and does not bind,
    # leaving the working App A in place. A first bind (currently unbound) and an
    # idempotent rerun (already bound to the same App) are unaffected. Detected
    # whenever a bind is wanted, not only on the deferred path, so a re-point to
    # an App that has already reported is refused too.
    lanes_move_planned = any(
        name in (credentials.LANES_APP_ID, credentials.LANES_APP_PRIVATE_KEY)
        for move in credentials_plan.moves
        for name, *_ in move.writes
    )
    if args.app:
        _progress(args, f"{repo}: checking App installation membership")
    app_plans = [apps.plan_app_step(repo, repo_owner, slug) for slug in args.app]
    app_plan_has_error = any(p.verdict == "ERROR" for p in app_plans)

    # The binding's coverage precondition, PREVIEWED here so `--dry-run`'s exit
    # status and plan match the real run: setup refuses to bind `lanes` to an
    # App that does not cover the repo (a hard, non-`--force` failure applied in
    # the Apply section), and the preview must reflect that -- including a
    # planned --app addition that would cover it by binding time (Codex,
    # mikelward/repo#52). Gated on `binding_needs_write`, exactly as the Apply
    # section's precondition is: coverage is only a precondition for a binding
    # this run would actually write, so the preview flags it only then, and
    # dry-run and real run agree. Standing drift on an already-bound repo whose
    # App lost coverage is `repo audit`'s to report, not a bind this run is
    # making (Codex, mikelward/repo#52).
    binding_uncovered = False
    binding_coverage_unreadable = False
    # The `--app` step this coverage answer rests on, when it rests on one:
    # the Apply section re-checks that step alone before treating the
    # coverage as delivered.
    binding_coverage_slug = None
    if want_binding and not args.no_rules and binding_needs_write:
        try:
            covers, binding_coverage_slug = _binding_app_will_cover(
                repo, repo_owner, credentials_plan.lanes_binding, app_plans
            )
            binding_uncovered = not covers
        except gh.GhError:
            binding_uncovered = True
            binding_coverage_unreadable = True

    # Both of the above sit here, ahead of the re-point guard, because
    # that guard needs the coverage answer: an exemption granted on a
    # binding write that coverage then refuses is the same ordering fault
    # three earlier rounds of this found in other forms (Codex,
    # mikelward/repo#70). Neither reads anything the guard produces, so
    # the move is an ordering change only.
    repoint_from = None
    repoint_unknown = False
    if credentials_plan.lanes_binding is not None and (
        (want_binding and not args.no_rules) or lanes_move_planned
    ):
        repoint_from, repoint_unknown = _lanes_repoint_state(
            repo,
            credentials_plan.lanes_binding,
            # Only a binding write this run actually makes supersedes an
            # Actions-bound entry, and only in the ruleset it writes.
            # A binding this run WRITES, not one it wants: one the
            # never-reported hold defers, or one the coverage precondition
            # refuses, is wanted and not written, and exempting on the wish
            # moves the credential to an App the branch will not accept a
            # status from -- or that cannot act on the repository at all
            # (Codex, mikelward/repo#70). `binding_needs_write` carries the
            # --no-rules case too, being computed only inside that guard.
            superseded_in_ruleset_id=(
                ruleset_report.get("existing_id")
                if binding_needs_write and not binding_uncovered
                else None
            ),
        )
    refuse_repoint = (
        want_binding and not args.no_rules and (repoint_from is not None or repoint_unknown)
    )
    # The re-point safety for the lanes CREDENTIAL move is independent of
    # whether this run edits the ruleset: `--no-rules` still runs the move, and
    # switching the credential to a different App than `lanes` is bound to wedges
    # merges either way -- the requirement keeps naming the old App while the new
    # one publishes. So refuse the switch on a re-point whenever a lanes move is
    # planned, not only on the binding path that `refuse_repoint` gates (Codex K,
    # mikelward/repo#52).
    refuse_credential_repoint = lanes_move_planned and (
        repoint_from is not None or repoint_unknown
    )

    # --no-bootstrap means bootstrap_plan stays None, so nothing above has
    # checked whether the branch has any commits -- needed here because a
    # ruleset that first requires pull requests would strand a branch with
    # none (no direct push could create it, no PR could target it). Computed
    # during planning, not the Apply section, so --dry-run previews it too;
    # and independent of the preview's own introduces_pr_protection, which
    # can go stale by the time the real write happens (Codex review,
    # mikelward/repo#14).
    empty_branch_would_be_stranded = False
    # Why nothing this run will push an initial commit: --no-bootstrap, or
    # a bootstrap plan that failed -- possibly before it could read
    # whether the branch has any commits at all (the template fetch comes
    # first), so the answer is read here instead of assumed (Codex review,
    # mikelward/repo#56). Fails closed either way.
    empty_branch_reason = None
    if not args.no_rules and (bootstrap_plan is None or bootstrap_plan.error):
        if bootstrap_plan is None:
            empty_branch_reason = "--no-bootstrap means nothing here will add one"
            no_bootstrap_default_branch = _bootstrap_default_branch(repo)
        else:
            empty_branch_reason = (
                "the fleet CI scaffold could not be planned (see the bootstrap step), so "
                "nothing here will add one this run"
            )
            no_bootstrap_default_branch = bootstrap_default_branch
        if no_bootstrap_default_branch is None:
            empty_branch_would_be_stranded = True
        else:
            ok, ref_raw = gh.try_run(
                # Singular git/ref/... -- see scaffold.push_initial_commit's
                # own comment; plural git/refs/... has no GET route at all
                # and would 404 a populated branch here too (Codex review,
                # mikelward/repo#14).
                ["api", f"repos/{repo}/git/ref/{scaffold._branch_ref_path(no_bootstrap_default_branch)}"]
            )
            if not ok:
                if not scaffold._ref_missing_commits(ref_raw):
                    error_lines(
                        f"could not check whether {repo}'s '{no_bootstrap_default_branch}' branch "
                        "has any commits yet:",
                        ref_raw,
                    )
                empty_branch_would_be_stranded = True
    # introduces_pr_protection OR checks_added, matching what the real
    # apply refuses (refuse_if_newly_effective below takes the same
    # empty_branch_would_be_stranded): an empty branch cannot satisfy a
    # newly required check any more than it can satisfy a new pull-request
    # rule -- nothing has been pushed, so no workflow has ever run there.
    # Leaving the second half out let --dry-run promise an update the real
    # run then refused (Codex review, mikelward/repo#42).
    ruleset_write_would_newly_bind = bool(
        ruleset_report.get("introduces_pr_protection")
        or ruleset_report.get("checks_added")
        or ruleset_report.get("scope_added")
    )
    empty_branch_would_strand_ruleset = (
        not args.no_rules and empty_branch_would_be_stranded and ruleset_write_would_newly_bind
    )
    # A scaffold pull request only a person can move: a failed check, a
    # conflict, a draft (see scaffold.GapPullRequestState). Nothing is
    # written for it, and the run exits 1 so a fleet loop's status names
    # the repository -- the one kind of wait SPEC.md lets fall to a person.
    bootstrap_needs_a_person = (
        bootstrap_plan is not None
        and bootstrap_plan.pull_request_state is not None
        and bootstrap_plan.pull_request_state.verdict == "held"
    )

    secret_previews = []  # (SecretSpec, (repo, state, env_state), description lines)
    secrets_preview_failed = False
    if secret_specs:
        _progress(args, f"{repo}: checking secrets")
    for spec in secret_specs:
        plan = secrets_cmd._build_plan([repo], spec.name, spec.env)
        entry = plan[0]
        if entry[1] == "error":
            secrets_preview_failed = True
        secret_previews.append((spec, entry, secrets_cmd._describe_plan(spec.name, spec.env, plan)))

    # A managed check required from GitHub Actions reads as an App binding
    # and is not one (rules._ambient_bindings). This is the PLAN's answer to
    # whether to say so -- a prediction, like every other line of a plan:
    # the binding write this run intends would supersede the entry, and the
    # things that can cancel that write from here (the never-reported
    # deferral, the coverage precondition, the re-point guard) are settled
    # above. What no plan can know is whether the write then lands, so the
    # end of the run says what actually happened and this is not the last
    # word on it (Codex, mikelward/repo#70).
    binding_supersedes = (
        binding_needs_write
        and not refuse_repoint
        and not binding_uncovered
        and not binding_deferred
    )
    ambient_bindings = [
        context
        for context in ruleset_report.get("ambient_bindings") or []
        if not (binding_supersedes and context == credentials.LANES_CHECK)
    ]

    def describe_combined_plan(full=None):
        """The plan, one section per step.

        A step with nothing to do is dropped rather than printed as
        "already allowed" / "nothing to do": the question this plan exists
        to ask is what will change, and a wall of unchanged state is what
        buried the answer (maintainer, 2026-09-07). `full` keeps every
        section -- what --verbose shows on the terminal, and what the log
        file always records.
        """
        if full is None:
            full = args.verbose
        lines = [f"{repo}:"]
        ruleset_idle = not (
            ruleset_report.get("needs_write", True)
            or ruleset_report.get("deletions")
            # An already-compliant ruleset still has something to say when
            # bypass actors can override every rule in it. Dropping the
            # section as idle would drop that warning too -- the one line
            # here that reports a gap rather than a state (Codex review,
            # mikelward/repo#45).
            or ruleset_report.get("bypass_note")
            # Worth the section on its own: the repository this is true of
            # is usually one with nothing else to do, so the line would
            # otherwise never print.
            or ambient_bindings
            or empty_branch_would_strand_ruleset
            or ruleset_held
            # A check deferred to a later run is the step's change in
            # progress, said on every run until it lands.
            or ruleset_deferred
            # The App binding rides in this same section.
            or binding_needs_write
            or binding_deferred
            or binding_uncovered
        )
        if not args.no_rules and (full or not ruleset_idle):
            lines.append("  ruleset (repo-rules):")
            # The captured preview output is already the abbreviated plan,
            # and nothing here can put back the rules it left out -- so the
            # full rendering comes from the report, which apply_ruleset
            # produced alongside it (Codex review, mikelward/repo#45). It
            # is absent on the paths that never planned a write (a no-op, a
            # refusal); those have nothing to expand.
            step_lines = (full and ruleset_report.get("plan_lines_full")) or ruleset_lines
            lines += [f"    {line}" for line in step_lines]
            if empty_branch_would_strand_ruleset:
                lines.append(
                    "    SKIPPED: would strand this repository -- its branch has no commits "
                    f"yet and {empty_branch_reason}"
                )
            for line in rules.ambient_binding_lines(ambient_bindings):
                lines += indented("    ", line)
            if ruleset_held:
                lines.append(f"    HELD: {ruleset_held}")
            if refuse_repoint:
                # setup does not re-point an existing binding to a different App
                # (see refuse_repoint); it leaves the working App in place.
                if repoint_from is not None:
                    lines.append(
                        f"    HELD: `{credentials.LANES_CHECK}` is already bound to App {repoint_from}; "
                        f"setup does not re-point it to App {credentials_plan.lanes_binding} -- leaving "
                        f"the existing binding and credential as they are. Re-pointing/rotation is a "
                        f"follow-up; do it by hand for now."
                    )
                else:
                    lines.append(
                        f"    HELD: the current `{credentials.LANES_CHECK}` binding could not be read, so "
                        f"setup neither switches the credential nor binds (it may already be bound to a "
                        f"different App). Rerun once it is readable."
                    )
            elif binding_uncovered:
                # Coverage fails regardless of published/needs-write state, so
                # this replaces the would-bind / waits lines rather than adding
                # to them: binding is impossible until the App covers the repo.
                if binding_coverage_unreadable:
                    lines.append(
                        f"    the App binding CANNOT be written: could not read whether App "
                        f"{credentials_plan.lanes_binding} covers {repo}. Rerun once it is readable."
                    )
                else:
                    lines.append(
                        f"    the App binding CANNOT be written: App {credentials_plan.lanes_binding} "
                        f"is not installed on {repo_owner} or does not cover {repo}, so binding "
                        f"`{credentials.LANES_CHECK}` to it would block every merge. Add the App to "
                        f"{repo} (`repo setup --app <slug>`), then rerun to bind."
                    )
            elif binding_needs_write:
                # Deletions count as a first update, not just a write of the
                # ruleset body: where the managed ruleset already matches but
                # a superseded one must go, `needs_write` is false and the
                # main step still printed that deletion -- so the preview
                # reprinted it, under a CONTRADICTORY verdict, since its own
                # target body carries the binding ("identical", then "NOT
                # identical", about the same ruleset). Same predicate the
                # step's own idle test uses (Codex, mikelward/repo#78).
                if ruleset_report.get("needs_write", True) or ruleset_report.get("deletions"):
                    # The preview plans the SAME ruleset write the main step
                    # above already showed, plus the binding -- printing it
                    # whole repeated the block with the advisories between the
                    # copies. What it adds is the binding, which is one line.
                    lines.append(
                        f"    would then bind `{credentials.LANES_CHECK}` to App "
                        f"{credentials_plan.lanes_binding} -- a second update to the same "
                        "ruleset, written after the credential is settled"
                    )
                else:
                    # The main step planned nothing, so this block is the only
                    # rendering of the write and stands on its own.
                    lines += [f"    {line}" for line in binding_lines]
                    lines.append(
                        "    (the App binding is written after the credential is settled)"
                    )
            elif binding_deferred:
                lines.append(
                    f"    the App binding waits: {binding_deferred} -- a later run binds it "
                    "(the check stays required, unbound, until then)"
                )
        if secret_previews:
            lines.append("  secrets (repo-secrets):")
            for spec, _entry, desc_lines in secret_previews:
                lines.append(f"    --name {_secret_label(spec)}:")
                lines += [f"      {line}" for line in desc_lines]
        if app_plans:
            lines.append("  App installation membership:")
            lines += [f"    {line}" for line in apps.describe_plan(repo, app_plans)]
        if full or not credentials_idle:
            lines.append("  fleet credentials:")
            lines += [f"    {line}" for line in credentials_plan.lines]
            for reason in credentials_plan.unfixed:
                lines += indented("    NOT FIXED: ", reason)
            if refuse_repoint or refuse_credential_repoint:
                # The write lines above describe the switch the plan would make;
                # this run holds it (see the ruleset section, or -- under
                # --no-rules, where refuse_credential_repoint is the only signal
                # -- here), so say so rather than leaving the section promising a
                # write that is held.
                if lanes_move_planned:
                    lines.append(
                        f"    HELD: the `{credentials.LANES_CHECK}` credential switch above is not "
                        f"made this run -- setup does not re-point an existing binding to a "
                        f"different App"
                    )
                else:
                    # Nothing is being written: the environment's pair was
                    # kept, so there is no switch to hold -- only a supplied
                    # id that disagrees with the binding.
                    lines.append(
                        f"    HELD: the supplied {credentials.LANES_APP_ID} names a different App "
                        f"than `{credentials.LANES_CHECK}` is bound to; nothing is switched -- "
                        f"setup does not re-point an existing binding to a different App"
                    )
            if not credentials_plan.lines and not credentials_plan.unfixed:
                lines.append("    nothing to do")
        if full or auto_merge_state != "allowed":
            lines.append("  auto-merge:")
            lines += [f"    {line}" for line in auto_merge_lines]
        if full or delete_branch_state != "allowed":
            lines.append("  delete-branch-on-merge:")
            lines += [f"    {line}" for line in delete_branch_lines]
        if full or pr_policy_state != "restricted":
            lines.append("  pull request creation:")
            lines += [f"    {line}" for line in pr_policy_lines]
        if full or watch_state != "unsubscribed":
            lines.append("  watch subscription:")
            lines += [f"    {line}" for line in watch_lines]
        if full or dependabot_state != "off":
            lines.append("  Dependabot security updates:")
            lines += [f"    {line}" for line in dependabot_lines]
        if full or retention_state != "set":
            lines.append("  Actions artifact and log retention:")
            lines += [f"    {line}" for line in retention_lines]
        if tag_plan is not None and (full or tag_plan.state != "protected"):
            lines.append("  release tags:")
            lines += [f"    {line}" for line in tag_plan.lines]
        if full or event_plan.state not in ("allowed", "private"):
            lines.append("  pull_request_target:")
            lines += [f"    {line}" for line in event_plan.lines]
        wedged = wedged_branch_warning() if not args.no_bootstrap else None
        if not args.no_bootstrap and (full or not bootstrap_idle or wedged):
            lines.append("  bootstrap (fleet CI scaffold):")
            lines += [f"    {line}" for line in scaffold.describe_gap_plan(bootstrap_plan)]
            if wedged:
                lines.append(f"    HEADS UP: {wedged}")
        if len(lines) == 1:
            # Every section was idle. Say so once rather than printing a
            # bare repository name with nothing under it.
            lines.append("  nothing to change")
        return lines

    if args.dry_run:
        for line in describe_combined_plan():
            print(line)
        # A NOT FIXED line exits 1 here too: the real run would, and the
        # dry run's exit status is a preview of that as much as of the
        # plan's text.
        if (
            ruleset_preview_failed
            or secrets_preview_failed
            or app_plan_has_error
            or credentials_plan.failed
            or credentials_plan.unfixed
            or auto_merge_state == "error"
            or delete_branch_state == "error"
            or pr_policy_state == "error"
            or watch_state == "error"
            or dependabot_state == "error"
            or retention_state == "error"
            or (tag_plan is not None and tag_plan.state == "error")
            or event_plan.state == "error"
            or (bootstrap_plan is not None and bootstrap_plan.error)
            or (bootstrap_plan is not None and bootstrap_plan.missing_workflow_scope)
            or empty_branch_would_strand_ruleset
            or ruleset_held
            or bootstrap_needs_a_person
            or binding_preview_failed
            or binding_uncovered
            or refuse_repoint
            or refuse_credential_repoint
            or vercel_unreadable
            # A check deferred to a later run -- the App binding included --
            # is the expected state of a repository climbing the ladder,
            # not a failure: everything else lands, and a later run adds
            # it. So it does not fail the (dry) run (SPEC.md).
        ):
            raise SystemExit(1)
        return 0

    # A failed preview stops its own step, never the run. Every non-usage
    # return from apply_ruleset is a per-repository runtime outcome -- a
    # read that did not complete, a ruleset this tool does not own -- and
    # none of it makes the secrets, credentials or settings steps unsafe.
    # Aborting on one broke SPEC.md's first invariant, which outranks
    # everything else here: a step that cannot finish must not hold back
    # the parts that can. It also made the one fleet-wide invocation
    # unusable, since any repository with one unreadable thing converged
    # on nothing (maintainer, 2026-09-12).
    #
    # So these route exactly where RulesetHeld already goes: said in the
    # plan, the step skipped and counted failed, every other step run. A
    # usage error still exits, above and before any of this -- there the
    # REQUEST is wrong, so no step is worth attempting.

    # Codex review: whether there is anything for the confirmation gate
    # below to even ask about. A --secret step never counts as a no-op --
    # secrets_cmd.py's own design note explains why: GitHub never returns
    # a secret's value, so "does the existing one already match" is
    # unanswerable, and every write is attempted every time. The ruleset
    # step's no-op-ness comes from ruleset_report (structured data
    # apply_ruleset computed and handed back directly), NOT from
    # substring-searching ruleset_lines for NO_OP_MESSAGE -- Codex review:
    # that printed text also contains every requested check name, so a
    # --rule value that happened to equal (or contain) NO_OP_MESSAGE's own
    # text would satisfy the substring search even in a genuine "would
    # create/update" plan, skipping confirmation for a real write.
    # ruleset_report only has "needs_write" once the preview has actually
    # succeeded that far, hence the default True -- fail toward asking
    # rather than silently skipping if it's ever somehow missing. An App
    # step is a no-op unless its verdict is ADD; an ERROR verdict needs no
    # confirmation either, since apply_step reports it as a failure
    # without ever attempting a write, confirmed or not.
    # needs_write is not the whole of what the ruleset step mutates: it
    # also deletes a legacy-named ruleset that is identical to the one
    # this run leaves behind, and the steady state that happens in is an
    # already-correct ruleset -- so a gate reading needs_write alone would
    # apply that deletion with nothing ever asked or shown.
    ruleset_needs_mutation = (
        (not args.no_rules)
        # A write the Apply section is already going to skip is not
        # something to ask about: asking spends a confirmation on nothing,
        # and refusing a non-interactive run for it never reaches the
        # steps that could still run (Codex review, mikelward/repo#42).
        and not empty_branch_would_strand_ruleset
        and not ruleset_held
        and not ruleset_preview_failed
        and (ruleset_report.get("needs_write", True) or bool(ruleset_report.get("deletions")))
    )
    # The App binding is a ruleset write too; when the main ruleset step is
    # otherwise idle, this is what makes the run ask about it (and print the
    # plan) rather than binding silently.
    binding_needs_mutation = (
        not args.no_rules and binding_needs_write and not binding_preview_failed
    )
    apps_need_mutation = any(p.verdict == "ADD" for p in app_plans)
    needs_confirmation = (
        ruleset_needs_mutation
        or binding_needs_mutation
        # A secret whose own preview errored is excluded for the same
        # reason: the Apply section records it failed without a write.
        or any(entry[1] != "error" for _spec, entry, _lines in secret_previews)
        or apps_need_mutation
        or bool(credentials_plan.moves)
        or auto_merge_state == "enable"
        or delete_branch_state == "enable"
        or pr_policy_state == "restrict"
        or watch_state == "unsubscribe"
        or dependabot_state == "turn off"
        or retention_state == "update"
        or (tag_plan is not None and tag_plan.state in ("create", "update"))
        or event_plan.state in ("create", "update")
        or (
            bootstrap_plan is not None
            and not bootstrap_plan.error
            and not bootstrap_plan.missing_workflow_scope
            and bool(bootstrap_plan.changes)
            # A scaffold pull request an earlier run left open is never
            # reopened; what this run may do to it is merge it or update
            # its branch, and only then is there a write to agree to.
            and (
                bootstrap_plan.open_pull_request is None
                or bootstrap_plan.pull_request_state.verdict in ("merge", "stale")
            )
        )
        # Closing a pull request of this tool's own is a write too, agreed
        # to like any other: one that outlived the scaffold, or a duplicate
        # beside the one acted on, whatever that one waits on (Codex
        # review, mikelward/repo#56, twice).
        or (bootstrap_plan is not None and bool(bootstrap_plan.leftover_pull_requests))
        or (
            bootstrap_plan is not None
            and bootstrap_plan.open_pull_request is not None
            and bool(bootstrap_plan.open_pull_request.duplicates)
        )
    )

    # Shown under --verbose unconditionally -- the full audit trail
    # (notably any secret's own OVERWRITES-an-existing-value warning),
    # even under --force and even when nothing needs confirming. Without
    # --verbose it's shown only when there's an actual question to answer
    # below (needs_confirmation and not args.force): the user needs to see
    # what they're agreeing to, or -- stdin not a terminal -- what this
    # refused to apply unconfirmed. A --force run with nothing to confirm
    # (the common case running this over a whole fleet) stays quiet here;
    # Apply, below, still prints whatever it actually changes.
    show_plan = args.verbose or (needs_confirmation and not args.force)
    if show_plan:
        for line in describe_combined_plan():
            info(line)

    if log is not None and needs_confirmation:
        # Unconditionally, not just when the terminal was shown the short
        # version: an interactive run tees its abbreviated plan into the
        # log, and a record that inherits the terminal's omissions is not
        # the full record this advertises (Codex review,
        # mikelward/repo#45). Buffered until the run is armed, so a plan
        # printed and then declined still writes no file.
        log.write("\n--- full plan ---\n")
        for line in describe_combined_plan(full=True):
            log.write(line + "\n")
        log.write("--- what happened ---\n")

    if needs_confirmation and not args.force:
        if not sys.stdin.isatty():
            error("stdin is not a terminal and --force was not given, so nothing was")
            error(f"changed on {repo} rather than either blocking on a question nobody")
            error("can answer or silently applying an unconfirmed change. Pass --force")
            error("to apply non-interactively, or run this from a terminal.")
            raise SystemExit(1)
        print(f"Apply this to {repo}? [y/N] ", file=sys.stderr, end="")
        try:
            answer = input()
        except EOFError:
            answer = ""
        if answer.strip().lower() not in ("y", "yes"):
            info(f"not confirmed; nothing was changed on {repo}.")
            raise SystemExit(1)

    # ---- Apply ------------------------------------------------------------

    # Past every gate that declines the plan as a whole, and only when
    # there is something to change: from here the run attempts it, so the
    # record is worth a file. Everything buffered up to now -- the plan,
    # any progress markers -- lands with it.
    #
    # needs_confirmation is the "a mutation is planned" signal, not merely
    # "a question will be asked": under --force it is still true when
    # something will change. Arming unconditionally here meant a verbose
    # run over an already-compliant repository wrote a file and claimed a
    # full record, since -v buffers progress markers and the plan whether
    # or not anything follows (Codex review, mikelward/repo#45).
    #
    # A step can still refuse its own write below -- a secret someone else
    # created since the plan was built, a ruleset whose fingerprint moved,
    # a scaffold no longer intact -- and such a run writes a log having
    # changed nothing. That is deliberate, not the no-op case this gate
    # excludes: it printed a refusal, it exits non-zero, and why a
    # confirmed change did not happen is exactly what a record is for. The
    # runs that must leave no file are the quiet ones, where a fleet sweep
    # would otherwise strew an empty log per repository.
    if log is not None and needs_confirmation:
        log.arm()

    failed = []

    # Runs FIRST, before the ruleset step. Anything missing goes in as a
    # pull request (scaffold.open_gap_pull_request), which is what makes
    # the checks it installs run at all -- `lanes` and `zizmor` report on
    # that pull request, and a ruleset cannot require a check that has
    # never reported. It is also the only write a branch a PRIOR run
    # already protected accepts: a pull_request rule blocks a direct push
    # for any caller not configured as a bypass actor, which this tool
    # never configures itself to be. The one direct write left is a branch
    # with no commits at all, which has no base for a pull request to
    # target; the ordering still matters for it (scaffold that branch
    # before this run's own ruleset write takes effect, not after).
    # The branch's tip right after the bootstrap step verified, wrote or
    # merged it -- carried into the ruleset step below so it can re-check
    # the scaffold is still intact right before requiring anything new,
    # not just whether bootstrap itself succeeded (Codex review,
    # mikelward/repo#14). None where the scaffold is still in a pull
    # request or the step failed: the ruleset step then rests on the tip
    # the plan was built against, and the checks that gap leaves
    # unpublished are already deferred (see `defer` above).
    bootstrap_completed_sha = None
    if bootstrap_plan is not None:
        if bootstrap_plan.error:
            # Already reported (either the default-branch read's own
            # failure, or plan_gaps's) when the plan was built. Nothing
            # here knows what is missing, so nothing may conclude the gap
            # is harmless.
            failed.append("bootstrap")
        elif bootstrap_plan.missing_workflow_scope:
            # Nothing is wrong with the repository or the request, only
            # with what this gh token may write, and that's recoverable
            # by the caller (add the scope, rerun) -- not something to
            # attempt and watch fail, or to let block everything else
            # this run could otherwise still do (mikelward/repo#18).
            workflow_count = sum(
                1 for path in bootstrap_plan.changes if path.startswith(".github/workflows/")
            )
            error(
                f"{repo}: skipping the bootstrap step -- this gh token is missing the 'workflow' "
                f"OAuth scope, needed to write {workflow_count} file(s) under "
                ".github/workflows/. Run `gh auth refresh -s workflow` (or add the scope your "
                "token's own way) and rerun; nothing under .github/workflows/ was touched, and "
                "this run's other steps still ran."
            )
            failed.append("bootstrap")
        else:
            # Re-verify the default branch is still the one plan_gaps
            # built this plan against, whether or not anything was
            # missing -- an administrative rename (repo settings, not a
            # push) during the wait must not let a no-op plan ("the old
            # branch was already complete") silently skip inspecting the
            # new one, which the ruleset step below would then go on to
            # protect while it's still wholly unscaffolded (Codex review,
            # mikelward/repo#14).
            current_default_branch = _bootstrap_default_branch(repo)
            if current_default_branch is None:
                failed.append("bootstrap")
            elif current_default_branch != bootstrap_default_branch:
                error(
                    f"{repo}: default branch changed from '{bootstrap_default_branch}' to "
                    f"'{current_default_branch}' while this was waiting; refusing to add the "
                    "scaffold to a branch that's no longer current. Rerun to gap-fill the real "
                    "default branch."
                )
                failed.append("bootstrap")
                # The plan describes a branch that is no longer the one
                # this repository uses; its `missing` says nothing about
                # the new one.
            else:
                # apply_gaps itself re-verifies the tip before reporting
                # success either way -- pull request, empty-branch
                # bootstrap, or, for a no-op plan, just the recheck -- so
                # nothing further is needed here beyond reading what it
                # says it did.
                outcome = scaffold.apply_gaps(
                    repo,
                    bootstrap_default_branch,
                    bootstrap_plan,
                    # The settings step's own plan, agreed to above: the
                    # merge turns the setting on first only where the plan
                    # said it would (Codex review, mikelward/repo#56).
                    enable_delete_branch_on_merge=delete_branch_state == "enable",
                )
                if outcome.error:
                    failed.append("bootstrap")
                elif outcome.pull_request is not None and outcome.pull_request.merged:
                    pull_request = outcome.pull_request
                    bootstrap_completed_sha = outcome.branch_sha
                    print(
                        f"{repo}: merged pull request #{pull_request.number} -- the fleet CI "
                        f"scaffold it carried is on '{bootstrap_default_branch}' now: "
                        f"{pull_request.url}"
                    )
                elif outcome.pull_request is not None:
                    pull_request = outcome.pull_request
                    if pull_request.opened:
                        replaced = (
                            f" in place of the stale #{pull_request.replaced}, now closed,"
                            if pull_request.replaced is not None
                            else ""
                        )
                        print(
                            f"{repo}: opened pull request #{pull_request.number}{replaced} writing "
                            f"{len(bootstrap_plan.changes)} fleet CI scaffold file(s): "
                            f"{pull_request.url}"
                        )
                    else:
                        # Not a change this run made, but not noise either:
                        # it is the one thing standing between this
                        # repository and a scaffold, and a fleet run that
                        # said nothing would leave it open forever. What
                        # it waits on, read fresh -- never what it
                        # contains (Codex review, mikelward/repo#42).
                        state = pull_request.state
                        line = scaffold.describe_pull_request_state(pull_request, state)
                        if state.verdict == "held":
                            error(f"{repo}: {line}: {pull_request.url}")
                            failed.append("bootstrap")
                        else:
                            info(f"{repo}: {line}: {pull_request.url}")
                    # The branch's own gate, read once at plan time and
                    # reported here in the same words the preview used. It
                    # describes a condition that predates this run, so a
                    # second read would buy nothing but another API call --
                    # and the preview needs it as much as the run does,
                    # since --dry-run returns before this point (Codex
                    # review, mikelward/repo#42).
                    wedged = wedged_branch_warning()
                    if wedged:
                        warn(f"{repo}: heads up -- {wedged}")
                else:
                    bootstrap_completed_sha = outcome.branch_sha
                    if bootstrap_plan.changes:
                        print(f"{repo}: added {len(bootstrap_plan.changes)} fleet CI scaffold file(s)")

    # This run's own scaffold just moved the default branch (a bootstrap
    # push, or a merged scaffold pull request), so the workflows the
    # credential plan read are no longer the branch's: ci.yml's `gate` step
    # alone made every lanes recheck report "changed since the plan was
    # built" and hold the move, so a fresh repository took two runs.
    if (
        bootstrap_completed_sha is not None
        and bootstrap_plan is not None
        and bootstrap_completed_sha != bootstrap_plan.base_commit_sha
        and credentials_plan.moves
    ):
        credentials_plan = _replan_credentials_after_scaffold(
            repo, credentials_plan, credential_specs, args.rotate
        )

    # The one whole-step skip left: pull-request protection on a branch
    # with no commits that nothing this run will push one to. Every other
    # reason a ruleset write once waited -- a check the scaffold has not
    # installed, one that has never run -- is now a per-check deferral
    # inside the write (see `defer` above and rules.apply_ruleset), so the
    # rest of the ruleset lands and the run says what a later one adds
    # (SPEC.md, *The ladder*). This one cannot be a deferral: it is the
    # pull_request rule itself that strands the branch, and there is no
    # smaller write to make.
    # The same strand, found at apply time: the plan read an empty branch
    # and this run's bootstrap step was going to fill it first, but did
    # not -- so the branch is exactly as empty as it was, and the ruleset
    # write that was safe behind a successful bootstrap is not safe now
    # (Codex review, mikelward/repo#56).
    bootstrap_left_branch_empty = (
        bootstrap_plan is not None
        and not bootstrap_plan.error
        and bootstrap_plan.base_commit_sha is None
        and bootstrap_completed_sha is None
    )
    if bootstrap_left_branch_empty:
        empty_branch_would_be_stranded = True
        empty_branch_reason = "this run's bootstrap step did not add one (see above)"
        empty_branch_would_strand_ruleset = not args.no_rules and ruleset_write_would_newly_bind
    if not args.no_rules and empty_branch_would_strand_ruleset:
        error(
            f"{repo}: skipping the ruleset step -- it would make its branch require a pull "
            f"request for the first time, and the branch has no commits yet ({empty_branch_reason}). "
            "Activating pull-request protection now would "
            "permanently strand the repository: no direct push could create the branch, and no "
            "pull request can target one that doesn't exist yet to use as a base. Push an "
            "initial commit by hand first (or let this scaffold one: drop --no-bootstrap, or fix "
            "what failed), then rerun."
        )
        failed.append("ruleset")
    elif not args.no_rules and ruleset_held:
        # Already said in full when the preview held it; one line here so
        # the run's record names the step that did not happen and why.
        error(f"{repo}: skipping the ruleset step -- held for a person (see above)")
        failed.append("ruleset")
    elif not args.no_rules and (ruleset_preview_failed or binding_preview_failed):
        # Same shape as a hold, different cause: the preview reported why
        # it could not finish, and a later run retries it from scratch.
        error(f"{repo}: skipping the ruleset step -- its preview could not finish (see above)")
        failed.append("ruleset")
    elif not args.no_rules:
        # expected_fingerprint carries forward what the preview call
        # decided and showed -- which ruleset (or none) and the exact body
        # it would write -- so this refuses rather than silently acting on
        # something that was created, deleted, replaced, or edited under
        # the same name while this was waiting on the confirmation above.
        # A bare subscript, not .get(): the preview always sets
        # ruleset_report["fingerprint"] before returning 0, and a failed
        # preview (code != 0) already raised SystemExit above via
        # ruleset_preview_failed, so this branch is only ever reached with
        # it present. A missing key here would be a real bug in this
        # file, and a KeyError is a more honest signal of that than
        # papering over it with a default that -- unlike apply_ruleset's
        # own _NO_EXPECTATION sentinel -- would just make every real
        # apply refuse. See apply_ruleset's own doc.
        #
        # force=args.force, skip_confirm=True (not force=True): Codex
        # review -- this call must never re-prompt (the confirmation above
        # already spent stdin), but that is a DIFFERENT thing from the user
        # having authorized overriding apply_ruleset's own never-reported-
        # check guard. A hardcoded force=True conflated the two, so a check
        # that was reporting when the preview ran but had fallen out of the
        # reported set by the time THIS call made its own fresh scan (the
        # default branch advancing to a not-yet-reported commit in that
        # window, say) got silently downgraded from "block" to "warn and
        # proceed" even without --force. skip_confirm carries the "don't
        # re-prompt" half on its own, unconditionally; force carries only
        # what the user actually passed, so the guard still blocks unless
        # they explicitly authorized overriding it. See apply_ruleset's own
        # doc for both parameters.
        # The branch tip every conclusion about the scaffold rests on:
        # what the bootstrap step verified after writing (or merging), or
        # -- where it went in as a pull request instead, or was a gap that
        # failed -- the tip the plan was built against, which is what
        # "does this gap leave a check unpublished" was computed from
        # (Codex review, mikelward/repo#42).
        expected_tip = bootstrap_completed_sha
        if expected_tip is None and bootstrap_plan is not None and not bootstrap_plan.error:
            expected_tip = bootstrap_plan.base_commit_sha

        def _verify_scaffold_still_current(fresh_default_branch):
            """Called by apply_ruleset itself, only when its OWN fresh
            recompute says this write would introduce pull-request
            protection or name a check the ruleset does not require yet --
            so fresh_default_branch is the CURRENT default branch, not
            bootstrap_default_branch, which an administrator could have
            repointed at an unscaffolded branch since bootstrap ran (Codex
            review, mikelward/repo#14)."""
            if fresh_default_branch != bootstrap_default_branch:
                return (
                    f"{repo}: default branch is now '{fresh_default_branch}', not the "
                    f"'{bootstrap_default_branch}' this run's bootstrap step read -- refusing "
                    "to require checks on a branch whose scaffold state is unknown. Rerun to "
                    "check it."
                )
            current_sha = scaffold._recheck_branch_sha(repo, fresh_default_branch)
            if current_sha is None or current_sha != expected_tip:
                return (
                    f"{repo}: '{fresh_default_branch}' changed after the bootstrap step read it "
                    "(a concurrent push), so what the scaffold does and does not still install "
                    "there is no longer known. Refusing to require checks over it; rerun to "
                    "check its current state."
                )
            # Nothing to revalidate about the pending pull request: this
            # run never concluded anything from its contents, so there is
            # no conclusion here to go stale (Codex review,
            # mikelward/repo#42).
            return None

        if (
            rules.apply_ruleset(
                repo,
                ruleset_checks,
                dry_run=False,
                force=args.force,
                expected_fingerprint=ruleset_report["fingerprint"],
                skip_confirm=True,
                # The same deferrals the preview was shown with, so the
                # fresh recompute plans the same body.
                defer=defer,
                # The gate above uses the PREVIEW's answer, a snapshot;
                # passing this through has apply_ruleset's own fresh
                # recompute (right before the real write) refuse if the
                # write only became newly effective during the confirmation
                # wait -- an existing pull_request rule or required check
                # removed meanwhile (Codex review, mikelward/repo#14, #42).
                refuse_if_newly_effective=empty_branch_would_be_stranded,
                # Only meaningful once bootstrap has actually verified a
                # tip to compare against (Codex review, mikelward/repo#14).
                verify_scaffold_before_requiring_checks=(
                    _verify_scaffold_still_current if expected_tip is not None else None
                ),
                # Nothing needing a write here is itself "what changed",
                # so suppress its own no-op report under the same default
                # that suppresses the plan dump above -- see _progress's
                # docstring for the quiet/verbose split.
                quiet=not args.verbose,
                # A deleted ruleset's body goes into the run's log, not
                # onto the terminal: it is a wall of JSON, and it is the
                # only copy GitHub will ever hand back. write_now, not
                # write: this one raises rather than carrying on, so a log
                # that cannot be written cancels the deletion instead of
                # letting it happen unrecorded. With no log (--no-log)
                # apply_ruleset falls back to stdout, since the operator
                # opted out of the file rather than out of being able to
                # undo the deletion.
                record=None if log is None else log.write_now,
            )
            != 0
        ):
            failed.append("ruleset")
    if vercel_unreadable:
        # The write went in without the Vercel check, and the read that
        # would have added it is what failed, so the run is not converged.
        # Its own name, not "ruleset": that one holds back the lanes binding
        # below, which this read says nothing about.
        failed.append("ruleset-vercel")

    # Capture the binding write's fingerprint now, against the ruleset as the
    # main step just left it, so the deferred write below -- which runs after
    # the credential moves, a window an administrator could edit the ruleset in
    # -- refuses if it drifts, the same protection the main write above has
    # from its own preview fingerprint (Codex, mikelward/repo#52). Only when
    # the binding will actually be written and the main step succeeded.
    binding_apply_fingerprint = None
    binding_wanted_this_run = (
        want_binding
        and not args.no_rules
        and binding_needs_write
        and "ruleset" not in failed
        # A re-point is refused (see refuse_repoint): setup does not change an
        # existing binding to a different App, so it does not bind here either.
        and not refuse_repoint
    )
    if binding_wanted_this_run:
        _binding_apply_report = {}
        with redirect_stdout(io.StringIO()):
            # A hidden read, for the fingerprint alone -- its stdout is
            # thrown away. Its advisories are not hidden with it, so
            # without this the main apply's warnings came round a second
            # time from a call whose plan nobody sees.
            _binding_capture_code = rules.apply_ruleset(
                repo,
                bound_checks,
                dry_run=True,
                force=args.force,
                report=_binding_apply_report,
                defer=defer,
                # Never the write that drops a leftover check: the main write
                # above does that, under the plan it showed (see apply_ruleset).
                drop_leftovers=False,
                advisories=False,
            )
        # Only a clean capture yields a fingerprint to pin the deferred write
        # to; a failed one (a transient read, say) leaves it None, and the
        # write below is SKIPPED rather than run unpinned -- an unpinned write
        # is the very race this capture exists to close (Codex,
        # mikelward/repo#52). The binding just waits for a rerun, like any
        # other deferral.
        #
        # Accepted, rerun-converging window (maintainer, 2026-09-10; see TODO
        # "Accepted: rerun-converging windows in the split credential/binding
        # mechanism"). On a RE-POINT (the ruleset already binds `lanes` to App
        # A, this run supplies App B, which has reported) a failed capture skips
        # the binding AFTER the credential move below has already switched the
        # publisher to B -- so `lanes` is required from A while B publishes,
        # blocking merges until a rerun rebinds. The move runs before the bind
        # on purpose (a failed move must not leave a live binding to an
        # unusable App), so closing this specific window means the class-
        # deleting redesign (never let the publisher lead the requirement), a
        # tracked follow-up -- not another isolated exception (Codex,
        # mikelward/repo#52).
        if _binding_capture_code == 0:
            binding_apply_fingerprint = _binding_apply_report.get("fingerprint")

    for spec, entry, _desc_lines in secret_previews:
        _repo, state, env_state = entry
        if state == "error":
            # Already reported when the plan was built; carried through so
            # the final summary names every secret nothing happened to.
            failed.append(f"secret:{spec.name}")
            continue
        if state == "new":
            # The confirmation prompt (or an earlier step's own duration)
            # can sit for an arbitrary amount of real time; re-verify
            # immediately before writing that nobody else created this
            # secret in the meantime, since a value only ever confirmed as
            # CREATING must never be silently overwritten instead.
            recheck = secrets_cmd._recheck_still_absent(repo, spec.name, spec.env)
            if recheck == "now_exists":
                error(
                    f"'{spec.name}' on {repo}{f' (environment {spec.env})' if spec.env else ''} "
                    "was created by"
                )
                error("someone else since the plan was built; refusing to overwrite")
                error("it without the confirmation that was given for a different,")
                error("now-stale plan.")
                failed.append(f"secret:{spec.name}")
                continue
            if recheck == "error":
                failed.append(f"secret:{spec.name}")
                continue
        if spec.env and env_state == "missing":
            if not secrets_cmd._ensure_environment(repo, spec.env):
                failed.append(f"secret:{spec.name}")
                continue
        # spec.value is the snapshot taken before the plan was even built,
        # not a fresh read of spec.path -- see _validate_secret_specs.
        if not secrets_cmd._write_secret(repo, spec.name, spec.env, spec.value):
            failed.append(f"secret:{spec.name}")

    for plan in app_plans:
        if not apps.apply_step(repo, repo_owner, plan):
            failed.append(f"app:{plan.slug}")

    # Whether the binding write that supersedes an Actions-bound `lanes`
    # entry is still going to happen at all. `binding_wanted_this_run`
    # already carries the ruleset step's own outcome and the re-point
    # refusal; the fingerprint is what the deferred write is pinned to, and
    # without one that write is skipped; coverage is checked again in the
    # binding block itself. An exemption granted where any of those has
    # fallen through moves the credential to the target App while the
    # branch goes on requiring an Actions-produced check -- the same fault
    # four rounds of this have found through four different cancellations,
    # so this reads the signal that gates the write rather than
    # re-deriving one (Codex, mikelward/repo#70).
    # Set by the binding write below when it actually lands. Everything
    # before that is a prediction, and the advisory is not a prediction.
    binding_written = False
    binding_will_supersede = (
        binding_wanted_this_run
        and binding_apply_fingerprint is not None
        and not binding_uncovered
        and (binding_coverage_slug is None or f"app:{binding_coverage_slug}" not in failed)
    )

    for move in credentials_plan.moves:
        lanes_move = any(
            name in (credentials.LANES_APP_ID, credentials.LANES_APP_PRIVATE_KEY)
            for name, *_ in move.writes
        )
        if lanes_move and credentials_plan.lanes_binding is not None:
            # Re-read the `lanes` binding immediately before switching the
            # credential -- the plan-time snapshot can go stale if an admin binds
            # `lanes` to another App after the ruleset apply above but before this
            # move. The binding write is fingerprint-protected against a
            # concurrent change; the credential switch is not, so without this
            # recheck the run could switch the credential to App B while `lanes`
            # now requires App A, wedging merges (Codex J, mikelward/repo#52).
            # Mirrors --secret's recheck-before-write. Gated on the move, not on
            # whether this run edits rules: `--no-rules` runs the move too, so the
            # safety must cover it (Codex K). Holds on the plan-time refusal
            # (refuse_credential_repoint) as well: a plan that already HELD the
            # switch keeps holding even if the reread now reads clean.
            move_repoint_from, move_repoint_unknown = _lanes_repoint_state(
                repo,
                credentials_plan.lanes_binding,
                superseded_in_ruleset_id=(
                    ruleset_report.get("existing_id") if binding_will_supersede else None
                ),
            )
            if (
                refuse_credential_repoint
                or move_repoint_from is not None
                or move_repoint_unknown
            ):
                # `lanes` is already bound to a different App (or its binding can't
                # be read), and switching the credential to a new App while the
                # ruleset still requires the old one wedges merges. setup does not
                # re-point (a tracked follow-up); hold the move so the working App
                # stays in place (Codex E/F/H/J/K).
                held_from = (
                    move_repoint_from if move_repoint_from is not None else repoint_from
                )
                if held_from is not None:
                    error(
                        f"{move.label} not switched: `{credentials.LANES_CHECK}` is already bound to App "
                        f"{held_from}; setup does not re-point it to App {credentials_plan.lanes_binding}"
                        " -- re-point by hand for now"
                    )
                else:
                    error(
                        f"{move.label} not switched: could not read the current "
                        f"`{credentials.LANES_CHECK}` binding, so setup does not switch the credential "
                        "(it may already be bound to a different App) -- rerun once it is readable"
                    )
                failed.append(f"credential:{move.label}")
                continue
        # The caller is re-read right before the move -- same reason
        # --secret rechecks before its write: the confirmation prompt above
        # can have sat for any length of time. Before the writes as well as
        # the deletes: a caller that went back to naming its secrets makes
        # the environment copy idle, not only the delete unsafe, and a move
        # with nothing to delete used to skip the recheck altogether and
        # report that idle write as success (Codex, mikelward/repo#13).
        reason = move.recheck()
        if reason is not None:
            for name, _env, _value, _env_exists in move.writes:
                error(f"{name} not set: {reason}")
            for name, env in move.deletes:
                error(f"{name} kept: {reason}")
            if move.restrict is not None:
                error(f"environment '{move.restrict[0]}' not restricted: {reason}")
            failed.append(f"credential:{move.label}")
            continue
        # No absent-then-created recheck for these writes, unlike --secret's:
        # a --credential value is "what this name must hold", so a copy
        # someone else set in the meantime is overwritten on purpose, and
        # the plan already said OVERWRITES where one was there to begin
        # with. _ensure_environment does its own recheck.
        # Environments this run has just restricted. `env_exists` below is
        # a plan-time snapshot, so without this the writes re-ran
        # `_ensure_environment` on the environment the restriction had
        # just shut -- and a deletion in that window is a 404 there, which
        # CREATES it again with GitHub's default open policy. The pair
        # then went in and the repository copies came out, into an
        # environment any branch can enter: the run closed the door,
        # somebody removed the door, and the run rebuilt it open and put
        # the credential behind it, reporting success (Codex,
        # mikelward/repo#36). A restriction that landed is what says the
        # environment exists; a deletion after it makes the write fail
        # rather than recreate.
        established = set()
        if move.restrict is not None:
            env, default = move.restrict
            # BEFORE the writes and the deletes, not between them. A
            # restriction that fails after the pair is written leaves the
            # credential in an environment any branch can enter -- the
            # exposure this placement exists to close, created by the run
            # that was closing it -- and the deletes then ran anyway, since
            # a failed restriction only recorded a failure and fell
            # through (Codex, mikelward/repo#36). Shut the door first and
            # nothing goes through it: on any failure here the writes and
            # deletes are held back and said to be.
            #
            # The environment has to exist to be restricted, and creating
            # an empty one costs nothing if the restriction then fails.
            if any(not exists for _n, into, _v, exists in move.writes if into == env):
                if not secrets_cmd._ensure_environment(repo, env):
                    for name, _e, _v, _x in move.writes:
                        error(f"{name} not set: environment '{env}' could not be created")
                    failed.append(f"credential:{move.label}")
                    continue
            held = None
            try:
                print(f"{repo}: {credentials.restrict_environment(repo, env, default)}")
            except credentials.RestrictRefused as e:
                error(f"not fixed: {move.label}: {e}")
                held = "the environment was not restricted"
            except credentials.ReadError as e:
                error_lines(e.message, e.detail)
                held = "the environment was not restricted"
            except gh.GhError as e:
                error_lines(f"could not restrict environment '{env}' on {repo}:", e.stderr)
                held = "the environment was not restricted"
            if held is not None:
                for name, _e, _v, _x in move.writes:
                    error(f"{name} not set: {held}")
                for name, _e in move.deletes:
                    error(f"{name} kept: {held}")
                failed.append(f"credential:{move.label}")
                continue
            established.add(env)
        # Which of the names about to be written the environment does not
        # hold yet, read now rather than taken from the plan. A half that
        # lands while its partner's write fails SHADOWS the repository copy
        # of that name for every job declaring the environment, so the job
        # authenticates with one new half and one old one and cannot start
        # -- a pair that worked before the run, broken by it (Codex,
        # mikelward/repo#36). Only a half this run created is rolled back:
        # one it overwrote holds a value the run does not have, and
        # deleting that would lose it.
        creating = set()
        unreadable = None
        into = {env for _n, env, _v, _x in move.writes if env}
        for env in into:
            try:
                _listed, held_now = credentials.environment_secrets(
                    repo, credentials.environments(repo), env
                )
            except credentials.ReadError as e:
                unreadable = (env, e)
                break
            creating |= {
                (name, env) for name, at, _v, _x in move.writes if at == env and name not in held_now
            }
        if unreadable is not None:
            # Without this reading the rollback cannot run, and a write
            # that lands while its partner fails then shadows a working
            # repository half with no way back -- so the writes do not
            # start (Codex, mikelward/repo#36). Carrying on with an empty
            # inventory made the read failure silently disable the very
            # thing that keeps a half-written pair from breaking the
            # publisher.
            env, e = unreadable
            error_lines(
                f"{move.label}: not moved -- environment '{env}' could not be read, so a write that "
                f"landed while its partner failed could not be undone:",
                e.detail,
            )
            for name, _e, _v, _x in move.writes:
                error(f"{name} not set: the environment's secrets could not be read first")
            for name, _e in move.deletes:
                error(f"{name} kept: the environment's secrets could not be read first")
            failed.append(f"credential:{move.label}")
            continue
        written = True
        created = []
        overwrote = []
        # The pair is written as a unit: the first failure stops the rest.
        # Carrying on wrote the SECOND half over a working pair after the
        # first had already failed -- turning a run that could have left
        # the credential untouched into one that broke it, and in the one
        # direction (an overwrite) nothing can undo (Codex,
        # mikelward/repo#36). Stopping costs a rerun; continuing costs the
        # publisher.
        for name, env, value, env_exists in move.writes:
            if not env_exists and env not in established and not secrets_cmd._ensure_environment(repo, env):
                written = False
                failed.append(f"credential:{name}")
                break
            if not secrets_cmd._write_secret(repo, name, env, value):
                written = False
                failed.append(f"credential:{name}")
                break
            if (name, env) in creating:
                created.append((name, env))
            else:
                overwrote.append((name, env))
        if not written:
            for name, env in created:
                try:
                    credentials.delete_secret(repo, name, env)
                except gh.GhError as e:
                    error_lines(
                        f"could not undo the write of '{name}' to {repo} (environment {env}), so "
                        f"it shadows the repository copy while its other half does not:",
                        e.stderr,
                    )
                    continue
                print(
                    f"{repo}: undid the write of '{name}' (environment '{env}') -- its other half "
                    f"failed, and half a pair in the environment shadows the working repository one"
                )
            if overwrote:
                # A rotation overwrites both halves, so neither is in
                # `created` and the rollback above has nothing to undo: the
                # environment is left holding one new half and one old one,
                # and every job declaring it fails to authenticate until
                # both are set (Codex, mikelward/repo#36). Nothing here can
                # put it back -- GitHub never returns a secret's value, so
                # the run holds the new one and not the old -- and refusing
                # every rotation that overwrites would leave no way to
                # rotate at all. So the run says exactly what it left and
                # what settles it, rather than reporting a bare write
                # failure over a credential that is broken as of now.
                for name, env in overwrote:
                    error(
                        f"{name} now holds the new value in environment '{env}' while its other half "
                        f"does not, so the App cannot authenticate until both are set -- re-run with "
                        f"both `--credential` values (the old value is not recoverable: GitHub never "
                        f"returns a secret)"
                    )
            for name, env in move.deletes:
                error(f"{name} kept: the write it waited on failed")
            continue
        if move.shut is not None and (move.writes or move.deletes):
            # The writes' own window, the last one left: everything else
            # about this move is checked before them, so an administrator
            # reopening the environment while the pair was going in had the
            # repository copies deleted behind it and the run exited 0 with
            # the credential reachable from an untrusted branch (Codex,
            # mikelward/repo#36). The deletes are the irreversible half, so
            # the copies stay and the run says why. Nothing is rewritten:
            # the environment is left as whoever changed it left it, and
            # the next run re-plans against what it finds.
            #
            # Asked of every move that WROTE, not only one with copies to
            # delete. A rotation into an environment that already held the
            # pair deletes nothing, so gating on the deletes skipped the
            # check exactly where the run had just put a fresh credential
            # somewhere any branch could read it -- and then said the
            # repository was in shape (Codex, mikelward/repo#36 again).
            # There is nothing to hold back on that path; what the finding
            # buys is the run not claiming otherwise.
            env, default = move.shut
            try:
                reopened = credentials.branch_policy_verdict(
                    credentials.environment_branch_policy(repo, env), default
                )
            except credentials.ReadError as e:
                reopened = f"could not be re-read ({e.message.rstrip(':')})"
            if reopened is not None:
                said = f"environment '{env}' {reopened} after the credential was written"
                # A half this run CREATED is the run's to take back out, and
                # taking it out is what ends the exposure: reporting alone
                # left a credential the operator had just handed in sitting
                # in an environment every branch could now read, which is
                # the whole thing this placement exists to prevent (Codex,
                # mikelward/repo#36). The same inventory the write-failure
                # rollback uses, for the same reason -- and the repository
                # copies are held either way, so undoing the writes leaves
                # the state the run found. A half it OVERWROTE is not
                # undoable: the old value is gone and deleting it would
                # leave no pair at all, so it is named instead.
                for name, at in created:
                    try:
                        credentials.delete_secret(repo, name, at)
                    except gh.GhError as e:
                        error_lines(
                            f"could not undo the write of '{name}' to {repo} (environment {at}), so it "
                            f"stays in an environment that {reopened}:",
                            e.stderr,
                        )
                        continue
                    print(
                        f"{repo}: undid the write of '{name}' (environment '{at}') -- {said}"
                    )
                for name, at in overwrote:
                    error(
                        f"{name} holds the new value in environment '{at}', which {reopened} -- it "
                        f"cannot be taken back out without leaving no credential at all, so restrict "
                        f"the environment by hand or rotate it again once you have"
                    )
                for name, _e in move.deletes:
                    error(f"{name} kept: {said}")
                if not move.deletes:
                    error(f"{move.label}: {said}")
                failed.append(f"credential:{move.label}")
                continue
        for name, env in move.deletes:
            try:
                credentials.delete_secret(repo, name, env)
            except gh.GhError as e:
                error_lines(
                    f"could not delete '{name}' from {repo}{f' (environment {env})' if env else ''}:",
                    e.stderr,
                )
                failed.append(f"credential:{name}")
                continue
            print(f"{repo}: deleted '{name}'" + (f" (environment '{env}')" if env else ""))

    for reason in credentials_plan.unfixed:
        error(f"not fixed: {reason}")
        # Still a failure for the run's exit status, under a tag the
        # binding step does not read (see CredentialsPlan.binding_safe).
        suffix = ":ambient-gate" if reason in credentials_plan.binding_safe else ""
        tag = f"credential:{reason.split(':', 1)[0]}{suffix}"
        if tag not in failed:
            failed.append(tag)
    if not show_plan:
        # A supplied --credential this run did nothing with -- never
        # gated behind quiet mode; see CredentialsPlan.always_report.
        # Skipped when show_plan already printed all of credentials_plan
        # .lines (a superset), so this doesn't double it.
        for line in credentials_plan.always_report:
            info(f"{repo}: {line}")
    if credentials_plan.failed:
        # The read failure is in credentials_plan.lines -- shown already
        # if show_plan printed the combined plan above, but quiet mode
        # (no --verbose, nothing to confirm) skips that, and this is a
        # genuine failure, not a routine "nothing to report": print it
        # here too rather than leaving "failed on: credentials" with no
        # explanation. Like an App-plan error, it fails this step alone: a
        # ruleset or secret write must not be held back by a listing this
        # step could not get.
        if not show_plan:
            for line in credentials_plan.lines:
                error(f"{repo}: {line}")
        failed.append("credentials")

    # The lanes App binding: a SECOND ruleset write, now that this run's
    # credential move has settled the pair. Held back if the pair did not
    # settle this run (a failed move, or the whole credentials step failing),
    # if the main ruleset step was skipped or failed, or if the App has not
    # published `lanes` yet (the preview's never-reported hold) -- in each case
    # the check stays required but unbound, and a later run binds it once the
    # credential is in place and the App has reported. Writing it here, after
    # the moves, rather than in the ruleset step above (which runs first) is
    # what keeps a failed move from leaving `lanes` bound to an App the
    # workflow cannot authenticate as (Codex, mikelward/repo#52).
    # Any lanes-labeled failure OR finding holds the binding. GitHub never
    # returns a secret's value, so setup cannot positively confirm that the
    # `lanes` environment holds THIS App's pair -- only that some lanes issue is
    # open. So it stays conservative: bind `lanes` to the App only once the lanes
    # credential state is fully clean (no failure, no `unfixed`). Narrowing this
    # to "bind despite an unrelated hardening finding" needs a positive
    # per-App settlement signal the Statuses/secrets APIs cannot give, and the
    # attempt wedged a held move (a protected-env policy drops the writes but
    # records only an `unfixed`, leaving no failure tag) -- so it is left to the
    # maintainer whether to bind while a lanes hardening gap remains open
    # (Codex, mikelward/repo#52; see TODO).
    lanes_credential_failed = any(
        tag in failed
        for tag in (
            "credentials",
            f"credential:{credentials.LANES_ENV}",
            f"credential:{credentials.LANES_APP_ID}",
            f"credential:{credentials.LANES_APP_PRIVATE_KEY}",
        )
    )
    if binding_wanted_this_run and not lanes_credential_failed:
        owner = repo.split("/", 1)[0]
        # Coverage precondition, checked BEFORE the binding write and NOT
        # --force-overridable: binding `lanes` to an App that is not installed
        # on the owner or does not cover this repo would wedge every merge, and
        # no amount of --force makes an uninstalled App able to report. This is
        # the liveness question, kept distinct from the never-reported
        # (evidence) hold the ruleset write itself applies -- entangling the two
        # is what let --force override coverage and drew four review rounds
        # (Codex, mikelward/repo#52).
        try:
            covered = apps.app_covers_repo(owner, credentials_plan.lanes_binding, repo)
        except gh.GhError as e:
            error_lines(
                f"{repo}: could not tell whether App {credentials_plan.lanes_binding} covers this "
                f"repo (needed before binding `{credentials.LANES_CHECK}`):",
                e.stderr,
            )
            covered = None
        if covered is not True:
            if covered is False:
                error(
                    f"{repo}: the `{credentials.LANES_CHECK}` App binding was not written -- App "
                    f"{credentials_plan.lanes_binding} is not installed on {owner} or does not cover "
                    f"{repo}, so binding `{credentials.LANES_CHECK}` to it would block every merge. "
                    f"Add the App to {repo} (`repo setup --app <slug>`), then rerun to bind."
                )
            failed.append("ruleset-binding")
        elif binding_apply_fingerprint is None:
            # The capture above failed, so there is no confirmed state to pin
            # the write to. Running it unpinned is exactly the race the capture
            # closes, so skip it and record a failure -- the binding waits for
            # a rerun (Codex, mikelward/repo#52).
            error(
                f"{repo}: the `{credentials.LANES_CHECK}` App binding was not written -- could not "
                "read the ruleset to pin the write against a confirmed state. Rerun `repo setup` to "
                "bind it (the check stays required, unbound, until then)."
            )
            failed.append("ruleset-binding")
        else:
            # expected_fingerprint pins the write to the state captured right
            # after the main apply, so an edit during the credential-move
            # window is refused rather than silently rewritten (Codex,
            # mikelward/repo#52).
            if (
                rules.apply_ruleset(
                    repo,
                    bound_checks,
                    dry_run=False,
                    force=args.force,
                    skip_confirm=True,
                    expected_fingerprint=binding_apply_fingerprint,
                    defer=defer,
                    # Never the write that drops a leftover check: the main write
                    # above does that, under the plan it showed (see apply_ruleset).
                    drop_leftovers=False,
                )
                != 0
            ):
                failed.append("ruleset-binding")
            else:
                # The one place the Actions entry is actually gone (see
                # `binding_will_supersede`): this write is what replaces it.
                binding_written = True

    if auto_merge_state == "enable":
        try:
            gh.run_with_input(
                ["api", "--method", "PATCH", f"repos/{repo}", "--input", "-"],
                json.dumps({"allow_auto_merge": True}).encode(),
            )
        except gh.GhError as e:
            error_lines(f"could not enable auto-merge on {repo}:", e.stderr)
            failed.append("auto-merge")
        else:
            print(f"{repo}: enabled auto-merge")
    elif auto_merge_state == "error":
        # Same reasoning as credentials_plan.failed just above: the
        # explanation is in auto_merge_lines, already shown if show_plan
        # printed the combined plan, otherwise printed here so a genuine
        # failure is never silent.
        if not show_plan:
            for line in auto_merge_lines:
                error(line)
        failed.append("auto-merge")

    if delete_branch_state == "enable":
        try:
            gh.run_with_input(
                ["api", "--method", "PATCH", f"repos/{repo}", "--input", "-"],
                json.dumps({"delete_branch_on_merge": True}).encode(),
            )
        except gh.GhError as e:
            error_lines(f"could not enable delete-branch-on-merge on {repo}:", e.stderr)
            failed.append("delete-branch-on-merge")
        else:
            print(f"{repo}: enabled delete-branch-on-merge")
    elif delete_branch_state == "error":
        if not show_plan:
            for line in delete_branch_lines:
                error(line)
        failed.append("delete-branch-on-merge")

    if pr_policy_state == "restrict":
        try:
            gh.run_with_input(
                ["api", "--method", "PATCH", f"repos/{repo}", "--input", "-"],
                json.dumps({"pull_request_creation_policy": "collaborators_only"}).encode(),
            )
        except gh.GhError as e:
            error_lines(
                f"could not restrict pull request creation on {repo}:", e.stderr
            )
            failed.append("pull-request-creation")
        else:
            print(f"{repo}: restricted pull request creation to collaborators")
    elif pr_policy_state == "error":
        if not show_plan:
            for line in pr_policy_lines:
                error(line)
        failed.append("pull-request-creation")

    if watch_state == "unsubscribe":
        try:
            gh.run(["api", "--method", "DELETE", f"repos/{repo}/subscription"])
        except gh.GhError as e:
            error_lines(f"could not update watch subscription on {repo}:", e.stderr)
            failed.append("watch-subscription")
        else:
            print(f"{repo}: set watch subscription to participating and @mentions only")
    elif watch_state == "deferred":
        if not show_plan:
            for line in watch_lines:
                print(f"{repo}: watch subscription {line}")
    elif watch_state == "error":
        if not show_plan:
            for line in watch_lines:
                error(line)
        failed.append("watch-subscription")

    if dependabot_state == "turn off":
        try:
            gh.run(["api", "--method", "DELETE", f"repos/{repo}/automated-security-fixes"])
        except gh.GhError as e:
            error_lines(f"could not turn off Dependabot security updates on {repo}:", e.stderr)
            failed.append("dependabot")
        else:
            print(f"{repo}: turned off Dependabot security updates")
    elif dependabot_state == "error":
        if not show_plan:
            for line in dependabot_lines:
                error(line)
        failed.append("dependabot")

    if retention_state == "update":
        try:
            gh.run_with_input(
                [
                    "api", "--method", "PUT",
                    f"repos/{repo}/actions/permissions/artifact-and-log-retention",
                    "--input", "-",
                ],
                json.dumps({"days": ACTIONS_ARTIFACT_RETENTION_DAYS}).encode(),
            )
        except gh.GhError as e:
            error_lines(
                f"could not update Actions artifact and log retention on {repo}:",
                e.stderr,
            )
            failed.append("artifact-retention")
        else:
            print(
                f"{repo}: set Actions artifact and log retention to "
                f"{ACTIONS_ARTIFACT_RETENTION_DAYS} days"
            )
    elif retention_state == "error":
        if not show_plan:
            for line in retention_lines:
                error(line)
        failed.append("artifact-retention")

    if tag_plan is not None and tag_plan.state in ("create", "update"):
        tag_done, tag_lines = tag_rules.apply(repo, tag_plan)
        for line in tag_lines:
            if tag_done:
                print(f"{repo}: {line}")
            else:
                error(line)
        if not tag_done:
            failed.append("release-tags")
    elif tag_plan is not None and tag_plan.state == "error":
        if not show_plan:
            for line in tag_plan.lines:
                error(line)
        failed.append("release-tags")

    if event_plan.state in ("create", "update"):
        event_done, event_lines = event_policy.apply(repo, event_plan)
        for line in event_lines:
            if event_done:
                print(f"{repo}: {line}")
            else:
                error(line)
        if not event_done:
            failed.append("pull-request-target")
    elif event_plan.state == "error":
        if not show_plan:
            for line in event_plan.lines:
                error(line)
        failed.append("pull-request-target")

    # Said last, from what the run actually left behind rather than from
    # what it planned. Six rounds went on deciding it earlier and each was
    # one cancellation short, because until the write returns there is no
    # fact to report -- a refused binding, a coverage change, a credential
    # write that did not land all leave the entry standing after a plan
    # that promised otherwise (Codex, mikelward/repo#70). `binding_written`
    # is the only thing here that is not a prediction. Whatever the plan
    # already put on the terminal is dropped rather than repeated; the
    # remainder is what the plan got wrong, plus -- on a quiet run, where
    # the plan printed nothing -- the whole of it.
    said_in_plan = set(ambient_bindings) if show_plan else set()
    for line in rules.ambient_binding_lines(
        [
            context
            for context in ruleset_report.get("ambient_bindings") or []
            if context not in said_in_plan
            and not (binding_written and context == credentials.LANES_CHECK)
        ]
    ):
        warn(f"{repo}: {line}")

    if failed:
        error("failed on: " + " ".join(failed) + " (each is explained above)")
        raise SystemExit(1)
    return 0
