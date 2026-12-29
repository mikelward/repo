"""`repo audit` -- report whether a repository's branch rules actually hold.

Port of mikelward/scripts's repo-rules-audit (see its own header comment
for the full reasoning; repeated here only where the port changes
something, and only where the current, fully-hardened shell source --
mikelward/scripts#216 -- differs from an earlier version). Read-only: it
never writes anything, unlike repo_lib.rules (repo setup's ruleset
composer), which this module deliberately does not call into except for
check_sibling_branch (see below) -- the two tools ask genuinely different
questions (repo-rules composes a ruleset that satisfies a policy;
repo-rules-audit reads GitHub's own MERGED view back and reports whether
it already does), so their branch-condition-matching logic stays separate
here the same way it stays separate in the shell source, rather than
threading this module through rules.py's private, create/update-oriented
internals.

check_sibling_branch IS reused directly from repo_lib.rules (with a small
quiet= addition -- see its own docstring) rather than reimplemented: it is
a full, independently-tested API call + branching + messaging, not a
one-line predicate, and repo setup already established it as this
codebase's home for "does repo have a real main or master beside its
default branch".
rules.DEFAULT_CHECKS is reused too, for the same reason the shell source
threads one shared variable through its own usage() and arg-parsing
default: so this can't silently drift from what repo-rules itself
requires by default.

What this checks independently of what `repo setup`'s ruleset step itself
manages (ported from the shell's own header comment, since extended):
`repo setup` sets required_status_checks, pull_request (conversation
resolution, up to date, rebase-only), required_linear_history,
non_fast_forward and deletion through a ruleset it owns by name, and deliberately
leaves every other field of that ruleset untouched on update -- including
bypass_actors, which this module reads back and reports on every branch
ruleset whose conditions plainly cover the target branch (literal match
only -- a pattern such as "refs/heads/*" is reported unevaluated rather
than guessed at). This module checks required_linear_history,
non_fast_forward and deletion too, on its own account rather than
trusting `repo setup` wrote them: a bypass actor can defeat any of them
regardless of what the ruleset says (see the note `repo setup` itself
now prints when one exists), so this is independent verification of
what actually holds. A required check means nothing if the branch it
protects can be force-pushed or deleted out from under it. When
auditing the default branch (no --branch given), it flags a default
branch not literally named "main". When AUDITING THE REPOSITORY'S REAL
DEFAULT BRANCH -- determined directly via the repo's own .default_branch,
not merely by whether --branch was omitted; an explicit `--branch main`
that happens to name the actual default gets this too -- it also checks
whether every ruleset that plainly covers it also targets
refs/heads/main and refs/heads/master (see _targeting_status below for
the literal-first-then-glob-fallback nuance this took several rounds of
review to get right in the shell source). Independent of any ruleset, it
also reports a real branch named main or master beside the default
branch.

It also audits where secrets live (new here; the shell source never did).
The fleet's shared credentials -- the weekly dependency batches'
`<HUB>_PAT` (or `<HUB>_APP_ID` + `<HUB>_APP_PRIVATE_KEY` pair), the
screenshot commit-back token, the screenshot comments' three R2 settings,
and the lanes App pair (`LANES_APP_ID` + `LANES_APP_PRIVATE_KEY`) -- each belong in an environment named after
the reusable workflow or action that reads them, because a secret passed
to a reusable workflow reaches the runner of every job in it, a batch's
untrusted update job included, and a repository secret reaches every job
of every workflow (repo_lib.credentials has the full reasoning). The
lanes environment is also held to admitting only the default branch: the
App publishes the required status, so an environment any branch can reach
hands a same-repo pull request's push-triggered run the same reach. A credential kept as a REPOSITORY secret, a consumer (one
carrying the hub's caller workflow) whose environment holds no credential
at all, and a batch credential left behind by a batch this repository no
longer runs are each reported as [FIX] -- a finding `repo setup` closes,
named with the command -- rather than [GAP]: the environment layout is
being rolled out through `repo setup`, and until every repository has
been through it these are not counted toward the exit status (TODO.md
records promoting them). Every other repository-level secret is listed
under [CHECK]: with the callers passing `secrets: inherit`, those reach
the update job as well, and each should be scoped to an environment its
one consuming job declares -- or confirmed, by hand, as genuinely
repository-wide. Names only, never values: GitHub does not return them.

Cost and reliability: free -- GitHub's REST API, inside the standard
5,000-authenticated-requests-an-hour limit. A run costs six or seven
calls per repository plus one per branch ruleset found on it, plus three
to six for the secrets audit and one per batch caller read -- a handful, in practice. The exception is the never-reported walk: on a
healthy repository every required check is found on the default head and
it stops after two calls, but where one has never reported it goes on to
scan a page of open and then closed pull requests, so the expensive path
is the one that finds a real gap. Every failure mode is loud: not authenticated (the
first call fails, exit 1), GitHub down or rate limited (same) -- a failed
read is never reported as a gap, because "could not tell" and "found a
gap" are different findings and conflating them would print a false
all-clear as easily as a false alarm.

Exit status: 0 if every check and property held, 1 if anything did not
(or could not be read), 2 for a usage error.
"""

import json
import re
import urllib.parse

from repo_lib import apps, credentials, event_policy, gh, rules, tag_rules
from repo_lib.common import error, error_lines, finding, indented

# Same shape as setup_cmd.py's/secrets_cmd.py's own OWNER_REPO_RE -- kept
# as its own module-level copy rather than imported, matching this
# codebase's existing convention of a small, self-contained validator per
# subcommand module (secrets_cmd.py and setup_cmd.py each already carry
# their own copy of this exact regex).
OWNER_REPO_RE = re.compile(r"^(?!\.\.?/)[A-Za-z0-9._-]+/(?!\.\.?$)[A-Za-z0-9._-]+$")

# A CHECK name is printed one per line in this report (same reasoning
# rules.py's own _valid_no_control_chars gives for check/ruleset names
# there); a raw control character would make that output ambiguous.
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")

# Same glob-char class as repo-rules-audit's own jq `is_literal` test
# (and rules.py's _GLOB_CHARS_RE) -- GitHub's ref-name conditions accept
# fnmatch-style globs, and a ref containing one of these is not something
# this module's literal matching can safely evaluate.
_GLOB_CHARS_RE = re.compile(r"[*?\[]")

# The three refs a ruleset covering the repository's actual default
# branch must target, per repo-rules' own hardened create-time scope
# (rules.py's _HARDENED_INCLUDE) -- duplicated here as its own constant,
# not imported, for the same "small self-contained validator per module"
# reason as OWNER_REPO_RE above: this module's own literal/glob matching
# is intentionally separate from rules.py's (see module docstring), so
# the list it checks against stays local to it too.
_REQUIRED_DEFAULT_REFS = ["~DEFAULT_BRANCH", "refs/heads/main", "refs/heads/master"]


def add_arguments(parser):
    parser.add_argument(
        "--branch",
        help="check this branch instead of the repository's default",
    )
    parser.add_argument("repo", metavar="OWNER/REPO")
    parser.add_argument(
        "check",
        nargs="*",
        metavar="CHECK",
        help="a required status check to look for (default: " + " ".join(rules.DEFAULT_CHECKS) + ")",
    )


def _valid_check_name(name):
    if not name:
        error("empty check name")
        return False
    if _CONTROL_CHAR_RE.search(name):
        error(f"check name '{name}' contains a control character (tab, newline, or")
        error("similar). Check names are printed one per line in this report, so")
        error("such a name cannot be handled unambiguously. Refusing rather than")
        error("guessing what was meant.")
        return False
    return True


def _is_literal(ref):
    return not _GLOB_CHARS_RE.search(ref)


def _matches_branch(ref, branch_ref, default_branch_matches):
    return ref == branch_ref or ref == "~ALL" or (ref == "~DEFAULT_BRANCH" and default_branch_matches)


def _branch_coverage_verdict(include, exclude, branch_ref, default_branch_matches):
    """One of "covers" / "excluded" / "unevaluated" / "not-covering".

    Mirrors repo-rules-audit's own jq program exactly, glob-char class
    included: literal coverage is checked FIRST -- a ruleset whose
    `include` already spells out the branch literally is fully resolved
    regardless of what other glob pattern also sits in `include` -- and a
    glob only becomes relevant as a fallback once no literal entry
    covers the branch, in which case the verdict is "unevaluated" (needs
    manual review) rather than a guessed pass or fail. A glob in
    `exclude` can only ever be reached when `include` already covers the
    branch literally (a ruleset that doesn't literally include the
    branch is already "unevaluated" or "not-covering" before `exclude`
    is even consulted) -- true by construction of the branches below, not
    asserted separately.
    """
    inc_literal = any(_matches_branch(r, branch_ref, default_branch_matches) for r in include)
    inc_pattern = any(not _is_literal(r) for r in include)
    exc_literal = any(_matches_branch(r, branch_ref, default_branch_matches) for r in exclude)
    exc_pattern = any(not _is_literal(r) for r in exclude)
    if inc_literal:
        if exc_literal:
            return "excluded"
        if exc_pattern:
            return "unevaluated"
        return "covers"
    if inc_pattern:
        return "unevaluated"
    return "not-covering"


def _targeting_status(include, exclude):
    """("complete" | "missing" | "unevaluated", [missing refs]) for a
    ruleset already known to "cover" the branch (see
    _branch_coverage_verdict) -- whether its `include`/`exclude` also
    target all of ~DEFAULT_BRANCH, refs/heads/main and refs/heads/master.

    Literal-first-then-glob-fallback again, same discipline as coverage
    above: a required ref missing from a literal `include` is only
    "unevaluated" (not "missing") when some OTHER glob in `include` might
    reach it -- this script does not reimplement GitHub's ref matching to
    find out. `~ALL` covers all three unconditionally unless `exclude`
    literally carves one back out (checked explicitly; `exclude` needs no
    glob check here because a glob in it would already have routed the
    whole ruleset to "unevaluated" in _branch_coverage_verdict before this
    function is ever called for it)."""
    if "~ALL" in include:
        missing = [w for w in _REQUIRED_DEFAULT_REFS if w in exclude]
        return ("missing", missing) if missing else ("complete", [])
    missing = [w for w in _REQUIRED_DEFAULT_REFS if w not in include or w in exclude]
    if not missing:
        return "complete", []
    if any(not _is_literal(r) for r in include):
        return "unevaluated", []
    return "missing", missing


# The weekly dependency batches, keyed by the caller workflow file a consumer
# carries. Each hub's publish job reads its credential from an environment
# of the same name (see that repository's docs/PAT.md).
def audit_duplicate_rulesets(repo, ok, note):
    """Reports a SECOND ruleset carrying the managed name.

    GitHub does not make a ruleset's name unique within a repository, so
    two can carry `main`. `repo setup` writes the first the repository
    OWNS and leaves the others alone.

    [CHECK]: the standard is a floor (see TODO.md), so nothing is missing
    for a [GAP], and there is nothing for `repo setup` to close for a
    [FIX].

    The note reports the names and points at the extras, and says it did
    not read their rules -- this is a name lookup, so a [CHECK] here is
    not an all-clear on what they carry.

    Two lookups, on purpose. With parents included -- an org- or
    enterprise-level ruleset of the same name aggregates with the
    repository's own, so counting only what the repository owns would
    report "just the one" over two that both apply. And without -- because
    that is the list `repo setup` acts on, and the first id WITH parents
    is the inherited one whenever the organization's predates the
    repository's, so naming it as setup's target would point at the wrong
    ruleset (Codex review, mikelward/repo#33)."""
    try:
        ids = rules.find_rulesets_named(repo, include_parents=True)
        owned = rules.find_rulesets_named(repo)
    except rules.RulesetError:
        raise SystemExit(1)
    if not ids:
        # Not a gap on its own: the branch's own rules are checked above
        # from the effective-rules API, which covers a differently-named
        # ruleset too. Saying "exactly one" here would be a false
        # all-clear for a repository that has none.
        ok(f"no ruleset is named '{rules.DEFAULT_RULESET_NAME}'")
        return
    if len(ids) == 1:
        ok(f"exactly one ruleset is named '{rules.DEFAULT_RULESET_NAME}'")
        return
    inherited = [rid for rid in ids if rid not in owned]
    parts = [f"ids {', '.join(ids)}"]
    if inherited:
        parts.append(
            f"inherited from the organization and not changeable here: {', '.join(inherited)}"
        )
    if owned:
        parts.append(f"`repo setup` writes {owned[0]} and leaves the rest alone")
    else:
        # No prediction of what setup writes instead: with nothing owned
        # under the managed name it may create one or ADOPT an owned
        # legacy-named one, which audit_legacy_rulesets reports itself.
        parts.append(
            "`repo setup` writes none of them -- it only ever writes a ruleset the "
            "repository owns"
        )
    note(
        f"more than one ruleset is named '{rules.DEFAULT_RULESET_NAME}': "
        + "; ".join(parts)
        + ". Worth reading the others to see what they say -- this audit does not read "
        "their rules"
    )


def audit_legacy_rulesets(repo, ok, fix):
    """Reports a ruleset still carrying a name this tool used before
    `rules.DEFAULT_RULESET_NAME`.

    `repo setup` says so on every run, which is how the fleet finds them
    -- but that means running a write command against a repository just to
    ask a read-only question, so there was no way to sweep the fleet for
    "which of these still have two?". rules.find_legacy_rulesets is
    reused rather than reimplemented, so the two commands cannot come to
    disagree about which names count.

    [FIX] rather than [GAP]: `repo setup` closes it, either by adopting
    the ruleset (when there is no standard-named one) or by deleting it
    (when it is identical to the one that survives). One that is neither
    still needs a human, and setup says which."""
    try:
        legacy = rules.find_legacy_rulesets(repo)
    except rules.RulesetError:
        # find_legacy_rulesets has already reported the failed call. Fail
        # closed, like every other ruleset read here: "could not tell"
        # must never print as "there is none".
        raise SystemExit(1)
    if not legacy:
        ok(f"no ruleset left under a name this tool used before '{rules.DEFAULT_RULESET_NAME}'")
        return
    for name, rid in legacy:
        fix(
            f"'{name}' (id {rid}) is a ruleset name this tool used before "
            f"'{rules.DEFAULT_RULESET_NAME}' -- rulesets aggregate, so it applies too. "
            "`repo setup` adopts it, or deletes it when it duplicates the one that stays"
        )


def audit_auto_merge(repo, ok, fix):
    """Whether the repository allows auto-merge. The weekly batches arm
    auto-merge on the pull requests they open, and a repository with the
    setting off leaves them parked -- quietly, since a batch's pull request
    is the one nobody is watching for. A setup pass enables it, so this is
    a [FIX] like the credential findings."""
    try:
        value = gh.run(["api", f"repos/{repo}", "--jq", ".allow_auto_merge"]).strip()
    except gh.GhError as e:
        error_lines(f"could not read whether {repo} allows auto-merge:", e.stderr)
        raise SystemExit(1)
    if value == "true":
        ok("auto-merge is allowed on the repository")
    else:
        fix(
            "auto-merge is not allowed on the repository -- the weekly batch cannot arm it on "
            f"its pull requests; `repo setup {repo}` enables it"
        )


# The scaffold workflows `repo setup` renders the default branch's name into
# (scaffold._CI_YML, and zizmor.yml through scaffold._branches_line).
SCAFFOLD_PUSH_FILTERED_WORKFLOWS = ("ci.yml", "zizmor.yml")

# Characters that make a GitHub branch filter a pattern rather than a name.
_FILTER_PATTERN_CHARS = frozenset("*?+[]!")


def _push_coverage(document):
    """Which pushes a parsed workflow runs on, as ("none",) for no push
    trigger at all, ("all",) for a push trigger with no branch or tag
    filter, ("branches", [names]) for a filter of literal branch names and
    nothing else, or ("unevaluated", why) for anything else.

    Deliberately not an evaluator of GitHub's filter language. Its globs
    are not fnmatch's -- `*` stops at `/`, and `?` and `+` mean other
    things -- and `branches-ignore`, `tags` and `!` entries each change
    what a missing key means; three review findings on the first version
    were each one of those read as coverage (Codex, mikelward/repo#103).
    What this exists to catch is the literal name `repo setup` writes, so
    that shape is judged and every other one is said to be unjudged.

    PyYAML reads an unquoted `on:` key as YAML 1.1's boolean true, so both
    spellings are looked up."""
    if not isinstance(document, dict):
        return ("unevaluated", "its triggers are not a shape this can read")
    triggers = document.get("on", document.get(True))
    if isinstance(triggers, str):
        triggers = [triggers]
    if isinstance(triggers, list):
        return ("all",) if "push" in triggers else ("none",)
    if not isinstance(triggers, dict):
        return ("unevaluated", "its triggers are not a shape this can read")
    if "push" not in triggers:
        return ("none",)
    push = triggers["push"]
    if push is None:
        return ("all",)
    if not isinstance(push, dict):
        return ("unevaluated", "its push trigger is not a shape this can read")
    ref_keys = {"branches", "branches-ignore", "tags", "tags-ignore"} & set(push)
    if not ref_keys:
        return ("all",)
    if ref_keys != {"branches"}:
        return ("unevaluated", f"its push trigger filters with {', '.join(sorted(ref_keys))}")
    branches = push["branches"]
    if isinstance(branches, str):
        branches = [branches]
    if not isinstance(branches, list) or not all(isinstance(b, str) for b in branches):
        return ("unevaluated", "its push branch filter is not a shape this can read")
    if any(_FILTER_PATTERN_CHARS & set(b) for b in branches):
        return ("unevaluated", f"its push branch filter {branches!r} uses patterns")
    return ("branches", branches)


def audit_push_filters(repo, default, ok, gap, note):
    """Whether the scaffold workflows still run on pushes to the default
    branch.

    `repo setup` renders the default branch's name into their push
    filters when it adds them, and never touches them again -- the
    scaffold only adds a path that is absent. So renaming or switching the
    default branch leaves the filter naming the old one, and the workflow
    runs on no merge: CI and the zizmor scan silently stop covering what
    lands, with every pull request still green. Found on mikelward/mmail,
    whose scaffold was generated while a feature branch was the default.

    Only the literal-name shape is judged (see _push_coverage). Any other
    filter is a [CHECK]: something to look at, not a verdict this guessed."""
    try:
        entries = credentials.workflow_entries(repo, default)
    except credentials.ReadError as e:
        # Can't-tell is a gap here, as for an unverifiable App binding: the
        # audit has verified nothing about these filters, and a note would
        # let it pass (mikelward/repo#75).
        gap(f"could not tell whether the scaffold workflows run on pushes to '{default}' -- "
            f"{e.message} {e.detail.strip()}")
        return
    for name in SCAFFOLD_PUSH_FILTERED_WORKFLOWS:
        if name not in entries:
            continue
        path = f".github/workflows/{name}"
        try:
            text = credentials.workflow_text(repo, name, default)
        except credentials.ReadError as e:
            gap(f"could not tell whether {path} runs on pushes to '{default}' -- "
                f"{e.message} {e.detail.strip()}")
            continue
        document = credentials._document(text)
        coverage = (
            ("unevaluated", "it is not YAML this can parse")
            if document is credentials._REJECTED
            else _push_coverage(document)
        )
        kind = coverage[0]
        if kind == "all":
            ok(f"{path} runs on pushes to every branch, '{default}' included")
        elif kind == "branches" and default in coverage[1]:
            ok(f"{path} runs on pushes to '{default}'")
        elif kind == "branches":
            gap(
                f"{path}'s push filter names {coverage[1]!r}, not the default branch "
                f"'{default}' -- it runs on no merge; `repo setup` adds this file but never "
                "rewrites it, so retarget the filter by hand"
            )
        elif kind == "none":
            gap(f"{path} has no push trigger, so it runs on no merge to '{default}'")
        else:
            note(f"whether {path} runs on pushes to '{default}' is not evaluated: {coverage[1]}")


def audit_delete_branch_on_merge(repo, ok, fix):
    """Whether the repository deletes a pull request's head branch once it
    merges. Off, nothing sweeps the branches a merged pull request leaves
    behind -- this is the setting `repo cleanup`'s own docstring names as
    the reason that command has to exist at all. GitHub applies it from
    the merge event itself, so it fires correctly on a rebase-merged
    branch too, unlike an ancestry check. A setup pass enables it, so this
    is a [FIX] like the auto-merge finding above."""
    try:
        value = gh.run(["api", f"repos/{repo}", "--jq", ".delete_branch_on_merge"]).strip()
    except gh.GhError as e:
        error_lines(f"could not read whether {repo} deletes branches on merge:", e.stderr)
        raise SystemExit(1)
    if value == "true":
        ok("a merged pull request's head branch is deleted automatically")
    else:
        fix(
            f"{repo} does not delete a merged pull request's head branch automatically -- "
            f"branches accumulate until `repo cleanup` sweeps them; `repo setup {repo}` enables it"
        )


def audit_pull_request_creation_policy(repo, ok, fix, gap):
    """Who may open a pull request. Left at `all`, anyone with a fork can
    open one against this repository; set to `collaborators_only`, only
    someone who already has access can. It is the setting that decides
    whether a stranger's branch ever becomes a head this fleet's checks
    run against, and unlike an interaction limit it does not expire. A
    setup pass sets it, so this is a [FIX] like the two settings above.

    Read strictly: `all` is the open state and `collaborators_only` the
    wanted one, and anything else -- a null because the field went away,
    or a value GitHub added after this was written -- is reported rather
    than guessed at. Treating an unrecognized value as "already fine"
    would be the one failure mode worth avoiding here, since it reads
    exactly like a repository that is correctly configured.

    That unrecognized case is a [GAP] rather than a [FIX], and the
    distinction is the whole point of the two tiers. A [FIX] is a gap
    this tool closes, reported without failing the audit while the
    layout is rolled out through `repo setup`. "Could not tell" is not
    that: no `repo setup` run resolves it, and the audit has not
    verified the boundary, so exiting 0 would report a repository as
    audited on a value nobody understood -- while `repo setup` refuses
    the same value (Codex, mikelward/repo#72). A [GAP] fails the audit
    and still lets the remaining findings print, which a raised
    SystemExit -- the failed-read path's answer -- would cut short for a
    read that actually succeeded."""
    try:
        value = gh.run(
            ["api", f"repos/{repo}", "--jq", ".pull_request_creation_policy"]
        ).strip()
    except gh.GhError as e:
        error_lines(f"could not read who may open a pull request on {repo}:", e.stderr)
        raise SystemExit(1)
    if value == "collaborators_only":
        ok("only collaborators may open a pull request")
    elif value == "all":
        fix(
            f"anyone may open a pull request on {repo} -- a fork's branch can become a head "
            f"this fleet's checks run against; `repo setup {repo}` restricts it to collaborators"
        )
    else:
        gap(
            f"could not tell who may open a pull request on {repo} -- GitHub reported "
            f"'{value}', which this tool does not recognize; check the setting by hand"
        )


def audit_watch_subscription(repo, ok, fix, gap):
    """Whether the authenticated user is unsubscribed from repository-wide
    activity (participating and @mentions only). Paired with
    auto-assign-issues.yml, every new issue and @mention emails without pull
    request noise."""
    ok_read, output = gh.try_run(["api", f"repos/{repo}/subscription"])
    if not ok_read:
        if "404" in output or "Not Found" in output:
            ok("watch subscription is participating and @mentions only")
            return
        error_lines(f"could not read watch subscription on {repo}:", output)
        raise SystemExit(1)
    try:
        data = json.loads(output)
    except ValueError:
        gap(f"could not parse watch subscription on {repo}; check the setting by hand")
        return
    if data.get("subscribed") is True:
        fix(
            f"watching all activity on {repo}; `repo setup {repo}` unsubscribes "
            f"to participating and @mentions only"
        )
    elif data.get("ignored") is True:
        fix(
            f"ignoring all notifications on {repo}; `repo setup {repo}` switches "
            f"to participating and @mentions only"
        )
    else:
        ok("watch subscription is participating and @mentions only")


def audit_dependabot(repo, ok, fix, gap):
    """Whether Dependabot opens its own security update pull requests. The
    weekly batches are the fleet's one source of dependency pull requests,
    and a setup pass turns Dependabot's off, so this is a [FIX]. A 404 is
    GitHub's answer where Dependabot is not enabled at all."""
    ok_read, output = gh.try_run(["api", f"repos/{repo}/automated-security-fixes"])
    if not ok_read:
        if "404" in output or "Not Found" in output:
            ok("Dependabot security updates are off")
            return
        error_lines(f"could not read Dependabot security updates on {repo}:", output)
        raise SystemExit(1)
    try:
        enabled = json.loads(output)["enabled"]
    except (ValueError, KeyError, TypeError):
        enabled = None
    if enabled is False:
        ok("Dependabot security updates are off")
    elif enabled is True:
        fix(
            f"Dependabot opens its own pull requests on {repo}, beside the weekly batches; "
            f"`repo setup {repo}` turns that off"
        )
    else:
        gap(f"could not parse Dependabot security updates on {repo}; check the setting by hand")


ACTIONS_ARTIFACT_RETENTION_DAYS = 2


def audit_artifact_retention(repo, ok, fix, gap):
    """Whether Actions artifact and log retention is set to 2 days (48 hours).
    GitHub's 90-day default accumulates billed artifact storage on any workflow
    that omits `retention-days`."""
    endpoint = f"repos/{repo}/actions/permissions/artifact-and-log-retention"
    try:
        output = gh.run(["api", endpoint])
    except gh.GhError as e:
        error_lines(
            f"could not read Actions artifact and log retention on {repo}:",
            e.stderr,
        )
        raise SystemExit(1)
    try:
        data = json.loads(output)
    except ValueError:
        gap(
            f"could not parse Actions artifact and log retention on {repo}; "
            f"check the setting by hand"
        )
        return
    if not isinstance(data, dict):
        gap(
            f"could not parse Actions artifact and log retention on {repo}; "
            f"check the setting by hand"
        )
        return
    days = data.get("days")
    if not isinstance(days, int) or isinstance(days, bool) or days < 1:
        gap(
            f"could not tell Actions artifact and log retention on {repo} -- "
            f"GitHub reported {days!r}, which this tool does not recognize; "
            f"check the setting by hand"
        )
        return
    if days == ACTIONS_ARTIFACT_RETENTION_DAYS:
        ok(f"Actions artifact and log retention is {ACTIONS_ARTIFACT_RETENTION_DAYS} days")
        return
    max_days = data.get("maximum_allowed_days")
    if (
        isinstance(max_days, int)
        and not isinstance(max_days, bool)
        and max_days < ACTIONS_ARTIFACT_RETENTION_DAYS
    ):
        gap(
            f"Actions artifact and log retention on {repo} is {days} "
            f"{'day' if days == 1 else 'days'}, and maximum allowed is {max_days} "
            f"(below {ACTIONS_ARTIFACT_RETENTION_DAYS})"
        )
        return
    unit = "day" if days == 1 else "days"
    fix(
        f"Actions artifact and log retention on {repo} is {days} {unit}; "
        f"`repo setup {repo}` sets it to {ACTIONS_ARTIFACT_RETENTION_DAYS} days"
    )


def audit_release_tags(repo, ok, fix, gap):
    """Whether a pushed `v*` tag stays where it was pushed. The question
    is tag_rules.plan's, asked rather than restated: one definition of
    "protected" for the audit and the setup step that converges on it.

    Missing or short of the standard, it is a [FIX], since `repo setup`
    closes it. Anything that plan refuses to touch -- a ruleset under the
    name that is turned off, aimed at branches, or excludes every `v*`
    tag -- is a [GAP]: no setup run resolves a person's decision, so it
    fails the audit. So does a read that did not complete, which says
    nothing either way about the tags."""
    plan = tag_rules.plan(repo)
    if plan.state == "protected":
        ok(tag_rules.PROTECTED_LINE)
    elif plan.state in ("create", "update"):
        fix(
            f"a v* tag on {repo} can be moved or deleted, so a pin on a release could build "
            f"different code later; `repo setup {repo}` will {plan.lines[0]}"
        )
    else:
        gap(" ".join(line.strip() for line in plan.lines))


def audit_pull_request_target(repo, ok, fix, gap):
    """Whether the fleet's pull_request_target workflows still run once
    GitHub blocks the trigger by default in public repositories. The
    question is event_policy.plan's, asked rather than restated.

    No policy, or one short of the standard, is a [FIX], since `repo setup`
    closes it. One turned off or excluding a workflow this needs is a
    person's decision, and a read that did not complete says nothing
    either way: both are a [GAP]."""
    plan = event_policy.plan(repo)
    if plan.state == "allowed":
        ok(event_policy.ALLOWED_LINE)
    elif plan.state == "private":
        ok("pull_request_target is not blocked in a private repository")
    elif plan.state in ("create", "update"):
        fix(
            f"GitHub blocks pull_request_target on {repo} from December 2, 2026, which stops "
            f"the required `codex` status; `repo setup {repo}` will {plan.lines[0]}"
        )
    else:
        gap(" ".join(line.strip() for line in plan.lines))


def _setup_stops(blocked):
    """The caveat every `repo setup` recommendation in the lanes section
    carries while its planner would not get that far, or "" while it
    would. The planner reports and returns on an unreadable mention, half
    a pair, another App's secrets, a pair nothing publishes with, or a
    default-branch publisher whose job does not declare the environment --
    before the move, the write and the restriction alike, so every one of
    those recommendations promised something the run does not do. One
    suffix rather than a fix per sentence, since each is the same promise
    about the same command (Codex, mikelward/repo#36, twice: once for the
    policy message, once for the credential ones beside it)."""
    if blocked is None:
        return ""
    return f" -- but not while {blocked}: the command reports that and stops first"


def audit_secrets(repo, ok, fix):
    """Reports where the fleet credentials live, and names every other
    repository-level secret. See the module docstring for the reasoning.

    A failed read exits 1 rather than reporting a finding: "could not
    tell" and "found a gap" are different findings (same rule as the rest
    of this module). The reads, and the one 404 they tolerate, are
    repo_lib.credentials' -- the same ones `repo setup` fixes from."""
    try:
        repo_secrets = credentials.repository_secrets(repo)
        environments = credentials.environments(repo)
    except credentials.ReadError as e:
        error_lines(e.message, e.detail)
        raise SystemExit(1)

    def environment_secrets(hub):
        try:
            return credentials.environment_secrets(repo, environments, hub)
        except credentials.ReadError as e:
            error_lines(e.message, e.detail)
            raise SystemExit(1)

    def move_command(names, rotate=False):
        flags = " ".join([*(["--rotate"] if rotate else []), *(f"--credential {name}=PATH" for name in names)])
        return f"`repo setup {flags} {repo}`"

    def check_policy(label, environment, prefix, workflow, inherits):
        """Which branches reach the environment a called workflow's
        credential is in, asked only once the credential is there: placing
        it is what `repo setup` restricts the environment as part of. The
        default branch's callers only, as setup reads them."""
        trusted = credentials.on_default_branch(texts)
        if environment is None or not credentials.callers(trusted, prefix):
            return
        try:
            policy = credentials.environment_branch_policy(repo, environment)
        except credentials.ReadError as e:
            error_lines(e.message, e.detail)
            raise SystemExit(1)
        wrong = credentials.branch_policy_verdict(policy, default)
        refused = credentials.merge_ref_callers(trusted, prefix)
        ran = f"{credentials.workflow_labels(refused)} runs on {credentials.MERGE_REF_RUNS}"
        if refused and (wrong is None or policy == []):
            fix(
                finding(
                    f"{label}: {ran}, which environment '{environment}' refuses, so the credential never "
                    f"reaches the {workflow} there.",
                    "merge a pull request that runs it on another event.",
                )
            )
        elif refused:
            fix(
                finding(
                    f"{label}: environment '{environment}' {wrong}, and {ran}, which a restricted "
                    f"environment refuses.",
                    "merge a pull request that runs it on another event, then "
                    + (
                        f"run `repo setup {repo}` to restrict it to '{default}'."
                        if policy == "open"
                        else f"restrict it to '{default}' in the environment's settings (`repo setup` "
                        f"rewrites no policy someone set)."
                    ),
                )
            )
        elif wrong is None:
            ok(f"{label}: environment '{environment}' admits only the trusted base branch")
        elif credentials.restrictable(policy):
            fix(
                finding(
                    f"{label}: environment '{environment}' {wrong}.",
                    f"run `repo setup {repo}` to restrict it to '{default}'"
                    + ("." if inherits else " once every caller passes `secrets: inherit`."),
                )
            )
        else:
            fix(
                finding(
                    f"{label}: environment '{environment}' {wrong}.",
                    f"restrict it to '{default}' in the environment's settings (`repo setup` rewrites "
                    f"no policy someone set).",
                )
            )

    # Every workflow is read, on every branch: a batch's caller is
    # whichever file calls it from a job -- the fleet names it `<hub>.yml`,
    # but GitHub runs any name, from any branch a push lands on -- and a
    # file that mentions the batch in a shape the reader cannot resolve is
    # "cannot tell", never "does not run". Read as `repo setup` reads it,
    # so the two agree.
    try:
        default, texts = credentials.workflow_snapshot(repo)
    except credentials.ReadError as e:
        error_lines(e.message, e.detail)
        raise SystemExit(1)
    found = {hub: credentials.callers(texts, credentials.hub_workflow(hub)) for hub in credentials.BATCH_HUBS}
    unread = {hub: credentials.unread_mentions(texts, credentials.hub_workflow(hub)) for hub in credentials.BATCH_HUBS}
    # A hub with an unread mention is "cannot tell" even beside a readable
    # caller: `repo setup` refuses every move for it, so an [ok] or a move
    # here would contradict the command the audit points at.
    unknown = [hub for hub in credentials.BATCH_HUBS if unread[hub]]
    # A hub that reads the shared pair is audited with it, below.
    hubs = [
        hub
        for hub in credentials.BATCH_HUBS
        if found[hub] and hub not in unknown and hub not in credentials.SHARED_HUBS
    ]
    for hub in unknown:
        fix(
            finding(
                f"{hub}: {credentials.workflow_labels(unread[hub])} mentions "
                f"{credentials.hub_workflow(hub)} in a shape "
                f"this cannot read as a caller, so whether the batch runs there cannot be told.",
                "write the caller as a job-level `uses:` (`repo setup` moves or deletes nothing of its "
                "until then).",
            )
        )
    for hub in hubs:
        pat, app_id, app_key = credentials.batch_credentials(hub)
        environment, env_secrets = environment_secrets(hub)
        in_environment = credentials.usable(env_secrets, hub)
        as_repository = [name for name in (pat, app_id, app_key) if name in repo_secrets]
        # The callers' shape decides whether an environment credential can
        # reach the batch at all: only `secrets: inherit` carries one into
        # a called workflow, and one caller naming its secrets is the
        # finding however the others read. Read as `repo setup` reads
        # them, so the two agree -- an [ok] here for a credential setup
        # calls NOT FIXED would be a false all-clear.
        inherits = True
        for caller, verdict in sorted(found[hub].items()):
            if not verdict:
                inherits = False
                fix(
                    finding(
                        f"{hub}: {credentials.workflow_label(caller)} passes its secrets by name, "
                        f"so a credential in the '{hub}' environment never reaches the batch.",
                        "convert the caller to `secrets: inherit`.",
                    )
                )
        if as_repository:
            # Reported even when the environment already holds a copy: the
            # repository one is what still reaches the update job.
            fix(
                finding(
                    f"{hub}: {', '.join(as_repository)} is a repository secret, which reaches "
                    f"every job of every workflow, the batch's untrusted update job included.",
                    f"{move_command(as_repository)} moves it into the '{hub}' environment.",
                )
            )
        if in_environment:
            if not as_repository and inherits is True:
                ok(f"{hub}: the batch credential lives in the '{hub}' environment")
            check_policy(hub, environment, credentials.hub_workflow(hub), "batch", inherits)
        elif not credentials.usable(set(repo_secrets) | set(env_secrets), hub):
            # No usable credential anywhere. A whole credential at repository
            # level still opens the batch's pull requests (through `inherit`),
            # and so does an App pair split across the two scopes -- the
            # called workflow sees both halves -- so there the move above is
            # the one fix; half an App pair with no partner opens nothing, so
            # it gets this finding as well as the move.
            half = (
                f", and {', '.join(as_repository)} is only half of the App pair"
                if as_repository
                else ""
            )
            # Half a pair in the environment is one `repo setup` keeps, and
            # does not complete from the shared pair, unless it rotates.
            if app_id in env_secrets or app_key in env_secrets:
                command = f"{move_command(credentials.UPDATE_CREDENTIALS, rotate=True)} replaces it with a whole one."
            else:
                command = f"{move_command(credentials.UPDATE_CREDENTIALS)} sets one."
            fix(
                finding(
                    f"{hub}: environment '{hub}' holds no batch credential ({pat}, or {app_id} "
                    f"and {app_key}){half}, so the batch opens its pull requests as GITHUB_TOKEN.",
                    command,
                )
            )

    own_names = [hub for hub in (*hubs, *unknown) if hub not in credentials.SHARED_HUBS]
    # A hub's own names are strays where nothing calls it, or once it has
    # switched, unless a workflow reads one directly, which `repo setup`
    # then keeps: the default branch's, as it reads them.
    for hub in credentials.BATCH_HUBS:
        if hub in own_names:
            continue
        names = credentials.batch_credentials(hub)
        naming = credentials.workflows_naming(credentials.on_default_branch(texts), names)
        _environment, env_secrets = environment_secrets(hub)
        if naming and any(name in repo_secrets or name in env_secrets for name in names):
            own_names.append(hub)
            if hub not in credentials.SHARED_HUBS:
                continue
            fix(
                finding(
                    f"{hub}: {credentials.workflow_labels(naming)} reads the hub's own credential.",
                    f"point it at {' and '.join(credentials.UPDATE_CREDENTIALS)} in the "
                    f"'{credentials.UPDATE_ENV}' environment (`repo setup` keeps the old one until then).",
                )
            )
    expected = {name for hub in own_names for name in credentials.batch_credentials(hub)}
    every_batch_name = {
        name for hub in credentials.BATCH_HUBS for name in credentials.batch_credentials(hub)
    }
    stale = sorted(name for name in repo_secrets if name in every_batch_name and name not in expected)
    if stale:
        fix(
            finding(
                f"batch credential(s) for a batch this repository does not run: {', '.join(stale)}.",
                f"`repo setup {repo}` deletes them.",
            )
        )
    # A batch whose caller was removed can leave its credential behind in
    # the hub's environment -- the place this audit steers it to -- where
    # the loop above never looks. An active credential nothing uses is the
    # same finding wherever it sits.
    for hub in credentials.BATCH_HUBS:
        if hub in own_names:
            continue
        environment, env_secrets = environment_secrets(hub)
        left_behind = sorted(
            name for name in env_secrets if name in credentials.batch_credentials(hub)
        )
        if left_behind:
            fix(
                finding(
                    f"batch credential(s) for a batch this repository does not run, in the "
                    f"'{environment}' environment: {', '.join(left_behind)}.",
                    f"`repo setup {repo}` deletes them.",
                )
            )

    # The commit-back and screenshot workflows, audited the way their batch
    # siblings are: by what calls them, with `repo setup`'s reading, so the
    # two agree on a missing credential, one behind a caller naming its
    # secrets, and one nothing uses.
    for label, prefix, names, noun, workflow, without in (
        (
            credentials.UPDATE_ENV,
            credentials.UPDATE_WORKFLOWS,
            credentials.UPDATE_CREDENTIALS,
            "batch credential",
            "batch",
            "the batch opens its pull requests as GITHUB_TOKEN",
        ),
        (
            credentials.COMMIT_ARTIFACT_ENV,
            credentials.COMMIT_ARTIFACT_WORKFLOW,
            (credentials.COMMIT_ARTIFACT_TOKEN,),
            "token",
            "commit-back workflow",
            "the commit-back workflow pushes as GITHUB_TOKEN, and a push it authors starts no "
            "workflow run, so a pull request with drift wedges on checks that never arrive",
        ),
        (
            credentials.SCREENSHOTS_ENV,
            credentials.SCREENSHOTS_WORKFLOW,
            credentials.SCREENSHOTS_CREDENTIALS,
            "R2 credential",
            "screenshot workflow",
            "unless the caller names them, its pull request comments link to screenshots instead of "
            "showing them",
        ),
    ):
        callers = credentials.callers(texts, prefix)
        unread = credentials.unread_mentions(texts, prefix)
        environment, env_secrets = environment_secrets(label)
        as_repository = [name for name in names if name in repo_secrets]
        in_environment = [name for name in names if name in env_secrets]
        # What a command has to name: setup places a credential whole, so
        # one part of it moves only with every part the environment lacks.
        lacking = [name for name in names if name not in in_environment]
        if label == credentials.UPDATE_ENV and not (
            as_repository or in_environment or credentials.update_required(texts)
        ):
            # Every batch here still reads its hub's own names.
            continue
        if unread:
            fix(
                finding(
                    f"{label}: {credentials.workflow_labels(unread)} mentions "
                    f"{prefix if isinstance(prefix, str) else credentials.workflow_name(prefix)} in a shape "
                    f"this cannot read as a caller, so whether the {noun} is used there cannot be told.",
                    "write the caller as a job-level `uses:` (`repo setup` moves or deletes nothing of its "
                    "until then).",
                )
            )
            continue
        if not callers:
            if credentials.workflows_naming(credentials.on_default_branch(texts), names):
                # A workflow reads it itself, so `repo setup` keeps it.
                continue
            for name in names:
                where = []
                if name in as_repository:
                    where.append("as a repository secret")
                if name in in_environment:
                    where.append(f"in the '{environment}' environment")
                if where:
                    fix(
                        finding(
                            f"{name} {' and '.join(where)}, but no workflow here calls "
                            f"{credentials.workflow_name(prefix)}.",
                            f"`repo setup {repo}` deletes it.",
                        )
                    )
            continue
        inherits = True
        for caller, verdict in sorted(callers.items()):
            if not verdict:
                inherits = False
                fix(
                    finding(
                        f"{label}: {credentials.workflow_label(caller)} passes its secrets by name, "
                        f"so a {noun} in the '{label}' environment never reaches the {workflow}.",
                        "convert the caller to `secrets: inherit`.",
                    )
                )
        for name in as_repository:
            # Reported even when the environment already holds a copy: the
            # repository one is what reaches every job of every workflow.
            fix(
                finding(
                    f"{name} is a repository secret, which reaches every job of every workflow.",
                    f"{move_command(lacking or [name])} moves it into the '{label}' environment.",
                )
            )
        if not lacking:
            if not as_repository and inherits:
                ok(f"{label}: the {noun} lives in the '{label}' environment")
            check_policy(label, environment, prefix, workflow, inherits)
            continue
        missing = [name for name in lacking if name not in as_repository]
        if missing:
            fix(
                finding(
                    f"{label}: environment '{label}' holds no {', '.join(missing)}: {without}.",
                    f"{move_command(lacking)} sets {'one' if len(names) == 1 else 'what is missing'}.",
                )
            )

    # The lanes App credential, audited the way the two above are -- with
    # one difference the action's shape forces: an environment secret
    # reaches a step through the job's own `environment:` declaration, not
    # through `secrets: inherit`, so that declaration is what each
    # publishing job is held to. And the environment itself is audited:
    # the credential publishes the status the ruleset requires, so an
    # environment any branch can reach hands a same-repo pull request's
    # push-triggered run the same reach (mikelward/lanes's README, "Trusted
    # publishing").
    app_id, app_key = credentials.LANES_APP_ID, credentials.LANES_APP_PRIVATE_KEY
    label = credentials.LANES_ENV
    action = credentials.LANES_ACTION
    publishers = credentials.lanes_publishers(texts)
    unread = credentials.lanes_unread(texts)
    incomplete = credentials.lanes_incomplete(texts)
    foreign = credentials.lanes_foreign(texts)
    environment, env_secrets = environment_secrets(label)
    as_repository = [name for name in (app_id, app_key) if name in repo_secrets]
    for name in incomplete:
        fix(
            finding(
                f"{label}: {credentials.workflow_label(name)} hands {action} one of `app-id` and "
                f"`app-private-key` without the other, so the step cannot authenticate as the App and "
                f"publishes nothing.",
                "hand it both.",
            )
        )
    for name in foreign:
        # The input NAMES say the step authenticates as an App; the values
        # say as which. One reading another App's secrets is not this
        # pair's consumer, and reading it as one reported the pair healthy
        # while the credential actually publishing sat wherever it sat
        # (Codex, mikelward/repo#36).
        fix(
            finding(
                f"{label}: {credentials.workflow_label(name)} hands {action} `app-id` and "
                f"`app-private-key` from secrets that are not {app_id} and {app_key}, so it publishes "
                f"as an App this tool does not manage.",
                "point it at the fleet pair, or place that App's own credential by hand and keep it out "
                "of repository-level secrets.",
            )
        )
    # Whether `repo setup` would reach the environment's policy at all.
    # Each of these makes its planner report and return before any
    # restriction, so telling a reader the command closes an open
    # environment is a promise it does not keep (Codex, mikelward/repo#36).
    # A branch-only publisher is NOT one of them: that path says its piece
    # and carries on to the move and the restriction.
    indirect = credentials.lanes_indirect(texts)
    # Gated exactly as the planner gates it, or the two commands disagree.
    # The planner consults this only where nothing publishes readably, so
    # an unrelated reusable call in a repository that HAS a publisher must
    # not stand in for the audit setup would actually carry out -- it
    # suppressed the whole publisher audit, reporting neither a
    # repository-level copy nor an open `lanes` environment, while setup
    # went on to move and restrict both (Codex, mikelward/repo#36). A copy
    # has to exist too: every repository here calls some reusable
    # workflow, so raising this where the pair is absent would report on
    # the many to protect the few.
    called = (
        credentials.lanes_called_workflows(texts, repo)
        if not publishers
        and not incomplete
        and not foreign
        and any(name in repo_secrets or name in env_secrets for name in (app_id, app_key))
        else []
    )
    blocked = (
        f"{credentials.workflow_labels(unread)} mentions {action} in a shape this cannot read"
        if unread
        else f"{credentials.workflow_labels(indirect)} names the pair with no {action} step this "
        f"can read taking it"
        if indirect
        else f"{credentials.workflow_labels(incomplete)} hands {action} half the pair"
        if incomplete
        else f"{credentials.workflow_labels(foreign)} hands {action} another App's secrets"
        if foreign
        else f"{credentials.workflow_labels(called)} calls a reusable workflow this cannot read"
        if called
        else f"no workflow here publishes the lanes status as the App, so the pair reads as unused"
        if not publishers
        else None
    )

    def policy_holds_the_move():
        """Why a policy someone set stops every credential move here, or
        None. `repo setup` rewrites nobody's policy, so it drops the whole
        move rather than writing the pair into an environment it cannot
        vouch for -- and a recommendation that named the command without
        saying so advertised one that exits nonzero having moved nothing
        (Codex, mikelward/repo#36). Unlike the other blockers this one
        stops the `--credential` commands too: supplying the pair does not
        settle the policy."""
        if environment is None:
            return None
        try:
            policy = credentials.environment_branch_policy(repo, environment)
        except credentials.ReadError:
            # Reported where the policy is read for its own finding; not
            # this helper's to raise twice.
            return None
        if credentials.branch_policy_verdict(policy, default) is None:
            return None
        if credentials.restrictable(policy):
            return None
        return (
            f"environment '{environment}' is set to a policy `repo setup` does not rewrite, so it "
            f"drops the move rather than place the pair behind one it cannot vouch for"
        )

    def setup_stops(name_the_missing_pair=False):
        """`_setup_stops` for a recommendation whose command is a plain
        `repo setup {repo}`.

        A pair held nowhere stops that command too -- the move reports it
        and the planner returns before the policy is reached, so promising
        an unqualified `repo setup` would restrict the environment is a
        promise it does not keep (Codex, mikelward/repo#36). It is not part
        of `blocked` itself because every other recommendation here names
        `--credential`, and those commands SUPPLY the missing pair: adding
        it there would qualify a line with the very condition its own
        command resolves."""
        held = policy_holds_the_move()
        if blocked is None and held is not None:
            return _setup_stops(held)
        if blocked is None and name_the_missing_pair and not credentials.lanes_usable(
            set(repo_secrets) | set(env_secrets)
        ):
            return _setup_stops(
                f"neither the repository nor the '{label}' environment holds a usable {app_id} "
                f"and {app_key} for it to place"
            )
        return _setup_stops(blocked)
    if unread:
        fix(
            finding(
                f"{label}: {credentials.workflow_labels(unread)} mentions {action} in a shape this "
                f"cannot read as a step, so whether the App credential is used there cannot be told.",
                "write it as a step-level `uses:` (`repo setup` moves or deletes nothing of its until then).",
            )
        )
    elif indirect:
        fix(
            finding(
                f"{label}: {credentials.workflow_labels(indirect)} names {app_id} or {app_key} with no "
                f"{action} step this can read taking them (a local composite action reads its own "
                f"`action.yml`, which this does not), so whether the credential is used there cannot be "
                f"told.",
                f"hand them to a {action} step in the workflow itself (`repo setup` moves or deletes "
                f"nothing of its until then).",
            )
        )
    elif called:
        fix(
            finding(
                f"{label}: {credentials.workflow_labels(called)} calls a reusable workflow this cannot "
                f"read, and a lanes step in that workflow is invisible here, so whether the credential "
                f"publishes cannot be told and it is kept.",
                f"run {action} in a workflow of this repository, or delete the unused credential by hand "
                f"(`repo setup` deletes nothing of its until a workflow here publishes readably).",
            )
        )
    elif not publishers and not incomplete and not foreign:
        where = []
        if as_repository:
            where.append(f"{', '.join(as_repository)} as a repository secret")
        left_behind = sorted(name for name in env_secrets if name in (app_id, app_key))
        if left_behind:
            where.append(f"{', '.join(left_behind)} in the '{environment}' environment")
        if where:
            fix(
                finding(
                    f"{' and '.join(where)}, but no workflow here publishes the lanes status as the "
                    f"App (a {action} step taking `app-id`).",
                    f"`repo setup {repo}` deletes it.",
                )
            )
    else:
        declares = True
        trusted = [name for name in publishers if name.branch is None]
        if publishers and not trusted:
            # Ordinarily the pull request adopting lanes: the pair stays
            # (a branch-only batch caller keeps its credential too), but
            # nothing on the trusted branch reaches it yet, so this is not
            # the [ok] line (Codex, mikelward/repo#36). Only when a branch
            # publisher actually exists: an incomplete or foreign step
            # reaches this block with no publishers at all, and the line
            # then claimed a branch publisher that is not there, over the
            # top of its own [FIX] (Codex, mikelward/repo#36).
            print(
                f"  [CHECK] {label}: no workflow on the default branch publishes the lanes status "
                f"as the App; {credentials.workflow_labels(sorted(publishers))} does from a branch, "
                f"which reaches the environment once merged"
            )
        for name, verdict in sorted(publishers.items()):
            if not verdict and name.branch is not None:
                # A branch copy runs from its branch, which a restricted
                # environment shuts out whether or not the job declares it;
                # it loses the credential when the repository copy moves,
                # and that is not a reason to keep the copy (Codex,
                # mikelward/repo#36).
                print(
                    f"  [CHECK] {label}: {credentials.workflow_label(name)} publishes the lanes status "
                    f"as the App from a job that does not declare `environment: {label}`; a branch "
                    f"copy runs from its branch, which the restricted environment shuts out anyway, "
                    f"so it loses the credential when the repository copy moves"
                )
                continue
            if not verdict:
                declares = False
                if blocked is None:
                    blocked = (
                        f"{credentials.workflow_label(name)} publishes from a job that does not "
                        f"declare `environment: {label}`"
                    )
                fix(
                    finding(
                        f"{label}: {credentials.workflow_label(name)} publishes the lanes status as the "
                        f"App from a job that does not declare `environment: {label}`, so a credential "
                        f"in that environment never reaches it (`init` fails outright and `gate` "
                        f"silently falls back to an ordinary check).",
                        "declare the environment on every job that takes `app-id`.",
                    )
                )
        if as_repository:
            # Reported even when the environment already holds a copy: the
            # repository one is what reaches every job of every workflow --
            # a same-repo pull request's own push-triggered run included.
            fix(
                finding(
                    f"{label}: {', '.join(as_repository)} is a repository secret, which reaches every "
                    f"job of every workflow -- a same-repo pull request's push-triggered run included, "
                    f"which is the hole trusted publishing exists to close.",
                    f"{move_command(as_repository)} moves it into the '{label}' environment"
                    + setup_stops()
                    + ".",
                )
            )
        if trusted and not credentials.lanes_status_publishers(credentials.on_default_branch(texts)):
            # The default branch's copies only: a feature branch running
            # `init` publishes from a branch the restricted environment
            # shuts out, so reading it here would answer "the trusted base
            # publishes a status" with a copy that cannot (Codex,
            # mikelward/repo#36). A branch-only adoption is the [CHECK]
            # above instead.
            fix(credentials.classify_only_finding(sorted(trusted)))
        ambient_gate = credentials.lanes_ambient_gate(credentials.on_default_branch(texts))
        if trusted and ambient_gate:
            # `gate` handed neither input is the one publishing mode that
            # falls back in silence, so a repository whose `init` step
            # holds the pair and whose `gate` step does not reads as
            # publishing while the required verdict is still ambient
            # (Codex, mikelward/repo#36).
            for message in credentials.ambient_gate_findings(credentials.on_default_branch(texts)):
                fix(message)
        if credentials.lanes_usable(env_secrets):
            if not as_repository and declares and trusted and not foreign and not ambient_gate:
                ok(f"{label}: the App credential lives in the '{label}' environment")
        elif not credentials.lanes_usable(set(repo_secrets) | set(env_secrets)):
            half = (
                f", and {', '.join(as_repository)} is only half of the App pair"
                if as_repository
                else ""
            )
            fix(
                finding(
                    f"{label}: environment '{label}' holds no App credential ({app_id} and "
                    f"{app_key}){half}, so the workflow cannot publish the `{label}` status the ruleset "
                    f"requires.",
                    f"{move_command([app_id, app_key])} sets one" + setup_stops() + ".",
                )
            )
        if environment is not None:
            try:
                policy = credentials.environment_branch_policy(repo, environment)
            except credentials.ReadError as e:
                error_lines(e.message, e.detail)
                raise SystemExit(1)
            wrong = credentials.branch_policy_verdict(policy, default)
            if wrong is None:
                ok(f"{label}: environment '{environment}' admits only the trusted base branch")
            elif policy == "open":
                fix(
                    finding(
                        f"{label}: environment '{environment}' {wrong}: a same-repo pull request's "
                        f"push-triggered workflow reads the App credential exactly as the trusted "
                        f"jobs do.",
                        f"`repo setup {repo}` restricts it to '{default}'" + setup_stops(True) + ".",
                    )
                )
            elif credentials.restrictable(policy):
                fix(
                    finding(
                        f"{label}: environment '{environment}' {wrong}: custom-policy mode with no "
                        f"branch named, the state a restriction leaves when its second write fails, so "
                        f"no job reaches the credential.",
                        f"`repo setup {repo}` completes it with '{default}'" + setup_stops(True) + ".",
                    )
                )
            else:
                fix(
                    finding(
                        f"{label}: environment '{environment}' {wrong}.",
                        f"restrict it to '{default}' in the environment's settings (`repo setup` "
                        f"rewrites no policy someone set).",
                    )
                )

    other = sorted(name for name in repo_secrets if name not in credentials.FLEET_CREDENTIALS)
    if other:
        print(
            "  [CHECK] repository secrets -- these reach every job of every workflow, "
            "and every job of a reusable workflow called with `secrets: inherit` (the "
            "dependency batches are); scope each to an environment its one consuming "
            "job declares, or confirm it must be repository-wide:"
        )
        for name in other:
            print(f"    {name}")
    elif repo_secrets:
        ok("no repository-level secrets beyond the fleet credentials reported above")
    else:
        ok("no repository-level secrets")


def run(args):
    rules.reset_evidence_cache()  # one run's evidence, never an earlier one's
    if not OWNER_REPO_RE.match(args.repo):
        error(f"'{args.repo}' is not OWNER/REPO")
        raise SystemExit(2)

    checks = args.check if args.check else list(rules.DEFAULT_CHECKS)
    for check in checks:
        if not _valid_check_name(check):
            raise SystemExit(2)

    if args.branch is not None and not args.branch:
        error("--branch needs a non-empty name")
        raise SystemExit(2)

    gh.require_gh()

    repo = args.repo
    asked_default = args.branch is None

    if asked_default:
        try:
            branch = gh.run(["api", f"repos/{repo}", "--jq", ".default_branch"]).strip()
        except gh.GhError as e:
            error_lines(f"could not read {repo}:", e.stderr)
            raise SystemExit(1)
        if not branch:
            error(f"could not read {repo}'s default branch")
            raise SystemExit(1)
    else:
        branch = args.branch

    gap_found = [False]

    def ok(message):
        print(f"  [ok] {message}")

    def gap(message):
        print(f"  [GAP] {message}")
        gap_found[0] = True

    def fix(message):
        # A finding `repo setup` closes, reported but not yet counted: the
        # environment layout for the fleet credentials is being rolled out
        # through `repo setup`, and failing every repository until it has
        # been run would make the exit status say nothing else. TODO.md
        # records promoting these to [GAP] once the fleet has been through
        # it.
        for line in indented("  [FIX] ", message):
            print(line)

    def note(message):
        # Neither ok nor a gap: something a human has to look at that no
        # command here resolves, so it neither passes nor fails the audit.
        # Same tier the unevaluated-ruleset-pattern report already uses.
        print(f"  [CHECK] {message}")

    print(f"{repo} (@{branch})")

    # Flagged, not just noted (matching the shell source's own reasoning):
    # this fleet's tooling and docs both say "main" in the singular, so a
    # repo answering something else is a real inconsistency to fix, not a
    # preference to leave alone -- and it's invisible from the branch's
    # own rules, which look identical under any name. Only checked when no
    # --branch was given: an explicit `--branch main` naming the actual
    # default is a different question (see default_branch_matches below),
    # and an explicit `--branch release` isn't claiming to BE the default
    # at all.
    if asked_default:
        if branch == "main":
            ok("the default branch is named 'main'")
        else:
            gap(f"the default branch is '{branch}', not 'main'")

    branch_ref = f"refs/heads/{branch}"
    encoded_branch = urllib.parse.quote(branch, safe="")
    try:
        # --paginate concatenates each page's own JSON array rather than
        # merging them into one, so a single json.loads over the raw output
        # breaks once a branch's effective rules span more than one page.
        # --jq '.[]' unwraps each page's array into one rule object per
        # line -- applied per page, so it stays correct across any number
        # of pages -- matching the line-oriented pattern already used below
        # for the ruleset id listing.
        rule_lines = gh.run(
            [
                "api",
                "--paginate",
                f"repos/{repo}/rules/branches/{encoded_branch}",
                "--jq",
                ".[]",
            ]
        ).splitlines()
    except gh.GhError as e:
        error_lines(f"could not read {repo}'s effective rules for {branch}:", e.stderr)
        raise SystemExit(1)
    effective_rules = [json.loads(line) for line in rule_lines if line.strip()]

    def any_rule(rule_type, extra=None):
        for rule in effective_rules:
            if rule.get("type") != rule_type:
                continue
            if extra is None or extra(rule):
                return True
        return False

    if any_rule("pull_request"):
        ok("a pull request is required before merging")
    else:
        gap(f"no pull_request rule -- direct pushes to {branch} are allowed")

    if any_rule(
        "pull_request",
        lambda r: (r.get("parameters") or {}).get("required_review_thread_resolution") is True,
    ):
        ok("review conversations must be resolved")
    else:
        gap("conversation resolution is not required")

    if any_rule(
        "pull_request",
        lambda r: (r.get("parameters") or {}).get("require_extra_approval_for_unattributed_changes")
        is True,
    ):
        gap(
            "unattributed changes need an extra approval -- the weekly batches' App-opened "
            "pull requests cannot merge on their own"
        )
    else:
        ok("an App-opened pull request merges on its checks")

    # A Vercel project's standard includes Vercel's own status, bound to its
    # App, whatever the named checks are -- the same (context, App) entries
    # `repo setup` writes (rules.vercel_checks), so the audit looks for what
    # setup would add or tighten.
    try:
        vercel = dict(rules.vercel_checks(repo))
    except rules.RulesetError as e:
        vercel = {}
        gap(
            f"could not tell whether Vercel deploys {repo}, so whether its check must be "
            f"required is unverified:\n  {e.detail}"
        )
    checks = checks + [context for context in vercel if context not in checks]

    if any_rule("required_status_checks"):
        contexts = set()
        # Every context the branch enforces, with the App it is bound to,
        # deduplicated but in the order the rules list them.
        required_entries = []
        for rule in effective_rules:
            if rule.get("type") != "required_status_checks":
                continue
            for check_entry in (rule.get("parameters") or {}).get("required_status_checks") or []:
                context = check_entry.get("context")
                contexts.add(context)
                entry = (context, check_entry.get("integration_id") or None)
                if entry not in required_entries:
                    required_entries.append(entry)
        for check in checks:
            if check in vercel and check in contexts and (check, vercel[check]) not in required_entries:
                # Setup binds it to Vercel's App; required from anyone, a
                # status by that name from any producer satisfies it.
                gap(f"'{check}' is required, but not from Vercel's App ({vercel[check]})")
            elif check in contexts:
                ok(f"'{check}' is a required status check")
            else:
                gap(f"'{check}' is NOT a required status check")
        # Listed in the ruleset is only half of it. Asked of every context
        # the branch enforces, not just the named ones: a stale gate nobody
        # asked about blocks merges exactly as hard, and is likelier to be
        # the one nothing produces.
        if required_entries:
            # Coverage -- can the bound App still publish here at all -- is a
            # separate, current-state question from evidence ("has it
            # reported"), which `_collect_reported` deliberately leaves to us
            # (entangling them drew several review rounds; Codex,
            # mikelward/repo#52). Checked for EVERY bound entry, not just the
            # unseen ones: an App that reported historically but has since been
            # removed is satisfied by that evidence yet can never report again,
            # so the gate is silently broken -- audit must catch that too.
            owner = repo.split("/", 1)[0]
            uncovered = []
            # Keyed by the FULL entry: one context can be required from two
            # different Apps, and a coverage read that fails for one of them
            # says nothing about the other (Codex, mikelward/repo#75).
            cant_tell = set()
            for context, integration_id in required_entries:
                if integration_id is None:
                    continue
                if vercel.get(context) == integration_id:
                    # Vercel's own status on the head this run just read is
                    # taken as coverage -- the same reading setup requires it
                    # on, since the installations read is refused to a
                    # gh-auth token. An unlink since that push is the accepted
                    # window (TODO.md).
                    continue
                if integration_id == rules.ACTIONS_APP_ID:
                    # GitHub Actions is not an installed App: it has no
                    # installation to find, so asking whether it covers the
                    # repository reports a gap that is not one -- or aborts
                    # where the token cannot list installations at all. An
                    # entry bound to it is a requirement that excludes
                    # nobody rather than one nothing can satisfy, which the
                    # ambient-binding gap below is what says (Codex,
                    # mikelward/repo#70).
                    continue
                try:
                    covers = apps.app_covers_repo(owner, integration_id, repo)
                except gh.GhError as e:
                    # Can't tell is neither covered nor uncovered: a [GAP], so
                    # the audit fails having verified nothing about this gate,
                    # rather than a line in `uncovered` that would tell a
                    # reader to unbind a binding which may be healthy.
                    detail = next(
                        (line.strip() for line in (e.stderr or "").splitlines() if line.strip()),
                        "",
                    )
                    # Only the "not a GitHub App token" 403 is permanent.
                    # Every other failure of this read may clear on a rerun,
                    # so it is reported with no remedy attached.
                    why = (
                        " -- it answers only to a GitHub App user-to-server token, which "
                        "`repo audit` has no way to supply, so this will not clear on a rerun"
                        if apps.is_missing_app_token(e.stderr or "")
                        else ""
                    )
                    gap(
                        f"could not tell whether the App bound to '{context}' covers {repo}"
                        f"{why}; the binding is unverified rather than known bad"
                        + (f":\n  {detail}" if detail else "")
                    )
                    # This [GAP] is the only thing the entry produces; the
                    # scan below leaves it out.
                    cant_tell.add((context, integration_id))
                    continue
                if not covers:
                    uncovered.append((context, integration_id))
            uncovered_contexts = {context for context, _ in uncovered}
            ambient = sorted(
                context
                for context, integration_id in required_entries
                if integration_id == rules.ACTIONS_APP_ID
                and context not in rules.ACTIONS_PUBLISHED_CHECKS
            )
            try:
                # The Actions-bound entry is kept out of the SCAN, not only
                # out of its result: never_reported resolves a bound App's
                # bot login through user/installations, which an ordinary
                # OAuth token refuses -- and that raises, so audit would
                # exit before reaching the ambient line that is the whole
                # point of reading this repository (Codex,
                # mikelward/repo#70). Nothing is lost by skipping it: what
                # an Actions entry has or has not reported does not change
                # what the line says.
                unseen = rules.never_reported(
                    repo,
                    # The Actions-bound entry is scanned as an UNBOUND name
                    # rather than dropped: unbound needs no App lookup, so
                    # the user/installations read that would abort the run
                    # never happens, and a context nothing has ever
                    # produced -- a typo, a workflow since deleted -- still
                    # gets its merge-blocking "never reported" finding.
                    # A check accepted as Actions-bound (codex, zizmor)
                    # keeps its id: GitHub Actions' bot needs no lookup,
                    # and evidence from any other producer must not pass
                    # for it (Codex, mikelward/repo#116).
                    # Dropping the entry outright suppressed that, and the
                    # ambient advisory's own remedy (drop the binding)
                    # would have left the phantom context required (Codex,
                    # mikelward/repo#70).
                    [
                        (
                            context,
                            None
                            if integration_id == rules.ACTIONS_APP_ID
                            and context not in rules.ACTIONS_PUBLISHED_CHECKS
                            else integration_id,
                        )
                        for context, integration_id in required_entries
                        # Omitted rather than unbound: unbinding it made it
                        # indistinguishable from a genuinely unbound entry of
                        # the SAME name, suppressing that one's provable
                        # never-reported finding (Codex, mikelward/repo#75).
                        if (context, integration_id) not in cant_tell
                    ],
                    ref=branch,
                )
            except rules.RulesetError as e:
                error_lines(
                    f"could not tell which of {repo}'s checks have ever reported:",
                    e.detail,
                )
                raise SystemExit(1)
            # An uncovered entry is reported as a coverage gap below; drop it
            # from the evidence buckets so the same entry is not double-reported
            # (an uncovered App also never reports, so it lands in both).
            # Nothing to filter for can't-tell: those entries never entered
            # the scan, so `unseen` cannot carry one.
            reportable = [i for i in unseen if i[0] not in uncovered_contexts]
            # Two different faults with two different fixes. A binding supplied
            # to `repo setup` now wins over the existing entry
            # (_build_update_body), so a rerun with the App's credentials
            # configured re-points the entry to the App it places -- the
            # supported recovery. A bare rerun with no binding supplied still
            # preserves whatever is there and would change nothing, so it is
            # not the remedy on its own.
            wrong_app = [i for i in reportable if rules.bound_to_another_app(i)]
            absent = [i for i in reportable if not rules.bound_to_another_app(i)]
            if ambient:
                # Not a coverage gap and not a missing check: the entry is
                # satisfied on every pull request and secures nothing,
                # which is exactly the sort of thing an audit exists to
                # name (Codex, mikelward/repo#70).
                gap(
                    f"required from App {rules.ACTIONS_APP_ID} (GitHub Actions), which every "
                    f"workflow here posts its check runs as, so the binding excludes nobody: "
                    f"{rules.quoted(ambient)} -- bind each to the App that should publish it, "
                    "or drop the binding in the ruleset by hand"
                )
            if uncovered:
                named = ", ".join(
                    f"'{context}' (App {integration_id})" for context, integration_id in uncovered
                )
                gap(
                    "required but bound to an App that does not cover this repo "
                    f"(it can never report): {named} -- add the App to {repo} "
                    "(`repo setup --app <slug>`), then rerun `repo setup` to bind"
                )
            if absent:
                gap(
                    f"required but never reported: {rules.describe_missing(absent)} -- "
                    "add the check, or run `repo setup`"
                )
            if wrong_app:
                gap(
                    "required but never reported by the App it is bound to: "
                    f"{rules.describe_missing(wrong_app)} -- re-point the ruleset entry "
                    "to the publishing App by hand; `repo setup` does not re-point an "
                    "existing binding to a different App (a tracked follow-up)"
                )
            # `ambient` too: an all-clear beside its own gap line reads as
            # a contradiction, and the Actions entry was deliberately kept
            # out of the scan above, so `unseen` says nothing about it.
            # `cant_tell` too, for the reason `ambient` is here: an
            # all-clear printed beside this run's own can't-tell gap is a
            # contradiction, and nothing established that the bound App
            # reported -- only that SOMETHING posted the name (Codex,
            # mikelward/repo#75).
            if not unseen and not uncovered and not ambient and not cant_tell:
                ok(
                    "every required check has reported: "
                    + rules.quoted(c for c, _ in required_entries)
                )

        if any_rule(
            "required_status_checks",
            lambda r: (r.get("parameters") or {}).get("strict_required_status_checks_policy")
            is True,
        ):
            ok("the branch must be up to date with the base before merging")
        else:
            gap(
                "branches do NOT need to be up to date before merging "
                "(a stale-base pass could still merge)"
            )
    else:
        gap(f"no required_status_checks rule at all -- named: {' '.join(checks)}")

    if any_rule("required_linear_history"):
        ok("commit history must be linear")
    else:
        gap("merge commits are allowed (history can bypass what a required check saw)")

    if any_rule("non_fast_forward"):
        ok("force pushes are blocked")
    else:
        gap("force pushes are allowed (a required check's history can be rewritten out from under it)")

    if any_rule("deletion"):
        ok("branch deletion is blocked")
    else:
        gap("branch deletion is allowed")

    # Bypass actors are a property of the ruleset that carries a rule, not
    # of the effective rule itself, so they're read back from the
    # rulesets directly -- every branch ruleset that reaches this
    # repository, org- or enterprise-owned included (includes_parents=
    # true, so an inherited bypass actor isn't silently missed), restricted
    # to ones actually enforced and covering $BRANCH, matched literally
    # (same discipline as repo-rules itself -- see _branch_coverage_verdict).
    real_default = [None]

    def real_default_branch():
        # The repository's real default branch: $BRANCH itself when
        # --branch was omitted, else read lazily and cached, so a run that
        # never needs it (no ~DEFAULT_BRANCH scope to resolve) costs no
        # extra call. Fails closed: a finding built on a guessed default
        # is not a finding.
        if asked_default:
            return branch
        if real_default[0] is None:
            try:
                value = gh.run(["api", f"repos/{repo}", "--jq", ".default_branch"]).strip()
            except gh.GhError as e:
                error_lines(
                    f"could not read {repo}'s default branch (needed to resolve a "
                    "~DEFAULT_BRANCH ruleset scope, and to look for a branch named "
                    "main or master beside it):",
                    e.stderr,
                )
                raise SystemExit(1)
            if not value:
                error(f"could not read {repo}'s default branch")
                raise SystemExit(1)
            real_default[0] = value
        return real_default[0]

    def default_branch_matches():
        # Directly whether $BRANCH IS the repository's real default, not
        # merely whether --branch was omitted: an explicit `--branch main`
        # naming the actual default must still get the checks this gates.
        return real_default_branch() == branch

    try:
        ruleset_ids = [
            line.strip()
            for line in gh.run(
                [
                    "api",
                    "--paginate",
                    f"repos/{repo}/rulesets?includes_parents=true",
                    "--jq",
                    '.[] | select(.target == "branch" and .enforcement == "active") | .id',
                ]
            ).splitlines()
            if line.strip()
        ]
    except gh.GhError as e:
        error_lines(f"could not list {repo}'s rulesets to check for bypass actors:", e.stderr)
        raise SystemExit(1)

    bypassers = []
    unevaluated = []
    undertargeted = []
    targeting_unevaluated = []

    for rid in ruleset_ids:
        try:
            raw = gh.run(["api", f"repos/{repo}/rulesets/{rid}"])
        except gh.GhError as e:
            error_lines(f"could not read ruleset {rid} on {repo}:", e.stderr)
            raise SystemExit(1)
        ruleset = json.loads(raw)
        name = ruleset.get("name") or f"id {rid}"
        conditions = (ruleset.get("conditions") or {}).get("ref_name") or {}
        include = conditions.get("include") or []
        exclude = conditions.get("exclude") or []

        # Only resolved when some ruleset's conditions actually reference
        # ~DEFAULT_BRANCH -- a raw substring check over the ruleset's own
        # JSON text, matching repo-rules-audit's own `grep -q
        # '~DEFAULT_BRANCH'` gate on the same call.
        dm = default_branch_matches() if "~DEFAULT_BRANCH" in raw else False

        verdict = _branch_coverage_verdict(include, exclude, branch_ref, dm)

        if verdict == "covers":
            for actor in ruleset.get("bypass_actors") or []:
                actor_id = actor.get("actor_id")
                actor_id_display = "-" if actor_id is None else actor_id
                bypassers.append(
                    f"  {name}: {actor.get('actor_type')} {actor_id_display} "
                    f"({actor.get('bypass_mode')})"
                )
            # Only meaningful when $BRANCH IS the repository's real
            # default (default_branch_matches(), not asked_default -- see
            # its own docstring): the three-ref convention is repo-rules'
            # own widened targeting for the default branch specifically,
            # not something a ruleset scoped to some other branch has any
            # reason to carry.
            if default_branch_matches():
                status, missing = _targeting_status(include, exclude)
                if status == "missing":
                    undertargeted.append(f"  {name}: does not target {', '.join(missing)}")
                elif status == "unevaluated":
                    unevaluated.append(
                        f"  {name} (targeting not evaluated: another ref pattern is present)"
                    )
                    # Tracked separately from the shared `unevaluated`
                    # bucket above: this one gates whether the
                    # targeting-complete [ok] summary below may print at
                    # all, not just whether this ruleset gets a [CHECK]
                    # line -- an unresolved ruleset must never sit
                    # silently under a claim that every ruleset's
                    # targeting was confirmed.
                    targeting_unevaluated.append(f"  {name}")
        elif verdict == "unevaluated":
            pattern = ", ".join(include)
            unevaluated.append(f"  {name} (matches: {pattern})")
            # A SEPARATE unevaluated case from the one inside `covers`
            # above: here the branch-coverage verdict itself couldn't be
            # determined at all (a glob in include, or a glob exclusion
            # over an otherwise-complete include) -- not "covers, but a
            # required ref might be behind a glob". Either way this
            # script cannot tell whether the ruleset covers $BRANCH, so
            # the targeting-complete [ok] summary must stay suppressed on
            # this ruleset too -- same bucket, same gate, for the same
            # reason: a claim that every covering ruleset's targeting was
            # confirmed cannot be made while one ruleset's coverage of the
            # branch itself remains unknown.
            targeting_unevaluated.append(f"  {name}")
        # "excluded" / "not-covering": nothing to report.

    if bypassers:
        gap(f"bypass actors configured on a ruleset covering {branch}:")
        for line in bypassers:
            print(line)
    else:
        ok(f"no bypass actor on any ruleset that plainly covers {branch}")

    if unevaluated:
        print("  [CHECK] rulesets with a pattern not evaluated automatically -- check by hand:")
        for line in unevaluated:
            print(line)

    if default_branch_matches():
        if undertargeted:
            gap(
                f"a ruleset covering {branch} does not target all of the default "
                "branch, refs/heads/main and refs/heads/master:"
            )
            for line in undertargeted:
                print(line)
        elif targeting_unevaluated:
            # Neither ok nor gap: a ruleset's targeting genuinely could
            # not be confirmed (a glob that might or might not reach a
            # missing ref), so claiming "every ruleset ... targets ..."
            # here would be a false all-clear over an audit that was
            # never completed. The [CHECK] section above already named it
            # for manual review.
            pass
        else:
            ok(
                f"every ruleset covering {branch} targets the default branch, "
                "refs/heads/main and refs/heads/master"
            )

    # Independent of any ruleset: a real branch named main or master
    # beside the default (left over from a rename done by hand, say) is
    # the backdoor the hardened targeting exists to close, and `repo
    # setup` holds its ruleset step while one exists. quiet=True: this
    # module reports the finding itself, in its own [ok]/[GAP] format,
    # rather than duplicating rules.check_sibling_branch's stderr wording.
    default = real_default_branch()
    status, detail = rules.check_sibling_branch(repo, default, quiet=True)
    if status == "exists":
        gap(
            f"a branch named '{detail}' exists beside the default branch '{default}' -- delete or "
            f"rename it; the ruleset targets '{detail}' by name, and `repo setup` holds its "
            "ruleset step while the branch exists"
        )
    elif status == "absent":
        ok(f"no branch named 'main' or 'master' beside the default branch '{default}'")
    else:
        error_lines(
            f"could not check whether {repo} has a branch named 'main' or 'master' beside "
            f"'{default}':",
            detail,
        )
        raise SystemExit(1)

    audit_duplicate_rulesets(repo, ok, note)
    audit_legacy_rulesets(repo, ok, fix)
    audit_push_filters(repo, default, ok, gap, note)
    audit_auto_merge(repo, ok, fix)
    audit_delete_branch_on_merge(repo, ok, fix)
    audit_pull_request_creation_policy(repo, ok, fix, gap)
    audit_watch_subscription(repo, ok, fix, gap)
    audit_dependabot(repo, ok, fix, gap)
    audit_artifact_retention(repo, ok, fix, gap)
    audit_release_tags(repo, ok, fix, gap)
    audit_pull_request_target(repo, ok, fix, gap)
    audit_secrets(repo, ok, fix)

    if gap_found[0]:
        raise SystemExit(1)
    return 0
