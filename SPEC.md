# SPEC

What `repo setup` promises, written down so the promise is not re-derived
from the code -- or contradicted by it -- one review finding at a time. A
change that alters the order things land in, adds something a run waits
on, or adds a flag is a change to this file first.

## The contract

`repo setup` is a convergence loop, not a one-shot configurator, and it is
**one command run one way**: the same invocation, with the same flags, over
every repository --

    repo list | xargs repo setup --force --credential NAME=PATH ...

-- repeated until every repository reports nothing deferred and nothing
held, and the run exits 0. After a few passes every repository is at the
fleet standard: fully set up, with every protection in place.

Given several repositories, one command sets each up in turn, with its own
plan, confirmation and record. One that fails or is declined doesn't stop
the rest, and the ones left unfinished are named at the end. A usage error
does stop the run, since every repository shares the command line, config and
credentials. Each credential's source is read once for the whole command, so
a pipe works and a `command:` runs once.

The stopping condition is "no gaps left", and a repository with none
writes nothing and says nothing. A supplied `--credential` is written
only where its environment lacks it: GitHub never reveals a secret's
value, so whether the one already there matches is unanswerable, and
rewriting it on every pass made every run a change -- a prompt, a log and
a line per credential -- on a repository already in shape. A credential
whose value has changed is therefore rotated deliberately, by one fleet
pass with `--rotate`, which rewrites every supplied credential wherever it
is used. Until then the environment keeps the old value. The lanes App
pair is the exception: its id is also what `lanes` is bound to, so the pair
is kept only once `lanes` already requires that App, or while no workflow
publishes as the App at all (nothing reads it, and nothing binds `lanes`
until one does), and is otherwise written so the binding and the pair can
never name different Apps.

One pass over the fleet can need more than GitHub's hourly allowance of
requests. So before a run reads anything it checks what is left, and with
fewer than 500 says how long it is waiting and carries on after the reset,
rather than failing that repository and every one behind it. It never waits
partway through, where the pause would leave its checks stale: a limit that
runs out there is reported, and the next pass finishes the work.

A server error from GitHub is tried again a few times where repeating the call is
safe: a read, or setting a secret.

Every error and warning says what is wrong, whether it clears by itself, and what
fixes it.

The dependency batches share one credential, the update App's
`UPDATE_APP_ID` and `UPDATE_APP_PRIVATE_KEY`, in an `update` environment:
they all open pull requests as the same App, so an operator supplies it once
and never per language. The hubs moved to it one at a time, each only once
every repository calling it held the pair (`SHARED_HUBS`). For a hub that
hasn't moved, only dwl-update now, the run also fills that hub's own `<HUB>_APP_ID` and
`<HUB>_APP_PRIVATE_KEY` from the shared pair, unless a value for one of its
own names is supplied or the environment holds half of that pair (half of
one App's pair is never completed from another's; `--rotate` replaces both
halves). Once it has moved, its own names are deleted, except where a
workflow in the repository reads one directly: that is reported.

A credential whose reusable workflow nothing calls is deleted as unused,
unless a workflow in the repository reads it directly: then it is left as is.

A batch hub's PAT is superseded once that hub's App pair is held: the hubs
try the App first, so the PAT would only wait to expire. The run deletes
it wherever it sits, and a supplied one is not written. The PAT is
deleted only after the App pair is re-read and found still in place.

That is the whole product. An operator never tailors the command to a
repository -- never `--no-rules` for this one and a shorter `--credential`
set for that one, never a list of which repositories are ready for which
flags. If converging the fleet needs anyone to vary the invocation, or to
run it once with one set of flags and again with another, the tool is
broken, not the workflow.

An archived repository is outside the fleet: GitHub refuses every write
to it, and nothing on it converges. `repo list` already leaves archived
repositories out, and `repo setup` itself checks before anything else: an
archived repository gets one line saying so and exits 0, with nothing read
past that flag, nothing written and no credential command run. A repository
that cannot be read at all is not skipped this way -- each step reports
its own failure, as before.

The convergence invocation is `--force` plus the fleet's `--credential`
set (and `--rule`/`--app` where the fleet wants them). Those are safe to
pass to every repository: a `--credential` for a reusable workflow this
repository does not call is reported unused and not written.

Those flags are fleet constants -- the same on every repository and every
run -- so they live in a **fleet config file** (`$XDG_CONFIG_HOME/repo/
config.yaml`, read by default) rather than being retyped: `credentials`
(name to where its value is read from -- a file path, or a `command:` that
prints it, so a password manager holds the value and the config names only
how to fetch it; a file path's leading `~`/`~user` is expanded, as for any
`--credential` or `--secret` PATH, since a config path reaches no shell to
do it), `rules`, `apps`, `force`, and
`app_logins` (an App id to its bot slug, so a bound check's status creator
is matched without reading the account's App installations -- below). With
it in place the loop is `repo list | xargs repo setup --force`. The command
line overrides the file by replacing or adding a value (a `--rule`/`--app`
set, a `--credential` path), and `--no-config` ignores the file entirely;
a per-value negative override exists only where turning the value off for
one run has a real use -- `--no-force` (confirm this run interactively)
and `--no-app` (skip the App step). There is deliberately no
`--no-credential`: a `--credential` a repository does not use is already
written nowhere, and the one that is always written -- the lanes pair --
is not something to drop for a single repository, so the case the flag
would serve does not arise. Either way the file *is* the one invocation,
not a second way to vary it. It names paths or resolver commands, never
secret values, and never `--secret` (not a convergence flag, below); an
unknown key or a
wrong type in it is a usage error, so a typo drops nothing silently.

The lanes App pair (`LANES_APP_ID`, `LANES_APP_PRIVATE_KEY`) is the one
exception, and deliberate: supplied, it is placed even where nothing
publishes the lanes status yet, so the workflow can authenticate the
moment it lands. It is never placed loose -- it goes into the `lanes`
environment, restricted to the trusted base branch, and the run says so.
An operator putting that pair in the fleet loop is choosing to provision
it everywhere, which is the point of passing it, but it is a choice rather
than a no-op.

Supplying a *different* App's pair where `lanes` is already bound to one is
the other lanes case, and it is the one hold a rerun cannot clear: the run
refuses to switch the credential or move the binding, leaves the working App
in place, and says so. Re-pointing is done by hand until the atomic switch
lands (`TODO.md`, "Re-point / rotate the lanes App binding"), so rotating the
fleet's lanes App is not something the loop does -- every other step of the
run still makes its progress. Every repository not already bound elsewhere
converges on the same invocation.

`--secret` is NOT one of them -- it
writes its value to every repository it is given, with no usage test and
no way to tell an existing value already matches, so putting one in the
loop broadcasts it fleet-wide. It is a targeted operation, run on the
repositories that need it. `--no-rules` and `--no-bootstrap` hold a
repository back from the standard, so they are for debugging a single run,
never part of the loop.

The two invariants below are what make that possible, and they outrank
every other rule here:

1. **Every run makes progress.** Whatever a repository is missing, the run
   does the part it can verify is safe now, and says exactly what a later
   run will do and what that is waiting on. A step that cannot finish this
   run does not hold back the parts of it that can: a ruleset write goes
   in with the checks that have passed and defers the rest; a scaffold
   pull request goes in with what is missing today. "Rerun once X has
   happened" is a valid outcome; "skipped" with nothing changed is not,
   unless nothing at all is safe.

   **A step that fails, fails alone.** A read that does not complete, a
   precondition that cannot be verified, a ruleset this tool does not own
   -- the run reports it, skips that step, counts it in the exit status,
   and every other step still makes its progress. Refusing to apply
   anything because one step could not be *planned* is the failure this
   invariant exists to forbid: it is how a repository with one unreadable
   thing converges on nothing, run after run, since nothing about it
   changes on its own. The one exception is a usage error -- a malformed
   flag value, or credentials that cannot do what this invocation asks --
   where the request itself is wrong and no step is worth attempting.

   **Credentials are checked before anything is touched.** A run whose
   credentials GitHub *refuses* can only fail, so it fails once, at the
   top, naming `gh auth login` -- not step by step, which buries the one
   line that explains every one of those failures. Same for a flag whose
   own endpoint this token may never call: `--app` needs the account's App
   installations listed, so a run passing it stops there rather than
   failing that step on every repository in the fleet. What a token cannot
   do is a usage error. What a read merely could not complete this time is
   not: a 500, a rate limit or a dropped connection says nothing about the
   token, so either check reports it and the run carries on to make its
   other progress, exactly as above.
2. **No run leaves a repository in a state a later run cannot fix.**
   Nothing wedges merges permanently: a check is never required before it
   has passed on this repository, or while its publishing workflow is
   absent from the default branch. Nothing is deleted without its body in
   the run's record. Nothing is overwritten unless it is byte-pinned
   upstream (see *What is updated*). A wait a later run resolves on its
   own is fine; a wait only a person can resolve is reported as such, with
   the one thing to do.

Nothing waits on an operator except what only an operator can settle (see
*What still needs a person*). Merging the pull requests this tool opens is
not on that list: it merges its own, and closes its own where the scaffold
is complete without them, so none outlives what it was opened for.

**Open branches may break temporarily.** A run may leave an open pull
request unable to merge for a while -- a newly required check its head
predates and has never run, a stricter rule it does not satisfy yet.
That is acceptable, on one condition: it works again after another run of
`repo setup`, or after the branch is rebased onto the latest default
branch, with no other action. What a run must never do is leave a branch
that no rerun and no rebase can bring back -- that is the permanent wedge
invariant 2 forbids.

## The standard

The end state a repository converges to. Each item is one step of `repo
setup`, always on unless a flag opts the repository out:

- **The scaffold**: codex-review's three workflow files at the current
  template, `zizmor.yml` and its `.github/zizmor.yml` policy, a `ci.yml`
  running lanes' classify/gate pair with `.github/lanes.conf`,
  `auto-assign-issues.yml` (assigns newly opened unassigned issues to the
  repository owner so issue notifications still arrive when the repository
  is unwatched), and `AGENTS.md` with a `CLAUDE.md` that imports it.
  `--no-bootstrap` opts out. The hub, `mikelward/codex-review` itself,
  takes two of the three: it deliberately has no `codex-review-check.yml`
  caller, which would name the checker at `@main` -- the released one, not
  the one a pull request there is changing -- so its CI runs the checker
  directly and its own suite fails while the caller is present.
- **One branch ruleset named `main`**, targeting `~DEFAULT_BRANCH`,
  `refs/heads/main` and `refs/heads/master`: pull requests required,
  rebase the only merge method, conversation resolution required, no extra
  approval for unattributed changes (the weekly batches open their pull
  requests as the `mikelward-update` App, and green checks plus `codex` are
  what lets them merge unattended), linear history, no force pushes, no deletion, and the required checks `lanes`,
  `codex` and `zizmor` with branches required up to date -- `lanes` bound to the lanes
  App once that App publishes it. A Vercel project requires its
  deployment too: every context Vercel's App (`vercel[bot]`) has posted on
  the default branch's head -- `Vercel` -- bound to that App, whatever
  `--rule` names. Read from the repository, never from a flag: only part
  of the fleet deploys there, and a flag varied per repository is the
  thing *The contract* forbids. Vercel posts on every push it sees, a
  skipped build included (as a success), so a pull request can always
  satisfy it; a head Vercel has not reported on yet is picked up by a
  later run, and a read that cannot tell holds back only this addition --
  the rest of the ruleset lands, and the run exits non-zero. The standard
  is a floor: a check the ruleset already requires beyond it stays
  required, since this tool only ever adds a requirement, and removing
  one is a person's decision made in the ruleset by hand. The one
  exception (maintainer, 2026-12-02) is a check beyond the standard that
  is required from GitHub Actions, on a ruleset that already requires
  `lanes` and keeps requiring it: `lanes` is the fleet's one gate over a
  repository's CI and the Actions entry excludes nobody, so it is a
  leftover from before `lanes` (`build (ubuntu-latest)`, say), and the run
  drops it and names it in the plan. Never in the write that first
  requires `lanes`, since nothing has yet shown it gates anything there,
  and never in the run's second write, the `lanes` App binding, whose
  plan nobody confirms: a run that first requires `lanes` leaves the
  leftover to the next run's plan. The one `integration_id` that is not a binding
  is GitHub Actions': every workflow in the repository posts its check
  runs as that App, a pull request's own included, so requiring a check
  FROM it excludes nobody who could already produce it. GitHub's ruleset
  UI attaches it whenever a check is picked from the suggestion list, so
  it arrives looking like a binding. `codex` and `zizmor` are the
  exception: only workflows ever publish them, so GitHub Actions is the
  binding they can have, no weaker than none (it still turns away a
  status a person posts with their own token), and it is accepted as it
  stands. For any other check, a run says so on every repository
  where it still stands once the run is over -- judged from what the run
  left behind, not from what it planned, since a binding write it
  intended and then could not make leaves the entry exactly where it
  was. Binding the check to the App that should publish
  it REPLACES the Actions entry rather than landing beside it -- kept,
  the check would be required from both, and the App cannot satisfy the
  Actions half. Nothing loosens it on its own to an unbound entry: that
  would turn "Actions produced it" into "anyone did". Short of a binding,
  the one way it goes is the leftover case above, removed outright once
  `lanes` stands. A ruleset that does not reach the default branch
  yet is widened onto it only when it carries nothing that could block a
  pull request there -- no required check, no approval requirement, no
  rule type this tool does not write: a check's history on this
  repository says nothing about this branch, and this tool's own pull
  requests get no approver, so widening such a ruleset is refused and
  left to a person. The widening write adds no check of its own for the
  same reason; the checks it would have added wait for the run after,
  once the ruleset covers the branch. The literal `main` and `master`
  are a lock against renaming the default branch out from under the
  ruleset, and they land whatever the default is called. A real branch
  by the other name beside the default is the branch that lock exists
  to close, and a ruleset written onto it would enforce there what
  nothing here can tell that branch satisfies (a check that never runs
  there blocks every pull request into it, and no rerun or rebase clears
  that), so while one exists the ruleset step is held for a person --
  delete or rename the branch, or widen by hand -- and every other step
  still runs. Read as a Git ref, never through the branches endpoint,
  which follows a rename's redirect and reports the renamed branch under
  its old name. A legacy-named duplicate is adopted or
  deleted (recorded first). `--no-rules` opts out; `--rule` names a
  different check set to add.
- **One tag ruleset named `release tags`**, targeting `refs/tags/v*`:
  no one may move or delete a `v*` tag. A release is named by its tag,
  and whatever pins one trusts it to name the same commit for good.
  Creating a tag stays open, since every release job creates its own, and
  none in the fleet moves or deletes one. It requires no check and gates
  no merge, so it has no place in the ladder below and lands on the first
  run. Like the branch ruleset it is a floor: an existing one gains the
  pattern or rules it lacks and keeps everything else, its bypass list
  included. One turned off, aimed at branches, or excluding every `v*` tag
  is a person's decision, held and reported, and every other step still
  runs. A ruleset that changed between the plan and the write is left as
  it is, for the next run. `--no-rules` opts out, with the branch ruleset.
- **One Actions event policy named `pull_request_target`**, in every
  public repository, allowing every event for
  `.github/workflows/codex-review.yml`, `codex-review-check.yml` and
  `ci.yml`. From December 2, 2026, GitHub blocks `pull_request_target` in a
  public repository unless a policy allows it, and those three use it on
  purpose: it loads the workflow from the default branch, so a pull
  request cannot rewrite the job that judges it. Every event, not just
  that one, because an event rule is an allowlist for the workflows it
  targets and listing one would block their other triggers. `ci.yml` is
  targeted everywhere, since allowing a trigger a workflow never declares
  changes nothing. Every other workflow stays under GitHub's default. A
  private repository needs none. It is a floor: an existing policy gains
  the files and events it lacks and keeps the rest. One turned off, or
  excluding one of the three files, is a person's decision, held and
  reported. Always on: it gates nothing and lands on the first run.
- **Fleet credentials in their environments**, each restricted to the
  default branch, with no repository-level copy left behind. An environment
  whose caller runs on a pull request, a merge queue or another workflow's
  call stays open, since the restriction would refuse that run, and is
  reported as not fixed. A repository
  whose workflows call mikelward/ci-screenshots needs three: the Cloudflare
  R2 upload token, account ID and public URL. The workflow reads all three
  or shows no images, so they are placed together or not at all, and a
  repository that calls it without them is reported as not fixed.
- **Auto-merge** and **delete branch on merge** enabled.
- **Opening a pull request restricted to collaborators.** `all` lets
  anyone with a fork open one, and its head is then a ref the fleet's
  checks run against; `collaborators_only` is the end state. It has no
  place in the ladder below -- nothing waits on it and it gates nothing
  else, unlike delete-branch-on-merge, which has to be on before the
  scaffold's own merge. A value that is neither is read as an error and
  fails this step alone rather than passing: the field is not in
  GitHub's documented schema yet, so an absent or unfamiliar one is
  indistinguishable from a repository already in the end state, and a
  run that called it converged would be claiming a boundary nobody
  checked.
- **Watch subscription set to participating and `@mentions` only.**
  Deleting the repository-wide subscription (`DELETE /repos/{owner}/{repo}/subscription`)
  stops pull request noise while keeping `@mentions` and assigned threads;
  paired with `auto-assign-issues.yml`, every new issue still emails.
  Because GitHub runs `issues` workflows only from the default branch,
  unsubscribing is deferred until `.github/workflows/auto-assign-issues.yml`
  is verified on the default branch (including when `--no-bootstrap` is
  given, bootstrap fails, or the scaffold pull request has not yet merged).
  A `404` on `GET /repos/{owner}/{repo}/subscription` is the end state; any
  other read failure (such as a token lacking the `notifications` scope)
  fails this step alone.
- **Dependabot security updates off.** The weekly batches (gradle-update,
  npm-update, rust-update, go-update) are the one source of dependency pull requests
  (maintainer, 2026-12-28), so Dependabot opens none of its own
  (`DELETE /repos/{owner}/{repo}/automated-security-fixes`). Its
  vulnerability alerts are a separate setting this tool leaves alone. A
  `404` on the matching `GET` means Dependabot isn't enabled, which is the
  end state too; any other read failure fails this step alone. Pull
  requests Dependabot already opened stay open for a person to close.
- **Actions artifact and log retention set to 2 days.**
  (`GET`/`PUT /repos/{owner}/{repo}/actions/permissions/artifact-and-log-retention`
  with `{"days": 2}`). GitHub's 90-day default quietly accumulates billed
  artifact storage on any workflow that omits `retention-days`; 2 days (48 hours)
  caps new artifacts and logs across the fleet without modifying existing ones.
  Always on: it gates nothing and lands on the first run. An unreadable
  response, a missing or non-positive integer `days` value, or a
  `maximum_allowed_days` ceiling below 2 fails this step alone rather than
  claiming the setting converged.
- **The GitHub Apps** named with `--app` installed on the repository.

## The ladder

A required check has to exist before it can be required, and the thing
that makes it exist is a pull request. So a repository climbs in steps,
one run each, and every rung is a state the repository can sit in safely:

0. A branch with no commits gets the whole scaffold pushed directly,
   before anything else; the ruleset is not written past that push
   failing, or past a run that could not plan the scaffold and so cannot
   say whether the branch is empty: pull-request protection on a branch
   nothing can push to is the one wedge no rerun undoes. The fleet
   credentials are then read again, so they are placed against the
   workflows that push added rather than held as changed since the plan;
   a move the fresh read would make differently is still held. The
   scaffold's own `ci.yml` publishes as the lanes App, so the App's pair
   goes in on this run and `lanes` is bound to the App on a later one.
   The pair is held if `lanes` is already required from another App.
1. The scaffold's missing (or outdated) files go in as a pull request.
   The ruleset is written in the same run with everything that is safe
   now: pull-request protection, linear history, force-push protection,
   and whichever standard checks have already passed here and whose
   publisher is on the default branch. The rest is deferred, by name, with
   the reason.
2. A later run finds that pull request, sees its head is exactly the
   commit it would generate today, its checks green and the pull request
   mergeable, and merges it -- rebase, with the head sha as a precondition
   so an edit since the read is refused rather than merged. A head that is
   not that commit is replaced with a fresh pull request.
3. A later run sees the scaffold on the default branch and the checks it
   publishes passed, and requires them. `zizmor` passes on the scaffold
   pull request itself; `lanes` and `codex` run under
   `pull_request_target`, so they report from the first pull request
   opened once their workflow is on the default branch -- the next
   scaffold update, a dependency batch, anything.
4. The lanes App binding follows the same rule: the check is bound to the
   App only once the App has published it here, and the credential is in
   place, in a run after the one that placed the credential.

"Passed" means a `success` conclusion (or status) on this repository --
on the default branch's head, an open pull request's head, or a closed
one's, looking back through the newest five hundred of each: a bound,
since a check that never passed would otherwise walk the whole history on
every run, and older evidence is not counted. A check that has run and failed is not required until it has
passed once, and the run says that it has run but never passed, which is
different from never having run. A check whose workflow this run's own
scaffold pull request is still adding is deferred until that pull request
has merged, whatever it has reported meanwhile: what a pull request
contains is not evidence about the branch, and the branch is what the
ruleset protects.

## What is updated, and what is only added

The scaffold **adds** any file that is missing and **never touches** one
that is present, with one class of exception: files that are byte-pinned
upstream. codex-review's three templates are compared byte for byte by
`codex-review-check` in every consumer, so a local copy that differs is
either a superseded shape (the migration the update performs) or drift
that already fails that check; the current template is the right content
in both cases, and the update pull request is how a template change
reaches the fleet. Everything else -- `ci.yml`, both zizmor files,
`lanes.conf`, `AGENTS.md`, `CLAUDE.md` -- may carry a project's own
decisions, and is left exactly as found.

## Its own pull requests

`repo setup` opens pull requests for the scaffold and merges them itself on
a later run. It recognizes its own by branch prefix in this repository (a
fork's branch of the same name is not its own) AND by author (the user
this token acts as; a pull request's author is the one thing about it
nobody can change afterwards), looks for them whatever branch they target
now (one retargeted since it was opened is found and replaced, not left
open beside a second), never opens a second one beside an open one of
its own, and never reads what an open one contains to reason about the
branch. Whether one is safe to merge is answered by content,
not by name: the generated commit is deterministic, so the head is
merged only when it is exactly one commit whose parent is the default
branch's current tip and whose tree is that tip's plus the generated
changes, carrying the generated commit message -- compared by blob sha,
no file read. A head that is anything
else (the base moved, a template moved upstream, something was pushed to
it, even a push that was reverted, since a rebase merge would replay it)
is stale: it is closed and a fresh one is opened. So is one that no
longer targets the default branch: the merge lands wherever the base
points now, and the head sha pins only the head, so the base is read
again with the head right before merging, and the default branch is
read afterwards to confirm the merged commit is on it -- a merge that
landed elsewhere is reported, not counted. It merges only when every check
run on the head has completed successfully (skipped and neutral count as
not failed), no commit status is pending or failed, each workflow the
pull request itself adds has a successful Actions run from its head
(asked by workflow path, since a check merely named like one can come
from anywhere; one whose newest run completed without success is held
for a person, since waiting changes nothing), the pull request is not a
draft and GitHub reports it
mergeable. A head whose check results GitHub has deleted (it has no check
runs and is more than 2 days old, the retention this tool sets) while a
required check, or a run of a workflow it adds, is missing, is stale like
any other: nothing would ever report on it again, and a fresh pull request
gets fresh runs. A pull request nothing runs on at all, a gap of only
`AGENTS.md` on a repository whose own workflows skip that diff, merges on
GitHub's word alone rather than waiting forever. It merges by API with
the head sha it read, so a head that moved is a refusal, not a merge --
and delete-branch-on-merge is turned on before the merge where it is
off, so GitHub deletes the merged branch as part of the merge itself: the
settings step would enable it later in the same run, too late for this
merge, and a delete afterwards would be a separate request with no sha
precondition, racing anyone pushing to the branch. A pull request GitHub blocks on a required check that has not passed on
its head, with nothing running there (a run still going, or the codex
sweep's pending status, is a wait), is reported as needing a person,
whatever the check is called: nothing says it will ever report -- a
workflow whose path filter the diff does not match never runs on it,
the tool's own or a project's customized copy alike, and a check bound
to an App needs that App's own report, which a head that already ran
under another does not get again -- and no rerun or rebase changes that.
One blocked with every required check passed is asked,
live, what holds it: a review it lacks or an unresolved conversation is
reported as needing a person -- each conversation named by who opened
it, what it says and its link, since resolving one is a person's call --
as is a branch requiring signed commits
(the generated commit is not one); and a block none of those explains is
reported as needing a person to look, never waited on forever -- naming,
as a hint only, any rule on the branch that may settle on its own (a
required deployment, a required workflow, code scanning), since a rule's
presence is not a reason and reading it as one would let it mask a block
only a person can clear. A hold on a deployment still pending costs one
red run that clears itself. It never merges, closes or updates a pull
request it did not open.

## Flags

`--force` means "apply without asking" and nothing else. It does not waive
a guard: there is no flag that requires a check before it has passed, and
none is wanted -- a guard a fleet loop turns off with the flag it always
passes is not a guard. `--dry-run` previews the same decisions, the same
deferrals and the same exit status as the run would have. `--rule`, `--credential`
and `--app` shape what the standard means for the *fleet*, not for one
repository in it: passed identically everywhere, and a `--credential` no
workflow there calls is reported unused rather than written. A flag that
has to be varied per repository, or left off for some, contradicts the
contract above.

`--rotate` is passed for one pass when a credential's value changes, and
identically everywhere; it is not part of the steady loop, which would
then rewrite every credential on every run again.

`--secret` is the exception and is not a convergence flag: it writes to
every repository it is given, unconditionally (GitHub never returns a
secret's value, so "already matches" is unanswerable and every write is
attempted). `--no-rules` and `--no-bootstrap` turn a step off, which is
the opposite of converging. Neither belongs in the fleet loop.

## What still needs a person

Every one of these is reported in the run's output with the one thing to
do, and none of them is caused by a run:

- A check that runs here and fails (`zizmor` finding a real problem in a
  workflow, say): the ruleset defers it until it passes, and passing it
  is a code change.
- A scaffold pull request whose checks fail, that conflicts with the base,
  that somebody converted to a draft, that GitHub blocks on a review
  requirement, an unresolved conversation, a signature rule or something
  this tool cannot name, or whose own workflows will never run because
  Actions is disabled on the repository (a pull request adding no
  workflow has nothing to run, and merges on GitHub's word).
- A scaffold path occupied by something that is not a plain file.
- A gh token without the `workflow` scope, which cannot write workflows.
- A token GitHub will not let list the account's App installations. That
  read answers only to a GitHub App user-to-server token, so the token
  `gh auth login` issues is refused whatever its scopes, and
  re-authenticating with gh does not change it. Everything not about Apps
  still converges; `--app` stops the run at the top (above), since it has
  nothing to fall back on. The `lanes` binding does not need that read: when
  the App's own pair is supplied (`LANES_APP_ID` + `LANES_APP_PRIVATE_KEY`),
  the run authenticates **as the App** -- a short-lived JWT signed with the
  key -- to read both the App's slug (to match the `{slug}[bot]` status
  creator) and whether the App covers the repository (the binding
  precondition). Neither read touches `user/installations`, so a `lanes`
  binding is established and verified on a plain gh-auth token. Signing
  shells out to `openssl` (the standard library has no RSA); the read is
  stdlib `urllib`, so it adds no second binary and the bearer token never
  enters a process's argv. If `openssl` is missing the run warns and falls
  back to `user/installations` for that binding -- the binding defers, every
  other step still converges. Without
  the key, the slug half can still come from the config's `app_logins`
  pairing (the operator naming the App's slug for its id), but coverage then
  waits for a token that can make the installations read.
- A legacy-named ruleset whose merge methods conflict with rebase.
- A `release tags` ruleset that is turned off, aimed at branches, or
  excludes every `v*` tag: turn it on, rename it, or remove the exclude.
- A `pull_request_target` Actions policy that is turned off or excludes
  one of the fleet's three `pull_request_target` workflows: turn it on or
  remove the exclude.
- A Vercel project unlinked, or its App's access removed, after the last
  push to the default branch and before a run -- the one entry here a run
  can cause: Vercel's status still on that head is what says the
  repository deploys there, so the run requires a check no pull request
  can satisfy. Relink Vercel, or remove `Vercel` from the ruleset by hand.
  Whether the App still covers the repository is not readable on a gh-auth
  token, so the window is accepted rather than closed (`TODO.md`).
- A branch that already requires a check whose publisher is missing from
  it (a state that predates the tool): every pull request there is stuck
  until someone who can bypass the rule lands the workflow.
- A `lanes` check bound to a different App than the supplied
  `LANES_APP_ID`: the run refuses to switch the credential and to re-point
  the binding, so the switch never leads the requirement. Re-point by hand;
  automating it safely is the tracked follow-up above. A binding this run
  could not *read* is held the same way, for the same reason (it might be
  a re-point), but it does not belong on this list: nothing needs doing,
  and the next run that can read it settles it.
