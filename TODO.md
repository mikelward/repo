# TODO

## repo audit

- [x] Port `repo-rules-audit` (mikelward/scripts#216's current, fully-
      hardened version) as a new read-only `repo audit` subcommand
      (`repo_lib/audit_cmd.py`). This was the last shell tool without a
      Python equivalent. Ported: every effective-rule check (pull request
      required, conversation resolution, per-named-check required status
      check + strict/up-to-date policy, force-push and deletion
      protection), the bypass-actor scan over rulesets that plainly cover
      the audited branch, and -- when the audited branch is directly
      confirmed to be the repository's real default (not merely "no
      --branch was given") -- the targeting-completeness check: whether
      every such ruleset also targets `refs/heads/main` and
      `refs/heads/master`, with the literal-first-then-glob-fallback
      ordering and the two separate "unevaluated suppresses the success
      summary" paths preserved exactly (see `audit_cmd._branch_coverage_
      verdict`/`_targeting_status`'s own docstrings). `rules.
      check_master_branch` is reused directly (with a new `quiet=`
      parameter and a `(status, detail)` return, additive and ignored by
      `repo setup`'s existing call site) rather than reimplemented, and
      `rules.DEFAULT_CHECKS` is reused for the same default-check list
      `repo setup` uses, so the two can't drift.

- [ ] **Warn about branches that could expose a fleet credential.** `repo
      setup` now reads the default branch only (see "repo setup: fleet
      credentials"), so the branch scan lives only in `repo audit`, which
      already reads every branch. Have audit name a non-default branch whose
      workflow could actually reach a fleet credential -- a caller/publisher
      on that branch while the credential is reachable from it (a repository-
      level copy, or an environment whose policy admits the branch) -- as an
      exposure warning, distinct from setup's own credential-state report.
      This is the visibility half of the main-only setup change (maintainer,
      2026-09-10): setup acts on `main`, audit surfaces branch risk. Own PR.
      Part of the same follow-up (Codex, mikelward/repo#55): move audit's
      credential-state analysis/remediation to the default-branch scope so it
      agrees with setup -- a credential reached only from a non-default branch
      reads as unused / any `repo setup` recommendation matches what setup
      would do (default-only), rather than an `[ok]` or a "rerun setup" that
      setup would treat as unused and delete. Audit keeps reading every
      branch, but that scan feeds the exposure warning, not the used/unused
      verdict.

## repo setup

- [x] Port `repo-rules`'s ruleset composition from mikelward/scripts, with
      the hardened branch targeting built in from the start rather than
      the old single-target shape: a ruleset this creates targets
      `~DEFAULT_BRANCH`, `refs/heads/main`, AND `refs/heads/master`
      together (`repo_lib/rules.py`, exercised via `repo setup`), and
      `check_master_branch` warns on stderr — without failing the run —
      when the repo has an actual `master` branch. Ported: create vs.
      update, the ownership check (refuses a same-named ruleset GitHub
      does not actively enforce; it also refused one holding an unmanaged
      rule type until that was found to be guarding against a write this
      module never makes), the never-reported-check guard, the
      merge-method conflict scan against a repo's other active rulesets,
      and the confirm/re-validate-before-write flow.

- [x] Port repo-setup's other two steps: fanning a secret out (reusing
      `secrets_cmd.py`'s own plan/write functions directly, not
      reimplementing them) and ensuring GitHub App installation membership
      (`repo_lib/apps.py`, native — no sibling Python implementation
      existed to port from, matching the porting source's own native
      shell implementation). Both are wired into `repo setup`'s combined
      plan/single-confirm/apply-every-step-regardless-of-earlier-failures
      flow, alongside the ruleset step. See "Decisions needing review"
      below for where this diverges from the porting source and why.

- [x] **Fleet config file for `repo setup`.** The convergence flags
      (`credentials`, `rules`, `apps`, `force`) are fleet constants, so they
      live in `$XDG_CONFIG_HOME/repo/config.yaml` (read by default) instead
      of being retyped every run; the command line overrides it, `--no-config`
      ignores it (`repo_lib/config.py`). YAML because it is the one existing
      dependency; TOML's `tomllib` is 3.11+ and the floor is 3.9. safe_load
      + strict schema (unknown key / wrong type = usage error). Holds paths,
      never secret values, never `--secret`.
- [x] **Config value resolution beyond a path (secret manager).** *DONE
      (mikelward/repo#TBD, 2026-09-14, maintainer chose "let's do both").* A
      config `credentials:` value can now be `{ command: [argv...] }` instead of
      a path: `repo setup` runs the argv (exec'd directly, no shell), takes
      stdout as the value, strips a trailing newline, and a failed fetch
      (nonzero exit / won't-start / empty) is a usage error that stops the run
      before it touches a repository. A `--credential NAME=PATH` still wins over
      a config command of the same name. Sync the config file across machines --
      it names commands, never secrets; the secrets stay in `op`/`pass`/`bw`/
      `bws`/`aws`/`vault`. README also documents the two no-code paths that need
      no feature (process substitution `--credential NAME=<(op read ...)`, and a
      0400 `mktemp` wrapper). The per-repo exec cost of a network-backed manager
      is noted there. Not built: a CLI `--credential-command` flag (process
      substitution already covers the command line) and auto-detecting the form
      inside `--credential` (a path and a command are not distinguishable
      without a sigil, so it stays explicit -- the config mapping key is the
      signal).
- [ ] **Reach the App-installation facts without `user/installations`.**
      Every App read in `repo_lib/apps.py` -- `app_slug_for_id`,
      `app_covers_repo`, `resolve_installation`, and the `--app` membership
      writes -- goes through `user/installations`, which GitHub serves only
      to a GitHub App user-to-server token. `gh auth login` issues an
      OAuth-App token and a PAT belongs to no App, so both are refused with
      a 403 no matter their scopes (maintainer's own run, 2026-09-12: "You
      must authenticate with an access token authorized to a GitHub App").
      So on an ordinary gh login `--app` cannot run at all, and a `lanes`
      binding whose only evidence is a commit status cannot be verified --
      the Statuses API hides the creating App, so the id has to be resolved
      to a `{slug}[bot]` login somehow. The preflight added with this entry
      makes both fail early and say why; it does not make them work. Worth
      finding out what a gh-obtainable token CAN answer: a check run
      carries `app.id` directly (already used), `GET /apps/{slug}` is public
      but takes a slug rather than an id, and the installation endpoints
      that take a repo need an App JWT. If nothing closes the gap, the
      honest fix may be to state that App membership and bound-status
      verification need their own token, and let the rest converge without
      them.
      *Investigated 2026-09-12:* `GET /apps/{slug}` (public, no installation
      access) resolves a public App's slug->id and would replace the
      `user/installations` lookup on the evidence path -- but the fleet's
      lanes App is PRIVATE, so it 404s for it, and making it public is a real
      change (anyone could install it; its scopes become readable). The
      private-App path is **2b**: pass the App's `id <-> {slug}[bot]` pairing
      (a fleet constant) so the bound-status check is a local compare against
      the configured login -- no `user/installations`, no network. With the
      config file landed that pairing is one more entry, not an extra flag, so
      2b is the leading option; `--app` membership WRITES still need a real
      App token (option 4) and stay parked.
      *2b DONE (mikelward/repo#63, chosen 2026-09-12):* config `app_logins`
      (App id -> bot slug) registered via `apps.register_known_slugs`, which
      `app_slug_for_id` consults before the `user/installations` read -- so a
      bound `lanes` check's `{slug}[bot]` status creator is verified with no
      installations call. Wired into `repo setup` only (it reads the config).
      **Remaining:** (a) `repo audit` does not read the config, so its own
      bound-`lanes` verification still hits `user/installations` -- wire the
      same pairing in when audit grows a config read; (b) BINDING a lanes
      check still runs the coverage precondition (`apps.app_covers_repo`,
      also `user/installations`), so first-bind/rebind on a gh-auth token
      still can't proceed -- that needs option 4 (a real App token) and the
      pairing does not address it. Coverage cannot be asserted from config
      the way a slug can: it is current-state ("can this App act here now"),
      not a stable fact.
      *Option 4 (lanes reads) DONE (mikelward/repo#TBD, 2026-09-13):* the
      operator already hands `repo setup` the lanes App's own id and private
      key (`LANES_APP_ID` + `LANES_APP_PRIVATE_KEY`), so setup now authenticates
      AS the App -- a short-lived RS256 JWT signed with `openssl` (the HTTP
      call is stdlib `urllib`, no second binary) -- to answer both reads lanes
      needs WITHOUT `user/installations`:
      `GET /app` for the slug (evidence, ground truth so it also serves coverage
      prediction and outranks the `app_logins` assertion) and
      `GET /repos/{owner}/{repo}/installation` for coverage (200=covers,
      404=not, `suspended_at`=not). Registered per run from the supplied
      credentials (`apps.register_app_keys`), cleared on exit, keyed on the id;
      absent the key it falls back to `user/installations` exactly as before.
      `openssl` missing is a warn-and-fall-back, not a halt (a step that
      fails, fails alone). So a `lanes` binding is first-bound and verified on a
      plain gh-auth token, and the fleet loop covers lanes.
      **Still parked:** (a) `repo audit`'s own bound-`lanes` verification still
      reads `user/installations` -- when audit grows a credential/config read,
      wire in both `app_logins` and the App-JWT reads the same way; (b) `--app`
      membership WRITES (`resolve_installation` + the membership PUT) still go
      through `user/installations` -- those MUTATE an installation, so the App
      JWT would have to mint an installation access token first; left for when
      `--app` on a gh-auth token is actually needed.
- [ ] **Skip re-writing an unchanged secret (safe idempotency).** One
      invocation with the same flags runs over the whole fleet every time
      (SPEC.md), so the credential values are passed on every run and a used
      credential is re-written every run -- GitHub never returns a secret's
      value, so setup cannot diff to skip it. Harmless (idempotent) but it adds
      to the write burst on repeated convergence runs, which is what risks the
      secondary rate limit. A possible safe skip: compare the local value
      file's mtime against the secret's `updated_at` (the secrets API returns
      it, and setup already lists env secrets), and re-write only when the file
      is newer. Edge cases to weigh before building: file *content* newer than
      its mtime (a restore or an mtime-preserving copy), and a sub-second
      rotation across a skewed clock -- both would skip a needed write and leave
      a stale key the App can't authenticate with, the silent failure the
      credential path fights. Overwriting is accepted as fine for now
      (maintainer, 2026-09-13); this is the lever if the write burst ever bites.

## repo audit and repo setup: the fleet credentials

- [x] Audit where the fleet credentials live (`repo_lib/credentials.py`,
      shared with `repo setup`): a `[FIX]` for a repository-level copy, a
      batch consumer with no credential, a stale copy for a batch the
      repository does not run, and a repository-level
      `CI_COMMIT_ARTIFACT_TOKEN`; every other repository secret listed
      under `[CHECK]`.
- [x] `repo setup --credential NAME=PATH`: the fleet-credentials step,
      always on -- sets a supplied value in its environment where the
      repository uses the workflow, deletes the repository copy once the
      environment holds a usable credential, deletes stale copies, and
      refuses under a caller that still names its secrets.
- [x] Enable auto-merge on the repository from `repo setup`, and report it
      off as a `[FIX]` in `repo audit` (maintainer, 2026-09-01: it was off on
      readmo and "probably is for a few repos"; the weekly batches arm it on
      their pull requests).
- [x] Enable GitHub's "automatically delete head branches" setting
      (`delete_branch_on_merge`) from `repo setup`, and report it off as a
      `[FIX]` in `repo audit` (maintainer, 2026-09-04: the user asked how to
      stop having to run `repo cleanup` by hand after every merge). This is
      the setting `repo cleanup`'s own docstring already named as the reason
      it has to exist; the fleet never turned it on, so branches kept
      accumulating until someone ran the sweep. Fires from the merge event
      itself, so it is unaffected by this fleet rebase-merging (unlike an
      ancestry check). `repo cleanup` still owns the backlog every repository
      already has, plus what this setting can't see: a merge with no pull
      request, or a branch still unmerged.
- [ ] **Promote `[FIX]` to `[GAP]` after the next setup pass.** `[FIX]`
      findings are reported but do not fail `repo audit` (maintainer,
      2026-09-01: "keep it lax enough to accept the current standard ...
      and keep a Todo to tighten it after the next setup pass"). Once
      every repository has been through `repo setup --credential ...`,
      route them through `gap()` instead of `fix()` in
      `audit_cmd.audit_secrets`, `audit_auto_merge`,
      `audit_delete_branch_on_merge`, and `audit_legacy_rulesets`, and
      flip the `assertEqual(code, 0, ...)` assertions in
      `SecretsAuditTest`, `AutoMergeAuditTest`,
      `DeleteBranchOnMergeAuditTest`, and `LegacyRulesetAuditTest` -- they
      are written to have to change. The legacy-ruleset one has its own
      condition on top: `repo setup` closes it only when the duplicate is
      identical to the survivor, so promoting it before the fleet has been
      swept would fail every repository holding one that genuinely differs
      and needs a human. Until then the hubs and every converted
      caller read a repository-level credential through `inherit`, so
      nothing is broken by the lax reading, only less isolated than it
      will be.

- [ ] **One App for the weekly batches, in a shared `update` environment.**
      Each hub reads its own credential today -- `<HUB>_PAT`, or
      `<HUB>_APP_ID` + `<HUB>_APP_PRIVATE_KEY`, from an environment named
      after the hub -- and every consumer is on the PAT: each hub's
      `docs/PAT.md` calls itself "the currently used path", and the PAT wins
      wherever both are present. Replace all three with ONE GitHub App,
      installed on the account for **all repositories**, read from one
      `update` environment as `UPDATE_APP_ID` + `UPDATE_APP_PRIVATE_KEY`
      (maintainer, 2026-09-14).
      *Why the App over the PAT:* scope (two permissions, Contents and Pull
      requests), lifetime (what is stored mints hour-long installation
      tokens rather than being the access itself), revocation per
      installation -- and the one that decides it, attribution. Under the
      PAT the batch opens its pull requests AS the repository owner, so the
      merge gate below cannot tell a weekly bump from a hand-written change.
      *Why account-wide, not selected repositories:* per-repository
      membership cannot be automated on the credentials this fleet has (see
      "Reach the App-installation facts without `user/installations`" above:
      the membership writes need a user-to-server token authorized to the
      App, and an App JWT cannot extend its own installation), so selecting
      repositories is exactly the toil this removes. The wide installation
      grants nothing by itself -- the App acts only where its private key is
      presented, and that key lives in an environment only the publish job
      declares. What widens is the blast radius if the key leaks.
      *Why not an organization:* org-level secrets would delete the per-repo
      secret entirely, but GitHub Free for organizations does not serve them
      to private repositories and the fleet has private members; a personal
      Pro plan does not extend to an org, and rulesets cover those private
      repositories today only because of it. The transfer itself is cheap
      (redirects, not renames) but `mikelward/...` is hardcoded across the
      fleet -- every `uses:`, `scaffold.TEMPLATE_REPO`, codex-review's
      byte-pinned template fetches, and the Maven repository four apps
      resolve from `raw.githubusercontent.com`. Declined 2026-09-14.
      *The order is not the obvious one.* Teaching this repository the new
      shape first would make `credentials.usable()` -- and so `repo audit`
      -- report a repository green while its batch is still running on a PAT
      that has been deleted: a false pass in the tool whose whole job is
      saying the fleet is configured. And a job declares exactly ONE
      environment, so a hub that switches to `update` stops being able to
      read `<HUB>_PAT` at all -- the old name survives, the secret behind it
      does not (Codex, mikelward/repo#71). There is no cross-environment
      fallback to roll back to, which is what forces the credential to exist
      before anything reads it:
      1. Register the App and install it account-wide.
      2. `SPEC.md` FIRST: this adds a rung to the ladder -- an environment
         created and restricted by one fleet pass, its credential written by
         a later one -- and SPEC.md is the contract for what a run may land
         and what a later run settles, so the order changes there before it
         changes in code (Codex, mikelward/repo#71). Then this repository
         learns where `update` LIVES -- `home_environment`
         and the default-branch restriction -- and `repo setup` runs, so
         every consumer has a restricted `update` environment before it holds
         anything. Not `usable()`, which stays on the old shape until step
         4: this half cannot produce the false pass above. Split out because
         `repo secrets` creates an environment at GitHub's defaults, which
         admit EVERY branch, and writes the value immediately
         (`secrets_cmd._ensure_environment` / `_write_secret`);
         `restrict_environment` runs only from `repo setup`. Writing first
         would leave an account-wide App's private key readable by any
         branch that declares the environment, for as long as the rollout
         takes (Codex, mikelward/repo#71).
      3. `repo setup --credential UPDATE_APP_ID=... --credential
         UPDATE_APP_PRIVATE_KEY=...` writes the pair, through the
         convergence path rather than a `repo secrets` fan-out: setup's
         fleet-credentials step already writes a credential only where the
         repository actually calls the workflow, and `repo secrets` has no
         such filter. That difference matters here in a way it does not for
         a PAT -- this key is account-wide, and an environment's policy
         restricts which BRANCHES may reach it, not which jobs may declare
         it, so a copy sitting in a repository that runs no batch is a
         default-branch workflow away from minting a token over the whole
         installation (Codex, mikelward/repo#71). Nothing reads it yet, so
         this step cannot break a batch.
      4. The hubs (`mikelward/rust-update`, `gradle-update`, `npm-update`)
         switch their publish job to `environment: update` and read
         `UPDATE_APP_*`. This is the cutover, not a fallback-guarded step;
         the rollback is reverting the workflow, which is why one hub is
         piloted against one consumer before the other two follow. Each has
         a workflow-shape test suite to extend.
      5. `usable()` is satisfied by the shared pair, and `repo audit` grows
         a finding for a repository still on the old shape.
      6. Delete the PATs and the per-hub environments they lived in, once
         every consumer has run a batch on the App.
      *Cost and reliability (AGENTS.md asks for this up front).* Free: an
      installation token is minted by signing a JWT locally and one POST to
      `/app/installations/{id}/access_tokens`, with no billing attached at
      any volume. Rate limits are nowhere near: the mint is a JWT-
      authenticated call against the App's own hourly budget, and the token
      it returns carries the installation's own 5,000/hour, against a batch
      that spends a handful of calls once a week. Latency is one signature
      and one round trip on a scheduled job -- not a hot path, and nothing
      interactive waits on it.
      What is new is a failure mode: a GitHub API outage, a revoked
      installation, or a rotated key that was not re-published leaves the
      publish job unable to mint, so it cannot push the branch or open the
      pull request. It fails there, loudly and whole -- the update job's
      work is simply not published, nothing lands half-written, and the next
      week's run retries -- which is the same shape as a revoked PAT, one
      API call earlier. The token also expires in an hour, so it is minted
      in the job that uses it rather than passed between jobs. Not a new
      code path either: each hub already supports the App pair
      (`docs/GITHUB_APP.md`), so this makes a tested path the default rather
      than introducing one.
      The environment is named for the role a job takes by declaring it,
      as `lanes` and `ci-commit-artifact` are, and not for what it holds --
      every environment holds credentials, so a `-creds` suffix would say
      nothing. `update` over `batch` is the maintainer's call (2026-09-14);
      `BATCH_HUBS` stays as this repository's own constant for the three
      hubs. Should the App ever take on work that is not an update, renaming
      an environment and moving two secrets is one `repo setup` run.

- [ ] **Redo the environment restriction for the batch, commit-back and
      screenshot credentials.** mikelward/repo#37 generalized #36's lanes work to every
      credential -- one planner (`settle_environment`), one reporter, plus
      `MERGE_REF_EVENTS`/`merge_ref_callers` so a caller on `pull_request`,
      `pull_request_review` or `pull_request_review_comment` holds the
      restriction while `pull_request_target` still takes it. It was closed
      unmerged on 2026-09-19: two weeks of other work had rewritten the
      shared files, and the branch would have deleted ~17.8k lines relative
      to `main`, so it is a rewrite rather than a rebase. None of
      `settle_environment`, `MERGE_REF_EVENTS` or `merge_ref_callers` is on
      `main`; the supporting pieces it rested on (`_branch_policy_patterns`,
      `lanes_called_workflows`, `_setup_stops`, `restrictable`) are.
      Measured since, and worth carrying into the rewrite rather than
      re-deriving: a deployment branch policy allowing only `main` refuses a
      merge-ref run outright -- `Branch "refs/pull/61/merge" is not allowed
      to deploy to probe due to environment protection rules`, the job
      failing in a second with no step executed (run 34691527682, job
      103547503489, 2026-09-12). So authorization is by the ref the run
      reports, and a merge-ref run gets nothing rather than an empty secret.
      Three findings from its last review are unfixed and go with it:
      - `move.recheck()` re-reads the workflows and the secrets but not the
        policy, so a blocked move -- the one path left with neither
        `still_trusted` nor `shut` -- can still write the token and delete
        the repository copy after an administrator narrows the policy
        mid-run. This is the fourth finding in that mechanism, so the
        rewrite should carry the policy into `recheck()` itself rather than
        add a fifth per-path guard.
      - The audit's caveat keys on the union of repository and environment
        secrets, so an environment that is empty while a usable credential
        sits at repository level emits no caveat -- and setup cannot read a
        repository secret's value, so the advertised command still stops
        first. Base it on `env_secrets` alone.
      - A merge-ref caller whose environment carries a custom policy is told
        the trigger change plus `repo setup` is sufficient, but setup will
        not rewrite a policy someone else set, so the default branch stays
        shut out. The custom-policy remediation needs naming too.
      All three are recorded rather than verified: the code they point at is
      not on `main`.

## The merge gate: only a collaborator's work merges unattended

- [ ] **Arm auto-merge only for work a collaborator or a fleet bot wrote.**
      The original ask was "auto-merge when the author is a collaborator OR
      a collaborator approved it". GitHub cannot express that: ruleset
      requirements combine with AND, no rule or condition reads the pull
      request's author, and the bypass list keys on who MERGES rather than
      who authored -- and is not honored on auto-merge's asynchronous path
      anyway, so a bypassing actor's armed pull request sits `BLOCKED`.
      Required approvals cannot do it either: nobody can approve their own
      pull request, so every one of the owner's would wait for a second
      human.
      Six review rounds then established what computing the OR ourselves
      would cost, and the approval half is where all of it lives (see the
      deferred item below). The authorship half does not: **the decision
      is made where auto-merge is ARMED, not published as a status**
      (maintainer, 2026-09-14 -- shape (b) of three, with (a) deferred and
      (c), GitHub's native `required_approving_review_count: 1`, declined
      for costing a second human on every self-authored pull request).
      *What it is.* One workflow. On `pull_request_target` (opened,
      reopened, ready_for_review, and `edited` when `changes.base` is
      present -- GitHub disables auto-merge outright when a pull request is
      retargeted, and no other activity type fires for that edit, so without
      it a retargeted pull request silently stops being armed; Codex,
      mikelward/repo#71) it reads the pull request's `author_association`
      and arms auto-merge (`--rebase`, matching the ruleset's
      `allowed_merge_methods`) only when that reads `OWNER`, `MEMBER` or
      `COLLABORATOR`, or the author's login is an allowlisted bot. Everything else is simply never armed: an outside pull request
      waits for a person to read it and merge it, which is what a person
      does with an outside contribution anyway. `pull-requests: write` to
      arm, and NO checkout, so nothing pull-request-controlled runs beside
      the token.
      *Arming must not race the verdicts it is arming against.* The
      `codex` status is sha-scoped like any other, so a pull request opened
      on a sha another pull request already turned green inherits those
      successes, and `gh pr merge --auto` waits only for requirements NOT
      yet met -- so arming on `opened` can merge a pull request no reviewer
      ever looked at, as soon as its last unfinished check lands.
      codex-review's sweep resets `codex` to pending within about a minute
      of a pull request opening, but that is an Actions job racing merge
      eligibility, which is exactly why codex-review also carries a rule
      against opening a pull request on a commit that already carried one.
      So this workflow arms only AFTER the verdicts have been re-established
      for this pull request, and that needs a MECHANISM rather than a stated
      intention: triggered by `workflow_run` on codex-review's own
      completion, correlated to the pull requests carried in that payload,
      not by a second independent `pull_request_target` subscription to the
      same event -- which is what an earlier revision of this entry
      described, and which leaves the two racing exactly as before (Codex,
      mikelward/repo#71). Two conditions on that trigger, since
      `workflow_run` fires on a FAILED source run as readily as a successful
      one: the source run's conclusion must be success, AND the `codex`
      status must have been updated by that run. "Not a success predating
      this pull request" is not enough -- a retargeted pull request's stale
      success postdates its creation, so a codex-review run that failed
      before resetting the status would let the armer merge against green
      checks that never saw the changed diff (Codex, mikelward/repo#71).
      Authorship is still decided per pull request; it
      is the timing of the arming call that has to respect the sha-scoped
      statuses around it.
      *Why this shape has none of the OTHER failure modes.* The decision is per
      pull request and never published anywhere shared, so the whole class
      the review rounds found -- a commit status is a mutable,
      last-writer-wins cell keyed on a sha, while the predicate is per pull
      request -- does not arise: nothing to share between two pull requests
      on one sha, nothing to race, nothing to invalidate later. Authorship
      also does not change under a pull request, unlike an approval.
      *The bot allowlist is not optional.* No bot identity is ever a
      collaborator in GitHub's model -- confirmed on a weekly batch pull
      request opened under `github-actions[bot]`, whose `author_association`
      reads `CONTRIBUTOR` -- so without it the weekly batches stop merging
      the day they move onto the `update` App above. Policy lives beside the
      repository's own, `lanes.conf`-shaped, not in the engine.
      *What it does not cover, deliberately.* A collaborator can still arm
      auto-merge by hand on an outside pull request; that is a collaborator's
      deliberate act, and it is the same trust boundary that lets them merge
      it outright. Closing that would need the required-status form -- which
      also BLOCKS the maintainer from merging an outside pull request
      normally, since a required check that reads failure holds a human
      merge too. Not worth it for a fleet whose outside contributions are
      rare and read by a person regardless.
      *A one-shot arming run is not enough.* If the `opened` run times out
      or the arming call fails transiently, none of these activity types
      necessarily fires again and an eligible pull request sits silently
      unarmed (Codex, mikelward/repo#71). It fails in the SAFE direction --
      unarmed means a person merges it -- but silently defeating the point
      is still defeating the point. So the workflow takes a retry around the
      arming call and a scheduled backstop sweep over open pull requests,
      the same shape codex-review already uses for a verdict that never
      arrives, and at the same low frequency: what it catches is a missed
      run, not a fast-moving condition.
      The sweep repairs a missed run; it never overrides a decision. A
      maintainer who deliberately disables auto-merge on an eligible pull
      request looks identical to a pull request whose arming run was lost,
      and a sweep that cannot tell them apart re-arms work someone put on
      hold and merges it when the checks finish (Codex,
      mikelward/repo#71). So the sweep READS the disable rather than
      inferring it: the pull request's timeline records that auto-merge was
      disabled and by whom, so a person's hold is a fact to look up, not a
      state to deduce. Disabled by a human, the sweep leaves it alone;
      disabled by GitHub -- which is what a retarget does -- or never armed
      at all, the sweep arms it.
      ONE precondition, shared by both paths. "Unarmed and nobody held it"
      is not sufficient on its own: the sweep runs on a schedule, outside
      the `workflow_run` sequencing above, so a pull request opened on a sha
      whose requirements are already green from another one would be armed
      by the sweep against inherited checks and merge before anything
      reviewed it -- the same race the event path was rebuilt to avoid
      (Codex, mikelward/repo#71). So arming has exactly one gate, whichever
      path reaches it: a successful codex-review run for THIS pull request
      that refreshed the `codex` status. The sweep decides WHEN to
      re-check, never what qualifies.
      Three attempts at deducing it instead are recorded here because the
      pattern is the lesson rather than the individual bugs (all Codex,
      mikelward/repo#71): an ATTEMPT marker made an exhausted-retry failure
      indistinguishable from a hold, so the sweep skipped the one state it
      exists to repair; a SUCCESS marker fixed that but read GitHub's own
      post-retarget disarm as a hold, and that signal cannot be relayed
      through the `workflow_run` trigger the sequencing above requires,
      since that payload carries the completed run and its pull requests,
      not `changes.base`; and comparing a RECORDED BASE against the current
      one re-armed genuinely held work whenever someone held a pull request
      and then retargeted it. Every one is the same mistake -- deducing a
      cause from a state that has more than one cause -- and the timeline is
      where the cause is actually written down.
      Cost and reliability for this path too, and the scheduled half is
      what costs rather than the per-pull-request work (Codex,
      mikelward/repo#71): the sweep fires whether or not anything is open.
      Public repositories are free outright. The fleet's private ones draw
      on the account's included minutes, so keep the sweep to a few firings
      a day and let it exit as soon as it sees no open pull request -- at
      four a day and well under a minute a run that is roughly two hours per
      private repository per month, comfortably inside GitHub Pro's 3,000
      included minutes for private repositories even across all of them, and
      $0 unless the fleet's private half grows several times over. The
      per-pull-request work is the cheap part: a handful of API requests
      against 5,000/hour, and latency does not matter since nothing waits on
      it. Its failure mode
      is the same safe one -- no arming, so the pull request waits for a
      person -- and the sweep is what stops that from being permanent.
      *It pairs with arming by default.* `allow_auto_merge` only permits
      auto-merge; nothing arms it, and GitHub offers the button only on a
      pull request that is currently blocked -- so this workflow is also
      what makes "auto-merge on by default" real, rather than a second
      opinion on pull requests that already merge. The weekly batches keep
      arming their own (`gh pr merge --auto --rebase --match-head-commit`,
      only on their own passing checks and only where the ruleset requires
      branches up to date); this covers everything else.
      *Two constraints the implementation carries, recorded rather than
      designed further (Codex, mikelward/repo#71; fifteen review rounds in,
      these are build-time detail, not open questions).* Every arming call
      passes `--match-head-commit` with the sha whose verdict was actually
      validated, so a head that changes between validating and arming cannot
      be armed on the strength of the old one -- the weekly batches already
      do exactly this. And the batches are a THIRD arming path: their own
      `gh pr merge --auto` call runs from the hub, outside both paths above,
      so it either enforces the same PR-specific verdict gate or stops
      arming and lets this workflow do it. Left as one gate reached three
      ways, not three gates.
      Two more of the same grain, recorded the same way: a retarget
      PRESERVES the head sha, so `--match-head-commit` alone does not catch
      a base that moved between validating and arming -- capture and
      revalidate the base beside the sha. And `workflow_run.pull_requests`
      is EMPTY when the upstream run was triggered by `issue_comment`, which
      is codex-review's normal completed-verdict path, so correlating by
      that array alone would leave eligible pull requests unarmed: the
      implementation enumerates and validates candidate pull requests
      instead of trusting the payload.
      That is where this entry stops. Sixteen review rounds found sixteen
      real defects, and the last several were each introduced by the fix
      before them -- the sign that the remaining detail belongs beside the
      code and its tests, not in more prose. Build it from here.
      *Open:* whether `repo setup` scaffolds this workflow into the fleet
      like the codex-review trio, and whether `repo audit` reports a
      repository missing it.

- [ ] **Consider the approval half later: "or a collaborator approved
      it".** Deferred from the item above, not rejected. It needs the
      verdict published as a commit status a ruleset requires -- the only
      way to hold a merge on something GitHub does not evaluate itself --
      and six Codex rounds on mikelward/repo#71 mapped what that costs, all
      of it one shape: a commit status is a mutable, last-writer-wins cell
      keyed on (repository, sha), while the predicate is per pull request
      and changes with every review.
      - Two open pull requests can share a head sha, so the predicate has to
        be quantified over every OPEN pull request on that sha, with
        `closed` in the triggers because closing one changes the answer for
        the rest.
      - The approval half must read each reviewer's LATEST non-comment
        review, since GitHub keeps withdrawn approvals and they carry the
        same `commit_id`.
      - Recomputing per event does not order the writes: it needs a
        `concurrency` group keyed on the sha and a re-read immediately
        before publishing, and even then the statuses API has no
        compare-and-set, so the window narrows rather than closes.
      - The write-capable `pull_request_target` run fires BEFORE any
        approval exists, and a fork's `pull_request_review` run has neither
        a write-capable token nor secrets -- so the approval path can
        publish nothing by itself, and needs an untrusted recorder plus a
        trusted no-checkout `workflow_run` publisher.
      - That invalidation path cannot be made fail-closed: if the recorder
        or the publisher fails, an earlier SUCCESS stays authoritative and
        the pull request merges on it.
      - A gate status does not reliably start `pending` either -- a new
        pull request on a sha that already carries SUCCESS inherits it --
        so arming must run only after the publisher has evaluated that pull
        request.
      Three workflows, an App and an environment per repository, and a
      residual race, to automate a case that happens rarely and that a
      person is already reading. One decision is already made against that
      day: the App would be the gate's OWN, with its own environment, never
      the `lanes` one -- a job declares one environment, so reusing lanes'
      would let any flaw in the gate read the key behind lanes' own verdict
      (maintainer, 2026-09-14). Worth revisiting if outside contributions
      become common, or if GitHub ever evaluates a custom gate per pull
      request rather than per sha.

## repo setup: fleet CI scaffold

- [x] `repo setup` fills in whichever of the fleet's own CI scaffold
      files an already-existing repository is still missing, always on
      like the fleet-credentials and auto-merge steps (`--no-bootstrap`
      to skip it): builds the same file set `repo create --scaffold`
      generates, diffs it against the target's current tree, and adds
      whatever's missing as one commit -- never overwriting a path
      already occupied by anything, file or directory. Applies BEFORE
      the ruleset step in the same run, which is what the one remaining
      direct write (a branch with no commits yet) needs: a ruleset
      requiring pull requests blocks it (Codex review, mikelward/repo#14).
      Everything else goes in as a pull request -- see below.
- [x] **The scaffold no longer writes a `TODO.md`, and that stands**
      (maintainer, 2026-09-04: "i'm not sure if we need that"; kept
      removed under autopilot, 2026-09-04 -- see *Decisions needing
      review*). The file carried exactly one item -- replace ci.yml's
      placeholder job with the project's real jobs -- and ci.yml already
      states the same thing in a comment directly above that placeholder,
      so the scaffold was writing a second copy of a single instruction
      into a second file, where the two could drift and where a project
      that keeps its own TODO.md would find the path taken. Removed;
      `build_scaffold_files` now produces nine files, and the instruction
      lives only where the work is. Bring it back only with something to
      say that ci.yml cannot say in place -- a fleet-wide checklist a new
      repository should work through, say -- not as a restatement of the
      placeholder comment.

- [x] **Populate `CLAUDE.md` and `AGENTS.md` from a template**
      (maintainer, 2026-09-04). A freshly created repository was the one
      place in the fleet an agent worked with no conventions loaded at
      all, which is exactly when it is most likely to invent some. The
      scaffold now writes both. See *Decisions needing review* for the
      four calls this took -- where the template lives, what it holds, how
      `CLAUDE.md` gets made, and what happens where one already exists as
      a symlink.

- [ ] **Scaffold a `GEMINI.md` too.** Gemini / Antigravity reads
      `GEMINI.md`, and the scaffold writes only `CLAUDE.md` (`@AGENTS.md`,
      `_CLAUDE_MD` in `repo_lib/scaffold.py`), so a freshly created
      repository gives that client no conventions -- the gap the item
      above closed for Claude. Flagged as the follow-up in
      mikelward/conf#422; this repository's own `GEMINI.md` is a symlink
      to `AGENTS.md`. Settle first whether Antigravity honors an
      `@AGENTS.md` import line the way Claude Code does, or needs the
      symlink.

- [ ] **Fail CI when `AGENTS.md` reaches 24,000 bytes.** Antigravity caps
      rule files at 24 KB and silently truncates the tail, so a rule
      appended past the cap is lost with nothing to say so. Add
      `test "$(wc -c < AGENTS.md)" -lt 24000` on a path CI runs for an
      `AGENTS.md`-only change -- the `classify` job, since the docs lane
      skips `test` -- as mikelward/stopdash#932 planned for stopdash.
      Whether the scaffolded `ci.yml` should carry the same check for
      every repository is the other half of the question.

- [x] **The bootstrap failure names `--no-bootstrap`.** GitHub's own
      rejection, relayed verbatim, says nothing about what to do next, so
      the failure names the way past it. The cause that prompted this --
      a ruleset blocking the direct ref update -- is gone with the write
      path itself (the item below, which the maintainer had deferred on
      2026-09-04: "branch-and-PR write path is a TODO for later"); what
      the line now covers is a pull request this step could not open,
      where `--no-bootstrap` gets the rest of `repo setup` through
      meanwhile and the branch it already pushed is named so the pull
      request can be opened by hand.

- [x] **Which `lanes.conf` docs rule `repo setup` generates: settled.**
      The fleet was split: eight repositories including `mikelward/lanes`
      use the shorthand `docs **/*.md`, while `mikelward/lanes`'s own
      README documents `docs *.md` + `docs docs/**/*.md` as the standard.
      Maintainer, 2026-09-06: `*.md` and `**/docs/*.md` -- "it can expand
      itself later as needed". So neither of the two forms already in the
      fleet, and chosen on that reasoning rather than by counting them: a
      fresh repository should start with the smallest pair that covers
      where it actually puts prose, and widen when its own layout calls
      for it, which is cheap; starting broad and discovering later that
      code has been riding the docs lane is not. Note the difference from
      the README's second rule, which is deliberate: `**/docs/*.md` is
      markdown sitting directly in any `docs/` directory at any depth,
      where `docs/**/*.md` is the whole tree under a top-level one.
      `_LANES_CONF` in `scaffold.py` now writes it, and `_docs_lane_only`
      reads the same two rules so the gap commit's subject prefix agrees
      with the config it ships beside.

      Keeping the one argument worth keeping from the autopilot guess this
      replaces (removed from *Decisions needing review*, since it is no
      longer a guess): the shorthand `docs **/*.md` is the wrong direction
      for a repository nobody has looked at yet, because it routes
      markdown at ANY depth down the docs lane -- a README sitting beside
      code included -- so it can skip a code lane on a diff that needed
      one. Both rules chosen here can only cost a docs-only change a full
      CI run, which is the error worth making.

- [ ] **The fleet still needs converting to that rule.** Eight
      repositories carry `docs **/*.md` and the rest the README's narrow
      pair; nothing here changes either. `mikelward/lanes`'s own `TODO.md`
      carries the matching entry, and its README documents the old pair as
      the standard, so that wants updating too.

- [x] **The gap-fill goes in as a pull request, not a direct push.** Two
      problems, one fix. A repository a PRIOR run already protected had
      no path to a scaffold fix at all -- the direct
      `git/refs/heads/{branch}` PATCH is exactly what a pull-request rule
      blocks for a non-bypass caller, which `repo setup` never configures
      itself to be. And a direct push does not run the checks the
      scaffold exists to install, so `lanes`, `zizmor` and `codex` stayed
      never-reported and the ruleset step could never require them.
      `scaffold.open_gap_pull_request` now pushes the missing files to a
      `repo-setup/fleet-ci-scaffold-<sha>` branch and opens a pull
      request against the default branch; `lanes` and `zizmor` report on
      it. One an earlier run left open is found (by that branch prefix,
      in this repository only -- a fork's branch of the same name is not
      ours) and reported rather than reopened beside itself, read once at
      plan time and again right before the write. A branch with no
      commits still bootstraps directly: there is no base for a pull
      request to target. Where every missing path rides the docs lane the
      commit subject takes the `docs` prefix its own lanes.conf requires,
      so the pull request does not fail the gate it is installing. Until
      that pull request merges, the ruleset step holds back a ruleset
      write that would need it to have landed: one requiring pull requests
      for the first time, or -- on a branch that already requires them --
      one newly requiring a check. Narrowed to the gap that actually
      blocks a check: `scaffold.CHECK_PUBLISHERS` says which file
      publishes each check and whether GitHub reads it from the pull
      request's head or the base branch. Where a pull request was opened,
      a base-published publisher (`codex`) is beyond it, as is any
      publisher that pull request does not itself carry; where none was --
      the step failed, or the token could not write the workflows -- any
      missing publisher blocks, since there is nothing to report on. The
      warning about a check the branch ALREADY requires reads GitHub's
      effective rules, not the managed ruleset, since rulesets
      aggregate. A gap of only `AGENTS.md` holds nothing back either way, even
      when adding it failed. `--dry-run` previews the same skip, and the
      branch tip the whole assessment rests on is re-verified immediately
      before the ruleset write. (Superseded 2026-09-10: the hold is now a
      per-check deferral inside the ruleset write, and the pull request is
      merged by a later run -- see *Converging takes a few runs* below.)

- [ ] **Key the scaffold branch name to the paths it adds.** Reusing an
      open scaffold pull request is matched by branch prefix -- an
      IDENTITY test ("this tool opened it") answering a CONTENTS question
      ("does it add what is missing now?"). The gap between the two is
      bridged by a separate `pulls/{n}/files` read (`_uncovered_by`), and
      six review findings on mikelward/repo#42 were all that one shape:
      the canonical-name comparison, the workflow-scope gate reading
      around it, the contents check itself, the uncovered-workflow gate, a
      file the pull request DELETES counted as coverage, and a cached
      coverage answer going stale across the confirmation wait. Naming the
      branch `repo-setup/fleet-ci-scaffold-<hash of the sorted paths>`
      would make the name itself the answer: a matching name covers
      exactly this gap by construction, a changed gap takes a different
      name, and there is nothing left to read, misparse or cache. Hash the
      PATHS, not their bytes -- the templates are fetched live, so hashing
      content would report a mismatch every time upstream moves. Not free:
      a pull request opened by today's code carries the old sha-keyed
      name, so the files read stays as a fallback while any such pull
      request is open, and the prefix lookup stays either way (it is what
      keeps a second, conflicting pull request from being opened, which is
      why "one branch per gap, several open at once" is NOT the answer --
      a changed gap almost always overlaps the old one). Maintainer,
      2026-09-06: keep the current shape for now, revisit if the reuse
      path produces another finding.

      Revisited the same day, on the seventh finding, and the case is
      weaker than it first looked: a name says what this step OPENED, not
      what the branch holds now. A branch edited after the fact -- which
      is exactly that seventh finding, a scaffold pull request altered to
      delete a workflow still present on the default branch -- defeats a
      name-derived answer precisely as it defeats a cached one. So the
      contents read cannot be deleted, only narrowed: content-keying
      would remove the read for the untouched case and nothing more.
      Whatever the branch name says, the trustworthy answer comes from
      reading what the pull request actually does -- and the step no
      longer reads it at all (see the item below), so content-keying now
      buys nothing but a tidier name. Left here only because the name is
      still an identity match, and a future feature that DOES need to know
      what a scaffold pull request contains would face the same choice
      again.

      Revisited again on the eighth finding, which is a different and
      much better argument for the same change: two `repo setup` runs
      overlapping on one repository. Both list open pull requests, both
      find none, and both build a commit -- a second apart, so the
      commit-keyed names differ, GitHub accepts a scaffold pull request
      from each, and the "one scaffold pull request per repository"
      promise is broken. Keyed to the paths, both runs pick the SAME
      branch name, GitHub grants that ref to exactly one of them, and the
      loser finds the winner's pull request instead of opening a second.
      That is the name as an atomic CLAIM, not as an answer to a contents
      question -- which is why the objection above doesn't touch it:
      nothing is concluded from the name, both runs only have to pick the
      same one. It needs two more things beside the rename: a ref that
      already exists must be accepted whatever it points at (under a
      stable name the shas always differ, so today's equality check would
      refuse exactly the race the name settles), and a pull-request create
      that GitHub refuses because one already exists for that head must
      re-list and report it rather than fail. Maintainer, 2026-09-06:
      descoped from mikelward/repo#42 -- the race is real but narrow (it
      needs two concurrent runs on one repository), today's behavior fails
      loudly rather than silently, and this is a design change that
      deserves its own branch.

- [x] **Stopped vouching for a pending scaffold pull request.** The
      bootstrap step used to READ an open scaffold pull request -- what it
      adds, deletes, renames away, whether its head moved since -- so the
      ruleset step could decide the gap blocked no check and proceed. Ten
      review findings on mikelward/repo#42 were that read being wrong in a
      new way: a deleted path counted as coverage, a renamed-away path
      invisible, an answer cached across the confirmation wait, a head
      force-pushed after the read, a branch edited into something the step
      never opened, a pull request closed or retargeted while its diff
      still read the same. A pull request is mutable by anyone at any
      moment, so no answer derived from one stays true, and each fix bought
      one instance. Now nothing is derived: `checks_a_gap_leaves_
      unpublished` asks only of the BRANCH -- is a publisher among the
      missing paths? -- and a gap that contains one holds the ruleset back
      until the pull request merges. Deleted `_read_coverage`, the
      `uncovered`/`removes` fields, three re-reads and every staleness
      guard around them. The cost is real and bounded: a repository whose
      gap contains `ci.yml` waits one merge for its ruleset, where before
      the run could reason that the pull request would supply it. A gap of
      only `AGENTS.md` -- most of this fleet -- contains no publisher and
      defers nothing, which is the case an earlier round of that review
      was right to protect.

- [x] **The scaffold updates the byte-pinned files, and only those.**
      A scaffold file already on a branch used to be left exactly as it
      was, template drift included, on the reasoning that the difference
      might be a project's own customization. That is true of `ci.yml`,
      both zizmor files, `lanes.conf`, `AGENTS.md` and `CLAUDE.md`, and
      they are still add-only. It is never true of codex-review's three
      workflow files: `codex-review-check` compares them byte for byte in
      every consumer, so a differing copy is a superseded shape (the
      migration codex-review's own TODO asks every consumer to make) or
      drift that already fails that check, and the current template is
      the right content either way. `plan_gaps` now compares those three
      by blob sha against the fetched template -- no content read -- and
      the gap pull request replaces an outdated copy alongside whatever is
      missing (`GapPlan.outdated`, `scaffold.UPDATED_PATHS`; SPEC.md,
      *What is updated*). No flag and no separate confirmation: it rides
      the same pull request, and a pull request is the review.

- [x] **Converging takes a few runs, one rung each, and no person.**
      Two changes, both from the convergence contract in SPEC.md
      (maintainer, 2026-09-10: "running repo setup should make progress
      each time ... it's fine for it to set a new workflow, then the next
      run can check it ran successfully and add the ruleset"). First, the
      ruleset step no longer skips itself: a check that has not PASSED
      here, or whose publishing workflow is still inside the scaffold pull
      request, is deferred by name inside the write, and everything else
      -- pull-request protection, linear history, force-push protection,
      the checks that have passed -- lands now (`rules.never_passed`,
      `apply_ruleset(defer=...)`). Second, `repo setup` merges its own
      scaffold pull request on a later run once every check on it passed
      and GitHub reports it mergeable, rebase, conditional on the head it
      read (`scaffold.assess_gap_pull_request`, `merge_gap_pull_request`)
      -- and only when its head is exactly the commit this run would
      generate, which is what makes a pull request known only by name safe
      to merge; a stale one is closed and replaced. `codex` still reports
      only from a pull request the sweep sees after its workflow is on the
      default branch -- the next scaffold update, a dependency batch,
      anything -- and is deferred until then, which costs nothing else a
      wait. `--force` no longer waives any guard: it means "apply without
      asking", and the fleet loop passes it on every run.

- [x] **A hold on unresolved conversations names each one.** A Codex
      finding on the scaffold pull request (`ci.yml`'s placeholder, a P2
      on mikelward/quickspace#4) held it for a person with only a count
      to go on. The hold now lists each unresolved thread's opener, what
      it says (a Codex finding by severity and title) and its link, five
      at most (`scaffold._describe_conversation`). Resolving one stays a
      person's call: having `repo setup` resolve low-severity Codex
      findings itself was tried on mikelward/repo#83 and dropped
      (maintainer, 2026-09-28), after four review rounds each found one
      more way the finding might not be the only block.

- [ ] **A scaffold pull request the codex sweep never reads waits forever.**
      The sweep sets `codex` pending when the pull request opens, and Codex
      reacts only once it reviews; when it never picks the pull request up
      (seen on mikelward/repo#56, where `@codex review` had to be posted by
      hand more than once), `repo setup` reads the pending status as a wait
      on every run and exits 0. A run that finds the status still pending
      from the run before could post `@codex review` once, and hold after
      that -- the one nudge the reviewer documents, made by the tool that
      is waiting on it.

## repo setup: one ruleset per repository

- [x] **Converge on a single branch ruleset named `main`.** The name was
      `merge gates`, chosen before there was a fleet to be consistent
      with; half the fleet then had a hand-made ruleset called `main` and
      the other half gained a second one beside it (maintainer,
      2026-09-04). Rulesets AGGREGATE -- a pull request must satisfy every
      one covering the branch -- so a duplicate is not broken, just
      confusing, except that `allowed_merge_methods` INTERSECTS and a
      genuine conflict there leaves nothing able to merge at all. Now:
      `DEFAULT_RULESET_NAME` is `main`, and a ruleset found under a legacy
      name (`LEGACY_RULESET_NAMES`) is adopted and renamed in the same
      write, so its bypass actors, scope and any extra rule type survive.
      `adopted_legacy` joins the fingerprint, since a rename makes the two
      rulesets identical in `target_body` and nothing else distinguishes
      "this is the standard one" from "this is about to become it".

- [x] **Delete EVERY legacy-named ruleset, not only an identical one.**
      Converging on one ruleset is the point of the rename, so a
      leftover under a legacy name goes whatever it holds (maintainer,
      2026-09-07); rulesets aggregate, so leaving it means both apply
      forever. Its full body is written to the run's log immediately
      before the delete (`_record_deleted_ruleset`), which is what makes
      this safe: GitHub hands back no copy of a deleted ruleset, so
      recording it turns the one unrecoverable outcome into a POST of
      the JSON in the log. A failure to record cancels that deletion.
      The plan and the run both say when the one going is NOT identical
      to what survives, so what is being dropped is stated rather than
      implied.

      **A duplicate that rules out rebase still refuses the run**, as it
      did before: `_find_merge_method_conflicts` sees it, the write is
      declined, and the deletion that would have fixed it never happens.
      Waiving the scan for a ruleset about to be deleted was tried and
      taken out again -- the waiver is only sound if the delete succeeds,
      so it needs the write undone when the delete fails, and that
      compensating write is a transaction GitHub does not offer: it can
      be stale, can fail itself, and cannot un-delete a ruleset that
      already went when a second one fails (Codex review,
      mikelward/repo#46). Delete the duplicate by hand and rerun. Worth
      revisiting only with an approach that needs no rollback.

      **Two narrower gaps in the recovery record, also deferred** (Codex
      review, mikelward/repo#46). An edit landing between
      `_still_deletable`'s read and the DELETE leaves the record one
      revision stale: the DELETE names an id with no version
      precondition, and GitHub's rulesets API offers no conditional
      delete to bind it to the body that was read. And `write_now`
      fsyncs the log file but not its directory entry, so a power loss
      between GitHub accepting the DELETE and that metadata landing
      could take a newly created log with it. Both leave the record
      slightly weaker than "exactly what was deleted, always"; neither
      touches the case it exists for, which is an operator wanting the
      ruleset back. The directory fsync is a few lines if it ever
      matters; the stale-snapshot window needs an API feature that does
      not exist.

      The equality test it replaced (`_comparable_ruleset`) survives as
      the source of that "not identical" note, where being one field
      short costs a vaguer message rather than a wrong deletion. It was
      the gate rather than "is A at least as strict as B", which had
      been reimplemented field by
      field and found one item short five times in a row -- an unmanaged
      rule type, a ref the other did not cover, a stricter managed
      parameter, a required check bound to a specific App via
      `integration_id`, a bypass actor on one side only. Equality cannot
      be one item short; what it costs is keeping a duplicate that
      differs harmlessly, which is the safe direction. The deletion is a
      planned mutation: shown in `--dry-run`, counted by
      `setup_cmd.run`'s confirmation gate (`ruleset_needs_mutation` reads
      `deletions` as well as `needs_write`), part of the fingerprint, and
      recomputed fresh before it happens. It runs on the no-write path
      too, since an already-correct ruleset is the steady state. It
      happens AFTER the write, because what makes the duplicate safe to
      delete is that the survivor holds everything it held -- true only
      once the write has landed -- and a failed delete fails the step.
      Immediately before each delete, `_still_deletable` re-reads both
      rulesets and returns the candidate's body, which is what gets
      recorded -- so the record is the ruleset actually removed, not the
      copy the plan read a network round trip earlier (Codex review,
      mikelward/repo#31). What that fresh read establishes is no longer
      "still identical", which decides nothing now, but that the two are
      still the two this run reasoned about: a rename landing in that
      window -- the duplicate becoming `main`, the survivor becoming
      something else -- would otherwise delete whichever had just become
      canonical and leave nothing under the name. A read it cannot make
      keeps the duplicate, with the same reasoning as an unreadable one
      in the plan: no body read means nothing to record, so the delete
      would be the unrecoverable kind.

- [x] **`repo audit` reports a surviving legacy ruleset.** `repo setup`
      notes one on every run, which is how the fleet found them, but that
      meant running a write command against a repository to ask a
      read-only question. `audit_legacy_rulesets` reports a `[FIX]` for
      each ruleset named in `LEGACY_RULESET_NAMES`, reusing
      `rules.find_legacy_rulesets` (repository-owned only -- an org-level
      ruleset sharing the name is not this tool's to touch) so the two
      commands cannot come to disagree about which names count.

- [x] **Widening `main`'s own scope to the hardened three refs.** An
      update used to leave an existing ruleset's conditions alone, so a
      hand-made `main` kept whatever narrow scope it was given -- while a
      freshly created one got `~DEFAULT_BRANCH`, `refs/heads/main` and
      `refs/heads/master`. Now `_widen_include` appends whichever of the
      three the ruleset does not already name, and it only ever widens:
      existing entries stay (a ruleset also covering a release branch
      keeps covering it), `~ALL` is left alone since it already subsumes
      all three, and exclusions are never edited -- the plan names one
      instead, since a ruleset excluding `refs/heads/master` still
      excludes it after the include list gains it. `_compute_scope` now
      returns the POST-widening scope, so the merge-method conflict scan
      evaluates the refs the write actually brings into range rather than
      the narrower ones it replaces.

- [x] **Two rulesets under the STANDARD name: settled, and the answer is
      that there was less to do than it looked.** GitHub does not make a
      ruleset's name unique within a repository, and
      `_lookup_existing_ruleset` writes the first id under `main`, leaving
      any others alone. The open question was what should happen when the
      two disagree.

      Maintainer, 2026-09-06: **the fleet standard is a FLOOR** -- a
      repository must enforce at least it, and may enforce more. That
      settles it without a reconcile step, because aggregation only ever
      ADDS constraints: a second ruleset can make the branch stricter,
      never looser, and its bypass actors excuse nobody from the rules the
      managed one carries. So once `repo setup` has written the ruleset the
      repository owns, the extra cannot lower what the branch enforces --
      the repository is not half-done, and the extra is something to know
      about rather than something blocking. `repo setup`'s note and `repo
      audit`'s `[CHECK]` now say that, instead of sending the reader off
      to reconcile something that is not broken.

      Both notes report what was found and point at it, and claim
      nothing about what the extras DO. Seven review rounds went into
      arriving there, each finding one more claim the check could not
      support: it is a lookup by NAME, and it never reads enforcement,
      scope or rules. So it cannot say the branch is at or above the
      standard (a ruleset excluding the default branch protects nothing
      on it), nor that the extras apply at all (a disabled or
      evaluate-mode one does not), nor what `repo setup` will write
      instead on the inherited-only path (it may create one or ADOPT an
      owned legacy-named one). Each of those has reporting elsewhere that
      did the read: `_report_excluded_hardened`,
      `_find_merge_method_conflicts`, `audit_legacy_rulesets`, and `repo
      audit`'s own effective-rules checks. Neither claims the branch is therefore at or above the
      standard: that is a question about coverage, and a ruleset
      excluding the default branch protects nothing on it whatever its
      rules hold -- `_report_excluded_hardened` would contradict the
      claim in the same run. Coverage is reported where it can be
      grounded: that function in `repo setup`, and `repo audit`'s
      covering-main checks read from the effective-rules API.

      One way an extra can genuinely break the branch is scanned for:
      `_find_merge_method_conflicts` catches `allowed_merge_methods`
      intersecting down to nothing mergeable, across inherited rulesets
      too. It is the failure mode currently scanned, not the only one --
      it reads `pull_request.allowed_merge_methods` and nothing else, so
      an extra carrying an unmanaged rule (`lock_branch`, a required
      deployment or workflow that cannot complete) can leave the branch
      just as unmergeable and go unreported (Codex review,
      mikelward/repo#44).

      **Deleting an extra -- one under a name this tool never used -- is
      still NOT done**, and it is a different question from the legacy
      path below. A legacy name is this tool's own former name, so
      deleting one is finishing a rename it started; an extra is
      somebody's ruleset, and nothing here knows what it is for. The
      legacy delete no longer needs a strictness comparison at all (the
      body is recorded first, so it is reversible), but that does not
      transfer: recording something before deleting it makes an intended
      deletion undoable, not an unintended one right. If it is ever
      revisited, the safe slice is an extra whose *scope* provably
      excludes the default branch -- no strictness comparison needed.

- [ ] **A widening can name a ref the ruleset already covers.**
      `_widen_include` compares refs literally (`ref not in include`), so
      a ruleset including `refs/heads/main` on a repository whose default
      branch *is* `main` still gets `~DEFAULT_BRANCH` appended, and the
      inverse when the token is there and the literal ref is added. Two
      separable consequences (Codex review, mikelward/repo#45):

      The **plan overstated** -- fixed: `_effective_scope_added` now drops
      any added ref the original include list already reaches, so `newly
      effective on` names only branches the write newly protects. The
      `scope: also targeting` line still lists the token, which is
      accurate: it is what the write appends.

      The **write is redundant**: the appended token makes `target !=
      original`, so `needs_write` goes true and a PUT happens for a scope
      that is unchanged in effect. That predates the plan work and
      changes what the tool WRITES rather than what it prints, so it
      wants its own change and its own tests -- including what an
      already-`~DEFAULT_BRANCH` ruleset should do when the default branch
      is later renamed, where the literal entry is not redundant at all.

- [x] **Accepted: a Vercel project unlinked between its last push and a
      run** (maintainer, 2026-10-03; mikelward/repo#85). setup infers a
      Vercel project from `vercel[bot]`'s status on the default branch's
      head and requires that context from Vercel's App. The status stays on
      the head after the project is unlinked or the App loses access, so a
      run in that window adds a requirement no pull request can satisfy,
      and setup never removes one. Verifying coverage independently is not
      possible on the token setup runs on: it answers only to the App's own
      key or to `user/installations`, which a gh-auth token is refused, and
      Vercel's key is not one we hold. The window takes an unlink with no
      push after it, and the remedy is relinking Vercel or removing the
      requirement by hand (SPEC.md, *What still needs a person*).
      Alternatives weighed: ask Vercel's API whether the project is still
      linked (a Vercel token in the fleet config and one extra call per
      repository; closes the window), or require it unbound (a status
      anyone with write access can post clears a stuck pull request, and
      fakes a green one). Reversible: either replaces the inference in
      `rules.vercel_checks` without touching the ruleset write.

## repo cleanup

- [ ] **`repo audit` cannot see an unmergeable branch.**
      `allowed_merge_methods` INTERSECTS across rulesets, so two active
      ones covering `main` -- one allowing only rebase, another only
      squash -- leave nothing mergeable at all. `repo setup` detects
      exactly that in `_find_merge_method_conflicts`, across inherited
      rulesets too, but `repo audit` never inspects the field, so a
      fleet sweep exits 0 over a branch nothing can merge into. Surfaced
      against the duplicate-ruleset note, which is why that note says
      outright that this audit does not read the extras' rules, rather
      than reading as an all-clear (Codex review, mikelward/repo#44). Closing it means
      reading every ruleset body rather than just names and ids -- the
      audit's duplicate check is a name lookup today -- so it has a real
      per-repository read cost and wants its own change. `_find_merge_
      method_conflicts` is the logic; the work is calling it from a
      read-only path and deciding the severity ([GAP]: nothing can merge,
      and `repo setup` will not delete a ruleset to fix it).

- [ ] **Patch-equivalence is invisible to `repo cleanup`, so those branches
      are reported as unmerged forever.** A branch whose *content* landed
      under different commits and a different pull request -- reworked and
      relanded under a new name, or superseded by a hand-written
      equivalent -- has no merged pull request of its own and is not
      contained in the default branch, so it reports as unmerged and is
      only ever offered, never swept. `git cherry` finds exactly these (it
      compares patch ids), and no GitHub API does, so closing this needs a
      clone -- which every other subcommand here avoids, deliberately: the
      whole tool is `gh api` calls against a repository it never checks
      out. Measured on mikelward/simmo, the gap is real but small: of 184
      dead branches, the merged-pull-request check accounted for all but
      about a dozen. Not worth a clone yet; revisit if the offered list
      routinely fills with branches that have obviously landed.
- [ ] **A merged pull request stays `merged_at` even if the default branch
      is later force-pushed past the merge**, so `repo cleanup` would sweep
      a branch that is now the only ref to those commits, without ever
      running a comparison. Real, and unlike the prompt-window findings this
      state can exist before cleanup starts -- the plan itself would be
      wrong, not merely stale. Deferred (maintainer, 2026-09-03): confirming it
      needs one `compare` per merged branch, which is ~180 extra requests on
      a ~190-branch sweep, taking it from ~380 to ~560 against a shared
      5,000-an-hour limit -- and it would rule out something this fleet
      structurally prevents. `repo setup` writes a `non_fast_forward` rule on
      the default branch (so GitHub itself rejects the push), `repo audit`
      reports its absence as a `[FIX]`, and every repo's `AGENTS.md` says
      `main` is never force-pushed. Worth revisiting if `repo cleanup` is
      ever pointed at repositories outside this fleet, where neither the
      ruleset nor the convention holds.

- [x] **Revalidation was cut back to a SHA-and-protection re-read**
      (maintainer, 2026-09-03). Before the delete, `repo cleanup` re-reads
      each branch and refuses one that moved or became protected since the
      plan was built. It used to also re-read the repository's open pull
      requests and re-run the default-branch comparison, behind a
      bounded-staleness cache (`INDEX_MAX_AGE_SECONDS`) added to make the
      per-branch version affordable. That reached ~281 of ~1010 lines --
      about a quarter of the module -- and six consecutive rounds of review
      each found a defect in the machinery added by the round before.
      What it defended was a window of seconds, against changes only this
      operator could make, on a fleet where nobody else pushes to
      `claude/*` branches. Removed; the answer to a plan that has gone
      stale in some other way is to re-run the command, which reclassifies
      from scratch. **If you want any of it back, weigh it against that
      history first** -- the individual findings were each correct, and the
      trouble was that the design kept needing another layer to hold them.
- [ ] **Only the merged sweep is fleet-safe; the offers are one repository
      at a time.** `repo list | xargs -n1 repo cleanup --force` works
      because `--force` refuses `--include-unmerged`. There is no
      equivalent for the unmerged offers, and there should not be a
      `--force`-shaped one -- but a fleet-wide *report* (every repository's
      stale unmerged branches in one listing, nothing deleted) would be
      useful and is not yet possible without running `--dry-run` per
      repository and reading past the merged section each time.

## Decisions needing review

- **The convergence contract's edges, as autopilot drew them** (2026-09-10,
  from the maintainer's principle in chat -- progress every run, no operator
  intervention, never a permanent wedge, open branches may break temporarily
  if a rerun or a rebase onto main fixes them -- written into `SPEC.md`).
  Each of these is one function or one predicate, and each is reversible:
  - *"Passed" gates a requirement, not "reported".* A check that has run
    and failed is deferred like one that never ran, with a message that
    tells the two apart. The alternative -- require on any report, as
    before -- would put a failing `zizmor` in front of every merge on a
    repository the moment its scaffold lands. Reversible: `never_passed`
    is one function beside `never_reported`, and `apply_ruleset` calls
    one or the other.
  - *`--force` waives nothing.* It used to waive the never-reported guard,
    and the fleet loop passes it on every run, so the guard was off
    exactly where it mattered. Requiring a check before it has passed is
    now not possible from the command line at all. Reversible: the
    waiver was three lines in `apply_ruleset`.
  - *The run that merges the scaffold pull request still defers the checks
    it publishes.* The deferral is computed from the tree the plan read,
    before the merge, and what the pull request contained is not read; the
    next run reads the branch as it is and requires them. Costs one run
    on a repository that is converging; the alternative infers the
    branch's contents from "our pull request merged", which is the kind of
    reasoning ten findings on mikelward/repo#42 were about. Reversible:
    `defer` in `setup_cmd._run` could be emptied on a merged outcome.
  - *Merge only when every check run passed (skipped and neutral count as
    not failed), no status is pending or failed, not a draft, and GitHub
    reports it mergeable; `dirty`, a failed check, and a `blocked` whose
    required checks have all passed (a review requirement or an unresolved
    conversation, which no run can settle) are HELD for a person and exit
    1; a `blocked` with a required check still unreported waits.* The
    review-block split was Codex's finding on mikelward/repo#56: waiting
    there repeated forever with exit 0. Whether a required check is
    satisfied on the head is asked with the requirement's App binding and
    with `skipped`/`neutral` counting as GitHub counts them (two more
    rounds), so neither a same-named check from another App nor a
    skipped required check misreads a review block.
  - *"This tool's own" is prefix AND author; "safe to merge" is the head
    tree.* Codex (mikelward/repo#56) found the prefix alone let a
    collaborator's same-repository branch be merged once green. A pull
    request's author is durable, so one another user opened is passed
    over (and this tool opens its own beside it); what a head HOLDS is
    checked by content -- the generated commit is deterministic, so the
    head's tree must equal the branch's current tree plus the generated
    changes, by blob sha -- and anything else is stale: closed, and a
    fresh one opened. That subsumes "behind" (a moved base fails the
    same comparison), so the update-branch path went. The head must also
    be exactly ONE commit whose parent is the current tip: a push and its
    revert leave the right tree, and a rebase merge would replay both
    onto the branch (Codex, round 3). Closing was chosen
    over holding because a stale one of the tool's own is regenerable and
    closing is reversible; a signature check was NOT used because commits
    made through the git-data API are not GitHub-signed, so committer
    identity there is whatever email the creator typed. Reversible: the
    author test is one line in `find_open_gap_pull_request`; the tree
    comparison is `_head_is_the_generated_commit`.
  - *An update never removes a required check.* A check the ruleset
    requires that the run does not name used to be dropped, with a "would
    NO LONGER require" plan line as the safeguard; Codex's security review
    on mikelward/repo#56 found that with deferral the write could drop a
    working App-bound gate while every standard check was still waiting,
    leaving the branch with none. Rather than "keep it only while a
    replacement is deferred, then swap", the standard is treated as the
    floor it was declared to be (maintainer, 2026-09-06): extras stay,
    named in the plan as "keeps requiring, beyond the standard", and
    `--rule` can only add. Removing a check -- the rename sequence lanes'
    README describes, say -- is done in the ruleset by hand. Reversible:
    one line in `_build_update_body`.
  - *A scaffold pull request is merged by API with the head sha as the
    merge's precondition*, and only when its fresh verdict and head match
    what the plan showed -- a change during the confirmation wait is
    reported and left for a later run, never acted on unconfirmed.
  - *A `blocked` pull request with every required check passed asks
    GitHub live what holds it* (`reviewDecision` and unresolved threads,
    one GraphQL read) rather than inferring a review block from the rules
    present -- four Codex rounds each found one more rule type the
    inference misread. What remains is ordered: a signature rule is held
    (the API commit is unsigned), and anything else is held as
    unidentified rather than waited on forever, naming any rule on the
    branch that settles on its own (deployments, required workflows,
    code scanning) as a hint. That hint was a wait until the fifth round
    showed a settled deployment rule masking a block only a person can
    clear; so a deployment still pending now costs one red run that
    clears itself, rather than reading live deployment and code-scanning
    state -- more endpoints for a corner nothing in this fleet has.
    Reversible: the order and the two frozensets in
    `assess_gap_pull_request`.
  - *The update set is codex-review's three workflow files and nothing
    else* (`scaffold.UPDATED_PATHS`). `zizmor.yml` is hand-pinned to a
    zizmor release per consumer and a bump is a decision to re-read the
    findings, so it stays add-only even though most copies are identical.
    Reversible: one frozenset.
  - *A ruleset that does not yet reach the default branch and already
    requires a deferred check is refused, not deferred.* Widening it onto
    the branch would make that check required where nothing can publish
    it; dropping the check would loosen whatever it protected. The run
    says what has to land first. Rare (a `main` ruleset scoped to
    `release`), and the one whole-write refusal the deferral design keeps
    beside the empty-branch one. Three Codex rounds sharpened it into
    one rule: a glob include is unevaluated and so counts as NOT covering
    the branch (fail closed), and a ruleset that does not reach the
    branch is widened onto it only when it carries nothing that could
    block a pull request there (`_widening_hazards`: a required check, an
    approval requirement of any kind, a rule type this tool does not
    write). Evidence was tried in between -- widen once every kept check
    has passed here -- and the third round showed that a check's history
    on the repository is not a history on this branch (a success on a
    release pull request says nothing about main), so the reading was
    dropped rather than narrowed again; the fourth round added approval
    requirements, which the tool's own pull requests can never meet.
    The refusal is a HOLD of the ruleset step alone (`RulesetHeld`,
    `report["held"]`), not a preview failure: every other step still
    runs, since a ruleset a person has to widen is no reason to leave
    the scaffold unopened (fifth round). Reversible:
    `_covers_default_branch`, `_widening_hazards` and the guard in
    `_build_update_body`.
  - *A real branch named `main` or `master` beside the default holds the
    ruleset step* (maintainer, 2026-09-11, chosen in chat over
    hazard-checking the literal refs one write at a time: "for my repos
    it would be a bug to have a master branch"). Codex's sixth round
    read the literals the write adds as a newly targeted branch the
    hazard check skips; a hazard check there answers one write, since
    the run after adds the checks to the sibling as they pass on the
    repository, and the tool cannot know what the sibling is for. So the
    whole step holds while one exists -- every other step still runs,
    a person deletes or renames the branch or widens by hand -- and the
    lock loses nothing meanwhile, since nobody can rename into a name
    that is taken. A fork whose default IS `master` has no sibling and
    is not held. Read as a Git ref (`git/ref/heads/<name>`), never
    through `branches/<name>`, which follows a rename's 301 and reported
    a renamed `master` as present. Reversible: `sibling_branch` and
    `_hold_for_sibling_branch` in `rules.py`.

- **Binding the `lanes` check to the App: how the verify side recognizes it, and
  what gates the bind** (maintainer-directed, 2026-09-09 -- "make repo setup do
  these steps", approach A chosen in chat). `repo setup` now requires `lanes`
  from the LANES App (an `integration_id` on the ruleset entry), so a same-repo
  pull request cannot forge a `lanes` status via the ambient token. Three
  choices, each reversible:
  - *Verify via installations, not a constant.* The Statuses REST API hides the
    App that created a status (it surfaces the `{slug}[bot]` user, not the id),
    so a bound status check cannot be recognized from `app.id` the way a check
    run can. `_collect_reported` resolves the bound id -> slug through the
    owner's App installations (`apps.app_slug_for_id`) and matches the creator
    login. The alternative was a hard-coded `LANES_APP_SLUG` constant (no
    network call, but the App's identity baked into the tool); approach A keeps
    the App's identity out of the source, consistent with the id only ever
    arriving from the credential. Reversible: `app_slug_for_id` is one function
    and the lazy block in `_collect_reported` is where a constant lookup would
    go instead. Cost: one `user/installations` read (and one per-status read)
    per bound entry still unsatisfied after the check-run scan -- lazy, so the
    ordinary path pays nothing; well inside the API rate limit.
  - *Gate the bind on a default-branch status publisher, id from the credential
    value.* setup binds only once `credentials.lanes_status_publishers` sees the
    default branch publishing the status as the App, and only when handed
    `LANES_APP_ID` (its value is the id). So the cutover self-sequences: an
    ambient consumer stays unbound (not wedged), a run after the migrated
    workflow lands binds. The alternative -- bind as soon as the pair is placed
    -- would wedge every merge until the App became the producer. Reversible:
    the decision is the one block before `_plan_credentials`'s `return plan`,
    and `_bind_checks` in setup_cmd.
  - *Write the binding AFTER the credential move settles the pair* (maintainer
    chose option A, 2026-09-09, over reordering the whole apply). The ordinary
    ruleset step requires `lanes` unbound (preserving any existing binding); a
    SECOND `apply_ruleset` adds the binding, run only once this run's credential
    move has succeeded. Codex found (mikelward/repo#52, twice in the same
    mechanism) that binding in the ruleset step -- which runs before the moves
    -- leaves `lanes` bound to an unusable credential if a move then fails. With
    the write deferred, and apply_ruleset's never-reported guard holding it
    until the App has actually posted, this is the intended two-run migration:
    run 1 places the pair, a later run binds. A binding held because the App has
    not published yet is not a failure -- exit 0, the check stays unbound, rerun
    later. Reversible: the binding preview/apply are two self-contained blocks in
    setup_cmd's `_run`; removing them falls back to requiring `lanes` unbound.
    The alternative (B, reorder the apply so moves precede the ruleset write)
    was one ruleset write but touched the fingerprint contract.
  - *Re-point converges, it does not refuse* (maintainer, 2026-09-09: "run
    `repo setup` and it eventually lands correct, safely, with as few manual
    steps as necessary"). Codex round 3 (mikelward/repo#52) found that
    re-pointing to a *different* App B before B publishes overwrites the
    credential to B while the ruleset still requires A, blocking merges.
    Refusing it (making re-point a manual migration) was rejected as against
    the standing goal; instead the run proceeds -- it converges by being rerun
    once B publishes (the same two-run shape) -- and warns loudly that merges
    are BLOCKED in the window, since that is not benign like a first bind's
    deferral. The block is inherent (B cannot publish until its key is placed,
    and placing it is what opens the window), so the honest answer is a clear
    warning, not a refusal or a deadlocking hold. Reversible: `repoint_from`
    detection is one read and one plan line. The same round's P2 (the deferred
    write omitted `expected_fingerprint`, a race across the credential-move
    window) is fixed by capturing the binding's fingerprint right after the
    main apply and pinning the deferred write to it.
    Round 4 (mikelward/repo#52) added the one exception to "converges, does not
    refuse": a re-point to an App that does NOT cover the repo can never converge
    (B cannot publish until it is installed, and a bare rerun cannot install it),
    so that case HOLDS the credential move rather than switching -- App A keeps
    publishing and stays bound, no wedge -- and says to add the App
    (`repo setup --app <slug>`) then rerun. The convergence promise stands; the
    hold is what keeps a switch that cannot converge from wedging every merge.
    Reversible: `repoint_to_uncovered` is one coverage read and one guard at the
    top of the credential-move loop (`repoint_to_uncovered` in setup_cmd's `_run`).
    Round 5 (mikelward/repo#52) extended the hold to `repoint_unknown` (the
    effective-rules read failed, so the bind MIGHT be a re-point; holding an
    uncovered App there costs only a rerun, never a wedge).
  - *Declined: multi-ruleset conflicts.* Codex round 4 (mikelward/repo#52) also
    flagged that a `lanes` binding in a ruleset `repo setup` does not manage
    (org-level or inherited) would survive our rebind and keep the old App
    required (P1), and that `repo audit` recommends `repo setup` for such an
    entry it cannot edit (P2). Declined: this account has no organization and
    cannot create org- or user-level rulesets (maintainer, 2026-09-10), so every
    `lanes` binding lives in the per-repo ruleset setup manages -- no foreign
    ruleset survives the rebind or misdirects audit. GitHub's effective-rules
    endpoint also does not attribute an entry to a ruleset, so a reliable
    foreign-binding detector is not possible without heuristics; and audit's
    wrong-App guidance already offers "or repoint the ruleset entry by hand" for
    exactly the case setup cannot fix. Revisit if org-level rulesets ever enter
    the fleet. Reversible: nothing was built.
  - *Declined: absent-vs-selected install in the coverage message* (Codex round 5
    P2, mikelward/repo#52). Audit's/setup's coverage-gap line says "add the App
    to <repo> (`repo setup --app <slug>`)", which cannot repair a wholly-absent
    owner installation (`--app` adds a repo to an existing installation; it does
    not install the App). Declined: the LANES App is installed on all of the
    owner's repos in one setting (maintainer, 2026-09-10), so the line does not
    fire here, and the reachable case would be "installed, this repo excluded
    from a `selected` install", for which `--app` is exactly right. Distinguishing
    absent from selected needs an extra "installed on the owner at all" signal
    threaded through `app_covers_repo`. Revisit if the fleet ever uses a selected
    or per-repo install.
  - *Maintainer's call: bind while a lanes hardening gap is open?* (Codex round 5
    P2, mikelward/repo#52). `lanes_credential_failed` holds the binding whenever
    ANY lanes-labeled failure or `unfixed` is open, not only an actual pair-move
    failure. Codex noted a case where that is over-broad: a job publishing
    `lanes` as the App (pair settled) beside a separate ambient `gate` step
    records a `lanes` `unfixed` ("hand that step the pair too"), which then holds
    a binding whose pair is in place. Narrowing it to bind-despite-a-
    hardening-gap was TRIED and reverted: keying off the absence of a failure
    tag bound `lanes` when a HELD move (a protected-env policy that drops its
    writes) left the pair unplaced -- a wedge (Codex round 5 P1). A correct
    narrow rule needs a positive signal that THIS App's pair is in the
    environment, which GitHub's APIs cannot give (secret values are never
    returned; the Statuses API hides the creating App). So the conservative
    hold stands -- bind only once the lanes state is fully clean -- and whether
    to bind while a hardening gap remains is the maintainer's call, not one to
    settle by inference. Reversible either way: it is the one
    `lanes_credential_failed` predicate in setup_cmd's `_run`.
  - *Descoped (follow-up): Re-point / rotate the lanes App binding* (maintainer
    chose "descope then follow up", 2026-09-10; Codex rounds 4-6 P1s F/H,
    mikelward/repo#52). The credential switch (the `lanes` environment move) and
    the check binding (the ruleset `integration_id`) are two separate writes,
    and setup cannot verify which App's pair the environment holds (GitHub never
    returns a secret's value; the Statuses API hides the creating App). So
    automating a RE-POINT -- moving an existing binding from App A to App B --
    kept opening windows where "publisher = B, requirement = A" until a rerun:
    a failed post-apply fingerprint capture; an over-optimistic `--app` coverage
    preview; a suspended install read as covering. Codex advised against patching
    each as an isolated exception, and one such patch regressed a held-move
    case. So re-point is descoped OUT of this PR: when `lanes` is already bound
    to a DIFFERENT App -- or its current binding can't be read -- setup REFUSES,
    switching neither the credential nor the binding, leaving the working App in
    place (`refuse_repoint` in setup_cmd's `_run`). First bind (currently
    unbound) and an idempotent rerun (already bound to the same App) are
    unaffected. **Follow-up:** re-add re-point/rotation with a design where the
    credential switch and the binding commit together, so the publisher never
    leads the requirement (bind only after positively confirming this run wrote
    the pair, or gate the switch on a captured binding transaction). Reversible:
    the follow-up replaces `refuse_repoint` and re-adds the switch path.
  - *Accepted: rerun-converging windows in the split credential/binding
    mechanism* (maintainer, 2026-09-10; mikelward/repo#52). One narrow window
    remains on the FIRST-bind path and is documented rather than fixed: a run
    supplying only `LANES_APP_ID` while the env already holds the old key
    overwrites just the id and still records the binding (setup_cmd
    `_plan_credentials`, at `plan.lanes_binding`) -- a mismatched pair the App
    can't authenticate with until a rerun supplies both halves. setup can't
    detect it (no secret values), it takes an operator supplying half a
    credential, and it converges on a rerun with the full pair (the standing
    "fine to require multiple runs" rule). The class-deleting fix rides with the
    re-point follow-up above. A second window of the same class (Codex round,
    2026-09-10, L): the deferred binding write is pinned to a fingerprint of the
    computed TARGET (App B) body, which `_build_update_body` produces identically
    whether `lanes` is currently unbound or bound to some App A -- so an admin
    binding `lanes` to A after the pre-move reread but before the deferred write
    is not caught, and a first-bind run overwrites A with B (ending consistent:
    publisher B, requirement B) or, if that write then fails, lands in the
    already-accepted failed-capture window. It needs a concurrent admin bind
    during the run and converges on a rerun. The robust fix -- capture the
    observed SOURCE binding and make it part of the deferred transaction, so the
    write aborts if the source drifted -- is the same atomic switch+bind
    redesign as the re-point follow-up above, not a separate patch.
  - *Deferred:* `repo audit` does not yet actively flag "the default branch
    publishes `lanes` as the App but the ruleset requires it unbound" as a
    `[FIX]` -- it verifies a binding that exists, but does not nag to add one.
    Cheap to add later (the audit already reads both the ruleset bindings and
    the workflow publishers); left out of this change to keep it focused.

- **Whether a half-failed restriction should restore the open policy at all**
  (flagged for the maintainer, 2026-09-05). `restrict_environment` is a PUT
  (switch to custom mode) then a POST (name the default branch). When the POST
  fails, the environment is left in custom mode naming NO branch, which admits
  nothing -- so the code restores the open policy, and that restore is a write
  whose inputs can go stale. Three findings have now landed on exactly that:
  the settings snapshot reverting somebody's protection change, the policy list
  going stale across a round trip, and the mode changing underneath. Each is
  fixed, and the remaining window is one API call wide, which is the floor for
  any confirm-then-write.
  Codex's suggestion is to stop restoring: leave the environment closed and
  report. That deletes the class outright -- no write, no staleness, nothing to
  clobber -- and `restrictable` already treats custom-mode-naming-nothing as a
  half-done restriction the next `repo setup` run completes, which several
  error paths here already rely on. What it costs is the case where the
  environment already HELD the pair: closed means the publisher cannot read it,
  so the required `lanes` status stops until someone re-runs. Restoring open
  keeps the publisher working and leaves the credential exactly as exposed as
  the run found it.
  So it is a real trade-off between an outage and an exposure that predates the
  run, not an obvious win either way, and it is a behavior decision about what
  state a repository is left in -- the maintainer's call. Reversible: the
  restore is one `try` block in `restrict_environment`, and deleting it leaves
  the surrounding refusals intact.

- **A paired credential write is three separate guards, not one unit**
  (autopilot, 2026-09-05; flagged for the maintainer). Four findings on
  mikelward/repo#36 landed in one mechanism -- writing two secrets that have to
  move together, over an API with no atomic two-key write. The rollback
  inventory could fail and silently disable the undo; a rotation's overwrites
  left a mismatched pair with nothing to undo; a reopened environment kept what
  the run had just written; and the first failed write did not stop the second,
  breaking a pair that had been working. Each is fixed where it was found:
  `unreadable` refuses before any write, `created`/`overwrote` split what can be
  undone from what cannot, the reopened branch undoes what it created, and the
  write loop now breaks on the first failure.
  What that does not do is make the pair one object. The invariant -- both
  halves move or neither does -- is currently enforced by four guards in
  sequence in `_apply_credentials`, and the fourth was missing for four rounds
  without any of the other three noticing. A `write_pair` that owned the whole
  sequence (inventory, write, undo what it created, name what it overwrote,
  confirm the policy after) would make the invariant one thing to get right
  rather than four, and would make a fifth window a compile-time-shaped question
  instead of a review finding. That is a design change on the apply path, so it
  is the maintainer's call, not autopilot's: the behavior is correct as it
  stands, and the cost of the refactor is a rewrite of the most-reviewed code on
  this branch. Reversible either way -- the guards are all in one function.

- **A `uses:` the reader cannot follow holds the unused DELETE, not the
  move** (autopilot, 2026-09-05). Three findings on mikelward/repo#36 were
  the same shape -- a local composite action, an anchored `with:` shared
  between two steps, and now a job-level call to an external reusable
  workflow -- each a file this reader does not read and might hold the lanes
  step that publishes. What distinguishes the third is that a called
  workflow can reach a secret WITHOUT the caller naming it, through `secrets:
  inherit` or the called job's own `environment: lanes`; a step-level action
  gets only what its `with:`/`env:` hands it, which is a mention this reader
  already sees. So the blind spots enumerate: files handed the secret (a
  mention catches those) and files that can take it unhanded (only a called
  reusable workflow). `lanes_called_workflows` covers the second.
  It holds the unused delete alone. A move made on a wrong reading can be
  undone from the value the operator handed in; a delete cannot, since
  GitHub never returns a secret. Holding the move too -- the safer-sounding
  reading -- would keep the credential out of every repository in the fleet,
  since they all call something. The alternative considered and not taken was
  reading the called workflow, which recurses without a floor and makes every
  level another chance to conclude "unused" in the deleting direction.
  Reversible: `lanes_called_workflows` is one function and the planner
  consults it in one place; widening it to hold the move is two lines, and
  narrowing it to callers that pass secrets is one condition.
- **The lanes App pair's home is the `lanes` environment, by name**
  (autopilot, 2026-09-05). mikelward/lanes's README says the environment may
  be named anything, but this fleet names each credential's environment
  after what reads it, and every consumer so far declares `lanes`, so the
  audit and the move hold a publishing job to exactly that name. The
  alternative -- reading each job's own `environment:` and checking that
  one -- would let two publishing jobs disagree about where the pair lives
  and make "where does the credential belong" a per-job question `repo
  setup --credential` cannot answer. Reversible: `LANES_ENV` in
  `repo_lib/credentials.py` is one string, and `_declares_environment` is
  the one comparison.
- **`repo setup` restricts a `lanes` environment only when it is open to
  every branch** (autopilot, 2026-09-05); a policy set to anything else --
  another branch, a tag pattern beside the default branch -- is reported as
  a `[FIX]` to close by hand. The alternative, rewriting the policy to the
  default branch alone, would delete deployment-branch policies someone
  chose on purpose, and the PUT that carries the change resets every
  protection setting it omits (wait timer, reviewers, self-review), which is
  the trap `secrets_cmd._ensure_environment` already refuses. The re-sent
  settings cover what the environment GET reports; a setting the API adds
  later would still be reset. "Protected branches only" is reported as a
  policy to fix by hand rather than accepted: GitHub reads it as every branch
  while the repository has no branch-protection rule, and this fleet protects
  `main` with a ruleset, which is not one (Codex, mikelward/repo#36).
  Reversible: `restrict_environment` is the one writer, and the plan's
  `else` branch is where a rewrite would go.
- **A branch copy of a lanes publisher does not hold the credential move
  back; a branch copy of a batch caller still does** (autopilot,
  2026-09-05). Codex found, on mikelward/repo#36, that a publishing job on a
  non-default branch without `environment: lanes` vetoed moving the App pair
  off repository level -- leaving it exposed to exactly that branch's
  push-triggered run, for a copy the restricted environment shuts out
  whether or not it declares the environment. Fixed for lanes: only the
  default branch's publishers veto, and a branch copy is a `[CHECK]` line.
  The batch callers (`settle`) have the same shape -- a branch copy naming
  its secrets vetoes the move, per mikelward/repo#13 -- and were left as
  they are: the same argument applies (a dispatch of a branch copy cannot
  reach the restricted environment either), but changing a behavior a
  reviewed PR chose on purpose is the maintainer's call, not a fix to fold
  into this one. Reversible either way: `on_default` in the lanes block is
  the one filter, and `settle`'s `failing` is where the batch path would
  take the same one.
- **A lanes publisher that exists only on a branch keeps the App pair,
  and both commands say no trusted publisher reaches it yet** (autopilot,
  2026-09-05). Codex asked (mikelward/repo#36) for that case to read as
  unused, or to be reported; reported was chosen. The branch-only publisher
  is ordinarily the pull request adopting lanes, and the pair it will need
  once merged is what `repo setup --credential` places ahead of the merge --
  deleting it as unused would undo the step the adoption just took, and a
  branch-only batch caller keeps its credential for the same reason
  (mikelward/repo#13). What it costs is a pair sitting in an environment
  nothing reaches; the environment is restricted, so a stale branch cannot
  reach it either. Reversible: the `if not on_default(publishers)` branch
  in the lanes block is where the unused path would be taken instead.
- **A plan-time read is confirmed after the reading it belongs to, not
  before it** (autopilot, 2026-09-05). The lanes work has now taken five
  corrections of one shape: a fact the plan rested on was read once, and
  something moved before the run acted on it. Four were closed by
  re-reading at apply time (the whole-state comparison, the branch policy
  on a queued move, the environment's own contents, the default branch);
  this one is closed at the read instead -- `workflow_snapshot` confirms
  the default branch AFTER the workflows it pinned to that name, so the
  two are one reading, because on a plan with nothing to do there is no
  apply-time recheck to reach. That is the same design question already
  open below: one snapshot of every plan-time read, re-derived and
  compared whole, would delete the class rather than the instance, and is
  the maintainer's call. What the current shape costs is a read per fact
  and a rule -- confirm the name last -- that each new fact has to be
  remembered by. Reversible: `credentials.workflow_snapshot` is the one
  function, and both commands call it in one line each.
- **The unread backstop counts references, not the name in prose --
  and the counting model has now moved three times** (autopilot,
  2026-09-05). `unread_mentions` and `lanes_unread` exist to refuse a
  delete where the reader cannot tell whether a credential is used: they
  compare how often a file names the workflow against how many uses of it
  the walk resolved. What "names" means started as a raw substring, became
  a substring in a parsed string (a comment calls nothing), then gained a
  name boundary (`mikelward/lanes-helper` is not lanes), and is now the
  whole scalar -- so a workflow titled after the action is a title, while
  `mikelward/lanes@main` sitting somewhere the walk cannot reach is still
  a reference and still holds the delete back. Each of those was a real
  finding, but three corrections to one predicate is evidence about the
  model rather than three bugs: the reader is inferring "could this be a
  `uses:`?" from a string, where the structural walk already knows which
  positions are executable. Deriving the count from the walk's own
  refusals -- every `uses:` it saw, plus every position it could not read
  at all -- would delete the class instead of the instance, and is the
  maintainer's call per this file's rule that a design change is not
  autopilot's to make. What the current shape costs is a scalar that is
  a reference in neither direction: a `uses:` split across a YAML
  concatenation would read as prose, and a bare quoted `mikelward/lanes`
  in a `with:` value reads as a reference. Reversible: `_is_reference`
  and `_reference_count` in `repo_lib/credentials.py` are the two
  functions, and `_lanes_jobs` already fills a `resolved` set the other
  side of the comparison could come from.

  **Codex has now asked twice for the other half of this** (mikelward/repo#36,
  rounds 37 and 40): count only structurally valid `uses` positions. Declined
  both times, because taken alone it inverts the error into the destructive
  direction -- a `uses:` in a document the walk cannot descend (a `jobs:` that
  is not a mapping, a `steps:` that is not a list) would count as neither
  referenced nor resolved, so the credential reads as unused and setup
  DELETES it, in exactly the case the reader admits it cannot see. Whereas
  an over-count only refuses a move, loudly, with the copies left where they
  are. The model that satisfies both is one sentence long and is the design
  change above, stated concretely: count the `uses:` values the walk reached,
  PLUS whole-scalar references in any part of the document it could not
  descend, falling back to the raw text for a rejected one. That needs
  `_lanes_jobs` to record where it refused as well as what it resolved --
  perhaps fifteen lines. It is a design change, so per this file's own rule
  it is the maintainer's to take, not autopilot's; the instance Codex names
  (a scalar that is exactly `owner/repo@ref` but is not a `uses:`) stays
  unfixed until then, and costs a repository that its credential move is
  refused rather than mis-applied.
- **A lanes step or job carrying an `if:` is read as one that runs**
  (autopilot, 2026-09-05). Codex asked (mikelward/repo#36) for statically
  disabled steps -- `if: false` on the step or its job -- to be excluded
  from the publishers, in the shared workflow-state model rather than as
  another predicate. Declined for now, for the reason the `mode` expression
  took: only the literal is decidable, and `${{ false }}`, `'false'`,
  `github.ref == ...` and this fleet's own `needs.classify.outputs.lane ==
  'code'` all need an Actions expression evaluator, which is the
  one-more-case failure the hand-written YAML reader died of. The direction
  also matters: reading a disabled step as running keeps the credential,
  while reading it as not running makes the pair unused and lets setup
  delete it -- so the naive fix turns a missed advisory line into a
  destructive act on a step somebody disabled for an afternoon. What it
  costs is that the classify-only `[FIX]` is not raised where the only
  status publisher cannot run; the missing `lanes` status announces itself
  on the next pull request, since the gate never reports. Splitting the two
  questions -- disabled steps still hold the credential but do not publish
  a status -- is coherent and is the maintainer's call, per this file's own
  rule that a design change is not autopilot's to make. Reversible: the
  step and job mappings are already in hand in `_lanes_jobs`, so an `if:`
  test has one place to go.

- **The scaffolded `AGENTS.md` is `mikelward/conf`'s own
  `agents/AGENTS.md`, under a generated header** (autopilot, 2026-09-04).
  Four calls, none of them settled beforehand:
  - **Where the template lives.** `mikelward/conf@main:agents/AGENTS.md`,
    the fleet's shared conventions, rather than a new
    `conf/templates/AGENTS.md` the maintainer had named as the candidate:
    that would be a second copy of a file that already exists, kept in
    step by hand, which is the arrangement this repository exists to
    replace. Tracked at `main` like `zizmor.yml`, not pinned to a resolved
    sha like `TEMPLATE_FILES` -- those are pinned because they are a set
    that has to come from one revision, and this is a single file. The
    cost is a sixth external read on every `repo setup`, and a scaffold
    that fails when `conf` cannot be read (fail-closed, like every other
    template source).
  - **What it holds.** The shared rules, not a near-empty stub. A stub
    deferring to the user-level conventions assumes those load, and a
    remote session does not necessarily load them -- this session's own
    context carried each repository's `CLAUDE.md` and no user-level file
    at all. The generated header on top carries the two things no template
    can know (what the project is, what a contributor runs) as explicit
    TODOs. The cost: the fetched text is written in the first person to
    the maintainer ("Talking to me"), which reads oddly in a repository
    file and would be worth rewording if this stays.
  - **How `CLAUDE.md` gets made.** A one-line `@AGENTS.md` import, which
    is what `mikelward/conf`'s own `CLAUDE.md` does, rather than the
    `120000` symlink blob most of the fleet uses. The Git Data API can
    write one, but `push_initial_commit`'s bootstrap goes through the
    Contents API, which cannot -- so a symlink would work for a gap-fill
    and fail for a brand-new repository, which is the case this is most
    for.
  - **A symlink at `CLAUDE.md` counts as present.** `plan_gaps` treats any
    non-regular file at a scaffold path as occupied and fails the whole
    step, so without this every fleet repository whose `CLAUDE.md` is a
    symlink would have its bootstrap fail over a file that is already
    exactly right. Narrow on purpose: one named path
    (`SYMLINK_IS_PRESENT_PATHS`), because a symlink at `ci.yml` could point
    anywhere and refusing is right there. The item this closes said
    "`plan_gaps` already refuses to overwrite one" as though that settled
    it -- refusing means erroring the whole repository, not skipping.

  All four are reversible: the source is two constants, the header one
  string, and the symlink exemption one frozenset.

- **A ruleset exclusion that keeps a hardened ref out is reported, not
  failed and not deleted** (autopilot, 2026-09-04, answering Codex's P1 on
  mikelward/repo#31). An exclusion outranks an include, so a ruleset
  including `~ALL` -- or all three refs literally -- while excluding
  `refs/heads/master` leaves master exactly as unprotected as before, and
  `repo setup` used to report "nothing to do" over it. It now names the
  ref on every path. What it does not do is either of the two stronger
  answers. **Deleting the exclusion** is out because this module never
  edits one: that is a narrowing decision about a rule somebody wrote, and
  the whole design here is that an update only ever widens. **Failing the
  step** was the closer call, since the fleet-credentials precedent below
  says a clean exit should mean the repository is in shape -- but the
  ruleset step's non-zero return travels through `setup_cmd`'s
  `ruleset_preview_failed`, which aborts the ENTIRE run before any other
  step applies, so one exclusion would refuse the whole repository. The
  gap is already counted where a gap belongs: `audit_cmd._targeting_status`
  reports it as a `[GAP]` and fails `repo audit`. Reversible in either
  direction -- the reporting is one function, and failing it would need
  `setup_cmd` to tell "this step found something it cannot fix" apart from
  "this step could not run" first.

- **The scaffold does not write a `TODO.md`, and autopilot left it that
  way** (2026-09-04; the maintainer's own note was "i'm not sure if we
  need that"). The file it used to write carried one item -- replace
  `ci.yml`'s placeholder job with the project's real jobs -- which
  `ci.yml` already says in a comment directly above that placeholder, so
  the scaffold was writing a second copy of a single instruction into a
  second file, where the two could drift and where a project that keeps
  its own `TODO.md` would find the path taken. The alternative was
  bringing it back with something to say that `ci.yml` cannot say in
  place, such as a fleet-wide checklist for a new repository; nobody has
  written one. Reversible: `build_scaffold_files` gains an eighth entry,
  and `plan_gaps` already refuses to overwrite a path that exists.

- **`repo setup` fails (exit 1) on a fleet credential it cannot move,
  rather than reporting it and exiting 0.** "Fixes everything" was the
  ask, so a clean exit has to mean the repository is in shape: a
  `NOT FIXED` line (no value given, or a caller still naming its secrets)
  is counted in the failure summary, and a dry run exits 1 on one too.
  The alternative -- advisory only, exit 0 -- would let a fleet-wide
  `xargs` run finish green with credentials left where they were.
  Reversible by dropping the two `failed.append` calls for `unfixed` in
  `setup_cmd.run` (the plan lines stay).
- **A failed read in the fleet-credentials step fails that step alone.**
  Like an App-plan error, not like a ruleset or `--secret` preview
  failure: the other steps still apply. A read this step cannot make
  (a token without Contents access hides the workflows directory) says
  nothing about whether the ruleset needs writing, and holding the
  ruleset write hostage to it would make `repo setup` refuse whole
  repositories over a listing. Reversible by adding
  `credentials_plan.failed` to the preview gate.

- **An invalid `--secret` NAME (or the value file being empty) is now a
  usage error caught up front, before any gh call runs — not discovered
  lazily via a failed dry-run partway through, the way the shell porting
  source's `repo-secrets --dry-run` subprocess call discovers it.** The
  shell version has no choice: repo-rules and repo-secrets are separate
  processes, so a bad secret name is invisible to repo-setup until it
  shells out and the child's own validation fails. Here, `repo setup`
  calls `secrets_cmd.validate_name`/`validate_env` directly as functions —
  the exact same rule repo-secrets itself enforces, not a looser
  re-derivation of it — so there's no reason to defer the check to a
  later, gh-touching step just to mirror the shell's process boundary.
  Same reasoning for an empty secret value: reading the file's bytes
  (needed anyway, as the up-front readability check doubles as the
  snapshot — see below) makes emptiness free to catch at the same point.
  Net effect: `repo setup --secret BAD-NAME=path OWNER/REPO` now exits 2
  with zero gh calls, where the shell version would run the ruleset
  step's own harmless preview first, then exit 1 after repo-secrets'
  child process reported the problem. Reversible by moving the name/env/
  emptiness checks out of the up-front validation pass and back into the
  per-secret preview loop, if a stricter "match the shell's own staging,
  not just its outcome" reading of the porting source is wanted instead.
- **The shell's `reject_newline` (a literal newline inside one --rule/
  --secret/--app value being read as two entries) was deliberately NOT
  ported, and that part of the original reasoning holds.** It exists to
  work around a hazard specific to shell's subprocess-composition model
  (word-splitting on a newline-delimited pseudo-array) that doesn't exist
  here — see `setup_cmd.py`'s own module docstring. Per AGENTS.md's
  "don't port shell idioms that exist only because shell has no better
  option." Not reversible in the sense of "add it back" being meaningful;
  revisit only if a future refactor reintroduces an actual subprocess
  boundary between `repo setup` and the ruleset/secrets logic.

- **The OTHER half of that original decision — that the ruleset step's
  byte-for-byte "did the dry-run text change since it was shown"
  staleness recheck was ALSO safe to drop, on the reasoning that
  `apply_ruleset()`'s own re-read-and-revalidate-before-writing already
  covered the same ground — was wrong, and stayed wrong through several
  rounds of Codex review before the real shape of the gap became clear.**
  A same-call-only recheck cannot catch a ruleset having been deleted and
  a DIFFERENT one created under the same name in the window between an
  earlier preview call and a later real apply's own start; it cannot
  catch the SAME id needing a write at real-apply time that its own
  preview never showed (no identity change to catch); and it cannot catch
  the SAME id, still needing a write in the yes/no sense either way,
  having its actual MANAGED CONTENT edited by something else in that same
  window (a required check re-pointed at a different integration, say) —
  three narrower fixes, each closing one of those specifically, were
  bolted on across separate rounds before the pattern was named for what
  it was: `apply_ruleset()`'s own revalidation never actually compared
  against anything outside its own single call.

  **What replaced it is not a revival of the shell's byte-for-byte TEXT
  comparison** — rendered plan text is a blunter signal than what
  actually gets written, and a `--rule` value that happened to collide
  with rendered output was a separate, already-fixed bug in its own right
  — **but a structural equivalent that subsumes all three of the
  narrower fixes above.** `apply_ruleset()` now computes a "fingerprint"
  — `(existing_id, needs_write, target_body)`, everything about what it
  has decided to write, as one comparable value — once per pass, exposes
  the preview's via `report["fingerprint"]`, and takes an earlier call's
  back as an optional `expected_fingerprint`, refusing if a freshly
  recomputed fingerprint (immediately before the real write) doesn't
  match. One check, run once, replaces the id-only comparison, the
  needs-write-only comparison, and the two hand-written "still resolves
  by name" rechecks (one per create/update branch) that had accumulated
  in their place. See `apply_ruleset()`'s own docstring for the full
  reasoning, including why `needs_write` has to be part of the
  fingerprint rather than left implied by `target_body` alone (a check
  removed and then re-added identically can leave target_body
  byte-for-byte equal to an earlier no-op's, even though a write happens
  this time where none did before), and why ownership and merge-method
  scope stay their own, separately-worded rechecks rather than folding
  into this one — both can fail for reasons a generic fingerprint
  mismatch would explain badly, and scope validation isn't even about
  this ruleset's own content in the first place.

  Not reversible in the sense of "go back to no recheck at all" being
  meaningful — the gap it closes is real and was independently
  rediscovered from three different angles. Revisit the SHAPE of the
  fingerprint (what's in the tuple, whether ownership/scope belong inside
  it too) if a future change to what `apply_ruleset()` manages makes the
  current split awkward.

- **`check_sibling_branch`'s own read failure (a non-404 gh error, e.g. an
  org's SAML enforcement blocking the call) is reported but does not fail
  `repo setup` as a whole.** The task instruction ("warn when the repo has
  an actual master branch... don't fail") covers the branch existing; it's
  silent on what a failure to even check should do. Chose non-fatal for the
  advisory — its outage shouldn't block the other steps. Since 2026-09-11
  the ruleset step asks the same question before it writes (a sibling
  branch holds the write), and THAT read failing fails the ruleset preview
  like any other unreadable precondition of the write, so the write is
  never made on a guess. Reversible: `sibling_branch` is one function, and
  `_hold_for_sibling_branch` is the only place that turns its error into a
  failed step.

- **`repo cleanup`'s curses picker measures label width with `len()`, not
  terminal columns.** A branch name with double-width characters (CJK, some
  emoji) occupies more cells than `len()` counts, so the too-small width
  gate (`width - 1 < 4 + max_label`) can under-count and let such a label
  clip or wrap into the next checkbox row, blurring which branch is which.
  Deferred (Codex review, mikelward/repo#54): this account's branch names
  are ASCII and the picker only runs in an interactive terminal, so it does
  not arise in practice. If it ever does, measure display width with
  `unicodedata.east_asian_width` (stdlib -- W/F count as two columns) in
  place of `len()` for both the gate and the `addnstr` cap, or fall back to
  the text prompt when a label's safe column width can't be established.
  Reversible: it only tightens an existing fallback and changes nothing for
  ASCII labels.

- **`repo setup`'s ambient-binding advisory reads only the ruleset it
  manages.** An Actions-bound required check (`rules.ACTIONS_APP_ID`) in an
  organization or inherited ruleset, or in a second repository ruleset, is
  effective on the branch and cannot be superseded by this run's binding
  write -- and `_ambient_bindings` reads the managed ruleset's target body,
  so `repo setup` never names it. Deferred (Codex review,
  mikelward/repo#70): `repo audit` already reports the whole effective set
  and does name it, which is the split between the two commands -- setup
  reports on what it manages, audit on what the branch enforces. If that
  stops being enough, setup already has the effective rules in hand
  (`_lanes_repoint_state` fetches them) and the advisory could be computed
  from that set instead, suppressing only the exact managed entry an
  eligible binding write replaces. Reversible: `_ambient_bindings` is one
  function with one caller.

- **The credential move can outrun a coverage change.** `repo setup`
  decides the Actions exemption (`binding_will_supersede`) from the plan's
  coverage answer plus the `--app` step's outcome, and the binding block's
  own final coverage read happens after the credential move. An
  administrator removing the App between the two leaves the publisher
  switched and the requirement unmoved. Deferred (Codex review,
  mikelward/repo#70): this is the rerun-converging window the maintainer
  already accepted for this mechanism (2026-09-10, see "Accepted:
  rerun-converging windows in the split credential/binding mechanism") --
  the move runs before the bind on purpose, so a failed bind after a
  successful move is the shape of every race here, and the exemption joins
  that window rather than opening one. Closing it means the same
  class-deleting redesign that entry names: never let the publisher lead
  the requirement. A cheaper half-measure, if it is wanted before then: an
  apply-time coverage read immediately before the move, at the cost of one
  more API call per repository on the fleet loop's hot path.

- **`repo audit` does not check whether GitHub Actions is enabled.** Every
  managed check is published by an Actions workflow, so a repository with
  Actions disabled can never satisfy any of them -- and audit's coverage
  loop skips `rules.ACTIONS_APP_ID` outright (`audit_cmd.py`), while the
  evidence scan can still be satisfied by a check run from before it was
  turned off. The branch is wedged and audit reports only the
  ambient-binding advisory, whose remedies (bind the check, or drop the
  binding by hand) cannot make a disabled workflow run. Deferred (Codex
  review, mikelward/repo#70): reading `actions/permissions` is a new API
  call on every audit and a new failure mode of its own -- a token without
  the scope, an organization policy that answers for the repository -- so
  it is a liveness check to design rather than a line to add here, and it
  is a gap this change found rather than one it opened: the skipped call
  was `app_covers_repo`, which for Actions looks for an installation that
  does not exist and so never reported liveness either. `scaffold.py`
  already reads workflow state for the publisher-collision check, which is
  where the same question is asked of a single workflow.

- **Restricting pull request creation is the interim measure; the merge
  gate is what lets it be lifted.** The restriction today is
  `pull_request_creation_policy: collaborators_only`, set BY HAND -- 22
  of the 23 fleet repositories carry it as of 2026-09-19, `snoozemo`
  being the exception. Nothing in this tree reads or writes it;
  mikelward/repo#72 is the open pull request that would have `repo
  setup` maintain it, and until that lands the protection rests on
  somebody having clicked it. Stated that way deliberately: an earlier
  draft of this entry said `repo setup` sets it, which would have had a
  reader delete the authorship gate on the strength of protection the
  tool does not establish (Codex, mikelward/repo#73).
  The maintainer's intent is to allow external pull requests later
  (2026-09-19). So the two are a sequence, not
  alternatives, and it is worth writing down which way round: while
  creation is restricted every author is a collaborator by construction,
  which makes the merge gate's authorship half temporarily redundant --
  but it is redundant only for as long as the setting stands, and the
  setting is meant to come off. Building the gate is therefore the
  prerequisite for opening the repository, not work the setting replaces.
  The reverse reading is the one to avoid: deleting the authorship
  workflow because the setting covers it today would mean re-deriving six
  review rounds at exactly the moment the repository is opened, with
  nothing then standing between an outside pull request and unattended
  auto-merge.
  Two things to establish before the setting comes off, both measurable
  the way the environment policy was: whether the bots that open pull
  requests here (the weekly batches on their PAT, the scaffold,
  Dependabot security updates) are admitted by `collaborators_only` --
  which decides whether the interim state is even sustainable -- and
  whether a pull request opened before the setting was applied, or by
  someone whose access is later revoked, can still reach auto-merge,
  since that is the gap the gate has to cover on the day it is lifted.

- **`repo audit` cannot verify an App-bound check, and that gets worse as
  the fleet moves to the shared update App.** Coverage for a bound entry
  reads `user/installations`, which gh's own tokens are refused, and
  `repo audit` takes no `--app` to read as the App instead -- so on any
  repository whose required check is bound to a real App the answer is
  permanently "could not tell". That is now a [GAP] that lets the rest of
  the report run (it used to abort the audit outright, which cost every
  finding below it -- the repository-level credential exposure included).
  It is still a finding nobody can clear, and the shared-App plan above
  turns App-bound checks from the exception into the norm.
  The fix is not a flag: the fleet config file already carries `apps` (the
  App keys, as paths) and `app_logins` (id -> slug pairings, added for
  exactly this endpoint's refusal on the evidence scan). `repo audit`
  reads no config at all today. Having it read the same file setup does
  would make the coverage read answerable with no new concept, no key on
  a command line, and no divergence between what the two commands know.
  Deferred rather than taken here: it gives a read-only command a reason
  to load a signing key, which is worth deciding deliberately -- and
  `app_logins` alone may settle the slug half without the keys.

- **A failed evidence scan still aborts `repo audit`; a failed coverage read
  no longer does** (2026-09-20, autopilot; Codex, mikelward/repo#75). The
  change above turned one unverifiable read into a `[GAP]` that lets the rest
  of the report run. The other read on that path -- which checks have ever
  reported -- still raises `RulesetError` and exits, so a rate limit or an
  HTTP 500 there costs every finding below it exactly as the coverage abort
  used to. The same argument applies to it: "could not tell" is a gap, not a
  reason to say nothing.
  Not taken here, deliberately. Degrading it changes what `[ok] every
  required check has reported` may claim, and getting that right on the
  coverage read took four review rounds -- each one a place an unknown had
  leaked into a positive statement. Widening this pull request to a second
  read would repeat that work in the same diff rather than after it.
  Reversible either way: the abort is one `except rules.RulesetError` in
  `audit_cmd`, and the can't-tell machinery it would reuse is already there.


- **`advisories=False` is a flag every second read has to remember**
  (2026-09-20, autopilot; Codex, mikelward/repo#78). Four rounds on that
  pull request each found another `apply_ruleset` call repeating a note the
  run had already made: the binding preview, then the no-op return's own
  copies, then the hidden fingerprint capture. Each was fixed where it was
  found, which is the shape that keeps producing the next one.
  The class-deleting alternative is to stop passing a flag and have the
  `_report_*` functions refuse to say the same sentence twice in one
  process. Their text already carries the repository and the ruleset name,
  so keying on it is exact, and a note whose text differs is a different
  statement and still prints -- which is what the apply-time re-read exists
  to catch.
  Not taken, because it is a design change and those are the maintainer's
  call. It also reaches further than the flag: the apply path deliberately
  re-reports outside the quiet guard, so a real run still says a persistent
  note three times (the preview, the main apply, the binding's apply), and
  whether two writes moments apart should each repeat it is the question
  underneath. Reversible: the flag is three call sites and two guards.
