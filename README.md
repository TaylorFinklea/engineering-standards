# Engineering standards

For maintainers who want to review GitHub Actions workflows before merging a
change, this tool inspects a committed Git revision in a local repository.
The CLI prints two advisory sections. The composite action writes them to
the job summary. Neither runs the inspected workflows or edits the checkout.

## Setup

Use Git 2.45 or newer, uv and Python 3.14. From this checkout, install the
hash-locked dependencies into a local virtual environment. This initial setup
can use the network.

```sh
uv sync --locked --no-dev
```

## Run

```sh
.venv/bin/python report.py /path/to/local/repository HEAD
.venv/bin/python report.py /path/to/local/repository v1.0.0
```

## Composite action

The root `action.yml` expects a Linux runner and a checkout of the target
commit at the workspace root. Use a dedicated, optional `pull_request` job
with `contents: read` and checkout credentials disabled. No secrets are needed.
Pin the action to a reviewed full commit SHA with a release version comment.
Never run a pull request's own copy of the action in a privileged job.

The action sets up uv, installs locked runtime dependencies under the runner
temporary directory, and inspects the checkout's HEAD. Setup may need network
access. Analysis runs offline. **Standards** and **Workflow Security** appear
as separate sections in one job summary. Setup or execution failures emit a
warning and mark both sections **INCOMPLETE**. Check the headings even when
the job succeeds. A failure before the action starts cannot produce a report.

Preview the Markdown without invoking GitHub Actions.

```sh
.venv/bin/python report.py --markdown /path/to/local/repository HEAD
```

## Architecture

The revision defaults to HEAD. A path inside a repository selects the whole
repository at that revision. Only committed files are considered. Git reads
local objects with lazy fetching disabled. The checker copies regular workflow
blobs to a temporary directory and runs pinned zizmor offline with no repository
configuration or ignore directives. This checks literal pins even if the source
tree has a workflow lockfile. Local actions and other project files stay outside
the snapshot. No GitHub access or tokens are needed.

## Read the report

- **Standards** lists external Git references without full hashes, missing
  workflow-level permissions (even with job-only declarations), permission
  scopes to review, and unreliable conditional expressions. Empty workflow
  permissions are valid. Python requires an explicit false value on each
  checkout and checks for a recognized Dependabot or Renovate filename.
- **Workflow security** lists selected trigger, checkout, template, cache,
  secret inheritance and container credential findings. Credential persistence
  appears only in Standards. Other upstream rules are counted separately.
- **INCOMPLETE** means some evidence is unavailable. Findings and handled
  collection or analysis failures are advisory and return zero. Check both
  section headings before interpreting a clean result. Each rule shows up to
  30 locations. Existing and newly introduced issues are treated equally.
  If zizmor cannot parse one workflow, both sections are incomplete and
  zizmor findings for all workflows are unavailable. The independent checkout
  and updater checks can still report findings.

This does not verify tag comments, commit provenance, minimum necessary
permissions, live dependency updates or coverage of each ecosystem. Review
the scope of any write grants and the context of upstream warnings manually.
The quality checks for this project run independently of advisory findings.

## Release and rollback

The command runs locally without a service deployment. Use a reviewed release
commit for repeatable results. Release notes identify the commit and the tool
versions that affect the report. If a release changes findings unexpectedly,
return to the previous verified revision and sync its lockfile before rerunning.
Compare reports against the same target commit. For an action consumer,
restore the previous pinned SHA and its version comment in the workflow.

## Test and maintain

CI checks pull requests and pushes to `main`. To reproduce it locally, include
development dependencies and run these commands from the project root.

```sh
uv sync --locked
uv run --no-sync ruff check .
uv run --no-sync ruff format --check .
uv run --no-sync ty check
uv run --no-sync python -m unittest -v
```

Tests create disposable repositories and run the composite action's Bash step
using a local uv cache populated by the sync above. They simulate the setup
step outcome and runner environment. GitHub runner behavior requires separate
verification.

The Dependabot configuration requests weekly uv and GitHub Actions checks
with a seven-day cooldown for routine version updates. When upgrading zizmor,
update the exact version in `pyproject.toml` and `report.py`, refresh `uv.lock`,
and verify JSON locations, selected rule IDs, advisory exit behavior and
out-of-scope rule counts against the fixtures.
