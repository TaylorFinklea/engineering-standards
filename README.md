# Engineering standards

Read-only local reporting for GitHub Actions workflows at a committed Git revision.
The checker prints two advisory sections to the terminal. It never runs the
workflows, updates the target checkout or posts results.

## Setup

Use Git 2.45 or newer, uv and Python 3.14. From this checkout, install the
hash-locked dependencies into a local virtual environment. This initial setup
can use the network.

```sh
uv sync --locked --python 3.14
```

## Run

```sh
.venv/bin/python report.py /path/to/local/repository HEAD
.venv/bin/python report.py /path/to/local/repository v1.0.0
```

The revision defaults to HEAD. Only committed files are considered. Git reads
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

This does not verify tag comments, commit provenance, minimum necessary
permissions, live dependency updates or coverage of each ecosystem. Review
the scope of any write grants and the context of upstream warnings manually.
There is no CI integration, enforcement or release step.

## Test and maintain

```sh
.venv/bin/python -m unittest -v
```

Tests create disposable local repositories with synthetic workflows. When
upgrading zizmor, update the exact version in pyproject.toml and report.py,
refresh uv.lock, and verify JSON locations, selected rule IDs, advisory exit
behavior and out-of-scope rule counts against the fixtures.
