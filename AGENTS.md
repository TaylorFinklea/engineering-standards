# Contributing with coding agents

Use Python 3.14 and run `uv sync --locked` from this checkout.
Before opening a pull request, run the same checks as CI.

```sh
uv run --no-sync ruff check .
uv run --no-sync ruff format --check .
uv run --no-sync ty check
uv run --no-sync python -m unittest -v
```

Work on a short-lived `type/description` branch. Use Conventional Commits and
open a focused pull request. Leave squash merges and releases to the maintainer.
Pin every external action to a full commit SHA with a version comment.

Keep analysis offline and read-only. Preserve both advisory report sections.
Check failure paths with disposable repositories and synthetic fixtures.
Never commit tokens, local paths, personal policy files, real workflow samples,
raw reports or virtual environments.
