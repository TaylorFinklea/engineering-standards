"""Integration tests use a disposable local Git history and synthetic workflows."""

import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

import yaml

import report

BASE = """on: push
permissions: {}
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
"""
PIN = "a" * 40


class Pilot(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = Path(tmp.name)
        self.workflow = self.repo / ".github/workflows/check.yml"
        self.workflow.parent.mkdir(parents=True)
        self.git("init", "-q", "-b", "main")

    def git(self, *args):
        return subprocess.check_output(["git", "-C", self.repo, *args], text=True)

    def commit(self, text):
        self.workflow.write_text(text)
        self.git("add", ".")
        self.git(
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "core.hooksPath=/dev/null",
            "commit",
            "--no-gpg-sign",
            "-qm",
            "test: fixture",
        )

    def run_cli(self, ref="HEAD"):
        return subprocess.check_output([sys.executable, report.__file__, self.repo, ref], text=True)

    def run_action(self, setup="success", **env):
        # Execute the manifest's actual Bash step, substituting only the runner context.
        action = Path(report.__file__).parent
        steps = yaml.safe_load((action / "action.yml").read_text())["runs"]["steps"]
        install, run = steps
        self.assertTrue(install["continue-on-error"])
        self.assertTrue(run["continue-on-error"])
        self.assertEqual(run["env"]["SETUP_OUTCOME"], "${{ steps.uv.outcome }}")
        self.assertEqual(run["if"], "${{ !cancelled() }}")
        with tempfile.TemporaryDirectory(prefix="runner temp ") as tmp:
            summary = Path(tmp) / "summary.md"
            result = subprocess.run(
                ["bash", "-eo", "pipefail", "-c", run["run"]],
                cwd=self.repo,
                env={
                    **os.environ,
                    "UV_OFFLINE": "1",
                    "SETUP_OUTCOME": setup,
                    "RUNNER_TEMP": tmp,
                    "GITHUB_ACTION_PATH": str(action),
                    "GITHUB_WORKSPACE": str(self.repo),
                    "GITHUB_STEP_SUMMARY": str(summary),
                    **env,
                },
                capture_output=True,
                text=True,
                check=True,
            )
            return summary.read_text(), result.stdout

    def test_action_isolated_and_advisory(self):
        (self.repo / "uv.toml").write_text("invalid = [")
        (self.repo / "report.py").write_text("raise SystemExit(1)")
        (self.repo / ".github/dependabot.yml").write_text("{}")
        self.commit(BASE)
        summary, log = self.run_action()
        self.assertEqual(summary.count("No selected findings"), 2, summary)
        self.assertNotIn("::warning::", log)
        self.workflow = self.workflow.with_name("::warning::untrusted.yml")
        self.commit(
            BASE.replace("on: push", "on: pull_request_target")
            + "      - uses: actions/checkout@v6\n"
        )
        summary, log = self.run_action()
        standards, security = summary.split("## Workflow Security · complete")
        self.assertIn("## Standards · complete", standards)
        self.assertIn("Unpinned references (1)", standards)
        self.assertIn("Checkout needs persist-credentials false (1)", standards)
        self.assertNotIn("Privileged trigger", standards)
        self.assertIn("Privileged trigger (1)", security)
        self.assertNotIn("Unpinned references", security)
        self.assertNotIn("::warning::", summary + log)
        self.assertFalse((self.repo / ".venv").exists())
        self.assertEqual(self.git("status", "--porcelain"), "")

    def test_action_incomplete(self):
        self.commit("broken: [")
        for case in ({}, {"setup": "failure"}, {"GITHUB_ACTION_PATH": str(self.repo)}):
            with self.subTest(case=case):
                summary, log = self.run_action(**case)
                self.assertIn("## Standards · INCOMPLETE", summary)
                self.assertIn("## Workflow Security · INCOMPLETE", summary)
                self.assertNotIn("No selected findings", summary)
                self.assertIn("::warning::", log)

    def test_dependabot(self):
        path = Path(report.__file__).parent / ".github/dependabot.yml"
        data = yaml.safe_load(path.read_text())
        self.assertEqual(data["version"], 2)
        self.assertCountEqual(
            [(item["package-ecosystem"], item["directory"]) for item in data["updates"]],
            [("uv", "/"), ("github-actions", "/")],
        )

    def test_revision_and_new_findings(self):
        (self.repo / ".github/dependabot.yml").write_text("{}")
        self.commit(BASE)
        self.commit(BASE.replace("echo ok", "echo updated") + "      - uses: actions/checkout@v6\n")
        self.workflow.write_text("uncommitted: [")
        before = self.git("status", "--porcelain")
        self.assertIn("No selected findings", self.run_cli("HEAD~1"))
        output = self.run_cli()
        self.assertIn("Unpinned references (1)", output)
        self.assertIn("Checkout needs persist-credentials false (1)", output)
        self.assertNotIn("Missing updater", output)
        self.assertNotIn("INCOMPLETE", output)
        self.assertEqual(before, self.git("status", "--porcelain"))

    def test_cli_from_subdirectory_uses_repository_root(self):
        (self.repo / ".github/dependabot.yml").write_text("{}")
        subdir = self.repo / "src"
        nested = subdir / ".github/workflows/nested.yml"
        nested.parent.mkdir(parents=True)
        nested.write_text(BASE)
        self.commit(BASE + "      - uses: actions/checkout@v7\n")
        output = subprocess.check_output([sys.executable, report.__file__, subdir], text=True)
        self.assertEqual(output, self.run_cli())
        self.assertIn("check.yml / build step 2", output)
        self.assertNotIn("Missing updater", output)

    def test_unsafe_checkout_is_security_only(self):
        (self.repo / ".github/dependabot.yml").write_text("{}")
        self.commit(
            BASE.replace("on: push", "on: pull_request")
            + f"      - uses: actions/checkout@{PIN}\n"
            + "        with:\n"
            + "          persist-credentials: false\n"
            + "          allow-unsafe-pr-checkout: true\n"
        )
        summary, _ = self.run_action()
        standards, security = summary.split("## Workflow Security · complete")
        self.assertIn("No selected findings", standards)
        self.assertIn("Unsafe PR checkout enabled (1)", security)
        self.assertNotIn("No selected findings", security)
        self.assertNotIn("unsafe-checkout", summary)

    def test_selected_zizmor_rules_reach_their_sections(self):
        self.commit("""on: release
permissions: {}
jobs:
  publish:
    runs-on: ubuntu-latest
    container:
      image: example.invalid/fixture
      credentials:
        username: fixture
        password: placeholder
    env:
      LABEL: ${{ github.event.release.draft && '' || 'public' }}
    steps:
      - uses: actions/cache@v4
        with:
          path: build
          key: fixture
      - run: echo "${{ github.event.release.name }}"
  call:
    uses: example/repo/.github/workflows/build.yml@v1
    secrets: inherit
""")
        standards, security = self.run_cli().split("Workflow security · complete")
        self.assertIn("Unreliable conditional expression (1)", standards)
        self.assertNotIn("Unreliable conditional expression", security)
        for label in (
            "Template injection",
            "Cache poisoning",
            "Inherited secrets",
            "Hardcoded container credentials",
        ):
            with self.subTest(label=label):
                self.assertIn(f"{label} (1)", security)
                self.assertNotIn(label, standards)

    def test_checkout_values_and_full_pins(self):
        steps = "".join(
            f"      - uses: actions/checkout@{PIN}\n"
            f"        with:\n          persist-credentials: {value}\n"
            for value in [
                "false",
                "'false'",
                "False",
                "FALSE",
                "FaLsE",
                "true",
                "off",
                "no",
                "${{ github.event.forced }}",
            ]
        )
        self.commit(BASE + steps + "      - uses: ./local\n")
        output = self.run_cli()
        self.assertNotIn("INCOMPLETE", output)
        self.assertIn("Checkout needs persist-credentials false (5)", output)
        self.assertNotIn("Unpinned references", output)
        self.assertNotIn("Missing workflow permissions", output)
        self.assertNotIn("artipacked", output)

    def test_reusable_and_job_only_permissions(self):
        self.commit("""on: push
jobs:
  call:
    permissions: {}
    uses: example/repo/.github/workflows/build.yml@abc1234
""")
        output = self.run_cli()
        self.assertIn("Missing workflow permissions (1)", output)
        self.assertIn("Unpinned references (1)", output)

    def test_missing_and_job_scope(self):
        self.commit(BASE.replace("permissions: {}", ""))
        output = self.run_cli()
        self.assertIn("Missing workflow permissions (1)", output)
        self.assertNotIn("Review permission scope", output)
        self.assertIn("Outside pilot:", output)
        self.commit(BASE.replace("    steps:", "    permissions: write-all\n    steps:"))
        output = self.run_cli()
        self.assertIn("Review permission scope (1)", output)
        self.assertNotIn("Missing workflow permissions", output)

    def test_inherited_finding_without_parent(self):
        data = [
            {
                "ident": "excessive-permissions",
                "locations": [
                    {
                        "symbolic": {
                            "kind": "Primary",
                            "key": {"Local": {"verbatim_path": "ci.yml"}},
                            "route": {"route": [{"Key": "jobs"}, {"Key": "build"}]},
                        },
                        "concrete": {"location": {"start_point": {"row": 5}}},
                    }
                ],
            }
        ]
        findings = report.defaultdict(list)
        report.route(data, findings, report.Counter())
        self.assertEqual(findings["excessive-permissions"], ["ci.yml:6"])

    def test_distinct_findings(self):
        self.commit(
            BASE.replace("permissions: {}", "permissions: write-all")
            .replace("on: push", "on: pull_request_target")
            .replace("    steps:", "    if: ${{ github.event.forced }} extra\n    steps:")
        )
        output = self.run_cli()
        standards, security = output.split("Workflow security · complete")
        self.assertIn("Review permission scope", standards)
        self.assertIn("Always-true condition", standards)
        self.assertIn("Privileged trigger", security)
        self.assertNotIn("Privileged trigger", standards)
        self.assertNotIn("Missing workflow permissions", output)

    def test_parse_error_and_invalid_revision(self):
        later = self.workflow.with_name("later.yml")
        later.write_text(BASE + "      - uses: actions/checkout@v6\n")
        self.commit("broken: [")
        output = self.run_cli()
        self.assertEqual(output.count("INCOMPLETE"), 2)
        self.assertIn("later.yml / build step 2", output)
        self.assertIn("Missing updater", output)
        self.assertNotIn("No selected findings", output)
        self.assertIn("INCOMPLETE", self.run_cli("unknown-ref"))

    def test_tool_failure_keeps_independent_checks(self):
        self.commit(BASE)
        for fault in (FileNotFoundError(), ValueError()):
            buf = StringIO()
            with patch.object(report, "analyze", side_effect=fault), redirect_stdout(buf):
                report.report(self.repo, "HEAD")
            self.assertEqual(buf.getvalue().count("INCOMPLETE"), 2)
            self.assertIn("Missing updater", buf.getvalue())

    def test_workflow_symlink(self):
        self.workflow.symlink_to("../other")
        self.git("add", ".")
        self.workflow = self.repo / ".github/other"
        self.commit(BASE)
        self.assertIn("INCOMPLETE", self.run_cli())

    def test_filename_scope(self):
        self.assertTrue(report.UPDATER.fullmatch(".github/renovate.json5"))
        self.assertTrue(report.UPDATER.fullmatch(".renovaterc"))
        self.assertTrue(report.UPDATER.fullmatch(".renovaterc.jsonc"))
        self.assertFalse(report.UPDATER.fullmatch(".github/.renovaterc"))
        self.assertFalse(report.UPDATER.fullmatch("nested/renovate.json"))
        self.assertNotIn("\n", report.safe("bad\n::warning::"))
