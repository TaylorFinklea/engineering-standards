"""Advisory workflow reports for a local Git revision."""

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

import yaml

WORKFLOW = re.compile(r"\.github/workflows/[^/]+\.ya?ml")
UPDATER = re.compile(
    r"\.github/dependabot\.ya?ml|(?:\.github/|\.gitlab/)?renovate\.json[5c]?|"
    r"\.renovaterc(?:\.json[5c]?)?"
)
STANDARDS = {
    "unpinned-uses": "D5 · Unpinned references",
    "missing": "D6 · Missing workflow permissions",
    "excessive-permissions": "D6 · Review permission scope",
    "checkout": "D6 · Checkout needs persist-credentials false",
    "updates": "D7 · Missing updater configuration",
    "unsound-condition": "Always-true condition",
    "unsound-ternary": "Unreliable conditional expression",
}
SECURITY = {
    "dangerous-triggers": "Privileged trigger",
    "unsafe-checkout": "Unsafe PR checkout enabled",
    "template-injection": "Template injection",
    "cache-poisoning": "Cache poisoning",
    "secrets-inherit": "Inherited secrets",
    "hardcoded-container-credentials": "Hardcoded container credentials",
}
ERRORS = (
    OSError,
    subprocess.SubprocessError,
    ValueError,
    KeyError,
    TypeError,
    AttributeError,
    StopIteration,
    RecursionError,
    yaml.YAMLError,
)


def snapshot(repo, revision, root):
    """Read committed blobs only. Never check out or execute consumer code."""

    def git(*args):
        return subprocess.check_output(
            ["git", "--no-lazy-fetch", "-C", repo, *args],
            stderr=subprocess.DEVNULL,
            timeout=30,
        )

    commit = (
        git("rev-parse", "--verify", "--end-of-options", revision + "^{commit}").decode().strip()
    )
    workflows = []
    updater = False
    for record in git("ls-tree", "--full-tree", "-rz", commit).split(b"\0"):
        if not record:
            continue
        meta, name = record.split(b"\t", 1)
        path = os.fsdecode(name)
        if not (WORKFLOW.fullmatch(path) or UPDATER.fullmatch(path)):
            continue
        mode, kind, oid = meta.split()
        if kind != b"blob" or mode not in (b"100644", b"100755"):
            raise ValueError("Expected a regular file")
        if UPDATER.fullmatch(path):
            updater = True
            continue
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as output:
            output.write(git("cat-file", "blob", oid))
        workflows.append(path)
    return commit, workflows, updater


def checkout_gaps(file):
    # The upstream artifact audit can accept intentional persistence.
    # BaseLoader preserves scalar spelling, including YAML 1.1 "no" and "off".
    workflow = yaml.load(file.read_bytes(), Loader=yaml.BaseLoader)
    for job, spec in workflow["jobs"].items():
        for number, step in enumerate(spec.get("steps", []), 1):
            if not str(step.get("uses", "")).lower().startswith("actions/checkout@"):
                continue
            inputs = step.get("with") or {}
            value = inputs.get("persist-credentials") if isinstance(inputs, dict) else None
            if value not in ("false", "False", "FALSE"):
                yield f"{file.name} / {job} step {number}"


def analyze(root, paths):
    tool = Path(sys.executable).with_name("zizmor")

    def invoke(*args: str) -> bytes:
        return subprocess.check_output(
            [tool, *args],
            cwd=root,
            timeout=60,
            stderr=subprocess.DEVNULL,
            env={"HOME": str(root), "PATH": os.defpath},
        )

    if invoke("--version").strip() != b"zizmor 1.33.1":
        raise ValueError("Unexpected zizmor version")
    data = json.loads(
        invoke(
            "--offline",
            "--no-config",
            "--no-ignores",
            "--strict-collection",
            "--pedantic",
            "--format=json-v1",
            "--no-exit-codes",
            *paths,
        )
    )
    if not isinstance(data, list):
        raise TypeError("Expected JSON findings")
    return data


def route(data, findings, other):
    inherited = []
    for item in data:
        rule = item["ident"]
        if rule == "artipacked":
            continue  # checkout_gaps owns this policy
        if rule not in STANDARDS and rule not in SECURITY:
            other[rule] += 1
            continue
        primary = next(loc for loc in item["locations"] if loc["symbolic"]["kind"] == "Primary")
        symbolic = primary["symbolic"]
        file = Path(symbolic["key"]["Local"]["verbatim_path"]).name
        keys = symbolic["route"]["route"]
        if rule == "excessive-permissions" and not keys:
            findings["missing"].append(file)
            continue
        line = primary["concrete"]["location"]["start_point"]["row"] + 1
        if rule == "excessive-permissions" and len(keys) == 2 and keys[0] == {"Key": "jobs"}:
            inherited.append((file, line))
        else:
            findings[rule].append(f"{file}:{line}")
    for file, line in inherited:
        if file not in findings["missing"]:
            findings["excessive-permissions"].append(f"{file}:{line}")


def safe(text):
    return re.sub(r"[^a-zA-Z0-9./_ :+-]|:{2,}", "?", text)[:160]


def report(repo, revision, *, markdown=False):
    def heading(title, incomplete):
        status = "INCOMPLETE" if incomplete else "complete"
        if markdown:
            print(f"\n## {title.title()} · {status}\n")
        else:
            print(f"\n{title} · {status}")

    findings = defaultdict(list)
    other = Counter()
    errors = []
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        try:
            commit, paths, updater = snapshot(repo, revision, root)
        except ERRORS:
            for title in ("Standards", "Workflow security"):
                heading(title, True)
                print(
                    "Cannot build snapshot. Check the revision, file types and filename collisions."
                )
            return
        print(f"{commit[:12]} · {len(paths)} workflows · advisory")
        if not updater:
            findings["updates"].append("No Dependabot or Renovate file")
        if not paths:
            errors.append("No workflows found")
        else:
            try:
                route(analyze(root, paths), findings, other)
            except ERRORS:
                errors.append("Check zizmor installation, workflow syntax and JSON output")
        security_errors = errors.copy()
        for path in paths:
            try:
                findings["checkout"].extend(checkout_gaps(root / path))
            except ERRORS:
                errors.append(f"Checkout inspection failed for {safe(path)}")

    for title, rules, issues in [
        ("Standards", STANDARDS, errors),
        ("Workflow security", SECURITY, security_errors),
    ]:
        heading(title, bool(issues))
        if markdown:
            print("```text")
        for issue in issues[:30]:
            print(f"  Warning: {issue}")
        if len(issues) > 30:
            print(f"  ... {len(issues) - 30} more warnings")
        for rule, label in rules.items():
            hits = findings[rule]
            if hits:
                print(f"  {label} ({len(hits)})")
                for hit in hits[:30]:
                    print(f"    {safe(hit)}")
                if len(hits) > 30:
                    print(f"    ... {len(hits) - 30} more")
        if not issues and not any(findings[key] for key in rules):
            print("  No selected findings")
        if markdown:
            print("```\n")
    print("Permissions and checkout persistence appear under Standards.")
    if other:
        print("Outside pilot:", ", ".join(f"{safe(k)} ({v})" for k, v in sorted(other.items())))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo", type=Path)
    parser.add_argument("revision", nargs="?", default="HEAD")
    parser.add_argument("--markdown", action="store_true", help="format as a GitHub job summary")
    args = parser.parse_args()
    report(args.repo, args.revision, markdown=args.markdown)
