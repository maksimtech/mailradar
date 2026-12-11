"""Renovate proposes what may be merged, and merges on its own only what nobody
needs to read.

Until 2026-11-24 Dependabot asked for mailradar's version updates
(`.github/dependabot.yml`, whose rules tests/test_dependabot_config.py held).
Renovate takes over with apkradar's rules, where it has run since 2026-11-18
(alignment to apkradar, step 4):

- a release is taken at least 14 days after it is out, unless a known
  vulnerability makes the older version the risk. Without the wait, on
  2026-10-29 and 2026-11-02, twelve pull requests across the Radar asked for
  releases two to thirteen days old;
- Actions updates arrive as one pull request a week, not one per action;

- one batch a week, on Thursday, the day before the Friday release;
- minor, patch and digest updates merge on their own once the required checks
  pass; a major waits for a person;
- the lower bounds in pyproject.toml are raised by hand, when the code needs
  them, and Renovate only moves uv.lock within them. A bound raised by a bot is a
  bound no test asked for, and the other way round is how apkradar went wrong on
  2026-11-15: code written against mailradar's main while the bound still said
  2026.44;
- the Python the image and the matrix run is a decision (the image's is held by
  tests/test_docker_python.py): no bot moves it;
- Actions are pinned to a commit digest, not to a tag that can be moved.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / ".github" / "renovate.json"


def config() -> dict:
    return json.loads(CONFIG.read_text(encoding="utf-8"))


def rules() -> list[dict]:
    return config().get("packageRules", [])


def _days(age: str) -> int:
    match = re.fullmatch(r"(\d+) days?", age)
    assert match, f"minimumReleaseAge {age!r} is not written in days"
    return int(match.group(1))


def test_dependabot_no_longer_asks_for_version_updates():
    """Two bots on one stream open every pull request twice."""
    assert not (ROOT / ".github" / "dependabot.yml").exists()


def test_every_release_waits_fourteen_days():
    assert _days(config()["minimumReleaseAge"]) >= 14


def test_a_known_vulnerability_does_not_wait():
    alerts = config()["vulnerabilityAlerts"]
    assert alerts.get("enabled", True) is True
    assert alerts["minimumReleaseAge"] is None
    assert alerts["schedule"] == ["at any time"]


def test_one_weekly_batch_the_day_before_the_release():
    """Any hour of Thursday, not only before 6am. The Mend-hosted app runs a
    repository that has not merged a Renovate pull request yet once a day, at
    an hour it picks, and one that has every four hours. On 2026-11-26 the
    window before 6am got apkradar its batch at 00:27 and gave releaseradar,
    exeradar, patchradar and mailradar nothing: their one run of the day fell
    outside it. A whole day holds a daily run whatever its hour. Written in
    cron, which Renovate recommends; the words it used to parse are deprecated
    (docs/usage/key-concepts/scheduling.md)."""
    assert config()["schedule"] == ["* * * * 4"]
    assert config()["timezone"] == "Europe/Rome"


def test_actions_updates_arrive_as_one_pull_request():
    actions = [r for r in rules() if r.get("matchManagers") == ["github-actions"]]
    assert len(actions) == 1 and actions[0].get("groupName"), actions


def test_actions_are_pinned_to_a_commit_and_a_full_version():
    """Pinned to a commit digest, with the full version beside it (`# v4.39.3`).

    `helpers:pinGitHubActionDigests` alone pins `@v4` as `@<sha> # v4`. Its later
    updates are digest moves, which carry no release timestamp; with Renovate's
    default `minimumReleaseAgeBehaviour: timestamp-required` they never pass the
    14-day wait, and the actions would never be updated again (seen on #111,
    2026-11-19: `renovate/stability-days` pending on commits 14 to 125 days old).
    The `ToSemver` preset extends it and tracks full versions, which have dates.
    """
    assert "helpers:pinGitHubActionDigestsToSemver" in config()["extends"]


def test_pinning_waits_for_nothing():
    """Pinning `@v4` to the commit `v4` names today changes no line that runs, so
    there is no release to let age; and the update has no timestamp to wait on."""
    pins = [r for r in rules() if r.get("matchUpdateTypes") == ["pinDigest"]]
    assert len(pins) == 1 and "minimumReleaseAge" in pins[0] and pins[0]["minimumReleaseAge"] is None, pins


def test_lower_bounds_are_raised_by_hand():
    python = [r for r in rules() if r.get("matchManagers") == ["pep621"]]
    assert python and all(r.get("rangeStrategy") == "update-lockfile" for r in python), python


def test_a_major_waits_for_a_person():
    for rule in rules():
        if rule.get("automerge"):
            types = rule.get("matchUpdateTypes")
            assert types, f"an automerge rule with no update types takes majors too: {rule}"
            assert "major" not in types, rule


def test_no_bot_moves_the_python_we_run():
    frozen = [
        r for r in rules()
        if r.get("matchDepNames") == ["python"] and r.get("enabled") is False
    ]
    assert frozen, "a rule has to keep Renovate off the Python version"
    assert set(frozen[0]["matchUpdateTypes"]) >= {"major", "minor"}


def test_uv_lock_is_the_only_lock_renovate_moves():
    """Renovate reads a `requirements*.txt` as one more manager and bumps it in
    pull requests of its own, apart from uv.lock. mailradar had one until
    2026-11-25: requirements-ci.txt, which no workflow had installed from since
    2026-09-05, and which a test held to uv.lock. Its first dashboard (#169)
    queued typer twice, once per file, and every one of those pull requests
    would have failed that test. One lock, as in the other five Radar."""
    assert sorted(p.name for p in ROOT.glob("requirements*.txt")) == []


def _matches(patterns: list[str], path: str) -> bool:
    return any(re.search(p.strip("/"), path) for p in patterns)


def test_the_build_tools_are_kept_by_the_pip_compile_manager():
    """publish.yml installs the build tools from .github/requirements-build.txt,
    pinned with hashes (tests/test_publish_contract.py). Renovate's pip-compile
    manager matches no file until it is told which, and rewrites it with the
    command in its header: `uv pip compile`, run from the root, where uv reads
    `exclude-newer = "14 days"` from pyproject.toml, so the dependencies of an
    update wait their 14 days too."""
    manager = config()["pip-compile"]
    assert _matches(manager["managerFilePatterns"], ".github/requirements-build.txt")
    assert not _matches(manager["managerFilePatterns"], ".github/requirements-build.in"), "the output, not the input"


def test_pip_requirements_does_not_read_the_same_file_a_second_time():
    """Its default pattern matches requirements-build.txt too, and two managers on
    one file open every update twice, apart from each other (#170)."""
    assert config()["pip_requirements"] == {"enabled": False}


SCOUT_PIN = re.compile(r"docker/scout-action@[0-9a-f]{40}\s+#\s*v\d+\.\d+\.\d+")


def _scout_calls() -> list[tuple[str, str, str]]:
    """(workflow, line, pin) for every line that fetches Scout's binary, with the
    `uses: docker/scout-action@<sha> # vX.Y.Z` pin of its own file."""
    calls = []
    for workflow in sorted((ROOT / ".github" / "workflows").glob("*.y*ml")):
        lines = workflow.read_text(encoding="utf-8").splitlines()
        pins = [m.group(0) for line in lines if (m := SCOUT_PIN.search(line))]
        calls += [(workflow.name, line, pins[0]) for line in lines if "fetch_scout_binary.sh" in line and pins]
    return calls


def _renovate_regex(pattern: str) -> re.Pattern:
    """Renovate writes named groups as `(?<name>...)`; Python as `(?P<name>...)`."""
    return re.compile(pattern.replace("(?<", "(?P<"))


def test_the_scout_binary_follows_the_action_in_the_same_pull_request():
    """The github-actions manager moves only the `uses: docker/scout-action@...`
    line. The commit and tag that `.github/scripts/fetch_scout_binary.sh` is
    called with, one step before it, stayed behind, and tests/test_scout_binary.py
    failed the Actions pull request: #229, 2026-12-10, scout-action 1.29.0 to
    1.30.0. A regex manager reads the call as the same dependency, and the rule
    below puts it in the same group, so both lines move in one commit."""
    calls = _scout_calls()
    assert calls, "no workflow fetches Scout's binary"
    managers = [
        m for m in config().get("customManagers", [])
        if m.get("customType") == "regex" and m.get("depNameTemplate") == "docker/scout-action"
    ]
    assert len(managers) == 1, managers
    manager = managers[0]
    assert manager["datasourceTemplate"] == "github-tags"
    for workflow, line, pin in calls:
        assert _matches(manager["managerFilePatterns"], f".github/workflows/{workflow}"), workflow
        found = [m for p in manager["matchStrings"] if (m := _renovate_regex(p).search(line))]
        assert found, f"{workflow}: {line.strip()}"
        digest, version = found[0].group("currentDigest"), found[0].group("currentValue")
        assert f"@{digest}" in pin and pin.endswith(version), (workflow, line.strip(), pin)
    grouped = [
        r for r in rules()
        if r.get("matchManagers") == ["custom.regex"] and r.get("matchDepNames") == ["docker/scout-action"]
    ]
    actions = [r for r in rules() if r.get("matchManagers") == ["github-actions"]]
    assert len(grouped) == 1 and grouped[0].get("groupName") == actions[0]["groupName"], grouped
