"""Tests for Docker image build configuration and security policy."""
import json
import posixpath
import re
import unittest
from datetime import date
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
DOCKERFILE = (ROOT / "Dockerfile").read_text(encoding="utf-8")
DOCKER_WORKFLOW = (ROOT / ".github" / "workflows" / "docker.yml").read_text(encoding="utf-8")
SECURITY = (ROOT / "SECURITY.md").read_text(encoding="utf-8")


def _run_instructions(dockerfile: str) -> list[str]:
    """Return each RUN instruction, with line continuations joined."""
    joined = re.sub(r"\\\n", " ", dockerfile)
    return [line for line in joined.splitlines() if line.startswith("RUN ")]


class TestDockerfile(unittest.TestCase):

    def test_pip_upgraded_before_installing_mailradar(self):
        runs = _run_instructions(DOCKERFILE)
        upgrade = [i for i, r in enumerate(runs)
                   if re.search(r"pip install .*(-U|--upgrade) pip\b", r)]
        install = [i for i, r in enumerate(runs) if "mailradar==" in r]
        self.assertTrue(upgrade, "no RUN step upgrades pip")
        self.assertTrue(install, "no RUN step installs mailradar")
        self.assertLess(upgrade[0], install[0])

    def test_pip_removed_after_installing_mailradar(self):
        runs = _run_instructions(DOCKERFILE)
        install = [i for i, r in enumerate(runs) if "mailradar==" in r]
        uninstall = [i for i, r in enumerate(runs)
                     if re.search(r"pip uninstall .*\bpip\b", r) and "-y" in r]
        self.assertTrue(uninstall, "no RUN step uninstalls pip")
        self.assertGreater(uninstall[0], install[-1])
        # Once removed, no later step may use pip
        for r in runs[uninstall[0] + 1:]:
            self.assertNotRegex(r, r"\bpip3? install\b")

    def test_pip_removed_as_root(self):
        # Uninstalling writes into site-packages, so it has to come before USER
        uninstall_pos = DOCKERFILE.find("pip uninstall")
        user_pos = DOCKERFILE.find("\nUSER ")
        self.assertNotEqual(uninstall_pos, -1)
        self.assertNotEqual(user_pos, -1)
        self.assertLess(uninstall_pos, user_pos)

    def test_report_save_writes_inside_the_volume(self):
        # `report --save` writes to the current directory: it has to be the
        # VOLUME, or with `docker run --rm` the file goes with the container
        workdir, volumes = "/", []
        for line in DOCKERFILE.splitlines():
            if line.startswith("WORKDIR "):
                workdir = posixpath.join(workdir, line.split(None, 1)[1].strip())
            elif line.startswith("VOLUME "):
                volumes += json.loads(line.split(None, 1)[1])
        self.assertTrue(
            any(workdir == v or workdir.startswith(v.rstrip("/") + "/") for v in volumes),
            (workdir, volumes),
        )


class TestDockerWorkflow(unittest.TestCase):

    def test_weekly_schedule(self):
        match = re.search(r"schedule:\s*\n(?:\s*#.*\n)*\s*-\s*cron:\s*'([^']+)'", DOCKER_WORKFLOW)
        self.assertIsNotNone(match, "no schedule trigger")
        _minute, _hour, dom, month, dow = match.group(1).split()
        self.assertEqual((dom, month), ("*", "*"))
        self.assertRegex(dow, r"^[0-7]$", "cron must run on one day of the week")

    def test_schedule_rebuilds_latest_release_tag(self):
        self.assertIn("git tag --list 'v*' --sort=-v:refname", DOCKER_WORKFLOW)

    def test_schedule_pushes_only_latest(self):
        self.assertRegex(
            DOCKER_WORKFLOW,
            r"github\.event_name != 'schedule' && format\('maksimtech/mailradar:\{0\}'",
        )

    def test_every_published_image_is_built_without_cache(self):
        # Without this the GHA cache reuses the apt-get upgrade layer, and the
        # image never picks up Debian's patches. It held for the weekly rebuild
        # only: the release image of 2026.49 (2026-12-07) reused that layer and
        # shipped openssl 3.5.9, three days after DSA-6682-1 had published
        # 3.5.10. A tag, a dispatch and the schedule all build from scratch.
        doc = yaml.safe_load(DOCKER_WORKFLOW)
        steps = [s for job in doc["jobs"].values() for s in job.get("steps", [])]
        pushes = [s for s in steps
                  if str(s.get("uses", "")).startswith("docker/build-push-action@")
                  and s.get("with", {}).get("push") is True]
        self.assertTrue(pushes, "no step pushes an image")
        for step in pushes:
            with_ = step["with"]
            self.assertIs(with_.get("no-cache"), True, step.get("name"))
            self.assertNotIn("cache-from", with_, step.get("name"))
            self.assertIs(with_.get("pull"), True, step.get("name"))

    def test_workflow_does_not_create_tags_or_releases(self):
        # git tag è ammesso solo in lettura (--list)
        self.assertNotRegex(DOCKER_WORKFLOW, r"git tag (?!--list)")
        for forbidden in ("git push", "gh release", "action-gh-release",
                          "create-release"):
            self.assertNotIn(forbidden, DOCKER_WORKFLOW)
        self.assertRegex(DOCKER_WORKFLOW, r"permissions:\s*\n\s*contents:\s*read")


class TestSecurityPolicy(unittest.TestCase):

    def test_security_md_references_current_base_image(self):
        self.assertIn("Debian Trixie", SECURITY)
        self.assertNotIn("Bookworm", SECURITY)

    def test_openssl_not_listed_as_open_cve(self):
        # OpenSSL does not appear in the Trivy scan of the image on Trixie
        self.assertNotIn("OpenSSL", SECURITY)

    def test_last_reviewed_after_trixie_scan(self):
        match = re.search(r"Last reviewed: (\d{4}-\d{2}-\d{2})", SECURITY)
        self.assertIsNotNone(match)
        self.assertGreaterEqual(date.fromisoformat(match.group(1)), date(2026, 9, 18))


if __name__ == "__main__":
    unittest.main()
