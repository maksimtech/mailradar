"""What the image is allowed to install, and from where.

docker.yml pushes maksimtech/mailradar:latest to Docker Hub, and there is no smoke test
between the build and the push: it builds and pushes. A bad `:latest` is what everyone
pulling the image gets, and the weekly rebuild means `latest` moves without a release, so
the parts that are easy to get quietly wrong are pinned here.

Static checks on the Dockerfile's text. They need no Docker daemon, which is the point —
Docker Desktop does not install on the machine this was written on — and what they cannot
tell you is whether the image builds. docker-build-check.yml does that, on every push and
pull request as of the change these cases came with.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = ROOT / "Dockerfile"


def dockerfile() -> str:
    return DOCKERFILE.read_text(encoding="utf-8")


def test_the_source_can_be_either_the_checkout_or_the_index():
    """Two branches, because the release wants this tag's code and somebody reproducing
    an older image wants what was published then."""
    text = dockerfile()

    assert "MAILRADAR_SOURCE" in text
    assert "local)" in text and "pypi)" in text


def test_a_plain_build_uses_the_working_tree():
    """`docker build .` has to say something about the code in front of whoever ran it.
    With a PyPI default it said 2026.9.2 for ever, and it did: that was the default here
    while the project was at 2026.42."""
    assert re.search(r"ARG\s+MAILRADAR_SOURCE=local", dockerfile())


def test_a_pypi_build_has_to_say_which_version():
    """The stale default is the trap, not the missing one: nothing about
    `ARG MAILRADAR_VERSION=2026.9.2` looked wrong while it rebuilt September."""
    assert not re.search(r"ARG\s+MAILRADAR_VERSION=\S", dockerfile()), (
        "a default version here rebuilds an old release by accident"
    )


def test_only_wheels_are_installed_on_both_branches():
    """Required, no longer only asked for.

    The image is built for amd64 and arm64, so a dependency without an aarch64 wheel
    would be compiled under QEMU: tens of minutes or an out-of-memory, in a release.

    Both branches used to retry without `--only-binary :all:`, a retry older than the
    flag and kept because why it was needed was not recorded and could not be checked
    without a Docker daemon. Since the dependencies come from uv.lock, installed with
    the flag, and mailradar goes in after them with `--no-deps`, the retry could only
    install the same pure-Python wheel again. It is gone: built without it on
    2026-12-08 for amd64 and arm64.
    """
    text = dockerfile()

    for branch in ("local)", "pypi)"):
        start = text.index(branch)
        end = text.index(";;", start)
        installs = re.findall(r"pip install [^;&|]*", text[start:end])
        assert installs, branch
        for install in installs:
            assert "--only-binary :all:" in install, (branch, install)

    assert "pip wheel --no-deps" in text, (
        "the local branch has a source tree to build before it can install a wheel"
    )


def test_the_licence_label_is_the_one_the_standard_names():
    """`org.opencontainers.image.licenses` is the key, plural. The singular is read by
    nothing, so a tool asking the image what it is licensed under gets no answer — while
    the label looks right in the file, which is why it survived."""
    text = dockerfile()

    assert 'org.opencontainers.image.licenses="MIT"' in text
    assert "org.opencontainers.image.license=" not in text


def _apt_get_installs() -> list[list[str]]:
    """Every `apt-get install` in the Dockerfile, as the list of packages it names.

    Line continuations are joined first, then each RUN is split on `&&`, so a package on
    a continued line and an option between `install` and the first name both land where
    they should. Options are anything starting with `-`; `--no-install-recommends` is one
    of them and is deliberately not counted as a package.
    """
    joined = re.sub(r"\\r?\n", " ", dockerfile())
    installs = []
    for line in joined.splitlines():
        if not line.startswith("RUN "):
            continue
        for command in line[len("RUN "):].split("&&"):
            words = command.split()
            if words[:2] != ["apt-get", "install"]:
                continue
            installs.append([w for w in words[2:] if not w.startswith("-")])
    return installs


def test_gpg_and_gpg_agent_are_installed_and_the_gnupg_metapackage_is_not():
    """`gnupg` is a metapackage. It pulls in `dirmngr`, which depends on `libldap2`, which
    depends on `libsasl2-2` — and cyrus-sasl2 carries CVE-2026-107161, high, with no fix in
    trixie (Docker Scout alert #66, 2026-10-09). None of that is used: `sender.py` runs
    gpg for `--import`, `--encrypt --trust-model always` and `--clearsign`, and the keys
    reach it over HTTP from `mailradar.gpg`, never through gpg's own keyserver or WKD
    code, which is what dirmngr is for. `gpg` and `gpg-agent` cover those three calls on
    their own, and measured in python:3.12-slim-trixie the pair brings 9 packages where
    the metapackage brings 21.

    Exactly these two, not "at least": whatever is added here is added to the attack
    surface of an image that is pulled as `latest`, and should have to say why.
    """
    installs = _apt_get_installs()

    assert len(installs) == 1, installs
    assert set(installs[0]) == {"gpg", "gpg-agent"}, installs[0]


# --- The image installs uv.lock ----------------------------------------------
# uv is in the build for one command, `uv export`, and comes from its own image,
# pinned to a release and its digest; Renovate moves both, after the 14 days.
UV_MOUNT = re.compile(
    r"--mount=from=ghcr\.io/astral-sh/uv:(\d+\.\d+\.\d+)@sha256:[0-9a-f]{64},source=/uv,target=(\S+)"
)


def _dockerfile_runs() -> list[str]:
    """Every RUN of the Dockerfile as one string, continuation lines joined."""
    joined: list[str] = []
    current: list[str] | None = None
    for raw in DOCKERFILE.read_text(encoding="utf-8").splitlines():
        line = raw.rstrip()
        if current is None:
            if not line.startswith("RUN "):
                continue
            current = [line[len("RUN "):].rstrip("\\").strip()]
        else:
            current.append(line.rstrip("\\").strip())
        if not line.endswith("\\"):
            joined.append(" ".join(current))
            current = None
    return joined


def _install_run() -> str:
    """The RUN that installs mailradar and what it depends on."""
    (run,) = [run for run in _dockerfile_runs() if "pip install" in run and "/app/" in run]
    return run


def test_the_dependencies_are_the_lock_s_with_their_hashes():
    """The image took whatever the ranges in pyproject.toml allowed on the day it was
    built, not what uv.lock holds under the 14-day rule.
    The image published for 2026.49, rebuilt from scratch on 2026-12-07 and measured on
    2026-12-08, had 9 of its 24 dependencies at another version than uv.lock, among them
    cryptography 51.0.1, a major release the lock has not taken, for 50.0.2.
    Now the dependencies are uv.lock's, exported at build time with their hashes, and
    pip refuses anything else; mailradar itself goes in without its dependencies, and
    `pip check` says the two agree. The same change as maksimtech/apkradar#178."""
    text = DOCKERFILE.read_text(encoding="utf-8")
    copies = [line for line in text.splitlines() if line.startswith("COPY ") and "/app/" in line]
    assert any("uv.lock" in line.split() for line in copies), copies

    run = _install_run()
    export = re.search(r"uv export ([^&]*)", run)
    assert export, "nothing exports uv.lock"
    for flag in ("--frozen", "--no-dev", "--no-emit-project"):
        assert flag in export.group(1), flag
    requirements = re.search(r"-o (\S+)", export.group(1))
    assert requirements, "the export goes to no file"

    installs = re.findall(r"pip install ([^;&|]*)", run)
    from_lock = [i for i in installs if f"-r {requirements.group(1)}" in i]
    assert len(from_lock) == 1, installs
    assert "--require-hashes" in from_lock[0] and "--only-binary :all:" in from_lock[0]
    assert run.index(from_lock[0]) > export.start(), "installed before it is exported"
    for install in installs:
        if install is not from_lock[0]:
            assert "--no-deps" in install, f"pip resolves mailradar's dependencies again: {install}"
    assert re.search(r"\bpip check\b", run), "nothing checks that the lock satisfies mailradar"


def test_uv_comes_pinned_and_does_not_stay():
    """A bind mount from uv's image, pinned to a release and its digest: the binary
    runs during that one RUN and is not in any layer. A `COPY --from` or a
    `pip install uv` would leave it in the image for the scanners and for nobody."""
    run = _install_run()
    assert UV_MOUNT.search(run), "uv is not mounted from a pinned image"
    assert run.startswith("--mount="), "the mount belongs to the RUN that exports"
    text = DOCKERFILE.read_text(encoding="utf-8")
    assert not re.search(r"COPY\s+--from=\S*uv", text)
    assert not re.search(r"pip install[^\n]*\buv\b", text)
