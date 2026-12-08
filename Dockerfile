FROM python:3.14-slim-trixie

# Metadata OCI
LABEL maintainer="maksimtech <github@maksimtech.com>"
LABEL org.opencontainers.image.title="MailRadar"
LABEL org.opencontainers.image.description="Email security posture analyzer — DMARC, SPF, DKIM, BIMI, VMC & GPG audit tool"
LABEL org.opencontainers.image.source="https://github.com/maksimtech/mailradar"
# `licenses`, plural: that is the key the standard names, and the singular
# is read by nothing.
LABEL org.opencontainers.image.licenses="MIT"

# System packages, upgraded at build time: a Debian fix reaches the image
# through a rebuild and nobody has to chase it.
#
# `gpg gpg-agent`, not the `gnupg` metapackage. The metapackage pulls in dirmngr,
# which depends on libldap2, which depends on libsasl2-2 — and cyrus-sasl2 carries
# CVE-2026-107161 (high) with no fix in trixie, which is what kept Security Posture
# red (Docker Scout alert #66). dirmngr is gpg's keyserver and WKD client, and
# nothing here uses it: sender.py runs gpg for --import, --encrypt and --clearsign
# only, and the public key it imports has already been fetched over HTTP by
# mailradar.gpg. Measured in this base image: the pair brings 9 packages, the
# metapackage 21; the three calls work with the pair alone, offline, and
# tests/docker/inspect.sh checks both in CI.
RUN apt-get update && \
    apt-get upgrade -y && \
    apt-get install -y --no-install-recommends gpg gpg-agent && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

# Python environment
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Where the package comes from:
#   local (default, CI) → the code in this repository
#   pypi                → mailradar==MAILRADAR_VERSION from the index
#
# The default is local because a build with no arguments has to say something about the
# code in front of whoever ran it. With a PyPI default it said 2026.9.2 for ever, which
# is what stood here while this project was at 2026.42 — and nothing about it looked
# wrong.
ARG MAILRADAR_SOURCE=local
ARG MAILRADAR_VERSION=

# Upgrade pip: the copy in the base image has known CVEs.
RUN pip install --no-cache-dir --root-user-action=ignore -U pip

COPY pyproject.toml uv.lock README.md LICENSE /app/build/
COPY mailradar/ /app/build/mailradar/

# The dependencies are uv.lock's, on both branches: `uv export` writes them with
# their hashes, pip installs that list with `--require-hashes`, and mailradar goes
# in after them with `--no-deps`. The ranges in pyproject.toml used to be resolved
# here on the day of the build, and the image of 2026.49 carried 9 of its 24
# dependencies at another version than the lock's, which holds them under the
# 14-day rule: cryptography 51 among them, a major release the lock has not taken.
# `pip check` stops the build if the lock does not satisfy the mailradar installed:
# to rebuild an old release from PyPI, build from its tag, whose lock goes with it.
#
# uv comes from its own image, pinned to a release and its digest, as a bind mount:
# it runs for the export and is in no layer of this image.
#
# `--only-binary :all:` on every install, so nothing is compiled while building this
# image: it is built for amd64 and arm64, and a dependency without an aarch64 wheel
# would be compiled under QEMU — tens of minutes or an out-of-memory, in a release.
# Both branches used to retry without the flag, for a reason nobody had recorded;
# with the dependencies from the lock and mailradar a pure-Python wheel installed
# with `--no-deps`, the retry could only install the same wheel again.
RUN --mount=from=ghcr.io/astral-sh/uv:0.13.9@sha256:d3b601f0c7b118bc1753febf7c41cc80981df678445e0254284eecf84db79a7d,source=/uv,target=/usr/local/bin/uv \
    uv export --frozen --no-dev --no-emit-project --no-header --format requirements.txt --project /app/build -o /app/build/requirements.txt && \
    pip install --no-cache-dir --root-user-action=ignore --only-binary :all: --require-hashes -r /app/build/requirements.txt && \
    case "${MAILRADAR_SOURCE}" in \
        local) pip wheel --no-deps --no-cache-dir --wheel-dir /app/wheel /app/build && \
               pip install --no-cache-dir --root-user-action=ignore --only-binary :all: --no-deps /app/wheel/*.whl ;; \
        pypi) test -n "${MAILRADAR_VERSION}" || { echo "MAILRADAR_VERSION is required with MAILRADAR_SOURCE=pypi" >&2; exit 1; } && \
              pip install --no-cache-dir --root-user-action=ignore --only-binary :all: --no-deps "mailradar==${MAILRADAR_VERSION}" ;; \
        *) echo "MAILRADAR_SOURCE must be 'local' or 'pypi'" >&2; exit 1 ;; \
    esac && \
    pip check && \
    rm -rf /app/build /app/wheel

# Remove pip: the runtime does not need it, and the packages vendored inside it
# carry CVEs that no pin of ours can reach — they are copies under pip's own
# path, not dependencies of this project.
RUN pip uninstall pip -y --root-user-action=ignore

# A non-root user to run as
RUN useradd -m -u 1000 mailradar && \
    mkdir -p /home/mailradar/.mailradar && \
    chown -R mailradar:mailradar /home/mailradar

USER mailradar

# Volume per report generati, and the working directory for that reason:
# `report --save` writes where it is run, and from /home/mailradar the report
# landed outside the volume and went with the container (`docker run --rm`).
VOLUME ["/home/mailradar/.mailradar"]
WORKDIR /home/mailradar/.mailradar

# Entrypoint CLI
ENTRYPOINT ["mailradar"]
CMD ["--help"]
