"""What docs/nis2-compliance.md tells a customer has to stay true of this code.

The document answers the seven questions a customer subject to NIS2 (directive
2022/2555, in Italy d.lgs. 138/2024) can ask a software supplier, and a customer
reads it as evidence. Every statement in it that the repository can prove is
checked here, so that the document goes red when the code moves away from it
instead of quietly turning false: the hosts the tool contacts, the user the image
runs as, the cache it writes, the files each release carries, the scanners it
names, and the words a supplier cannot honestly use.

What the repository cannot prove is not claimed as proven. The required status
checks live in GitHub's settings, so the document gives the date they were read
on; there is no penetration test, so the document says there is none.
"""

from __future__ import annotations

import ast
import ipaddress
import re
from pathlib import Path

import pytest
import yaml

from mailradar import law_cache

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "mailradar"
DOC = ROOT / "docs" / "nis2-compliance.md"
SECURITY = ROOT / "SECURITY.md"
README = ROOT / "README.md"
DOCKERFILE = ROOT / "Dockerfile"
WORKFLOWS = ROOT / ".github" / "workflows"
EVIDENCE = WORKFLOWS / "sbom.yml"
DOCKER = WORKFLOWS / "docker.yml"

# A module that imports one of these can reach the network; one that does not
# cannot, whatever URLs its comments or constants mention (checker.py cites the
# Public Suffix List it ships a copy of, and never downloads it).
NETWORK_IMPORT = re.compile(
    r"^\s*(?:import|from)\s+(?:httpx|smtplib|dns|requests|urllib\.request|socket)\b", re.M
)
URL_HOST = re.compile(r"https?://([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
# The contact URL every request carries in its User-Agent. It names this
# repository; nothing is sent to it.
USER_AGENT_LINK = re.compile(r"\(\+https://github\.com/maksimtech/")


def _docstring_nodes(tree: ast.AST) -> set[int]:
    found: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            first = node.body[0] if node.body else None
            if (
                isinstance(first, ast.Expr)
                and isinstance(first.value, ast.Constant)
                and isinstance(first.value.value, str)
            ):
                found.add(id(first.value))
    return found


def hosts_in_code() -> dict[str, set[str]]:
    """Fixed hosts named in string constants of the modules that can reach the network.

    A host built from the analysed domain (f"https://mta-sts.{domain}") has no fixed
    name and is declared in prose, not in the table this is compared with.
    """
    found: dict[str, set[str]] = {}
    for path in sorted(PACKAGE.rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        if not NETWORK_IMPORT.search(source):
            continue
        tree = ast.parse(source)
        skip = _docstring_nodes(tree)
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Constant) and isinstance(node.value, str)):
                continue
            if id(node) in skip or USER_AGENT_LINK.search(node.value):
                continue
            for host in URL_HOST.findall(node.value):
                found.setdefault(host.lower().rstrip("."), set()).add(path.name)
            # An address asked by address, with no URL around it: the public
            # resolver of the split-horizon check (#150) is the one.
            if _is_address(node.value.strip()):
                found.setdefault(node.value.strip(), set()).add(path.name)
    return found


def _is_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def dns_types_asked() -> set[str]:
    """The record types passed to `resolve(name, rdtype)` anywhere in the package.

    A literal is read as is; a name is read from the `for` loop over a tuple of
    literals that binds it. Anything else fails: a type this cannot read is a
    query the document might be missing.
    """
    found: set[str] = set()
    for path in sorted(PACKAGE.rglob("*.py")):
        found |= dns_types_in(ast.parse(path.read_text(encoding="utf-8")), path.name)
    return found


# The name mutmut gives the n-th mutant of a function it copies into mutants/.
# The original keeps its code under `x_<name>__mutmut_orig`, which is read.
MUTMUT_VARIANT = re.compile(r"__mutmut_\d+$")


def dns_types_in(tree: ast.AST, name: str) -> set[str]:
    """The record types one parsed module asks for; see dns_types_asked."""
    variants = {
        id(inner)
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and MUTMUT_VARIANT.search(node.name)
        for inner in ast.walk(node)
    }
    found: set[str] = set()
    loops: dict[str, set[str]] = {}
    for node in ast.walk(tree):
        if id(node) in variants:
            continue
        if (
            isinstance(node, ast.For)
            and isinstance(node.target, ast.Name)
            and isinstance(node.iter, ast.Tuple)
            and all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in node.iter.elts)
        ):
            loops.setdefault(node.target.id, set()).update(e.value for e in node.iter.elts)
    for node in ast.walk(tree):
        if id(node) in variants:
            continue
        if not (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "resolve"
            and len(node.args) >= 2
        ):
            continue
        rdtype = node.args[1]
        if isinstance(rdtype, ast.Constant) and isinstance(rdtype.value, str):
            found.add(rdtype.value)
        elif isinstance(rdtype, ast.Name) and rdtype.id in loops:
            found.update(loops[rdtype.id])
        else:
            raise AssertionError(f"{name}:{node.lineno}: cannot read the record type of {ast.unparse(node)}")
    return found


def section(text: str, name: str) -> str:
    """The text between `<!-- name:start -->` and `<!-- name:end -->`."""
    match = re.search(rf"<!-- {name}:start -->(.*?)<!-- {name}:end -->", text, re.S)
    assert match, f"docs/nis2-compliance.md has no {name} section between its markers"
    return match.group(1)


def table_first_column(block: str) -> set[str]:
    """The backticked value in the first cell of every row of a markdown table."""
    values = set()
    for line in block.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if line.lstrip().startswith("|") and cells and cells[0].startswith("`"):
            values.add(cells[0].strip("`"))
    return values


def prose(text: str) -> str:
    return " ".join(text.split())


@pytest.fixture(scope="module")
def doc() -> str:
    return DOC.read_text(encoding="utf-8")


# --- Question 3: what leaves the machine ------------------------------------


def test_every_host_the_code_contacts_is_declared_and_no_other(doc):
    declared = table_first_column(section(doc, "hosts"))
    in_code = set(hosts_in_code())
    assert declared == in_code, (
        f"declared but not in the code: {sorted(declared - in_code)}; "
        f"in the code but not declared: {sorted(in_code - declared)}"
    )


def test_the_host_rule_looks_at_something():
    """A rule that found no host would pass for the wrong reason."""
    assert len(hosts_in_code()) >= 5


def test_the_host_rule_skips_docstrings_and_the_user_agent_link():
    """checker.py shows http://127.0.0.1:8080/admin in a docstring, and every
    request names github.com/maksimtech/mailradar in its User-Agent: neither is
    a host the tool talks to."""
    hosts = hosts_in_code()
    assert "127.0.0.1" not in hosts
    assert "github.com" not in hosts
    assert "publicsuffix.org" not in hosts


def test_the_host_rule_counts_an_address_asked_by_address():
    """The split-horizon check (#150) asks Cloudflare's resolver by its address,
    in a constant with no URL around it; the rule read only URLs and missed it."""
    assert "1.1.1.1" in hosts_in_code()


# DNS record types the document names by what they carry rather than by type:
# A and AAAA are "does the domain, or a host MailRadar could not connect to,
# exist", TXT carries SPF, DMARC, DKIM, BIMI, MTA-STS and TLS-RPT. Any other type
# is a query the document has to name.
DNS_TYPES_NAMED_BY_PURPOSE = {"A", "AAAA", "TXT"}


def test_every_dns_record_type_asked_is_named(doc):
    """MX came with #125 and the TLSA record of each MX with the DANE check (#181);
    the document named MX and not TLSA. The next type the code asks for turns
    this red."""
    types = dns_types_asked()
    assert {"A", "TXT", "MX"} <= types, f"the rule found only {sorted(types)}"
    text = prose(doc)
    missing = sorted(t for t in types - DNS_TYPES_NAMED_BY_PURPOSE if not re.search(rf"\b{t}\b", text))
    assert not missing, f"docs/nis2-compliance.md does not name the DNS queries of type {missing}"


def test_the_record_type_rule_reads_past_mutmut_variants():
    """mutmut writes every mutant of a function next to the original, in
    mutants/, and runs this suite there. A variant that asks resolve(domain, None)
    is not a query the code makes, and reading it as one stopped the mutation run
    of 2026-12-12 before a single mutant was tried."""
    tree = ast.parse(
        "def x_exists__mutmut_orig(domain):\n"
        "    dns.resolver.resolve(domain, 'A')\n"
        "def x_exists__mutmut_1(domain):\n"
        "    dns.resolver.resolve(domain, None)\n"
        "def x_exists__mutmut_2(domain):\n"
        "    for kind in ('XXAXX',):\n"
        "        dns.resolver.resolve(domain, kind)\n"
    )
    assert dns_types_in(tree, "checker.py") == {"A"}


def test_the_record_type_rule_still_fails_on_a_type_it_cannot_read():
    """Skipping mutmut's variants must not skip the code: an unreadable type in
    an ordinary function is still a query the document might be missing."""
    tree = ast.parse("def lookup(domain, kind):\n    dns.resolver.resolve(domain, kind)\n")
    with pytest.raises(AssertionError, match="cannot read the record type"):
        dns_types_in(tree, "checker.py")


def commands_calling(*names: str) -> set[str]:
    """The CLI commands (functions under @app.command) whose body calls one of `names`."""
    tree = ast.parse((PACKAGE / "cli.py").read_text(encoding="utf-8"))
    found = set()
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef) or not any(
            isinstance(d, ast.Call) and getattr(d.func, "attr", None) == "command" for d in node.decorator_list
        ):
            continue
        for call in ast.walk(node):
            if isinstance(call, ast.Call):
                called = getattr(call.func, "id", None) or getattr(call.func, "attr", None)
                if called in names:
                    found.add(node.name)
    return found


def when_cell(block: str, host: str) -> set[str]:
    """The backticked command names in the "Quando" cell of a host's row."""
    for line in block.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if line.lstrip().startswith("|") and cells[0] == f"`{host}`":
            return set(re.findall(r"`([a-z]+)`", cells[1]))
    raise AssertionError(f"no row for {host}")


# The commands that reach a host: analyze_domain asks the keyservers (lookup_gpg)
# and, behind a private resolver, the public one; `discover` asks the keyservers
# for every address it finds.
REACHED_BY = {
    "keys.openpgp.org": ("analyze_domain", "run_discover"),
    "keyserver.ubuntu.com": ("analyze_domain", "run_discover"),
    "1.1.1.1": ("analyze_domain",),
}


@pytest.mark.parametrize("host", sorted(REACHED_BY))
def test_the_commands_said_to_reach_a_host_are_the_ones_that_do(doc, host):
    """The keyserver rows said `check` and `discover`; `batch`, `report` and `send`
    run the same analyze_domain, which looks the domain's addresses up."""
    commands = commands_calling(*REACHED_BY[host])
    assert {"check", "batch"} <= commands, f"the rule found only {sorted(commands)}"
    assert when_cell(section(doc, "hosts"), host) == commands


def test_the_cache_declared_is_the_one_written(doc, monkeypatch, tmp_path):
    monkeypatch.delenv("MAILRADAR_HOME", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    written = law_cache.default_cache_path().relative_to(tmp_path).as_posix()
    assert f"~/{written}" in doc
    assert "MAILRADAR_HOME" in doc


def test_the_smtp_command_is_declared(doc):
    """`send` is the one command that delivers something to a third party."""
    assert "mailradar send" in doc
    assert "smtplib" in (PACKAGE / "sender.py").read_text(encoding="utf-8")


# --- Question 2: who the container runs as -----------------------------------


def test_the_image_runs_as_the_user_the_document_names(doc):
    dockerfile = DOCKERFILE.read_text(encoding="utf-8")
    user = re.findall(r"^USER\s+(\S+)", dockerfile, re.M)[-1]
    uid = re.search(rf"useradd\b[^\n]*-u\s+(\d+)[^\n]*\b{re.escape(user)}\b", dockerfile)
    assert user not in {"root", "0"}
    assert uid, f"the Dockerfile does not create {user} with an explicit UID"
    assert f"UID {uid.group(1)}" in doc
    assert f"`{user}`" in doc


# --- Questions 1 and 6: what every release carries ---------------------------


@pytest.fixture(scope="module")
def evidence() -> dict:
    return yaml.safe_load(EVIDENCE.read_text(encoding="utf-8"))


def test_the_evidence_follows_the_image_of_a_release(evidence):
    """The image SBOM and its scan describe the image of the tag, so the job
    runs when that image has been pushed — not when the tag is, when it does not
    exist yet."""
    triggers = evidence.get(True, evidence.get("on"))
    docker_name = yaml.safe_load(DOCKER.read_text(encoding="utf-8"))["name"]
    assert triggers["workflow_run"]["workflows"] == [docker_name]
    assert triggers["workflow_run"]["types"] == ["completed"]
    assert "tag" in triggers["workflow_dispatch"]["inputs"]
    job = next(iter(evidence["jobs"].values()))
    assert "conclusion == 'success'" in job["if"]
    assert "startsWith(github.event.workflow_run.head_branch, 'v')" in job["if"]


JOB_ENV_CONTEXTS = {"github", "inputs", "matrix", "needs", "secrets", "strategy", "vars"}


def test_the_job_env_uses_only_contexts_github_allows_there(evidence):
    """`runner` is not available in a job's `env`, and GitHub refuses the whole
    file when it finds it: on 2026-10-11 the first dispatch of this workflow
    answered HTTP 422, "Unrecognized named-value: 'runner'", after the tests and
    every check had passed. The contexts allowed there are listed in GitHub's
    context-availability table."""
    for job in evidence["jobs"].values():
        for name, value in (job.get("env") or {}).items():
            for expression in re.findall(r"\$\{\{(.*?)\}\}", str(value)):
                # The first name of each dotted path: github.event.x names github only.
                used = set(re.findall(r"(?<![\w.])([a-z_]+)\.", expression))
                assert used <= JOB_ENV_CONTEXTS, f"env {name} uses {sorted(used - JOB_ENV_CONTEXTS)}"


def test_the_image_tag_named_is_the_one_docker_yml_pushes(doc):
    """docker.yml pushes the git tag as it is, v included: the image of a release
    is maksimtech/<name>:v<version>. The first dispatch of sbom.yml, on
    2026-10-11, asked Docker Hub for :2026.44 and got MANIFEST_UNKNOWN, and the
    document and SECURITY.md gave the same wrong name as the rollback target."""
    image = f"maksimtech/{PACKAGE.name}"
    docker = DOCKER.read_text(encoding="utf-8")
    assert re.search(r"VERSION=(?:\$\{RAW\}|v\$\{RAW#v\})", docker)
    pushed = (
        f"{image}:${{{{ steps.version.outputs.VERSION }}}}",
        "format('" + image + ":{0}', steps.version.outputs.VERSION)",
    )
    assert any(form in docker for form in pushed)
    for name, text in (("the document", doc), ("SECURITY.md", SECURITY.read_text(encoding="utf-8"))):
        assert f"{image}:v" in text, f"{name} does not name the image by its v tag"
        assert not re.search(rf"{re.escape(image)}:(?:\d|<)", text), f"{name} names a tag docker.yml never pushes"
    evidence = EVIDENCE.read_text(encoding="utf-8")
    assert '"registry:${IMAGE}:${TAG}"' in evidence
    assert "image-ref: ${{ env.IMAGE }}:${{ env.TAG }}" in evidence


def test_the_evidence_note_gives_the_digest_and_not_the_tag_twice():
    """Syft puts the tag in metadata.component.version, and the first EVIDENCE
    note attached to v2026.44 read "digest v2026.44". The digest a customer pins
    comes from Docker Hub, which gives the index digest and one per platform."""
    # Only the step that writes the note: the source SBOM step does write the
    # version into its own metadata.component, which is a different thing.
    describe = _evidence_step("Describe the evidence")
    assert '["metadata"]["component"]' not in describe
    assert "https://hub.docker.com/v2/repositories/${IMAGE}/tags/${TAG}" in describe


def test_the_source_sbom_names_the_package_it_describes():
    """Without --pyproject, cyclonedx-py lists the environment and names no main
    component: the SBOM did not say which product it was the SBOM of."""
    evidence = EVIDENCE.read_text(encoding="utf-8")
    assert "--pyproject pyproject.toml" in evidence


def test_the_evidence_job_pins_its_actions():
    for line in EVIDENCE.read_text(encoding="utf-8").splitlines():
        if "uses:" in line:
            ref = line.split("uses:", 1)[1].split("#")[0].strip()
            assert re.search(r"@[0-9a-f]{40}$", ref), f"not pinned to a commit: {line.strip()}"


def test_the_release_carries_the_files_the_document_promises(doc):
    promised = table_first_column(section(doc, "assets"))
    workflow = EVIDENCE.read_text(encoding="utf-8")
    assert promised, "the document promises no release file"
    for name in promised:
        stem = name.split("<")[0].rstrip("-")
        assert stem in workflow, f"{name} is promised but sbom.yml never writes {stem}"
    assert "gh release upload" in workflow


def test_the_scan_is_not_presented_as_a_penetration_test(doc):
    """Question 6 asks for a penetration test. There has been none, and a scan of
    known CVEs is not one: the release note that travels with the files says so."""
    assert "non è un penetration test" in " ".join(doc.split())
    assert "not a penetration test" in EVIDENCE.read_text(encoding="utf-8")


# --- Questions 4 and 5: policy and pipeline ----------------------------------

SCANNERS = {
    "CodeQL": "codeql",
    "Bandit": "bandit",
    "Trivy": "trivy",
    "Docker Scout": "docker-scout",
    "SonarCloud": "sonarcloud",
    "Security Posture": "security-posture",
    "mutmut": "mutation",
    "CodSpeed": "codspeed",
}


def test_every_scanner_named_has_its_workflow_and_none_is_left_out(doc):
    named = table_first_column(section(doc, "scanners"))
    assert named <= set(SCANNERS), f"unknown scanner names: {sorted(named - set(SCANNERS))}"
    for name in named:
        assert (WORKFLOWS / f"{SCANNERS[name]}.yml").is_file(), f"{name} has no workflow"
    present = {n for n, w in SCANNERS.items() if (WORKFLOWS / f"{w}.yml").is_file()}
    assert present <= named, f"workflows the document does not name: {sorted(present - named)}"


def test_trivy_is_said_to_read_the_image_a_pull_request_builds(doc):
    """Since 2026-11-02 the only scan of that image before it is merged: Docker
    Scout reads `latest` once it is published, and Snyk, which read it before, is
    gone."""
    text = (WORKFLOWS / "trivy.yml").read_text(encoding="utf-8")
    assert "scan-type: 'image'" in text or "scan-type: image" in text
    row = next(line for line in section(doc, "scanners").splitlines() if line.startswith("| `Trivy`"))
    assert "immagine costruita dal Dockerfile" in row
    assert "Snyk" not in doc


def test_security_md_answers_the_fourth_question():
    text = SECURITY.read_text(encoding="utf-8")
    for heading in (
        "## Reporting a vulnerability",
        "## How vulnerabilities are found",
        "## Response times",
        "## Customer notification",
        "## Rollback",
    ):
        assert heading in text, f"SECURITY.md has no {heading!r}"
    assert "single maintainer" in text


def test_the_document_and_security_md_give_the_same_contact(doc):
    contact = re.search(r"[\w.+-]+@maksimtech\.com", SECURITY.read_text(encoding="utf-8"))
    assert contact
    assert contact.group(0) in doc


def test_the_document_does_not_claim_a_second_review(doc):
    """The repository has one maintainer and its ruleset requires no approval.
    Question 5 asks for a second reviewer; the honest answer is that there is none."""
    prose = " ".join(doc.split())
    assert "manutentore unico" in prose
    assert "nessuna revisione obbligatoria da parte di una seconda persona" in prose


FORBIDDEN = [
    re.compile(r"NIS2[- ](?:ready|compliant|certified)", re.I),
    re.compile(r"certificat\w* NIS2", re.I),
    re.compile(r"nessun dato (?:è )?inviato a terzi", re.I),
    re.compile(r"no data (?:is )?sent to third parties", re.I),
    re.compile(r"ogni PR richiede", re.I),
]


@pytest.mark.parametrize("path", [DOC, SECURITY, README], ids=lambda p: p.name)
def test_no_claim_this_repository_cannot_back(path):
    text = path.read_text(encoding="utf-8")
    for pattern in FORBIDDEN:
        assert not pattern.search(text), f"{path.name} says {pattern.search(text).group(0)!r}"


# --- Question 1: the licence gate the document cites --------------------------


def test_the_licence_gate_matches_the_names_packages_actually_declare():
    """Without --partial-match, pip-licenses fails only on a licence string equal
    to "GPL", and no package declares that: they declare classifiers such as
    "GNU Lesser General Public License v2 or later (LGPLv2+)". Measured on
    2026-10-11 with chardet 5.2.0 installed: `--fail-on="GPL;AGPL;LGPL"` exited 0,
    the same with --partial-match exited 1. The gate had never refused anything."""
    licences = (WORKFLOWS / "licenses.yml").read_text(encoding="utf-8")
    gate = next(line for line in licences.splitlines() if "--fail-on" in line)
    assert "--partial-match" in gate


# --- The lockfile the document points to ------------------------------------


def test_quality_keeps_the_lockfile_in_step_with_pyproject():
    """uv.lock went three releases without being regenerated: on 2026-10-11
    `uv lock --check` refused it. A lockfile shown to a customer as the list of
    dependencies has to be the current one."""
    quality = (WORKFLOWS / "quality.yml").read_text(encoding="utf-8")
    assert re.search(r"uv(?:==[\d.]+)?\s.*lock --check|uv lock --check", quality)


def test_the_mutation_run_copies_what_these_tests_read():
    """mutmut copies the package and tests/ into mutants/ and runs the suite from
    there, adding only the paths listed in `also_copy`: a test that reads a file
    left behind dies in the stats phase, before a single mutant is tried. These
    tests read docs/, which was not listed (found by the same work on apkradar)."""
    import tomllib

    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    also_copy = pyproject["tool"]["mutmut"]["also_copy"]
    for path in (DOC, SECURITY, README, DOCKERFILE, EVIDENCE):
        assert path.relative_to(ROOT).parts[0] in also_copy, path.relative_to(ROOT).as_posix()


# --- What the evidence says about itself --------------------------------------


def _evidence_step(name: str) -> str:
    workflow = yaml.safe_load(EVIDENCE.read_text(encoding="utf-8"))
    job = next(iter(workflow["jobs"].values()))
    return next(s["run"] for s in job["steps"] if s.get("name") == name)


def test_the_source_sbom_says_which_version_it_describes():
    """The version is dynamic in pyproject.toml, so cyclonedx-py names the main
    component and leaves its version out: the sbom-source files attached on
    2026-10-11 named the package and no version. The workflow writes the version
    of the package it installed, and refuses a tag that disagrees with it."""
    import tomllib

    dist = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["name"]
    sbom = _evidence_step("SBOM of the Python environment")
    assert f'm.version("{dist}")' in sbom
    assert '!= "$VERSION"' in sbom
    assert '["version"] =' in sbom


def test_the_source_sbom_leaves_out_what_the_image_removes():
    """The Dockerfile uninstalls pip, and the sbom-source attached on 2026-10-11
    still listed it: the venv's own copy, which the image does not ship. The
    environment described drops what the image drops, before it is described."""
    dockerfile = DOCKERFILE.read_text(encoding="utf-8")
    removed = [p for p in ("pip", "setuptools", "wheel") if re.search(rf"pip uninstall[^\n]*\b{p}\b", dockerfile)]
    assert "pip" in removed
    sbom = _evidence_step("SBOM of the Python environment")
    install = sbom.index("/tmp/product/bin/pip install")
    uninstall = sbom.index("/tmp/product/bin/python -m pip uninstall --yes --quiet")
    describe = sbom.index("cyclonedx-py environment")
    assert install < uninstall < describe
    line = sbom[uninstall : sbom.index("\n", uninstall)].split()
    assert all(p in line for p in removed), f"the image removes {removed}"


def test_an_empty_repository_scan_is_not_presented_as_a_clean_one(doc):
    """A trivy-fs report with no Results means Trivy found no file it could read
    at that tag, such as a lockfile. Whoever opens it reads "no vulnerabilities",
    so the note and the document say what it is."""
    describe = _evidence_step("Describe the evidence")
    assert "found no file it could analyse" in describe
    assert "non indica l'assenza di vulnerabilità" in " ".join(doc.split())


def test_the_user_agent_claim_matches_the_requests(doc):
    """The first revision said every HTTP request named this repository in its
    User-Agent. checker.py (BIMI, MTA-STS), gpg.py and two calls in discover.py
    send httpx's default one; only law_fetcher.py and the site pages fetched by
    discover set it."""
    prose = " ".join(doc.split())
    assert "Ogni richiesta HTTP si presenta con uno User-Agent" not in prose
    assert "python-httpx" in prose
    checker = (PACKAGE / "checker.py").read_text(encoding="utf-8")
    assert "httpx.get(result.svg_url, timeout=5)" in checker


def test_the_branch_rules_are_described_without_an_exception(doc):
    """On 2026-10-12 the ruleset on main lost the owner's bypass and requires a pull
    request for every change, the version bump included (release.sh opens one). The
    document says so with the date it was read, and keeps the earlier state as past."""
    text = prose(doc)
    assert "lette dalle impostazioni del repository il 2026-10-12" in text
    assert "Non prevedono eccezioni, nemmeno per l'account del manutentore" in text
    for stale in ("è configurato per poter scavalcare", "può scavalcare queste regole",
                  "può scavalcare le regole", "vanno direttamente su `main`",
                  "Non c'è una regola che imponga la pull request"):
        assert stale not in text, stale
