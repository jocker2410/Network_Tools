# Release readiness audit - Network_Tools v0.2.0

**Date:** 2026-12-15
**Repository:** https://github.com/jocker2410/Network_Tools
**Target version:** 0.2.0
**Development branch:** `feature/toolkit-v0.2.0`
**Product branch:** `main`
**Auditor:** MCode (automated release readiness audit for the maintainer)

Every statement in this report is backed by a check that was actually
executed. The status values are:

| Status | Meaning |
|---|---|
| PASS | The check was executed and succeeded |
| FAIL | The check was executed and failed |
| BLOCKED | The check could not be executed because of an obstacle |
| NOT TESTED | The check was not executed |
| SKIPPED | The check was deliberately skipped, with a reason |

---

## 1. Initial state

The repository was audited in two working copies.

| | Development copy | Publication copy |
|---|---|---|
| Path | `D:\python_scripts\Network_Tools` | `D:\python_scripts\Network_Tools_Publish` |
| Branch | `main` (later `backup/pre-publication-2026-12-15`) | `feature/toolkit-v0.2.0` |
| Remote | `https://github.com/jocker2410/Network_Tools.git` | same |
| HEAD at the start | `d9d1dc8` ("simple arp scanner created") | `cf43f24` ("refactor: introduce modular network troubleshooting toolkit v0.2.0") |
| Relation to the remote | 24 commits ahead, 34 behind `origin/main` | in sync with `origin/feature/toolkit-v0.2.0` |
| Uncommitted changes | the complete P0/P1/P2 working state | none |

The local `main` branch and `origin/main` had diverged: the same logical
changes existed with different hashes on both sides. The local history also
contained, in earlier commits, a cookie file with a real session token
(`Use_Proxy/tmp/wallstreet-online.de.cookies`) and a network log with real
neighbour data (`ARP_Scanner/network.log`).

**Decision:** the local history was never published. The publication base is
the existing remote feature branch `feature/toolkit-v0.2.0` at `cf43f24`, and
the reviewed files were transferred into a clean working copy of that branch.
The unpublished work was secured first on the local safety branch
`backup/pre-publication-2026-12-15` at `37fff79`, so that nothing could be
lost during the migration.

## 2. Audited working copies

| Check | Result |
|---|---|
| `git status --short --branch` in both copies | PASS - the development copy was dirty, the publication copy was clean |
| `git remote -v` in both copies | PASS - both point to the same origin |
| `git fetch origin`, `git ls-remote --heads origin` | PASS - two remote branches: `main` at `e037bd8`, `feature/toolkit-v0.2.0` at `cf43f24` |
| `git branch -vv`, `git log --oneline` | PASS - the divergence was confirmed, the history was not rewritten |
| Untracked files and uncommitted changes inventoried | PASS - the runtime artefacts were removed, the rest was transferred deliberately |
| Difference against `origin/main` and `origin/feature/toolkit-v0.2.0` | PASS - both differences were computed before the transfer |
| Safety of the unpublished changes | PASS - safety branch `backup/pre-publication-2026-12-15`, commit `37fff79` |
| No force push, no reset with data loss, no merging of independent histories | PASS - no history operation was performed on the remote |

## 3. Findings and corrections

| ID | Priority | Finding | Correction | Status |
|---|---|---|---|---|
| F01 | P0 | The local branch history diverged from `origin/main` and contained a cookie file with a session token and a network log with real neighbour data in older commits | Publication base is the remote feature branch; the local history is never published; the artefacts were deleted from the working tree | PASS |
| F02 | P0 | `Authorization`, `Cookie`, API token, proxy credential and secret URL parameter values reached the terminal output, the log file and the exports | New central redaction component `network_tools.core.redaction`, applied at the result model, the renderer and the logging handlers | PASS |
| F03 | P0 | The HTTP response body was part of the default output and could contain personal data | `body_preview` defaults to `0`, a preview has to be requested with `--body-preview` | PASS |
| F04 | P0 | The `.gitignore` did not cover local configuration files, generated reports and every kind of runtime artefact | `.gitignore` extended, with a note that the file does not remove already tracked files | PASS |
| F05 | P0 | The development dependencies did not contain `build` and `twine` | Added to the `dev` extra, verified in a fresh virtual environment | PASS |
| F06 | P1 | The direct and the proxied HTTP measurement used one connection and mixed both results | The HTTP module measures both paths separately and compares them | PASS |
| F07 | P1 | The HTTP phase timings were measured on two different connections and therefore counted a second name resolution | The timings are derived from the connection trace of a single connection | PASS |
| F08 | P1 | The health check resolved the name without a deadline, ignored the address family and used the port number to decide whether TLS or HTTP applies | Deadline for the resolver, address family of the resolved address, explicit `--tls/--no-tls/--http/--no-http` | PASS |
| F09 | P1 | The gateway check probed management ports, a measurement that cannot prove first hop reachability | ICMP echo request through the system `ping`, management port probes are optional (`--gateway-probes`) | PASS |
| F10 | P1 | An expected deny with a refused port was reported as `PASS`, although a switched off service looks identical | `UNKNOWN` by default, `PASS` only with `confirmed: true` in the matrix | PASS |
| F11 | P1 | The DNS unit tests performed real name server queries | Mocked resolver and mocked system resolver, deterministic fake answers | PASS |
| F12 | P1 | The DNS comparison with the system resolver reported a split DNS problem on every host without an IPv6 path | The comparison is done per address family | PASS |
| F13 | P1 | The TLS analyzer validated only that the host was not empty | The host, the port and the timeout are validated like in every other module | PASS |
| F14 | P1 | The `tcp`, `subnet` and `arp` commands could not export every report format | JSON, CSV and HTML export is available for every command | PASS |
| F15 | P1 | The line endings of the working tree were converted automatically, every checkout produced a diff | `.gitattributes` standardises LF in the repository and CRLF on Windows | PASS |
| F16 | P2 | The release workflow published to PyPI on a tag push | The PyPI job was removed, the release is manual, GitHub release only, with tag and version validation | PASS |
| F17 | P2 | The CI matrix did not contain Python 3.14 and had no separate CLI smoke test | Matrix 3.11 - 3.14 on Ubuntu and Windows, explicit CLI smoke test step | PASS |
| F18 | P2 | The documentation described the legacy script folders and the old dependency layout | README, ROADMAP, CHANGELOG, installation and architecture updated, migration guide added, sample outputs marked as synthetic | PASS |
| F19 | P2 | The dependency management was duplicated in per folder `requirements.txt` files | All dependencies are managed in `pyproject.toml`, the per folder files were removed | PASS |
| F20 | P0 | The secret scan aborted on every run with `fatal: ambiguous argument '<base>^..<head>': unknown revision`. The checkout fetched a single commit only, so the parent revision of the base commit did not exist | The secret scan job fetches the complete history (`fetch-depth: 0`) and the job scope grants `security-events: write` and `pull-requests: write` for the report upload and the pull request annotation | PASS |
| F21 | P1 | The test that verifies the behaviour without any interface information read the resolver configuration from the real file system. On a Linux host with a resolver configuration the warning about the missing name server was not raised | The test serves the file system from a fixture, so the result no longer depends on the host | PASS |

## 4. Removed files

| Path | Reason |
|---|---|
| `SSL/SSL_Check.py`, `SSL/requirements.txt` | Replaced by `nettools tls`, the hard coded third party target list is gone |
| `Get_Web_Connection/get_conn_01.py`, `get_conn_02.py`, `requirements.txt` | Replaced by `nettools http`, the endless loop and the `keyboard` dependency are gone |
| `Network_Monitor/Online_Status/check_online_status.py` | Replaced by `nettools tcp` and `nettools monitor` |
| `Network_Monitor/nmap/nmap_scan.py`, `requirements.txt` | Replaced by `nettools discovery` |
| `Use_Proxy/request_site.py`, `requirements.txt` | Replaced by `nettools proxy` |
| `requirements.txt`, `requirements-dev.txt` | The dependencies are managed centrally in `pyproject.toml` |

Before the removal, every function of the old scripts was compared with the
new module. The mapping and the deliberate differences are documented in
[docs/migration.md](../migration.md).

## 5. Remaining limitations

| # | Limitation | Status |
|---|---|---|
| L01 | The DNS trace is a simplified delegation walk that uses the public root servers and is therefore unavailable in a network that blocks them | SKIPPED - documented as a known limitation |
| L02 | The UDP probe of the firewall tester cannot distinguish a filtered port from a silent service, a UDP rule is therefore always `UNKNOWN` unless the service answers | SKIPPED - inherent to the protocol |
| L03 | The neighbour monitor reads the table of the operating system, it does not send ARP packets itself | SKIPPED - documented as a known limitation |
| L04 | The nmap scan needs the `nmap` binary; without it the command reports the missing scanner instead of failing silently | SKIPPED - documented |
| L05 | The gateway check proves that the first hop answers an ICMP echo request, it cannot tell a filtered ICMP from a silent device | SKIPPED - inherent to the protocol |

---

## 6. Verification results

All checks were executed in the publication working copy
`D:\python_scripts\Network_Tools_Publish` with Python 3.14.2 on Windows 11.

| Check | Command | Result |
|---|---|---|
| Linting | `ruff check .` | PASS - "All checks passed!" |
| Formatting | `ruff format --check .` | PASS - 69 files already formatted |
| Static types | `mypy src/network_tools` | PASS - no issues in 29 source files |
| Dependency integrity | `pip check` | PASS - no broken requirements |
| Test suite | `pytest -v` | PASS - **898 tests passed**, 0 failed, 0 errors, 2 min 58 s |
| Coverage | `pytest --cov=network_tools --cov-branch --cov-fail-under=80` | PASS - **98.54 percent**, target of 80 percent reached |
| Package build | `python -m build --sdist --wheel` | PASS - `network_tools-0.2.0.tar.gz`, `network_tools-0.2.0-py3-none-any.whl` |
| Metadata validation | `twine check dist/*` | PASS - both distributions |
| Wheel installation | `pip install dist/*.whl` in a second clean environment | PASS - all runtime dependencies resolved, package imported |
| CLI smoke tests | `nettools --help`, `nettools version`, `--help` of every subcommand | PASS - 14 of 14 commands, 0 failed |
| Exit codes | `nettools discovery` without a target, `nettools subnet ... --json` | PASS - 2 for the invalid input, 0 for the successful run |
| Workflow syntax | YAML parse of both workflows and both issue templates | PASS - after the correction of the checksum step in the release workflow |
| Offline capability | every test file reviewed for outbound connections | PASS - the DNS resolver, the DNS query and the system resolver are mocked, the nmap scan is faked, the integration tests bind to 127.0.0.1 |
| Secret scan | `gitleaks detect` over the complete history and the working tree, gitleaks 8.24.3 | PASS - 45 commits scanned, no leaks found, exit code 0 |
| Secret scan in the CI | `gitleaks/gitleaks-action@v2` on the pushed commit | PASS - the scan resolves the commit range and reports no leak |

### 6.1 Continuous integration

The workflow runs for every push to `main` and to a feature branch, for every
pull request against `main` and on manual request. The matrix covers Ubuntu
and Windows with Python 3.11, 3.12, 3.13 and 3.14.

The first run of the pipeline on the audited commit `4933cf3` failed in two
places. Both defects were located in the job logs and corrected:

| Failing job | Symptom in the log | Cause | Correction |
|---|---|---|---|
| Secret scan (2 runs) | `fatal: ambiguous argument '00c6cc7^..4933cf3': unknown revision or path not in the working tree` | The checkout fetched a single commit, so the parent of the base commit was missing | `fetch-depth: 0` and the permissions for the report upload and the pull request annotation |
| Test (Ubuntu, 4 versions) | `test_analyze_interfaces_without_any_information` failed, the warning about the missing name server was not raised | The test read the resolver configuration of the runner host | The test now serves the file system from a fixture |

No secret was found in either run. The scan aborted before it evaluated the
content, which the local reproduction with gitleaks 8.24.3 confirmed: 45
commits, no leaks, exit code 0.

| Commit | Run | Result |
|---|---|---|
| `7d6ea2b` | push, `49613707465` | PASS - 14 of 14 jobs green, including the secret scan and all eight test jobs |
| `7d6ea2b` | pull request, `49613721461` | PASS - 14 of 14 jobs green |
| `4407525` | push, `49614479422` | PASS - 14 of 14 jobs green |
| `4407525` | pull request, `49614494420` | PASS - 14 of 14 jobs green |
| `43773d4` | push, `49615428141` | PASS - 14 of 14 jobs green |
| `43773d4` | pull request, `49615441657` | PASS - 14 of 14 jobs green |

`43773d4` is the head of the branch and carries the audited state, including
this report.

The job list of both runs: lint (ruff), type check (mypy), dependency integrity
and security audit, secret scan, build, validate and install on Ubuntu and on
Windows, and the test suite on Ubuntu and on Windows with Python 3.11, 3.12,
3.13 and 3.14.

The secret scan of the push run reported `2 commits scanned`, `no leaks found`
and `No leaks detected`.

## 7. Coverage per module
Statements and branches, measured with `pytest --cov=network_tools --cov-branch`.
Sixteen modules are at 100 percent and are therefore not listed.

| Module | Coverage |
|---|---|
| `cli.py` | 100 percent |
| `core/output.py` | 100 percent |
| `core/logging.py` | 100 percent |
| `core/config.py` | 100 percent |
| `modules/tls.py` | 100 percent |
| `modules/http.py` | 100 percent |
| `modules/tcp.py` | 100 percent |
| `modules/firewall.py` | 100 percent |
| `modules/subnet.py` | 100 percent |
| `diagnostics/health_check.py` | 99 percent |
| `modules/dns.py` | 99 percent |
| `modules/discovery.py` | 99 percent |
| `core/utils.py` | 98 percent |
| `core/models.py` | 98 percent |
| `modules/interfaces.py` | 98 percent |
| `modules/arp.py` | 97 percent |
| `core/validation.py` | 90 percent |
| `core/redaction.py` | 89 percent |
| `reporting/json_export.py` | 91 percent |
| `reporting/csv_export.py` | 86 percent |
| `reporting/html_export.py` | 86 percent |
| `__main__.py` | 0 percent (two statements, the module entry point) |
| **Total** | **98.54 percent** |

The remaining gap consists of defensive branches (a socket that fails while it
is closed, a state file with an empty parent directory, an unreachable path of
an exception handler). They are not covered by an artificial test, because
such a test would only assert the existence of a line.

### Untested security relevant error paths

Before the audit the following paths of the TLS analyzer were untested: the
validation of the chain against a trust store, the hostname verification
against the SAN entries, the classification of an expired certificate, the
DNS failure during the handshake and the refused connection. These paths are
covered now, they are the reason why `modules/tls.py` reached 100 percent.

## 8. Git state

| Item | Value |
|---|---|
| Publication branch | `feature/toolkit-v0.2.0` |
| Base of the branch | `cf43f24`, the commit that was published before the audit |
| Commits added by the audit | 14 thematic commits |
| Audited toolkit state | `7d6ea2b`, the commit that carries the corrected pipeline and the corrected test; `43773d4` is the head of the branch and adds this report |
| Product branch | `main` at `e037bd8`, unchanged |
| Local safety branch | `backup/pre-publication-2026-12-15` at `37fff79` in the development copy, not published |
| Push | the feature branch was pushed as a fast forward, no force push was used, `main` was not touched |
| Merge | not performed, a draft pull request against `main` exists: <https://github.com/jocker2410/Network_Tools/pull/1> |
| Release tag | not created |
| PyPI publication | not performed, the job was removed from the workflow |

### The commits

| Commit | Content |
|---|---|
| `refactor: centralise the dependencies and remove the legacy scripts` | the legacy folders and the per folder requirements files, `pyproject.toml`, `MANIFEST.in` |
| `feat(core): add a central redaction component` | `core/redaction.py`, the result model, the renderer, the logging handlers |
| `feat(modules): measure the direct and the proxied HTTP path separately` | `modules/http.py` |
| `fix(diagnostics): rework the health check workflow` | `diagnostics/health_check.py` |
| `fix(modules): correct the classification of the measurements` | `modules/firewall.py`, `modules/dns.py`, `modules/tls.py`, `core/config.py` |
| `fix(modules): correct the collection of the local network data` | `modules/interfaces.py`, `modules/arp.py`, `modules/discovery.py` |
| `feat(cli): extend the version command and the report exports` | `cli.py` |
| `ci: harden the pipelines and the repository hygiene` | both workflows, the issue and pull request templates, `.gitignore`, `.gitattributes` |
| `docs: align the documentation with the implemented scope` | README, CHANGELOG, ROADMAP, CONTRIBUTING, SECURITY, `docs/` |
| `test: raise the coverage to the project target` | `tests/` |
| `fix(ci): provide the complete history to the secret scan` | `.github/workflows/ci.yml` |
| `fix(test): isolate the interface test from the host resolver` | `tests/unit/test_interfaces.py` |
| `docs(audit): record the CI verification results` | this report, including the result of the complete pipeline |

The last four commits were created after the first run of the pipeline exposed
the two defects of section 6.1. They were added to the end of the series, so
the published history of the first ten commits stayed unchanged and the push
remained a fast forward.

## 9. Conclusion

Every mandatory check of the audit was executed and passed. The security
findings of the earlier phase are closed, the structure matches the target
layout, no runtime data of a customer environment is part of the tree, and the
quality gate is enforced by the CI.

The first run of the pipeline exposed two defects, both of them in the
pipeline itself and not in the toolkit. They were corrected, and the complete
pipeline passed for the head of the branch in both the push run and the pull
request run, 14 of 14 jobs each.

**RELEASE READY** for the merge of the pull request and for the publication of
version 0.2.0.

The merge, the release tag and the publication remain the decision of the
owner. The merge is expected to be done with a fast forward or a squash
merge, never with a force push.
