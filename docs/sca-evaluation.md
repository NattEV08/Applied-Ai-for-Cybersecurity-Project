# SCA evaluation

**Run date:** 28 November 2026, Singapore time. **Environment:** Linux x86-64, Python 3.12.14, checksum-verified Trivy 0.76.2, and local CycloneDX 1.7 validation. Provisioning completed before the measured runs. Scans used Trivy's offline flags and the same local database files. This evaluation did not test operating-system egress denial.

## Genuine scanner results

The times are end-to-end wall times with the tool and database already provisioned. They include snapshot staging, database hashing, both Trivy passes, parsing and validation, and evidence storage. A single observation is shown unless a range is given.

| Input | Coverage | Dependency entries | Findings | Time |
|---|---|---:|---:|---:|
| Repository training requirements, Django 2.2.0 and urllib3 1.25.8 | Adequate for declared pins | 2 | 54 | 3.736 s |
| Updated training requirements, Django 5.2.14 and urllib3 2.7.0 | Adequate for declared pins | 2 | 13 | 3.279 s |
| OWASP NodeGoat `package-lock.json` | Adequate, JavaScript | 380 | 93 | 3.503 s |
| Initial Python requirements and NodeGoat lockfile together | Adequate, Python and JavaScript | 382 | 147 | 3.453 s |
| ripgrep `Cargo.lock` | Adequate, Rust | 64 | 0 | 3.203 s |
| GitHub CLI `go.mod` and `go.sum` | Adequate, Go | 169 | 0 | 3.513 s |
| Five static manifests spanning Go, Java, PHP, Ruby and .NET | Adequate, five assessed files | 5 | 64 | 3.228–3.359 s across three runs |
| One pinned Python dependency and an unpinned version range | Partial | 1 | 10 | 3.273 s |
| Training requirements plus 5,000 inert files in 50 folders | Adequate for declared pins | 2 | 54 | 4.119 s |
| Empty directory | Unknown, inconclusive | 0 | 0 | 3.260 s |
| Node metadata without a lockfile | Unsupported | 0 | 0 | 3.230 s |

All table entries use genuine Trivy results, including empty reports. CycloneDX 1.7 output validated for these runs. The five-ecosystem fixture used only static declarations and contained no application code. It used `golang.org/x/net v0.7.0`, `org.apache.logging.log4j:log4j-core:2.14.1`, `symfony/http-foundation v5.4.0`, `nokogiri 1.13.8`, and `Newtonsoft.Json 12.0.1` in a `go.mod`, `gradle.lockfile`, `composer.lock`, `Gemfile.lock`, and `packages.config` respectively. Trivy reported 23 Go, 8 Java, 5 PHP, 27 Ruby, and 1 .NET findings in each repetition. No target dependencies were installed.

The Python comparison classified **45 no longer detected**, **9 persistent**, **4 newly detected**, and **0 unverified**. The two scan records reported compatible scanner and database provenance. The before and after totals reconcile with the comparison counts. The four newly detected observations warrant independent review, and the updated manifest still has thirteen findings. Export of the baseline SBOM matched the recorded SHA-256 byte-for-byte.

## Evidence and reproduction

| Item | Revision, date or digest |
|---|---|
| Training baseline input | `fixtures/target-repo/requirements.txt` at `52a32148`, SHA-256 `0447d94d05d56b91b3d93e6b1c5e92e883564561ce107d881295b75087663d9e` |
| Training follow-up input | Two exact pins listed above, one per line with LF, SHA-256 `f174ff929e4173347519b786df75424f9bf8d31d16491c58720f80015631a1c5` |
| Public manifest revisions | NodeGoat `c5cb68a7084e4ae7dcc60e6a98768720a81841e8`, ripgrep `3e85c6c148fdce38a99ceeb9d2780dc7b03b4a4f`, GitHub CLI `aec38089147ae38264668843fa6126022c56a0e4` |
| Vulnerability DB | Schema 2, updated `2026-11-28T13:03:49Z` UTC, SHA-256 `6072f538f7ee89455155e05cb7d06d14e4266261cc40ca15e5fe924503c70b86` |
| Java DB | Schema 1, updated `2026-11-28T00:57:53Z` UTC, SHA-256 `e0581658fff805194319f6b981be299c5f0f8f58593f36005b862861c41b876b` |
| Python baseline report and SBOM | Run `d76d2095-ff10-4bbb-8f94-88465a9f4ffd`. Report SHA-256 `7dc2cb77e91bbe103797bbcd50ad7d7d37d962db4f538edd5d422737dc47a8ac`. SBOM SHA-256 `63d04d9741dbd5270d1647638de7011c8d5ce30d1625466679b8b546db0178d3`. |
| Python follow-up report | Run `293ead82-38d3-4ceb-b3a0-760b8744396d`. Report SHA-256 `ad81f1c31a3cee2754052e795f574e0088881eaca3ff9a0be0858de92ec306a7`. |
| Five-ecosystem report | First run `dc6e70f2-2a6d-4b52-9e36-dd6841effb77`. Report SHA-256 `fa61957f77076f2e0961ed9c62421f242203c242243234f8c6b4bc3eb7856fd7`. |
| KEV catalog | `2026.11.27`, 1,808 entries, SHA-256 `05be4bfcfd70004c57756f02231e308e4273cd0c0ae513695c91bf45de483b3d`. Refresh and subsequent offline lookup verified. |

Raw scan artifacts and public datasets were kept in private runtime storage. Report hashes identify the original measured artifacts. Scan timestamps, report paths and CycloneDX serial numbers can change on a repeat run.

Run `python -m unittest discover -s tests -v` for automated validation. Set `SCA_TEST_TRIVY` to the absolute Trivy executable and `SCA_TEST_TRIVY_CACHE` to a provisioned stable cache to enable the genuine before/after integration test. Set `SCA_TEST_KEV_FILE` or `SCA_TEST_EPSS_FILE` to the respective official bulk JSON or compressed CSV to exercise genuine offline dataset validation. Use the [runbook](sca.md) to reproduce local scans and exports.

The combined local suite discovered **59 tests** and completed in **6.063 seconds**, with **58 passed and one skipped**. The skip was the genuine EPSS test because the cloud proxy denied access to FIRST's bulk endpoint. Linux validation exercised the live SCA path, local KEV enrichment, malformed outputs, partial coverage, asset scope comparison, timeouts, path rejection and integrity mismatches. The Windows/Python 3.11 CI job is defined and awaits execution. Existing synthetic teaching fixture tests remain baseline regressions.

## Assessment mapping

| Assessment objective | Member 2 evidence and limits |
|---|---|
| Innovation and completeness | Cross-ecosystem dependency inventory, CycloneDX export, independent public intelligence cache, and provenance-aware verification. Live EPSS refresh remains to be validated. |
| Technical depth and feasibility | Stable advisory/component identity, parser validation, offline schema resolution and reproducible same-database comparisons. Measured on locally provisioned Linux with a separately defined Windows workflow. |
| Security engineering and defence-in-depth | Path and process controls, bounded output, local evidence integrity, and explicit upstream network boundaries. Platform sandboxing and authorization are integration work. |
| Reliability, performance and structured testing | Genuine curated input set, measured runtimes, three repeated polyglot scans, and controlled failure tests. The sample sizes support proof-of-concept observations. |
| Integration | Versioned Python interface and legacy finding fields. Database history, assessment orchestration, and user-facing controls depend on the owning team components. |
