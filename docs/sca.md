# Member 2 local software composition analysis

The SCA engine inventories dependencies declared in approved local projects, scans them with Trivy, and records enough evidence to compare two assessments. It starts independently of Flask, SQLite and Ollama. The existing `project.py` commands and sample dashboard remain available for the classroom demonstration.

## Install and provision

Use Python 3.11 or later. Install the independent SCA dependency into your Python environment.

```text
python -m pip install -r requirements-sca.txt
```

Use the official Trivy installer or a release archive verified against the publisher's checksums. The evaluated version is **0.76.2**. Put the trusted executable on `PATH` or supply its absolute path using `--trivy`. Keep Trivy and its cache outside the approved target root. These commands work from an activated environment in PowerShell and a POSIX shell. Replace each path with a local path and use the same state directory for subsequent commands.

```text
trivy --cache-dir "path/to/trivy-cache" image --download-db-only --skip-version-check --disable-telemetry
trivy --cache-dir "path/to/trivy-cache" image --download-java-db-only --skip-version-check --disable-telemetry
python -m app.sca --state-dir "path/to/private-state" refresh-intel kev
python -m app.sca --state-dir "path/to/private-state" refresh-intel epss
```

The Java database is needed for analyzers that use it. Provisioning requires network access to approved Trivy OCI registries and to the fixed bulk intelligence hosts. The KEV source is CISA’s official GitHub mirror. FIRST publishes the bulk EPSS dataset at `epss.empiricalsecurity.com`. Refresh each source separately and finish database provisioning before scanning. Use a new cache directory to stage a database update while a scan uses the current one. [Trivy release](https://github.com/aquasecurity/trivy/releases/tag/v0.76.2) · [Trivy database configuration](https://www.trivy.dev/docs/latest/configuration/db/) · [CISA KEV mirror](https://github.com/cisagov/kev-data) · [FIRST EPSS](https://www.first.org/epss/data_stats)

## Scan, export and compare

```text
python -m app.sca --state-dir "path/to/private-state" scan --approved-root "path/to/approved-snapshots" --target "path/to/approved-snapshots/before" --asset AST-ECOM --scope storefront --trivy-cache "path/to/trivy-cache"
python -m app.sca --state-dir "path/to/private-state" scan --approved-root "path/to/approved-snapshots" --target "path/to/approved-snapshots/after" --asset AST-ECOM --scope storefront --trivy-cache "path/to/trivy-cache"
python -m app.sca --state-dir "path/to/private-state" show BASELINE_SCAN_ID
python -m app.sca --state-dir "path/to/private-state" compare BASELINE_SCAN_ID FOLLOW_UP_SCAN_ID
python -m app.sca --state-dir "path/to/private-state" export-sbom FOLLOW_UP_SCAN_ID
```

The default state path is `%LOCALAPPDATA%/it2527-sca` on Windows or `${XDG_STATE_HOME:-~/.local/state}/it2527-sca` on Linux. With no `--trivy-cache`, the scanner expects a cache at `STATE/trivy`. The CLI prints JSON. A scan command exits 1 when execution fails, times out, is unavailable or is rejected. A successful process may still yield an `unsupported` or `inconclusive` assessment. Consumers should inspect `assessment` and `coverage`. Export writes the original validated CycloneDX bytes to stdout. Redirect to a private location using a byte-preserving shell or capture stdout with Python. Legacy PowerShell text redirection can change the encoding.

Only use an asset ID and scope that you have associated with the supplied snapshots. A scope identifies one logical project within the asset across runs. Scan a baseline and its developer-updated copy with the same Trivy configuration and database to reduce ambiguous results.

## Coverage and evidence

- Discovery recognises dependency files across Python, JavaScript, Java, Go, PHP, Ruby, Rust and .NET. A candidate becomes assessed only when compatible Trivy output establishes a usable inventory. A companion file, such as `package.json` alongside a supported lockfile, can be accounted for by the assessed lockfile.
- Coverage concerns static dependency evidence. A pip requirements file may represent only pinned declared dependencies. Maven metadata can be incomplete in offline mode. Tool version, lockfile type, build-time dependency resolution, and local metadata affect coverage. Coverage labelled `adequate` applies to the observed file inventory and scanner policy.
- Retain raw vulnerability JSON and the generated SBOM per run. CycloneDX 1.6 and 1.7 are validated with packaged official schemas and local dependency-reference checks. The SBOM can include records for dependency files as well as package components. The coverage component count reports discovered package entries where Trivy provides them, so it can differ from the SBOM count.
- Intelligence updates download only bulk datasets. A scan reads local caches, correlates them by CVE, and reports freshness per source. A stale but valid snapshot can provide historical values. Missing EPSS values remain null. An absent KEV entry is an assertion about that dated catalog.
- Comparison requires positive coverage and component evidence for conclusions from absence. When a file vanishes or inventory cannot substantiate removal, the result is unverified. A matched advisory can persist across a package upgrade. Newly detected findings may already have existed outside the assessed baseline scope, so the comparison gives an observation and reason code.
- Full Trivy database hashing contributes to runtime and assumes the cache stays stable. Keep the scanner/cache on operator-managed paths. The Java database adds considerable storage and read cost.

## Threat model and handoff

| Layer | Implemented in Member 2 | Platform responsibility |
|---|---|---|
| Application | Target containment, link/reparse and hardlink rejection, static input snapshot, entry and byte budgets, argument arrays, trusted configuration, time and report bounds, schema checks, and safe status messages. | Authenticate and authorize by user, asset and target; stage a stable private input directory; reject unsafe archive entries during upload; encode output and validate links before rendering. |
| Data | Private per-run directories, atomic publication, artifact and record digests, offline intelligence cache, repository-relative paths in normalized records. | Apply Windows ACLs or Unix permissions to trusted parent directories; enforce retention, encryption and user-scoped artifact access as necessary. Treat raw reports as sensitive. Digests rely on a trusted artifact store. |
| System and network | Strip inherited scanner credentials/configuration and disable supported Trivy network features; bound runtime and scanner output; kill the POSIX process group on failure. Windows terminates the scanner process. | Run a least-privilege isolated worker with filesystem and egress restrictions, CPU/RAM/disk limits and Windows process-group or Job Object management. Separate approved public provisioning from untrusted-input execution. |

Treat this as a local academic proof of concept. Worker isolation matters because scanner parsers handle untrusted content, temporary files consume disk, and the input copy assumes the staging tree stays stable. Use approved educational or public material for the demonstration. Sensitive source, caches, and generated evidence belong in private storage.

See [scan contracts](scan-contracts.md) for integration details and [evaluation](sca-evaluation.md) for measured results.
