# PatchTrail CLI & GitHub Action

`patchtrail` prevents leaked credentials and private keys from entering Git repositories, scans lockfiles, SBOMs, and container images in CI or locally — and bridges build digests to live running Kubernetes workloads, booted Linux kernels, and inline route virtual patching on [PatchTrail](https://patchtrail.io). Install the [PatchTrail Kubernetes Operator](https://github.com/patchtrail-io/operator) for Kubernetes and the [PatchTrail Linux Host Agent](https://github.com/patchtrail-io/host-agent) for Linux. Local scans, Secret Guard, and CI tools build as a standalone binary with zero server dependencies.

```sh
cargo build --release --locked
./target/release/patchtrail --help
```

Scan reports and CI receipts use stdout. PatchTrail diagnostics use compact logs on stderr at warn level by default. Set `PATCHTRAIL_LOG_FORMAT=json` for structured diagnostics and use `RUST_LOG` to change the filter. OSV-Scanner's own errors go to stderr. When running in GitHub Actions, `patchtrail` also appends a Markdown receipt or scan summary to `$GITHUB_STEP_SUMMARY`.

## GitHub Actions quickstart

Use `patchtrail-io/action` directly in `.github/workflows/patchtrail.yml`. On Linux runners, `scan` and `image` modes run the pre-packed `ghcr.io/patchtrail-io/cli` container image; repository and SBOM modes (as well as macOS Apple Silicon runners) cache and verify the signed native executable.

### Mode 1 — Free zero-account PR & lockfile scan (`mode: scan`)

Works immediately in any public or private repository with **no API key** or PatchTrail account. Gate pull requests with `fail-on: high` (or `critical`), view the Markdown findings table directly in `$GITHUB_STEP_SUMMARY`, and export SARIF or CycloneDX 1.6 reports with the CLI.

```yaml
name: PatchTrail Dependency Scan
on: [pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: patchtrail-io/action@v0
        with:
          mode: scan
          fail-on: high
```

### Mode 2 — Continuous lockfile, multi-ecosystem SBOM & image sync (`mode: auto` + `api-key`)

Connect committed lockfiles across 15+ ecosystems, synthesized CycloneDX 1.6 SBOMs, and pushed container image `@sha256:...` digests directly to [PatchTrail](https://patchtrail.io):

```yaml
name: PatchTrail Security
on: [push, pull_request]
jobs:
  patchtrail:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: patchtrail-io/action@v0
        with:
          api-key: ${{ secrets.PATCHTRAIL_API_KEY }}
```

In default `auto` mode, pushes to the default branch assess and advance the repository head (`patchtrail ci`), while branch and pull request runs submit committed lockfiles (`patchtrail ci submit-lockfiles`) with zero manual repository, commit, or branch flags. **Repository & CI Secret Guard is default-on** across `auto`, `ci`, `lockfiles`, `sbom`, and recursive `scan` runs — blocking leaked credentials, private keys, and transient commits on pull requests without ever transmitting or logging plaintext secrets. Pass `asset: my-service` (or `mode: sbom`) to synthesize and submit a complete CycloneDX 1.6 SBOM across Go, Python, Ruby, PHP, Java, .NET, Dart, JavaScript/Bun, Rust, and Elixir lockfiles, `image: registry.example/org/app@sha256:...` with `asset: my-image` to catalog and submit a container image, `mode: scan` to run a standalone OSV + Secret Guard check without an API key, or `mode: secrets` to run Secret Guard standalone.

### Mode 3 — Standalone zero-plaintext Secret Guard (`mode: secrets`)

Gate pull requests and branch pushes strictly on leaked credentials, private keys, and transient commits (`fetch-depth: 0` enables full `base..HEAD` in-flight commit diff inspection). Works standalone with **no API key**, or pass `api-key` to enforce team Console waiver approvals, update `PT-SECR-01` compliance posture, and verify/auto-revoke live PatchTrail tokens:

```yaml
name: PatchTrail Secret Guard
on: [push, pull_request]
jobs:
  secrets:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: patchtrail-io/action@v0
        with:
          mode: secrets
          # Optional: connect to PatchTrail Console for waiver governance, PT-SECR-01 & live self-token protection
          api-key: ${{ secrets.PATCHTRAIL_API_KEY }}
```

### GitHub Action inputs & outputs (`patchtrail-io/action`)

| Input | Default | Description |
| --- | --- | --- |
| `mode` | `auto` | `auto` (default-branch assessment + branch/PR lockfiles + Secret Guard), `ci`, `lockfiles`, `sbom`, `image`, `scan`, or `secrets` |
| `api-key` | *(optional)* | PatchTrail API key (or `PATCHTRAIL_API_KEY` env); optional for standalone `scan` and `secrets` modes |
| `fail-on` | `never` | Vulnerability failure threshold in `scan` mode (`never`, `findings`, `low`, `medium`, `high`, `critical`); Secret Guard always blocks unwaived secrets |
| `asset` | *(optional)* | Enrolled CI asset ID (required for `sbom` and `image` modes; optional in `auto` mode) |
| `image` | *(optional)* | Digest-pinned container image (`registry/repo@sha256:...`) for `image` mode |
| `sbom` | *(optional)* | CycloneDX or SPDX JSON report path for `sbom` or `scan` mode |
| `attestation` | *(optional)* | Signed DSSE build provenance envelope path for `image` or `sbom` mode |
| `publish` | `false` | Auto-enroll and publish an image build source (`true` / `false`) |
| `working-directory` | `.` | Repository checkout subdirectory relative to `GITHUB_WORKSPACE` |
| `team` | *(optional)* | PatchTrail team ID when using a multi-team personal API key |
| `server` | `https://api.patchtrail.io` | PatchTrail API origin |

Outputs: `operation-id`, `revision-id`, `snapshot-id`, `submitted-lockfiles`, `scan-exit-code`.

## Repository & CI Secret Guard (`patchtrail secrets`)

Secret Guard prevents API tokens, cloud credentials, authenticated database URIs, and private keys from entering Git repositories across `<30 ms` local hooks and CI pipelines while guaranteeing **zero plaintext**: raw secret values never appear in terminal output, GitHub Actions logs, `$GITHUB_STEP_SUMMARY`, `.patchtrail/secret-waivers.toml`, or PatchTrail API requests.

- **Structured credential verifiers + contextual entropy**: Detects GitHub classic tokens (with Base62 CRC32 checksum verification) & fine-grained PATs, GitLab, npm, PyPI, Docker Hub, AWS (`AKIA`/`ASIA` + secret keys), GCP service-account JSON & API keys, Azure Storage keys, DigitalOcean, HashiCorp Vault, Stripe live/test/webhook secrets (`pk_` publishable keys excluded), Slack, Telegram, SendGrid, OpenAI, Anthropic, PEM/OpenSSH/PGP/`AGE-SECRET-KEY-1` private keys, authenticated database/broker URIs (`postgres://`, `mysql://`, `mongodb+srv://`, `rediss://`, `amqps://`, `clickhouse://`), and secret-named high-entropy assignments — while scanning lockfiles in structured-only mode so integrity hashes never false-positive.
- **Non-waivable live PatchTrail credentials**: Personal API keys (`ptak_`), Kubernetes cluster keys (`ptkc_`), and Linux host tokens (`ptha_`) are verified by SHA-256 digest (never plaintext), cannot be waived when live, and support automatic immediate revocation.
- **3-scope Git lifecycle (zero ghost waivers)**:
  1. **Active `HEAD` tree**: Blocks unwaived secrets; allows exact `(rule, file, ptsf_v1_<64-hex> HMAC)` entries in `.patchtrail/secret-waivers.toml` (with optional Team Owner/Admin Console approval).
  2. **In-flight branch commits (`base..HEAD`)**: Blocks secrets added in Commit 1 and deleted in Commit 2 of a pull request, instructing the author to rotate (if live) and rebase/squash the commit out of the branch.
  3. **Merged Git history**: Deleting a previously waived test fixture *and* its `.patchtrail/secret-waivers.toml` entry stays **100% silent** in future diffs and full-history audits; older unwaived deleted secrets can be resolved once in Console or via `patchtrail secrets resolve` (`revoked_or_rotated`, `historical_test_fixture`, or `purged_from_history`).

```sh
# Install fast (<30ms) local .git/hooks/pre-commit and pre-push hooks
patchtrail secrets install-hook

# Scan the active checkout and in-flight branch commits (text, json, or sarif)
patchtrail secrets check
patchtrail secrets check --staged
patchtrail secrets check --format sarif > secrets.sarif

# Waive an intentional non-sensitive test fixture by exact (rule, file, HMAC fingerprint)
patchtrail secrets waive --file tests/fixtures/mock_stripe.rs --line 14 \
  --reason "Synthetic non-live test fixture for webhook parser unit tests"

# Prune stale waivers whose target test fixtures were removed from HEAD
patchtrail secrets prune-waivers

# Audit full Git history (deleted fixtures that were waived pre-deletion stay 100% silent)
patchtrail secrets audit-history --fail-on-unresolved

# Record audited resolution of an older deleted historical secret
patchtrail secrets resolve --fingerprint ptsf_v1_<64hex> --file config/old.env \
  --rule stripe-test-key --kind revoked_or_rotated --note "Rotated and invalidated in Stripe"
```

Each entry in `.patchtrail/secret-waivers.toml` binds one exact `(rule, file, fingerprint)` tuple — wildcards, directory globs, and inline ignore comments are rejected. Modifying a waived secret or copying it to another file invalidates its fingerprint immediately, and deleting a waived test fixture together with its `.patchtrail/secret-waivers.toml` entry requires no ghost waivers in future branch or full-history audits.

### Why link CI to PatchTrail Runtime

> **7-day free trial · No credit card · From €9/team/mo** — [Get started at patchtrail.io](https://patchtrail.io)

Static CI scanners dump hundreds of CVEs that are not even running or were already backport-patched by the distro. Linking `patchtrail-io/action` to [PatchTrail](https://patchtrail.io) Kubernetes and Linux runtime protection bridges build digests to production reality:

- **Verify what is actually running:** Match CI image `@sha256:...` digests and lockfile inventories against live Kubernetes replica digests and booted Linux kernels so your team focuses on real exposure.
- **Zero-restart inline virtual patching:** Shield exposed Kubernetes Ingress and Gateway API routes with inline WAF virtual patches while your dependency fix builds and passes CI.
- **Automatic closure on rollout:** Findings stay open until the patched image digest or kernel actually rolls out in production, then close automatically.

## Scan lockfiles and SBOMs

Install [OSV-Scanner v2.7.1](https://github.com/google/osv-scanner/releases/tag/v2.7.1) on the runner's `PATH`. Point the scanner at a populated OSV cache with `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY`, or add `--download-databases` to fetch or refresh the public advisory archives for the encountered ecosystems. Regular scans run offline. The runner can reuse the cache between jobs. [OSV cache layout](https://google.github.io/osv-scanner/usage/offline-mode/)

```sh
patchtrail scan --lockfile=package-lock.json --lockfile services/payments/Cargo.lock
patchtrail scan --sbom build/dependencies.json
patchtrail scan --lockfile mix.lock --format inventory-json
patchtrail scan -r . --format sarif > findings.sarif
patchtrail scan -r frontend -r services --format cyclonedx > inventory.cdx.json
```

Supply CycloneDX JSON or SPDX 2.x JSON by path with `--sbom`. Recursive discovery recognizes standard SBOM names such as `bom.json`, `orders.cdx.json` and `orders.spdx.json`, plus supported lockfiles throughout a monorepo. It honors Git ignore rules. Pass build artifacts explicitly when they live in ignored directories. Scans require no account or repository configuration. Package resolution and call analysis are disabled. [Supported formats](https://google.github.io/osv-scanner/supported-languages-and-lockfiles/)

The pinned engine was verified against 37 source filenames, covering 34 distinct formats once filename aliases are grouped. The table describes the standalone scan command. Continuous repository inventory in the server has its own enrollment and reader list.

| Language or tooling | Resolved files and generated inventory | Source declarations |
| --- | --- | --- |
| C and C++ / Conan | `conan.lock` | |
| Dart and Flutter / Pub | `pubspec.lock`, `.dart_tool/package_config.json` | |
| Elixir / Mix and Hex | `mix.lock` | |
| Go modules | `vendor/modules.txt` | `go.mod` |
| Haskell / Cabal and Stack | `cabal.project.freeze`, `stack.yaml.lock` | |
| Java / Gradle and Maven | `gradle.lockfile` or `buildscript-gradle.lockfile`, `gradle/verification-metadata.xml` | `pom.xml` |
| JavaScript and TypeScript / npm, pnpm, Yarn and Bun | `package-lock.json` or `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock` | |
| Julia / Pkg | `Manifest.toml` | |
| .NET / NuGet and Paket | `packages.config`, `packages.lock.json`, `*.deps.json`, `project.assets.json`, `paket.lock` | `*.csproj`, `Directory.Packages.props` |
| PHP / Composer | `composer.lock` | |
| Python / Pipenv, Poetry, PDM, uv and pip | `Pipfile.lock`, `poetry.lock`, `pdm.lock`, `uv.lock`, `pylock.toml` | `requirements.txt` |
| R / renv | `renv.lock` with CRAN packages | |
| Ruby / Bundler | `Gemfile.lock` or `gems.locked` | |
| Rust / Cargo | `Cargo.lock` | |
| Swift / Swift Package Manager | `Package.resolved` | |

Source declarations show what the selected reader can extract from the file. Use a resolved input where possible and pin versions in declaration-based inputs. Offline scans use the cached advisory archives for each reported ecosystem. A supported format can contain private, local, or unresolved entries whose versions or advisory status the engine cannot establish. [OSV-Scanner source format documentation](https://google.github.io/osv-scanner/supported-languages-and-lockfiles/) · [Pinned SCALIBR extractors](https://github.com/google/osv-scalibr/blob/v0.5.3/docs/supported_inventory_types.md)

| Exit | Meaning |
| --- | --- |
| 0 | Scan completed with no known vulnerable dependencies |
| 1 | Scan completed with findings |
| 2 | Invalid command arguments |
| 127 | Scanner unavailable, required advisory data missing, or scan incomplete |
| 128 | No supported packages found |

The default output lists the source file, package version and advisory IDs. Use `--format json` for findings, `inventory-json` for the scanner’s source-attributed package inventory and findings, or `sarif` for code-scanning tools. The pinned engine’s `cyclonedx` reporter has a narrower ecosystem map. Use `inventory-json` for Hackage, SwiftURL, and Julia records. Write output outside the recursively scanned tree or into an ignored build directory. CI can retain these artifacts on exit 1. A source scan covers resolved package versions that the selected readers can identify. A build-generated SBOM can supply dependency relationships and artifact-specific composition evidence for the signal drawer.

Guided remediation is planned as a separate command. The intended workflow selects a manifest and lockfile, previews a patch, then applies it to the working tree or opens a pull request when explicitly requested. The scan command reads project files and reports findings.

## CI build reports

Submit the CycloneDX JSON generated by a build. `ci submit` defaults to `https://api.patchtrail.io`. Set `--server` to another HTTPS origin or a loopback HTTP origin for local development. Set `PATCHTRAIL_CA_FILE` to a PEM bundle if the PatchTrail API uses a private CA.

For an enrolled CI asset, set the runner secret `PATCHTRAIL_API_KEY` to a personal API key with `inventory:write` for the selected team and exact asset ID. Use one increasing build sequence per asset. Include the full Git commit and platform manifest digest when available.

```sh
patchtrail ci submit --server http://127.0.0.1:4180 --team team_local \
  --asset orders --sequence 42 --report target/bom.json \
  --commit "$GIT_COMMIT" --image-digest "$IMAGE_DIGEST"
```

To publish a build and register its inventory source, use a team-scoped key with `inventory:publish` and include the source repository, full commit and image manifest digest.

```sh
patchtrail ci submit --team "$TEAM_ID" --asset orders --sequence "$BUILD_SEQUENCE" \
  --repository git.example/team/orders --label "Orders release" \
  --commit "$GIT_COMMIT" --image-digest "$IMAGE_DIGEST" --report image.cdx.json
```

Inside GitHub Actions or GitLab CI, `--sequence`, `--commit`, and (when `--publish` is set) `--repository` are detected automatically from the runner environment, and `--team` is optional for single-team keys. Omitting `--report` on an enrolled asset observation (`patchtrail ci submit --asset orders`) synthesizes a CycloneDX 1.6 SBOM directly from committed lockfiles across Go (`go.sum`, `go.mod`, `vendor/modules.txt`), Python (`uv.lock`, `poetry.lock`, `Pipfile.lock`, `requirements.txt`), Ruby (`Gemfile.lock`, `gems.locked`), PHP (`composer.lock`), Java (`gradle.lockfile`, `pom.xml`), .NET (`packages.lock.json`, `paket.lock`, `project.assets.json`), Dart (`pubspec.lock`), JavaScript (`package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`), Rust (`Cargo.lock`), and Elixir (`mix.lock`). Use `patchtrail ci catalog-source --output bom.cdx.json` to write that synthesized CycloneDX 1.6 document to disk or stdout.

Stdout contains the accepted `operation_id` and a `snapshot_id` that can be empty while processing continues. Retry an interrupted submission with the same report bytes and build identity. Reports are limited to 4 MiB.

Use `ci receipt` to check a submission without uploading it again. Supply the expected team with `--team` or `PATCHTRAIL_TEAM`. The command prints the verified item as JSON. With `--wait` it polls pending results for up to two minutes. Inspect the returned `state` or `coverage` to distinguish success from a failed or canceled operation.

```sh
patchtrail ci receipt --team "$TEAM_ID" --operation "$OPERATION_ID" --wait
patchtrail ci receipt --team "$TEAM_ID" --revision "$REVISION_ID"
```

### Submit signed build evidence

For a CI source with a provenance policy, add `--attestation` to submit the signed DSSE envelope alongside the CycloneDX report. Supply the full commit and platform manifest digest on every signed submission.

```sh
patchtrail ci submit --team "$TEAM_ID" --asset orders --sequence "$BUILD_SEQUENCE" \
  --repository git.example/team/orders --commit "$GIT_COMMIT" --image-digest "$IMAGE_DIGEST" \
  --report image.cdx.json --attestation provenance.dsse.json
```

The CLI reads the report and the signed envelope from regular files and sends their original bytes in one request. The report can be up to 4 MiB and the envelope up to 128 KiB. Keep both files and the build sequence for retries. The server verifies the signed evidence against the CI source’s policy before accepting the submission.

### Submit repository lockfiles from CI

A CI checkout can publish its committed dependency inputs with a team-scoped `inventory:publish` key. No GitHub App connection is required. Supply the checkout root and the full Git commit to read.

```sh
patchtrail ci submit-lockfiles --team "$TEAM_ID" --repository git.example/team/orders \
  --commit "$GIT_COMMIT" --root .
```

In GitHub Actions and GitLab CI, `patchtrail ci submit-lockfiles` detects `--repository`, `--commit`, and `--root` automatically when omitted (refusing ambiguous environments when both providers' variables are set unless explicit flags are supplied). The command discovers npm, shrinkwrap, pnpm, Yarn, Cargo, uv and Mix lockfiles in the commit, along with recognized Bun lockfiles (`bun.lock` and `bun.lockb`) so unsupported scopes are recorded explicitly. It includes corresponding manifests in their directory and workspace descendants, plus a committed `.patchtrail.yml` at the repository root when present. PatchTrail applies the repository selectors to the uploaded dependency files. The runner supplies the repository identity. The command skips unrelated source and uncommitted files and rejects a submission if a selected dependency path is a Git symlink. A request can contain up to 256 files, 2 MiB per lockfile or manifest, 64 KiB for configuration and 16 MiB total. Stdout carries `operation_id` and `revision_id` as JSON. A revision lookup requires `inventory:read` and a published repository head. A branch submission can be accepted without becoming that head.

### Reassess the default branch from GitHub Actions or GitLab CI

Add a `PATCHTRAIL_API_KEY` secret or protected CI variable with **Publish build inventory** access to one team, then run `patchtrail ci`:

```yaml
# GitLab CI (.gitlab-ci.yml)
patchtrail:
  script: patchtrail ci
```

The command reads either GitHub Actions (`GITHUB_ACTIONS=true`) or GitLab CI (`GITLAB_CI=true`) pipeline context. It submits lockfiles on a default-branch push, including after automated dependency merges, skips pull requests, tags, and non-default branches, and confirms the live remote head before submitting.

### Generate an image catalog on a runner

Install Crane and Trivy on the runner. Pass the exact platform manifest from the pushed artifact. The command checks the manifest digest and runs Trivy offline without launching the image. Use `--registry-config` for a Docker config directory scoped to the registry and `--registry-ca` for its private TLS CA. `--oci-layout` accepts an existing single-platform OCI layout and checks its blob hashes locally, so the command needs only Trivy for that input. Use `--trivy-cache-dir` when the package types in the image need preseeded Trivy data.

```sh
patchtrail ci catalog-image --image "registry.example/team/orders@$IMAGE_DIGEST" \
  --output image.cdx.json
```

The command writes either CycloneDX JSON to stdout or a completed file at `--output`. Keep the file for submission retries. Cataloging uses registry credentials only when pulling the image and does not use the PatchTrail API key.

## Local verification

```sh
cargo test --locked --all-targets -- --include-ignored
cargo clippy --locked --all-targets -- -D warnings
```

The offline scan acceptance test uses OSV-Scanner, Python 3 and a synthetic advisory archive. The CI tests use local HTTPS and OCI fixtures.
