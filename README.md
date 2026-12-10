# PatchTrail GitHub Action

Zero-config security scanning, lockfile and CycloneDX SBOM submission, container image cataloging, and verified build provenance for [PatchTrail](https://patchtrail.io).

## Quickstart

### Continuous repository & PR inventory (`mode: auto`, default)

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

- On default-branch pushes, evaluates and advances the repository head (`patchtrail ci`).
- On pull requests and feature branches, submits committed lockfiles (`patchtrail ci submit-lockfiles`).
- Appends a Markdown receipt or vulnerability summary directly to the GitHub Actions Step Summary.

### Catalog and submit a built container image

```yaml
      - uses: patchtrail-io/action@v0
        with:
          api-key: ${{ secrets.PATCHTRAIL_API_KEY }}
          asset: my-service
          image: ghcr.io/your-org/my-service@${{ steps.build.outputs.digest }}
          publish: "true"
          attestation: provenance.dsse.json # optional signed DSSE provenance
```

*(If you log in to a private container registry in an earlier step via `docker/login-action`, credentials are forwarded automatically for image cataloging.)*

### Gate builds with standalone offline OSV scanning (no API key required)

```yaml
      - uses: patchtrail-io/action@v0
        with:
          mode: scan
          fail-on: high # never | findings | low | medium | high | critical
```

## Verification & Supply-Chain Security

Before executing any CLI binary or container image, this action:

1. Downloads the signed release manifest (`release.json`) and detached ML-DSA-65 signature (`release.json.sig`).
2. Verifies the ML-DSA-65 signature fail-closed against PatchTrail's pinned component release public key.
3. Runs only the digest-pinned Linux container image or SHA-256-verified native Apple Silicon macOS executable listed in the verified manifest.

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `api-key` | — | PatchTrail API key (`inventory:publish` or `inventory:write`). Optional for `mode: scan`. |
| `mode` | `auto` | `auto`, `ci`, `lockfiles`, `sbom`, `image`, or `scan`. |
| `asset` | — | Enrolled CI asset ID (required for `sbom` and `image` modes). |
| `image` | — | Digest-pinned image reference (`registry/repo@sha256:...`) for `image` mode. |
| `sbom` | — | Explicit CycloneDX or SPDX JSON report path. |
| `attestation` | — | Optional signed DSSE build provenance envelope path. |
| `publish` | `false` | Auto-enroll and publish the image build source (`true`/`false`). |
| `fail-on` | `findings` | Severity exit gate in `scan` mode (`never`, `findings`, `low`, `medium`, `high`, `critical`). |
| `working-directory` | `.` | Subdirectory inside the checkout workspace. |
| `team` | — | Optional team ID when using a multi-team key. |
| `server` | `https://api.patchtrail.io` | PatchTrail API origin. |
| `version` | `0.1.12` | Pinned PatchTrail CLI release version. |

## Documentation

Full CLI & CI reference: https://docs.patchtrail.io/reference/cli-and-ci/
