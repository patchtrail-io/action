#!/usr/bin/env node
// PatchTrail Security GitHub Action — zero-dependency Node 24 entrypoint.
// Verifies ML-DSA-65 release signatures natively via node:crypto, runs the
// signed PatchTrail CLI without echoing raw shell/Python scripts, and renders
// human-friendly status & remediation output with GitHub PR annotations.

import { spawnSync } from 'node:child_process';
import { createHash, createPublicKey, verify as cryptoVerify } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';

const SEMVER_RE = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/;
const OCI_MANIFEST_MEDIA_TYPE = 'application/vnd.oci.image.manifest.v1+json';
const RELEASE_MANIFEST_MEDIA_TYPE = 'application/vnd.patchtrail.release-manifest.v1+json';
const RELEASE_SIGNATURE_MEDIA_TYPE = 'application/vnd.patchtrail.ml-dsa-65-signature.v1';
const MLDSA65_SPKI_PREFIX_HEX = '308207b2300b0609608648016503040312038207a100';
const MLDSA65_CONTEXT = Buffer.concat([
  Buffer.from('patchtrail-component-release-mldsa65-v1', 'ascii'),
  Buffer.from([0]),
]);
const TRANSIENT_HTTP_CODES = new Set([408, 429, 502, 503, 504]);
const RETRY_BACKOFF_MS = [500, 1000, 2000];

const DEFAULT_PUBLIC_KEY =
  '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';

const RULE_BLAST_RADIUS = {
  'stripe-live-key': 'Live Stripe secret key can authorize charges, refunds, and customer data export.',
  'stripe-restricted-key': 'Live Stripe restricted key grants scoped billing and customer API access.',
  'aws-access-key-id': 'AWS IAM access key ID paired with a secret key grants programmatic cloud account access.',
  'aws-secret-access-key': 'AWS secret access key enables authenticated AWS API calls and resource mutations.',
  'github-classic-token': 'GitHub personal access token can clone private repositories and push code or releases.',
  'github-fine-grained-token': 'GitHub fine-grained token grants repository, workflow, or organization API permissions.',
  'github-oauth-token': 'GitHub OAuth user token grants live GitHub API access on behalf of the user.',
  'github-server-token': 'GitHub App installation/server token grants repository and Check Run permissions.',
  'openai-api-key': 'OpenAI API key allows external callers to consume model quota and read organization resources.',
  'anthropic-api-key': 'Anthropic API key allows external callers to bill inference usage against your account.',
  'slack-bot-token': 'Slack bot/user token allows reading channel history and posting messages into your workspace.',
  'slack-webhook-url': 'Slack incoming webhook URL lets anyone post arbitrary phishing or spoofed alerts to Slack.',
  'gcp-service-account-key': 'Google Cloud service account private key grants IAM-authenticated GCP API access.',
  'google-api-key': 'Google API key can expose billed cloud APIs if not strictly origin/IP-restricted.',
  'private-key-pem': 'Committed PEM private key compromises TLS, SSH, signing, or service authentication.',
  'database-connection-uri': 'Embedded database password allows direct SQL/NoSQL data access if network-reachable.',
};

function getInput(name, fallback = '') {
  const hyphenKey = `INPUT_${name.replace(/ /g, '_').toUpperCase()}`;
  const underscoreKey = `INPUT_${name.replace(/[- ]/g, '_').toUpperCase()}`;
  const raw = process.env[hyphenKey] ?? process.env[underscoreKey];
  if (raw === undefined || raw === '') {
    return fallback;
  }
  return String(raw).trim();
}

function escapeGhProp(value) {
  return String(value)
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A')
    .replace(/:/g, '%3A')
    .replace(/,/g, '%2C');
}

function escapeGhData(value) {
  return String(value)
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

function emitGhError(message, { file, line, title } = {}) {
  const props = [];
  if (file) props.push(`file=${escapeGhProp(file)}`);
  if (line && Number(line) > 0) props.push(`line=${Number(line)}`);
  if (title) props.push(`title=${escapeGhProp(title)}`);
  const prefix = props.length > 0 ? `::error ${props.join(',')}::` : '::error::';
  process.stdout.write(`${prefix}${escapeGhData(message)}\n`);
}

function appendGithubOutput(entries) {
  const outPath = process.env.GITHUB_OUTPUT;
  if (!outPath) return;
  const lines = [];
  for (const [k, v] of Object.entries(entries)) {
    if (v !== undefined && v !== null) {
      const clean = String(v).replace(/\r|\n/g, '');
      lines.push(`${k}=${clean}`);
    }
  }
  if (lines.length > 0) {
    fs.appendFileSync(outPath, `${lines.join('\n')}\n`, 'utf8');
  }
}

function appendStepSummary(markdown) {
  const sumPath = process.env.GITHUB_STEP_SUMMARY;
  if (!sumPath || !markdown || !markdown.trim()) return;
  fs.appendFileSync(sumPath, markdown.endsWith('\n') ? markdown : `${markdown}\n`, 'utf8');
}

function sha256Hex(buffer) {
  return `sha256:${createHash('sha256').update(buffer).digest('hex')}`;
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function fetchBytesWithRetry(url, headers = {}, timeoutMs = 30000) {
  for (let attempt = 0; attempt <= RETRY_BACKOFF_MS.length; attempt++) {
    try {
      const res = await fetch(url, {
        headers,
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (res.ok) {
        return Buffer.from(await res.arrayBuffer());
      }
      if (!TRANSIENT_HTTP_CODES.has(res.status) || attempt >= RETRY_BACKOFF_MS.length) {
        throw new Error(`HTTP ${res.status} fetching ${url}`);
      }
    } catch (err) {
      if (attempt >= RETRY_BACKOFF_MS.length) {
        throw err;
      }
    }
    await sleep(RETRY_BACKOFF_MS[attempt]);
  }
  throw new Error(`Exhausted retries fetching ${url}`);
}

function isExecutable(filePath) {
  try {
    fs.accessSync(filePath, fs.constants.X_OK);
    return fs.statSync(filePath).isFile();
  } catch {
    return false;
  }
}

function isDockerAvailable() {
  const probe = spawnSync('docker', ['info'], { stdio: 'ignore', timeout: 5000 });
  return probe.status === 0;
}

function readDefaultVersionFromActionYml() {
  try {
    const actionYmlPath = path.resolve(import.meta.dirname, '..', 'action.yml');
    const content = fs.readFileSync(actionYmlPath, 'utf8');
    const match = content.match(/default:\s*"(\d+\.\d+\.\d+)"\s*#\s*patchtrail-cli-version/);
    if (match) return match[1];
  } catch {
    // ignore
  }
  return '0.1.24';
}

function resolveRunnerTarget() {
  const osMap = { linux: 'linux', darwin: 'darwin' };
  const archMap = { x64: 'amd64', arm64: 'arm64' };
  const osName = osMap[process.platform];
  const archName = archMap[process.arch];
  return osName && archName ? `${osName}/${archName}` : `${process.platform}/${process.arch}`;
}

function buildContextLabel() {
  const repo = process.env.GITHUB_REPOSITORY || '';
  const sha = (process.env.GITHUB_SHA || '').slice(0, 7);
  const eventName = process.env.GITHUB_EVENT_NAME || '';
  const refName = process.env.GITHUB_REF_NAME || '';
  const headRef = process.env.GITHUB_HEAD_REF || '';

  const parts = [];
  if (repo && sha) parts.push(`${repo} @ ${sha}`);
  else if (repo) parts.push(repo);
  else if (sha) parts.push(sha);

  if (eventName === 'pull_request' || headRef) {
    const prMatch = refName.match(/^(\d+)\/merge$/);
    if (prMatch) parts.push(`PR #${prMatch[1]}`);
    else if (headRef) parts.push(`PR ${headRef}`);
  } else if (refName) {
    parts.push(`branch: ${refName}`);
  }

  return parts.length > 0 ? parts.join(' · ') : 'local checkout';
}

function readEventDefaultBranch() {
  const eventPath = process.env.GITHUB_EVENT_PATH;
  if (!eventPath || !fs.existsSync(eventPath)) return '';
  try {
    const doc = JSON.parse(fs.readFileSync(eventPath, 'utf8'));
    return String(doc?.repository?.default_branch || '').trim();
  } catch {
    return '';
  }
}

async function resolveVerifiedBackend(version, useDocker) {
  const target = resolveRunnerTarget();
  if (!useDocker && !new Set(['linux/amd64', 'linux/arm64', 'darwin/arm64']).has(target)) {
    throw new Error(`Unsupported runner platform: ${target}`);
  }

  const runnerTemp = process.env.RUNNER_TEMP || os.tmpdir();
  const cacheDir = path.join(runnerTemp, 'patchtrail-cli-cache', `v${version}`);
  const cliBin = path.join(cacheDir, 'patchtrail');

  if (!useDocker && isExecutable(cliBin)) {
    const verCheck = spawnSync(cliBin, ['--version'], { encoding: 'utf8' });
    if (verCheck.status === 0 && verCheck.stdout.trim() === `patchtrail ${version}`) {
      return { backend: 'native', cliBin, containerImage: '', label: `${target} · cached` };
    }
  }

  fs.mkdirSync(cacheDir, { recursive: true });
  const tokenDoc = JSON.parse(
    (
      await fetchBytesWithRetry(
        'https://ghcr.io/token?scope=repository:patchtrail-io/cli:pull',
        {},
        15000,
      )
    ).toString('utf8'),
  );
  const token = tokenDoc.token;
  const ghcrGet = (subpath, accept) =>
    fetchBytesWithRetry(
      `https://ghcr.io/v2/patchtrail-io/cli/${subpath}`,
      { Authorization: `Bearer ${token}`, Accept: accept },
      30000,
    );

  const relManifest = JSON.parse(
    (await ghcrGet(`manifests/v${version}-release`, OCI_MANIFEST_MEDIA_TYPE)).toString('utf8'),
  );
  const layers = Object.fromEntries((relManifest.layers || []).map((l) => [l.mediaType, l]));
  const manifestDesc = layers[RELEASE_MANIFEST_MEDIA_TYPE];
  const sigDesc = layers[RELEASE_SIGNATURE_MEDIA_TYPE];
  if (!manifestDesc || !sigDesc) {
    throw new Error('Release sidecar is missing signed manifest or ML-DSA-65 signature layer');
  }

  const relBytes = await ghcrGet(`blobs/${manifestDesc.digest}`, 'application/octet-stream');
  const sigBytes = await ghcrGet(`blobs/${sigDesc.digest}`, 'application/octet-stream');
  if (sha256Hex(relBytes) !== manifestDesc.digest) {
    throw new Error('Release manifest SHA-256 digest mismatch');
  }
  if (sha256Hex(sigBytes) !== sigDesc.digest || sigBytes.length !== 3309) {
    throw new Error('Release ML-DSA-65 signature digest or byte length mismatch');
  }

  const pinnedKeyB64 =
    (process.env.PATCHTRAIL_COMPONENT_RELEASE_PUBLIC_KEY || '').trim() || DEFAULT_PUBLIC_KEY;
  const rawPub = Buffer.from(pinnedKeyB64, 'base64');
  if (rawPub.length !== 1952) {
    throw new Error('Invalid ML-DSA-65 public key length');
  }
  const spkiDer = Buffer.concat([Buffer.from(MLDSA65_SPKI_PREFIX_HEX, 'hex'), rawPub]);
  const pubKey = createPublicKey({ key: spkiDer, type: 'spki', format: 'der' });
  if (!cryptoVerify(null, relBytes, { key: pubKey, context: MLDSA65_CONTEXT }, sigBytes)) {
    throw new Error('ML-DSA-65 release signature verification failed');
  }

  const releaseDoc = JSON.parse(relBytes.toString('utf8'));
  if (releaseDoc.component !== 'cli' || releaseDoc.version !== version) {
    throw new Error('Release manifest component or version mismatch');
  }
  const expiresMs = Date.parse(releaseDoc.expires_at);
  if (!Number.isFinite(expiresMs) || expiresMs <= Date.now()) {
    throw new Error('Release manifest has expired');
  }

  if (useDocker) {
    const images = (releaseDoc.artifacts || [])
      .filter((a) => a.kind === 'image' && a.target === 'linux/any')
      .map((a) => a.reference);
    if (images.length !== 1 || !images[0].includes('@sha256:')) {
      throw new Error('No signed container image digest found in release manifest');
    }
    const pull = spawnSync('docker', ['pull', '--quiet', images[0]], { encoding: 'utf8' });
    if (pull.status !== 0) {
      throw new Error(`Failed to pull verified PatchTrail container image: ${pull.stderr || ''}`);
    }
    return {
      backend: 'docker',
      cliBin: '',
      containerImage: images[0],
      label: 'container · linux/amd64',
    };
  }

  const matches = (releaseDoc.artifacts || [])
    .filter((a) => a.kind === 'executable' && a.target === target)
    .map((a) => a.reference);
  if (matches.length !== 1) {
    throw new Error(`No signed executable artifact found for ${target}`);
  }
  const exeManifestDigest = matches[0].split('@')[1];
  const exeManifestBytes = await ghcrGet(`manifests/${exeManifestDigest}`, OCI_MANIFEST_MEDIA_TYPE);
  if (sha256Hex(exeManifestBytes) !== exeManifestDigest) {
    throw new Error('Executable manifest SHA-256 digest mismatch');
  }
  const exeManifest = JSON.parse(exeManifestBytes.toString('utf8'));
  if (!Array.isArray(exeManifest.layers) || exeManifest.layers.length !== 1) {
    throw new Error('Unexpected executable layer count');
  }
  const exeLayer = exeManifest.layers[0];
  const exeBytes = await ghcrGet(`blobs/${exeLayer.digest}`, 'application/octet-stream');
  if (sha256Hex(exeBytes) !== exeLayer.digest) {
    throw new Error('Executable binary SHA-256 digest mismatch');
  }

  const tmpBin = `${cliBin}.${process.pid}.tmp`;
  fs.writeFileSync(tmpBin, exeBytes, { mode: 0o755 });
  fs.chmodSync(tmpBin, 0o755);
  fs.renameSync(tmpBin, cliBin);

  const verOut = spawnSync(cliBin, ['--version'], { encoding: 'utf8' });
  if (verOut.status !== 0 || verOut.stdout.trim() !== `patchtrail ${version}`) {
    throw new Error(`Unexpected runtime CLI version: ${(verOut.stdout || '').trim()}`);
  }

  return { backend: 'native', cliBin, containerImage: '', label: target };
}

function secretWhyBlocked(ruleId, ruleTitle, decision) {
  if (decision === 'block_live_self_token') {
    return 'Active PatchTrail credential grants live API or collector access to your workspace and is non-waivable.';
  }
  if (decision === 'block_transient_in_flight_secret') {
    return 'Deleting a secret in a follow-up commit still leaves it readable in Git history after merge.';
  }
  if (decision === 'block_pending_console_approval') {
    return 'Team governance requires an Owner or Admin to approve new secret waivers in PatchTrail Console.';
  }
  if (decision === 'block_waiver_rejected_or_revoked') {
    return 'An administrator explicitly rejected or revoked the waiver for this credential.';
  }
  if (decision === 'block_unresolved_historical') {
    return 'Team governance blocks default-branch builds while unresolved historical leaks remain unacknowledged.';
  }
  if (RULE_BLAST_RADIUS[ruleId]) {
    return RULE_BLAST_RADIUS[ruleId];
  }
  return `Committed ${ruleTitle || ruleId} in source control can be extracted by anyone with repository access.`;
}

function secretWhereLabel(finding) {
  const intro = (finding.introduced_commit_sha || '').slice(0, 7);
  const del = (finding.deleted_in_commit_sha || '').slice(0, 7);
  switch (finding.decision) {
    case 'block_live_self_token':
      return finding.auto_revoked
        ? 'Live PatchTrail credential (automatically revoked by team governance policy)'
        : 'Live PatchTrail credential (verified active against PatchTrail)';
    case 'block_transient_in_flight_secret':
      return `Unmerged PR/branch commit history (${intro ? `added in ${intro}` : 'prior commit'}${del ? `, deleted in ${del}` : ''} — still exposed in git log!)`;
    case 'block_pending_console_approval':
      return 'Waiver in .patchtrail/secret-waivers.toml awaiting console approval';
    case 'block_waiver_rejected_or_revoked':
      return 'Waiver in .patchtrail/secret-waivers.toml rejected or revoked';
    case 'block_unresolved_historical':
      return `Historical commit graph (${intro ? `introduced in ${intro}` : 'merged history'}, deleted without pre-deletion waiver)`;
    default:
      return 'Present in current commit (HEAD)';
  }
}

function secretHowToFixLines(finding) {
  const file = finding.file_path;
  const line = Math.max(1, Number(finding.line_number) || 1);
  const intro = (finding.introduced_commit_sha || 'branch-commit').slice(0, 12);
  const baseRef = process.env.GITHUB_BASE_REF ? `origin/${process.env.GITHUB_BASE_REF}` : 'origin/main';

  switch (finding.decision) {
    case 'block_live_self_token':
      return [
        '• Issue a replacement key in PatchTrail Console → Settings → API Keys and store it in GitHub Actions Secrets.',
        `• Remove the leaked token from ${file} and rewrite unmerged commits if on a branch.`,
      ];
    case 'block_transient_in_flight_secret':
      return [
        `• Rotate the credential if real, then drop commit ${intro} from this branch (git rebase -i ${baseRef}).`,
      ];
    case 'block_pending_console_approval':
      return [
        '• Ask a Team Owner or Admin to approve this waiver in PatchTrail Console → Repositories & CI → Secret Guard.',
      ];
    case 'block_waiver_rejected_or_revoked':
      return [
        `• Rotate the credential if real and remove it from ${file} and .patchtrail/secret-waivers.toml.`,
      ];
    case 'block_unresolved_historical':
      return [
        '• Confirm the historical credential was rotated, then record resolution:',
        `  patchtrail secrets resolve --fingerprint ${finding.fingerprint} --file ${file} --rule ${finding.rule_id} --kind revoked_or_rotated --note "<details>"`,
      ];
    default:
      return [
        '• Real credential: revoke/rotate it with the provider and read it from an environment secret.',
        '• Harmless test fixture: waive this exact (file, rule, secret) tuple in git:',
        `  patchtrail secrets waive --file ${file} --line ${line} --reason "<why this fixture is safe>"`,
      ];
  }
}

function renderSecretGuardJsonReport(doc) {
  const manifestErrors = Array.isArray(doc.manifest_errors) ? doc.manifest_errors : [];
  const findings = Array.isArray(doc.findings) ? doc.findings : [];
  const blocking = findings.filter((f) => f.blocks_ci);
  const waivedCount = findings.filter((f) => f.decision === 'allow_waived_active').length;
  const historicalDebt = findings.filter((f) => f.decision === 'report_historical_debt_only');
  const staleWaivers = Array.isArray(doc.stale_waivers) ? doc.stale_waivers : [];

  if (!doc.should_block_ci) {
    const waivedNote = waivedCount > 0 ? `, ${waivedCount} waived fixture(s)` : '';
    console.log(`✅ Secret Guard — clean (0 leaked secrets${waivedNote})`);
    if (historicalDebt.length > 0) {
      console.log(
        `ℹ️ Historical secret debt — ${historicalDebt.length} older deleted finding(s) tracked for audit review (non-blocking)`,
      );
    }
    if (staleWaivers.length > 0) {
      console.log(
        `💡 Stale waivers — ${staleWaivers.length} waiver(s) in .patchtrail/secret-waivers.toml no longer match HEAD (run 'patchtrail secrets prune-waivers')`,
      );
    }
    return;
  }

  const totalBlocks = blocking.length + manifestErrors.length;
  const noun = totalBlocks === 1 ? 'issue' : 'issues';
  console.log(`\n❌ Secret Guard — ${totalBlocks} blocking ${noun} found\n`);

  let idx = 1;
  for (const err of manifestErrors) {
    console.log(`  ${idx}. 🚨 [CRITICAL · waiver-manifest] .patchtrail/secret-waivers.toml`);
    console.log(`     Why blocked: ${err}`);
    console.log(
      '     How to fix:\n       • Fix .patchtrail/secret-waivers.toml (exact repository-relative file paths only; wildcards are forbidden).\n',
    );
    emitGhError(err, {
      file: '.patchtrail/secret-waivers.toml',
      line: 1,
      title: 'PatchTrail Secret Guard (waiver-manifest)',
    });
    idx++;
  }

  for (const f of blocking) {
    const sev = String(f.severity || 'high').toUpperCase();
    const icon = sev === 'CRITICAL' ? '🚨' : '⚠️';
    const line = Math.max(1, Number(f.line_number) || 1);
    const intro = (f.introduced_commit_sha || '').slice(0, 7);
    const del = (f.deleted_in_commit_sha || '').slice(0, 7);
    const commitSuffix =
      f.decision === 'block_transient_in_flight_secret' && intro
        ? ` (added in ${intro}${del ? `, deleted in ${del}` : ''})`
        : '';

    console.log(`  ${idx}. ${icon} [${sev} · ${f.rule_id}] ${f.file_path}:${line}${commitSuffix}`);
    console.log(`     Preview:     ${f.redacted_preview}  (plaintext never logged or uploaded)`);
    console.log(`     Where:       ${secretWhereLabel(f)}`);
    console.log(`     Why blocked: ${secretWhyBlocked(f.rule_id, f.rule_title, f.decision)}`);
    console.log('     How to fix:');
    for (const fixLine of secretHowToFixLines(f)) {
      console.log(`       ${fixLine}`);
    }
    console.log('');

    emitGhError(
      `${f.rule_title || f.rule_id} (${f.redacted_preview}) detected. ${f.remediation || ''}`.trim(),
      {
        file: f.file_path,
        line,
        title: `PatchTrail Secret Guard (${f.rule_id})`,
      },
    );
    idx++;
  }
}

function buildSecretStepSummaryMarkdown(doc) {
  const blockingCount = Number(doc.blocking_count) || 0;
  const status = doc.should_block_ci
    ? `Blocked (\`${blockingCount}\` blocking issue(s))`
    : 'Passed (`0` blocking secrets)';
  const lines = [
    '### PatchTrail Secret Guard',
    '',
    '| Field | Value |',
    '| --- | --- |',
    `| Status | ${status} |`,
  ];
  if (doc.repository) lines.push(`| Repository | \`${doc.repository}\` |`);
  if (doc.head_commit_sha) lines.push(`| Head commit | \`${doc.head_commit_sha}\` |`);
  if (doc.base_commit_sha) lines.push(`| In-flight base | \`${doc.base_commit_sha}\` |`);
  lines.push('');

  const notable = (doc.findings || []).filter(
    (f) => f.decision !== 'silent_waived_historical' && f.decision !== 'allow_waived_active',
  );
  if (notable.length > 0) {
    lines.push('| Scope | Severity | Rule | Location | Preview | Verdict |');
    lines.push('| --- | --- | --- | --- | --- | --- |');
    for (const f of notable) {
      const safePreview = String(f.redacted_preview || '')
        .replace(/\|/g, '\\|')
        .replace(/`/g, '');
      lines.push(
        `| \`${f.scope}\` | \`${f.severity}\` | \`${f.rule_id}\` | \`${f.file_path}:${f.line_number}\` | \`${safePreview}\` | \`${f.decision}\` |`,
      );
    }
    lines.push('');
  }
  return lines.join('\n');
}

function classifyOsvFinding(vuln, groupMaxSeverity) {
  const id = String(vuln?.id || '');
  const aliases = Array.isArray(vuln?.aliases) ? vuln.aliases.map(String) : [];
  const isMal =
    id.toUpperCase().startsWith('MAL-') ||
    aliases.some((a) => a.toUpperCase().startsWith('MAL-'));
  if (isMal) {
    return { rank: 4, label: 'CRITICAL', isMal: true };
  }
  const score = Number.parseFloat(groupMaxSeverity || '');
  if (Number.isFinite(score) && score > 0) {
    if (score >= 9.0) return { rank: 4, label: 'CRITICAL', isMal: false };
    if (score >= 7.0) return { rank: 3, label: 'HIGH', isMal: false };
    if (score >= 4.0) return { rank: 2, label: 'MEDIUM', isMal: false };
    return { rank: 1, label: 'LOW', isMal: false };
  }
  const dbSev = String(vuln?.database_specific?.severity || '').toUpperCase();
  if (dbSev === 'CRITICAL') return { rank: 4, label: 'CRITICAL', isMal: false };
  if (dbSev === 'HIGH') return { rank: 3, label: 'HIGH', isMal: false };
  if (dbSev === 'MODERATE' || dbSev === 'MEDIUM') return { rank: 2, label: 'MEDIUM', isMal: false };
  if (dbSev === 'LOW') return { rank: 1, label: 'LOW', isMal: false };
  return { rank: 0, label: 'UNRATED', isMal: false };
}

function extractFixedVersion(vuln, pkgName) {
  if (!Array.isArray(vuln?.affected)) return '';
  for (const aff of vuln.affected) {
    if (aff?.package?.name && pkgName && aff.package.name !== pkgName) continue;
    for (const range of aff?.ranges || []) {
      for (const ev of range?.events || []) {
        if (ev?.fixed) return String(ev.fixed);
      }
    }
  }
  return '';
}

function parseOsvReport(stdoutText) {
  try {
    const doc = JSON.parse(stdoutText);
    const results = Array.isArray(doc?.results) ? doc.results : [];
    const findings = [];
    let packageCount = 0;
    for (const res of results) {
      const sourcePath = String(res?.source?.path || 'lockfile');
      const packages = Array.isArray(res?.packages) ? res.packages : [];
      packageCount += packages.length;
      for (const item of packages) {
        const pkgName = String(item?.package?.name || 'unknown');
        const pkgVer = String(item?.package?.version || item?.package?.commit || '?');
        const ecosystem = String(item?.package?.ecosystem || '');
        const vulnById = new Map();
        for (const v of item?.vulnerabilities || []) {
          if (v?.id) vulnById.set(String(v.id), v);
        }
        const groups = Array.isArray(item?.groups) && item.groups.length > 0
          ? item.groups
          : [...vulnById.keys()].map((id) => ({ ids: [id], max_severity: '' }));
        for (const grp of groups) {
          const ids = Array.isArray(grp?.ids) ? grp.ids.map(String) : [];
          const primaryId = ids[0] || 'ADVISORY';
          const vuln = vulnById.get(primaryId) || [...vulnById.values()][0] || { id: primaryId };
          const groupAliases = Array.isArray(grp?.aliases) ? grp.aliases.map(String) : [];
          const mergedVuln = {
            ...vuln,
            id: primaryId,
            aliases: [...new Set([...(vuln.aliases || []), ...ids.slice(1), ...groupAliases])],
          };
          const sev = classifyOsvFinding(mergedVuln, grp?.max_severity);
          const fixed = extractFixedVersion(vuln, pkgName);
          findings.push({
            id: primaryId,
            otherIds: ids.slice(1),
            pkgName,
            pkgVer,
            ecosystem,
            sourcePath,
            summary: String(vuln?.summary || '').trim(),
            fixed,
            ...sev,
          });
        }
      }
    }
    findings.sort((a, b) => b.rank - a.rank || a.pkgName.localeCompare(b.pkgName));
    return { parsed: true, sourceCount: results.length, packageCount, findings };
  } catch {
    return { parsed: false, sourceCount: 0, packageCount: 0, findings: [] };
  }
}

function summarizeInventoryFromMarkdown(summaryMd, requestedMode, inputAsset, inputImage) {
  const depMatch = summaryMd.match(/\|\s*Dependency files\s*\|\s*`(\d+)`\s*\|/);
  if (depMatch) {
    const n = Number(depMatch[1]);
    return `${n} dependency ${n === 1 ? 'file' : 'files'} indexed`;
  }
  const cdxMatch = summaryMd.match(/Synthesized CycloneDX[^|\n]*/);
  if (cdxMatch) {
    return cdxMatch[0].replace(/`/g, '').trim();
  }
  if (requestedMode === 'image' && inputImage) {
    const shortDigest = inputImage.split('@sha256:')[1]?.slice(0, 12);
    return `container image cataloged (${inputAsset || 'image'}${shortDigest ? ` @ sha256:${shortDigest}…` : ''})`;
  }
  if (inputAsset) {
    return `build SBOM submitted for ${inputAsset}`;
  }
  return 'repository dependency inventory verified';
}

function printCliStderrCleanly(stderrText) {
  if (!stderrText || !stderrText.trim()) return;
  const cleaned = stderrText
    .split(/\r?\n/)
    .filter((line) => !line.startsWith('Error: PatchTrail Secret Guard blocked CI'))
    .join('\n')
    .trim();
  if (cleaned) {
    console.log(`\n${cleaned}\n`);
  }
}

async function main() {
  const startedAt = Date.now();
  const elapsedSec = () => ((Date.now() - startedAt) / 1000).toFixed(1);

  const version = getInput('version', readDefaultVersionFromActionYml());
  if (!SEMVER_RE.test(version)) {
    emitGhError(`Invalid PatchTrail CLI version: ${version}`);
    process.exit(1);
  }

  const inputApiKey = getInput('api-key', '');
  if (inputApiKey) {
    process.stdout.write(`::add-mask::${escapeGhData(inputApiKey)}\n`);
    process.env.PATCHTRAIL_API_KEY = inputApiKey;
  }
  const apiKey = process.env.PATCHTRAIL_API_KEY || '';

  const rawMode = getInput('mode', 'auto');
  const inputServer = getInput('server', 'https://api.patchtrail.io');
  const inputTeam = getInput('team', '');
  const inputAsset = getInput('asset', '');
  const inputImage = getInput('image', '');
  const inputSbom = getInput('sbom', '');
  const inputAttestation = getInput('attestation', '');
  const inputPublish = getInput('publish', 'false');
  const inputLabel = getInput('label', '');
  const inputCommit = getInput('commit', '');
  const inputWorkdir = getInput('working-directory', '.');
  const inputFailOn = getInput('fail-on', 'never');
  const inputDownloadDbs = getInput('download-databases', 'true');

  const workspaceBase = fs.realpathSync(process.env.GITHUB_WORKSPACE || process.cwd());
  const resolvedWorkdir = path.resolve(workspaceBase, inputWorkdir);
  const realWorkdir = fs.existsSync(resolvedWorkdir)
    ? fs.realpathSync(resolvedWorkdir)
    : resolvedWorkdir;
  if (realWorkdir !== workspaceBase && !realWorkdir.startsWith(`${workspaceBase}${path.sep}`)) {
    emitGhError('Input working-directory must stay inside GITHUB_WORKSPACE');
    process.exit(1);
  }
  const relWorkdir =
    realWorkdir === workspaceBase
      ? '.'
      : path.relative(workspaceBase, realWorkdir).split(path.sep).join('/');

  let mode = rawMode;
  if (mode === 'auto') {
    if (inputImage) {
      mode = 'image';
    } else if (inputSbom || inputAsset) {
      mode = 'sbom';
    } else {
      const defaultBranch = readEventDefaultBranch();
      const refType = process.env.GITHUB_REF_TYPE || '';
      const headRef = process.env.GITHUB_HEAD_REF || '';
      const eventName = process.env.GITHUB_EVENT_NAME || '';
      const refName = process.env.GITHUB_REF_NAME || '';
      if (
        refType === 'branch' &&
        !headRef &&
        (!eventName || eventName === 'push') &&
        (!defaultBranch || refName === defaultBranch)
      ) {
        mode = 'ci';
      } else {
        mode = 'lockfiles';
      }
    }
  }

  if (!new Set(['ci', 'lockfiles', 'sbom', 'image', 'scan', 'secrets']).has(mode)) {
    emitGhError(
      `Unsupported mode '${rawMode}'. Expected auto, ci, lockfiles, sbom, image, scan, or secrets.`,
    );
    process.exit(1);
  }

  const modeDisplay = rawMode === 'auto' ? `auto → ${mode}` : mode;
  console.log(`🛡️ PatchTrail Security v${version} · mode: ${modeDisplay} (${buildContextLabel()})`);

  let executionBackend = 'native';
  let cliBin = '';
  let containerImage = '';

  if (process.env.PATCHTRAIL_CLI_BIN && isExecutable(process.env.PATCHTRAIL_CLI_BIN)) {
    cliBin = process.env.PATCHTRAIL_CLI_BIN;
    console.log(`🔐 Verified CLI binary ready (${resolveRunnerTarget()} · pre-staged)`);
  } else {
    const useDocker =
      (mode === 'image' || mode === 'scan') &&
      process.platform === 'linux' &&
      isDockerAvailable();
    const resolved = await resolveVerifiedBackend(version, useDocker);
    executionBackend = resolved.backend;
    cliBin = resolved.cliBin;
    containerImage = resolved.containerImage;
    console.log(`🔐 Verified CLI v${version} signature (ML-DSA-65 · ${resolved.label})`);
  }
  console.log('');

  const runnerTemp = process.env.RUNNER_TEMP || os.tmpdir();
  const scratchDir = fs.mkdtempSync(path.join(runnerTemp, 'patchtrail-action-'));
  const scratchSummary = path.join(scratchDir, 'summary.md');
  fs.writeFileSync(scratchSummary, '', 'utf8');

  let submitted = 'false';
  let scanCode = '';

  const invokePatchtrail = (args) => {
    if (executionBackend === 'native') {
      return spawnSync(cliBin, args, {
        cwd: realWorkdir,
        encoding: 'utf8',
        maxBuffer: 64 * 1024 * 1024,
        env: {
          ...process.env,
          GITHUB_WORKSPACE: realWorkdir,
          GITHUB_STEP_SUMMARY: scratchSummary,
        },
      });
    }

    const containerWorkdir =
      relWorkdir === '.' ? '/github/workspace' : `/github/workspace/${relWorkdir}`;
    const uid = typeof process.getuid === 'function' ? process.getuid() : 1000;
    const gid = typeof process.getgid === 'function' ? process.getgid() : 1000;
    const dockerArgs = [
      'run',
      '--rm',
      '--user',
      `${uid}:${gid}`,
      '-v',
      `${workspaceBase}:/github/workspace`,
      '-v',
      `${scratchDir}:/tmp/patchtrail-action`,
      '-w',
      containerWorkdir,
      '-e',
      'TMPDIR=/tmp/patchtrail-action',
      '-e',
      'HOME=/tmp/patchtrail-action',
      '-e',
      'GITHUB_ACTIONS=true',
      '-e',
      `GITHUB_WORKSPACE=${containerWorkdir}`,
      '-e',
      'GITHUB_STEP_SUMMARY=/tmp/patchtrail-action/summary.md',
    ];
    for (const envName of [
      'GITHUB_SERVER_URL',
      'GITHUB_REPOSITORY',
      'GITHUB_SHA',
      'GITHUB_REF_TYPE',
      'GITHUB_REF_NAME',
      'GITHUB_HEAD_REF',
      'GITHUB_BASE_REF',
      'GITHUB_WORKFLOW',
      'GITHUB_RUN_ID',
      'GITHUB_EVENT_NAME',
      'PATCHTRAIL_API_KEY',
      'PATCHTRAIL_SECRETS_DISABLE',
      'HTTPS_PROXY',
      'https_proxy',
      'ALL_PROXY',
      'all_proxy',
      'NO_PROXY',
      'no_proxy',
      'PATCHTRAIL_NO_PROXY',
    ]) {
      if (process.env[envName] !== undefined) {
        dockerArgs.push('-e', envName);
      }
    }
    if (process.env.GITHUB_EVENT_PATH && fs.existsSync(process.env.GITHUB_EVENT_PATH)) {
      fs.copyFileSync(process.env.GITHUB_EVENT_PATH, path.join(scratchDir, 'event.json'));
      dockerArgs.push('-e', 'GITHUB_EVENT_PATH=/tmp/patchtrail-action/event.json');
    }
    if (process.env.PATCHTRAIL_CA_FILE && fs.existsSync(process.env.PATCHTRAIL_CA_FILE)) {
      fs.copyFileSync(process.env.PATCHTRAIL_CA_FILE, path.join(scratchDir, 'ca.pem'));
      dockerArgs.push('-e', 'PATCHTRAIL_CA_FILE=/tmp/patchtrail-action/ca.pem');
    }
    dockerArgs.push(containerImage, ...args);
    return spawnSync('docker', dockerArgs, {
      cwd: realWorkdir,
      encoding: 'utf8',
      maxBuffer: 64 * 1024 * 1024,
    });
  };

  const recordReceipt = (stdoutText) => {
    const trimmed = String(stdoutText || '').trim();
    if (!trimmed) return {};
    try {
      const lastLine = trimmed.split(/\r?\n/).pop();
      const doc = JSON.parse(lastLine);
      const out = {};
      if (doc.operation_id) out['operation-id'] = doc.operation_id;
      if (doc.revision_id) out['revision-id'] = doc.revision_id;
      if (doc.snapshot_id) out['snapshot-id'] = doc.snapshot_id;
      appendGithubOutput(out);
      return doc;
    } catch {
      return {};
    }
  };

  try {
    if (mode === 'secrets') {
      const cmdArgs = ['secrets', 'check', '--format', 'json'];
      if (apiKey) {
        cmdArgs.push('--server', inputServer);
        if (inputTeam) cmdArgs.push('--team', inputTeam);
      }
      const res = invokePatchtrail(cmdArgs);
      let doc = null;
      try {
        doc = JSON.parse(res.stdout || '');
      } catch {
        doc = null;
      }

      if (doc) {
        const existingSummary = fs.existsSync(scratchSummary)
          ? fs.readFileSync(scratchSummary, 'utf8')
          : '';
        if (!existingSummary.trim()) {
          appendStepSummary(buildSecretStepSummaryMarkdown(doc));
        }
        renderSecretGuardJsonReport(doc);
        if (doc.should_block_ci || res.status !== 0) {
          const count = Number(doc.blocking_count) || 1;
          console.log(
            `🛑 PatchTrail check failed (${count} blocking ${count === 1 ? 'issue' : 'issues'}) in ${elapsedSec()}s.`,
          );
          appendGithubOutput({ 'submitted-lockfiles': submitted, 'scan-exit-code': scanCode });
          process.exitCode = res.status || 1;
          return;
        }
        console.log(`\n✨ All checks passed in ${elapsedSec()}s — zero leaked secrets.`);
      } else {
        printCliStderrCleanly(res.stderr || res.stdout);
        if (res.status !== 0) {
          emitGhError('PatchTrail Secret Guard check failed');
          console.log(`🛑 PatchTrail check failed in ${elapsedSec()}s.`);
          process.exitCode = res.status || 1;
          return;
        }
        console.log(`✅ Secret Guard — clean (0 leaked secrets)`);
        console.log(`\n✨ All checks passed in ${elapsedSec()}s.`);
      }
    } else if (mode === 'scan') {
      const cmdArgs = ['scan', '--format', 'json'];
      if (inputSbom) cmdArgs.push('--sbom', inputSbom);
      else cmdArgs.push('-r', '.');
      if (inputDownloadDbs === 'true') cmdArgs.push('--download-databases');
      if (inputFailOn) cmdArgs.push('--fail-on', inputFailOn);

      const res = invokePatchtrail(cmdArgs);
      const rc = res.status ?? 1;
      scanCode = String(rc);

      const stderrText = String(res.stderr || '');
      const secretBlocked =
        stderrText.includes('Secret Guard') &&
        (stderrText.includes('blocking') || stderrText.includes('BLOCKED') || stderrText.includes('❌'));

      if (!secretBlocked) {
        if (!inputSbom && process.env.PATCHTRAIL_SECRETS_DISABLE !== '1') {
          console.log('✅ Secret Guard — clean (0 leaked secrets)');
        }
      } else {
        printCliStderrCleanly(stderrText);
      }

      const osv = parseOsvReport(res.stdout || '');
      const scopeNote =
        osv.sourceCount > 0
          ? ` across ${osv.packageCount} package(s) in ${osv.sourceCount} dependency file(s)`
          : '';

      if (rc === 0) {
        if (osv.findings.length === 0) {
          console.log(
            `✅ Vulnerability & Malware Scan — 0 findings${scopeNote} (threshold: ${inputFailOn})`,
          );
        } else {
          console.log(
            `ℹ️ Vulnerability & Malware Scan — ${osv.findings.length} advisory finding(s) below fail-on threshold '${inputFailOn}' (non-blocking)`,
          );
          for (const f of osv.findings.slice(0, 10)) {
            const fixHint = f.fixed ? ` → upgrade to ${f.fixed}` : '';
            console.log(`   • [${f.label} · ${f.id}] ${f.pkgName}@${f.pkgVer} (${f.sourcePath})${fixHint}`);
          }
        }
        console.log(`\n✨ All checks passed in ${elapsedSec()}s.`);
      } else {
        if (osv.findings.length > 0) {
          const noun = osv.findings.length === 1 ? 'finding' : 'findings';
          console.log(
            `\n❌ Vulnerability & Malware Scan — ${osv.findings.length} ${noun} met fail-on threshold '${inputFailOn}'\n`,
          );
          osv.findings.slice(0, 25).forEach((f, i) => {
            const icon = f.isMal || f.rank >= 4 ? '🚨' : f.rank === 3 ? '⚠️' : '🔶';
            console.log(`  ${i + 1}. ${icon} [${f.label} · ${f.id}] ${f.pkgName}@${f.pkgVer}`);
            console.log(`     Source:      ${f.sourcePath}${f.ecosystem ? ` (${f.ecosystem})` : ''}`);
            console.log(
              `     Why blocked: ${
                f.isMal
                  ? `Known malicious package (${f.summary || 'confirmed supply-chain malware in OSV'}) — always treated as CRITICAL.`
                  : f.summary || `Known ${f.label.toLowerCase()} vulnerability meeting fail-on '${inputFailOn}'.`
              }`,
            );
            console.log('     How to fix:');
            if (f.isMal) {
              console.log(
                `       • Remove or pin ${f.pkgName} to a verified clean release immediately${f.fixed ? ` (>= ${f.fixed})` : ''} and rotate any secrets exposed during builds.`,
              );
            } else if (f.fixed) {
              console.log(`       • Upgrade ${f.pkgName} to >= ${f.fixed} and regenerate ${f.sourcePath}.`);
            } else {
              console.log(
                `       • No upstream fixed version published yet; evaluate exposure or replace ${f.pkgName}.`,
              );
            }
            console.log('');

            emitGhError(
              `${f.pkgName}@${f.pkgVer} affected by ${f.id} (${f.label})${f.fixed ? ` — upgrade to >= ${f.fixed}` : ''}`,
              {
                file: f.sourcePath,
                line: 1,
                title: `PatchTrail Scan (${f.id})`,
              },
            );
          });
        } else if (!secretBlocked) {
          printCliStderrCleanly(stderrText);
          emitGhError(`PatchTrail scan exited with code ${rc}`);
        }
        appendGithubOutput({ 'submitted-lockfiles': submitted, 'scan-exit-code': scanCode });
        console.log(`🛑 PatchTrail check failed in ${elapsedSec()}s.`);
        process.exitCode = rc;
        return;
      }
    } else {
      // Online CI modes: ci, lockfiles, sbom, image
      if (!apiKey) {
        emitGhError(`Provide input 'api-key' or set PATCHTRAIL_API_KEY for mode '${mode}'`);
        console.log(
          `❌ Missing credentials — pass 'api-key: \${{ secrets.PATCHTRAIL_API_KEY }}' (or use 'mode: scan' / 'mode: secrets' for keyless checks).`,
        );
        process.exitCode = 1;
        return;
      }

      let res;
      if (mode === 'ci') {
        const cmdArgs = ['ci', '--server', inputServer];
        if (inputTeam) cmdArgs.push('--team', inputTeam);
        res = invokePatchtrail(cmdArgs);
      } else if (mode === 'lockfiles') {
        const cmdArgs = ['ci', 'submit-lockfiles', '--server', inputServer];
        if (inputTeam) cmdArgs.push('--team', inputTeam);
        res = invokePatchtrail(cmdArgs);
      } else if (mode === 'sbom') {
        if (!inputAsset) {
          emitGhError("Provide input 'asset' when running mode 'sbom'");
          process.exitCode = 1;
          return;
        }
        const cmdArgs = ['ci', 'submit', '--server', inputServer, '--asset', inputAsset];
        if (inputTeam) cmdArgs.push('--team', inputTeam);
        if (inputSbom) cmdArgs.push('--report', inputSbom);
        if (inputAttestation) cmdArgs.push('--attestation', inputAttestation);
        if (inputCommit) cmdArgs.push('--commit', inputCommit);
        res = invokePatchtrail(cmdArgs);
      } else if (mode === 'image') {
        if (!inputImage || !inputAsset) {
          emitGhError("Provide both 'image' (registry/repo@sha256:...) and 'asset' for mode 'image'");
          process.exitCode = 1;
          return;
        }
        if (!inputImage.includes('@sha256:')) {
          emitGhError("Input 'image' must include an @sha256:... manifest digest");
          process.exitCode = 1;
          return;
        }
        const imageDigest = `sha256:${inputImage.split('@sha256:').pop()}`;
        const catalogPath =
          executionBackend === 'docker'
            ? '/tmp/patchtrail-action/image.cdx.json'
            : path.join(scratchDir, 'image.cdx.json');
        const catalogArgs = ['ci', 'catalog-image', '--image', inputImage, '--output', catalogPath];
        const hostDockerDir = process.env.DOCKER_CONFIG || path.join(os.homedir(), '.docker');
        const hostDockerCfg = path.join(hostDockerDir, 'config.json');
        if (fs.existsSync(hostDockerCfg)) {
          if (executionBackend === 'docker') {
            const dockerScratch = path.join(scratchDir, 'docker');
            fs.mkdirSync(dockerScratch, { recursive: true });
            const dst = path.join(dockerScratch, 'config.json');
            fs.copyFileSync(hostDockerCfg, dst);
            fs.chmodSync(dst, 0o600);
            catalogArgs.push('--registry-config', '/tmp/patchtrail-action/docker');
          } else {
            catalogArgs.push('--registry-config', hostDockerDir);
          }
        }
        const catRes = invokePatchtrail(catalogArgs);
        if (catRes.status !== 0) {
          printCliStderrCleanly(catRes.stderr || catRes.stdout);
          emitGhError(`Image cataloging failed for ${inputImage}`);
          console.log(`🛑 PatchTrail check failed in ${elapsedSec()}s.`);
          process.exitCode = catRes.status || 1;
          return;
        }

        const cmdArgs = [
          'ci',
          'submit',
          '--server',
          inputServer,
          '--asset',
          inputAsset,
          '--image-digest',
          imageDigest,
          '--report',
          catalogPath,
        ];
        if (inputTeam) cmdArgs.push('--team', inputTeam);
        if (inputPublish === 'true') cmdArgs.push('--publish');
        if (inputLabel) cmdArgs.push('--label', inputLabel);
        if (inputAttestation) cmdArgs.push('--attestation', inputAttestation);
        if (inputCommit) cmdArgs.push('--commit', inputCommit);
        res = invokePatchtrail(cmdArgs);
      }

      if (res.status !== 0) {
        printCliStderrCleanly(res.stderr || res.stdout);
        console.log(`🛑 PatchTrail check failed in ${elapsedSec()}s.`);
        process.exitCode = res.status || 1;
        return;
      }

      printCliStderrCleanly(res.stderr);
      const receipt = recordReceipt(res.stdout);
      const summaryMd = fs.existsSync(scratchSummary)
        ? fs.readFileSync(scratchSummary, 'utf8')
        : '';

      if (mode !== 'ci' || String(res.stdout || '').trim() !== '') {
        submitted = 'true';
      }

      if (mode !== 'image' && process.env.PATCHTRAIL_SECRETS_DISABLE !== '1') {
        console.log('✅ Secret Guard — clean (0 leaked secrets)');
      }
      if (submitted === 'true') {
        console.log(
          `✅ Dependency Inventory — ${summarizeInventoryFromMarkdown(summaryMd, mode, inputAsset, inputImage)}`,
        );
        const refId = receipt.revision_id || receipt.operation_id || receipt.id;
        if (refId) {
          console.log(`✅ Synced to PatchTrail — revision ${refId}`);
        }
        console.log(
          `\n✨ All checks passed in ${elapsedSec()}s — zero leaked secrets, runtime inventory up to date.`,
        );
      } else {
        console.log(
          'ℹ️ Skipped default-branch head update (a newer commit is already at branch HEAD).',
        );
        console.log(`\n✨ All checks passed in ${elapsedSec()}s.`);
      }
    }

    appendGithubOutput({
      'submitted-lockfiles': submitted,
      'scan-exit-code': scanCode,
    });
  } finally {
    try {
      if (fs.existsSync(scratchSummary)) {
        const md = fs.readFileSync(scratchSummary, 'utf8');
        if (md.trim()) appendStepSummary(md);
      }
      fs.rmSync(scratchDir, { recursive: true, force: true });
    } catch {
      // ignore cleanup errors
    }
  }
}

main().catch((err) => {
  const msg = err instanceof Error ? err.message : String(err);
  emitGhError(msg);
  console.log(`\n❌ PatchTrail error — ${msg}`);
  console.log('🛑 PatchTrail check failed.');
  process.exit(1);
});
