/**
 * Per-space git tokens: stored ONLY in per-space files under
 * `data/system/git-credentials/<sha256-of-space>.json` (chmod 600), never in PG,
 * never in the clone's own .git/config, never logged. Boot migrates any legacy
 * `data/system/git-credentials.json` under the boot lock (or hot-standby leader
 * acquire) into per-space files and deletes the legacy file; before migration,
 * reads fall back read-only and deletes write a per-space `{ removed: true }`
 * tombstone so concurrent pods never rewrite the legacy store.
 * Fed to git via a generated GIT_ASKPASS helper (data/system/askpass.mjs) that
 * reads FOLIO_GIT_SPACE from its own environment (set per-invocation by
 * server/git.ts) to look up the right token — the only thing that ever
 * touches the token besides this file is that one child-process env var.
 */
import { createHash, randomUUID } from 'node:crypto';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';

const AUTH_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../data/system');
const CREDENTIALS_FILE = path.join(AUTH_DIR, 'git-credentials.json');
export const ASKPASS_SCRIPT = path.join(AUTH_DIR, 'askpass.mjs');

type CredentialsFile = Record<string, { token: string }>;
type PerSpaceCredential =
  | { kind: 'token'; value: string }
  | { kind: 'removed' }
  | { kind: 'missing' };

let credentialsFile = CREDENTIALS_FILE;

/** Test-only. Pass null to restore the real data/system/git-credentials.json (and its sibling git-credentials/ dir). */
export function __setCredentialsFileForTests(file: string | null): void {
  credentialsFile = file ?? CREDENTIALS_FILE;
}

export function credentialFileName(space: string): string {
  if (!space || space.includes('\0')) {
    throw new Error('Invalid space name for git credential');
  }
  return `${createHash('sha256').update(space, 'utf8').digest('hex')}.json`;
}

function credentialsDir(): string {
  return path.join(path.dirname(credentialsFile), 'git-credentials');
}

function spaceCredentialPath(space: string): string {
  const dir = credentialsDir();
  const target = path.join(dir, credentialFileName(space));
  if (path.dirname(target) !== dir) {
    throw new Error('Invalid space name for git credential');
  }
  return target;
}

async function writePerSpaceFile(space: string, payload: { token: string } | { removed: true }): Promise<void> {
  const file = spaceCredentialPath(space);
  await fs.mkdir(path.dirname(file), { recursive: true, mode: 0o700 });
  // A reader (askpass, another pod) sees the old file or the new one, never a half-written one.
  const tmp = `${file}.${process.pid}.${randomUUID()}.tmp`;
  try {
    await fs.writeFile(tmp, `${JSON.stringify(payload, null, 2)}\n`, { mode: 0o600 });
    await fs.rename(tmp, file);
  } catch (err) {
    await fs.rm(tmp, { force: true }).catch(() => {});
    throw err;
  }
}

async function readPerSpaceCredential(space: string): Promise<PerSpaceCredential> {
  if (!space || space.includes('\0')) return { kind: 'missing' };
  try {
    const parsed = JSON.parse(await fs.readFile(spaceCredentialPath(space), 'utf8')) as {
      token?: unknown;
      removed?: unknown;
    };
    if (parsed?.removed === true) return { kind: 'removed' };
    if (typeof parsed?.token === 'string' && parsed.token.length > 0) {
      return { kind: 'token', value: parsed.token };
    }
    return { kind: 'missing' };
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return { kind: 'missing' };
    throw err;
  }
}

async function readLegacyCredentials(): Promise<CredentialsFile | null> {
  try {
    return JSON.parse(await fs.readFile(credentialsFile, 'utf8')) as CredentialsFile;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null;
    throw err;
  }
}

export async function getSpaceToken(space: string): Promise<string | null> {
  if (!space || space.includes('\0')) return null;
  const perSpace = await readPerSpaceCredential(space);
  if (perSpace.kind === 'token') return perSpace.value;
  if (perSpace.kind === 'removed') return null;
  const legacy = await readLegacyCredentials();
  if (legacy && Object.hasOwn(legacy, space) && typeof legacy[space]?.token === 'string' && legacy[space].token.length > 0) {
    return legacy[space].token;
  }
  return null;
}

export async function setSpaceToken(space: string, token: string): Promise<void> {
  await writePerSpaceFile(space, { token });
}

export async function hasSpaceToken(space: string): Promise<boolean> {
  return (await getSpaceToken(space)) !== null;
}

/**
 * Splits legacy `data/system/git-credentials.json` into per-space 0600 files
 * without overwriting a newer per-space token or tombstone (a newer legacy file
 * after a rollback/rotation wins by mtime), then removes the legacy file so
 * subsequent rotations and removals leave zero stale secret bytes on disk.
 * Run under the boot lock (or single-leader acquire) before opening listeners.
 */
export async function migrateLegacyGitCredentials(): Promise<{ migrated: number; skipped: number }> {
  let legacyStatMtimeMs: number;
  try {
    legacyStatMtimeMs = (await fs.stat(credentialsFile)).mtimeMs;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return { migrated: 0, skipped: 0 };
    throw err;
  }
  const legacy = await readLegacyCredentials();
  if (!legacy) return { migrated: 0, skipped: 0 };
  let migrated = 0;
  let skipped = 0;
  for (const [space, entry] of Object.entries(legacy)) {
    if (!space || space.includes('\0') || typeof entry?.token !== 'string' || entry.token.length === 0) {
      skipped += 1;
      continue;
    }
    const existing = await readPerSpaceCredential(space);
    if (existing.kind !== 'missing') {
      const perSpaceStat = await fs.stat(spaceCredentialPath(space)).catch(() => null);
      if (!perSpaceStat || legacyStatMtimeMs <= perSpaceStat.mtimeMs) {
        skipped += 1;
        continue;
      }
    }
    await writePerSpaceFile(space, { token: entry.token });
    migrated += 1;
  }
  await fs.rm(credentialsFile, { force: true });
  return { migrated, skipped };
}

export async function removeSpaceToken(space: string): Promise<void> {
  if (!space || space.includes('\0')) return;
  const legacy = await readLegacyCredentials();
  if (legacy && Object.hasOwn(legacy, space)) {
    // Record a per-space tombstone so legacy git-credentials.json is never mutated concurrently across pods.
    await writePerSpaceFile(space, { removed: true });
    return;
  }
  await fs.rm(spaceCredentialPath(space), { force: true });
}

const ASKPASS_SOURCE = `#!/usr/bin/env node
// Generated by server/gitCredentials.ts — do not edit by hand.
// git invokes this as: askpass.mjs "Username for '...': " (or "Password for ...").
// Which space's token to use travels via FOLIO_GIT_SPACE, set by server/git.ts
// on the git child process's own environment for that one call. A one-off
// call with no space yet (server/git.ts's listRemoteBranches, for the
// create-space dialog's branch picker), or a token tried before it is
// stored (connect-git, PUT .../git/token), instead sets FOLIO_ONEOFF_TOKEN
// directly on that one child process's env — never written to disk, so it's
// checked first.
//
// Host guard: the answer goes only to the host the repository lives on. git
// names the asking host in the prompt ("Username for 'https://host'"); the
// expected one is FOLIO_ASKPASS_HOST (clone, probes: the URL is known up
// front) or, inside an existing clone, the host of its remote.origin.url.
// A remote that redirects elsewhere (or a prompt naming another host) gets
// an empty answer, never the token.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const prompt = process.argv[2] ?? '';
const space = process.env.FOLIO_GIT_SPACE ?? '';
const oneoffToken = process.env.FOLIO_ONEOFF_TOKEN ?? '';

function hostOf(url) {
  try {
    return new URL(url).host.toLowerCase();
  } catch {
    return '';
  }
}

function expectedHost() {
  const fromEnv = (process.env.FOLIO_ASKPASS_HOST ?? '').toLowerCase();
  if (fromEnv) return fromEnv;
  try {
    const origin = execFileSync('git', ['remote', 'get-url', 'origin'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 10000 }).trim();
    return hostOf(origin);
  } catch {
    return '';
  }
}

const asked = /'([^']*)'/.exec(prompt);
const askedHost = asked ? hostOf(asked[1]) : '';
const expected = askedHost ? expectedHost() : '';
if (askedHost && expected && askedHost !== expected) {
  process.stdout.write('');
  process.exit(0);
}

if (oneoffToken) {
  process.stdout.write(/username/i.test(prompt) ? 'x-access-token' : oneoffToken);
  process.exit(0);
}

if (space && !space.includes('\\0')) {
  const fileName = createHash('sha256').update(space, 'utf8').digest('hex') + '.json';
  let removed = false;
  try {
    const raw = await readFile(path.join(here, 'git-credentials', fileName), 'utf8');
    const parsed = JSON.parse(raw);
    if (parsed?.removed === true) {
      removed = true;
    } else {
      const token = typeof parsed?.token === 'string' ? parsed.token : '';
      if (token) {
        process.stdout.write(/username/i.test(prompt) ? 'x-access-token' : token);
        process.exit(0);
      }
    }
  } catch {
    // fall back to legacy single-file store below
  }

  if (!removed) {
    try {
      const raw = await readFile(path.join(here, 'git-credentials.json'), 'utf8');
      const creds = JSON.parse(raw);
      const token = Object.hasOwn(creds, space) && typeof creds[space]?.token === 'string' ? creds[space].token : '';
      if (token) {
        process.stdout.write(/username/i.test(prompt) ? 'x-access-token' : token);
        process.exit(0);
      }
    } catch {
      // fall through to an empty answer below
    }
  }
}
process.stdout.write('');
`;

/** Writes (or re-writes) the askpass helper script atomically and makes it executable. Idempotent — safe across concurrent pods. */
export async function ensureAskpassScript(): Promise<string> {
  const target = path.join(path.dirname(credentialsFile), 'askpass.mjs');
  const dir = path.dirname(target);
  await fs.mkdir(dir, { recursive: true });
  // Publish via temp file + chmod + rename so concurrent git subprocesses never observe a 0-byte or non-executable file.
  const tmp = `${target}.${process.pid}.${randomUUID()}.tmp`;
  try {
    await fs.writeFile(tmp, ASKPASS_SOURCE, { encoding: 'utf8', mode: 0o755 });
    await fs.chmod(tmp, 0o755);
    await fs.rename(tmp, target);
  } catch (err) {
    await fs.rm(tmp, { force: true }).catch(() => {});
    throw err;
  }
  return target;
}
