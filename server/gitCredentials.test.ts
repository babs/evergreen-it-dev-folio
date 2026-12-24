import { execFile } from 'node:child_process';
import * as fs from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { promisify } from 'node:util';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  __setCredentialsFileForTests,
  credentialFileName,
  ensureAskpassScript,
  getSpaceToken,
  hasSpaceToken,
  migrateLegacyGitCredentials,
  removeSpaceToken,
  setSpaceToken,
} from './gitCredentials.js';

const execFileAsync = promisify(execFile);

describe('git credentials store', () => {
  let dir: string;
  let legacyFile: string;
  let perSpaceDir: string;
  let testAskpass: string;

  beforeEach(async () => {
    dir = await fs.mkdtemp(path.join(os.tmpdir(), 'folio-creds-'));
    legacyFile = path.join(dir, 'git-credentials.json');
    perSpaceDir = path.join(dir, 'git-credentials');
    __setCredentialsFileForTests(legacyFile);
    testAskpass = await ensureAskpassScript();
  });

  afterEach(async () => {
    __setCredentialsFileForTests(null);
    await fs.rm(dir, { recursive: true, force: true });
  });

  async function runAskpass(space: string): Promise<string> {
    const { stdout } = await execFileAsync(testAskpass, ["Password for 'https://git.acme.example': "], {
      env: {
        PATH: process.env.PATH,
        FOLIO_GIT_SPACE: space,
        FOLIO_ASKPASS_HOST: 'git.acme.example',
      },
    });
    return stdout;
  }

  it('stores per-space atomic 0600 files, falls back read-only to legacy, and uses tombstones on delete', async () => {
    const legacyInitial = JSON.stringify({ a: { token: 'old' }, legacy: { token: 'tok-legacy' } });
    await fs.writeFile(legacyFile, legacyInitial);

    // Read-only fallback: hasSpaceToken / getSpaceToken / askpass read legacy without mutating it or creating per-space files.
    expect(await hasSpaceToken('legacy')).toBe(true);
    expect(await getSpaceToken('legacy')).toBe('tok-legacy');
    expect(await runAskpass('legacy')).toBe('tok-legacy');
    expect(await fs.readFile(legacyFile, 'utf8')).toBe(legacyInitial);
    await expect(fs.stat(path.join(perSpaceDir, credentialFileName('legacy')))).rejects.toMatchObject({ code: 'ENOENT' });

    // Remove legacy entry 'a' while setting 'b': 'a' gets a tombstone, 'b' gets its token file, legacy stays untouched.
    await Promise.all([removeSpaceToken('a'), setSpaceToken('b', 'x')]);
    expect(await hasSpaceToken('a')).toBe(false);
    expect(await getSpaceToken('a')).toBeNull();
    expect(await runAskpass('a')).toBe('');
    expect(await hasSpaceToken('b')).toBe(true);
    expect(await getSpaceToken('b')).toBe('x');
    expect(await runAskpass('b')).toBe('x');
    expect(await fs.readFile(legacyFile, 'utf8')).toBe(legacyInitial);

    const aFile = path.join(perSpaceDir, credentialFileName('a'));
    const bFile = path.join(perSpaceDir, credentialFileName('b'));
    expect(JSON.parse(await fs.readFile(aFile, 'utf8'))).toEqual({ removed: true });
    expect((await fs.stat(aFile)).mode & 0o777).toBe(0o600);
    expect(JSON.parse(await fs.readFile(bFile, 'utf8'))).toEqual({ token: 'x' });
    expect((await fs.stat(bFile)).mode & 0o777).toBe(0o600);

    // Removing a non-legacy space removes its per-space file outright.
    await removeSpaceToken('b');
    expect(await hasSpaceToken('b')).toBe(false);
    await expect(fs.stat(bFile)).rejects.toMatchObject({ code: 'ENOENT' });

    // Setting a token again after a tombstone overrides the tombstone cleanly.
    await setSpaceToken('a', 'tok-a-new');
    expect(await hasSpaceToken('a')).toBe(true);
    expect(await getSpaceToken('a')).toBe('tok-a-new');
    expect(await runAskpass('a')).toBe('tok-a-new');
  });

  it('supports vault, non-ASCII, long Unicode, underscore, and dot-prefixed space names injectively across store and askpass', async () => {
    const spaces = [
      'My Vault',
      'Équipe',
      '_notes',
      '.hidden',
      '文'.repeat(30),
      'Личная база знаний и заметок по проектам команд',
    ];
    const files = new Set<string>();

    for (const space of spaces) {
      const token = `tok-${space}`;
      const fileName = credentialFileName(space);
      files.add(fileName);
      expect(fileName).toMatch(/^[0-9a-f]{64}\.json$/);
      expect(Buffer.byteLength(fileName) + 64).toBeLessThan(255);
      expect(path.dirname(path.join(perSpaceDir, fileName))).toBe(perSpaceDir);

      await setSpaceToken(space, token);
      expect(await hasSpaceToken(space)).toBe(true);
      expect(await getSpaceToken(space)).toBe(token);
      expect(await runAskpass(space)).toBe(token);
    }
    expect(files.size).toBe(spaces.length);

    for (const space of spaces) {
      await removeSpaceToken(space);
      expect(await hasSpaceToken(space)).toBe(false);
      expect(await getSpaceToken(space)).toBeNull();
      expect(await runAskpass(space)).toBe('');
    }

    // Empty strings and NUL bytes are rejected.
    await expect(setSpaceToken('', 'bad')).rejects.toThrow(/Invalid space name/);
    await expect(setSpaceToken('bad\0space', 'bad')).rejects.toThrow(/Invalid space name/);
    expect(await hasSpaceToken('')).toBe(false);
    expect(await hasSpaceToken('bad\0space')).toBe(false);
  });

  it('migrateLegacyGitCredentials splits legacy tokens, removes legacy file, and leaves zero secret bytes after rotate or remove', async () => {
    const oldSecretRemove = 'ghp_old_secret_to_remove_999';
    const oldSecretRotate = 'ghp_old_secret_to_rotate_888';
    const newSecretRotate = 'ghp_new_secret_after_rotate_777';
    const longUnicode = 'Личная база знаний и заметок по проектам команд';

    await fs.writeFile(
      legacyFile,
      JSON.stringify({
        rmspace: { token: oldSecretRemove },
        rotspace: { token: oldSecretRotate },
        [longUnicode]: { token: 'tok-unicode-legacy' },
        alreadyset: { token: 'stale-legacy' },
        alreadyremoved: { token: 'stale-removed' },
      }),
    );

    // Pre-existing newer per-space token and tombstone must not be overwritten by boot migration.
    const older = new Date(Date.now() - 10_000);
    await fs.utimes(legacyFile, older, older);
    await setSpaceToken('alreadyset', 'newer-per-space');
    await removeSpaceToken('alreadyremoved');

    const res = await migrateLegacyGitCredentials();
    expect(res).toEqual({ migrated: 3, skipped: 2 });
    await expect(fs.stat(legacyFile)).rejects.toMatchObject({ code: 'ENOENT' });

    expect(await getSpaceToken('alreadyset')).toBe('newer-per-space');
    expect(await hasSpaceToken('alreadyremoved')).toBe(false);
    expect(await getSpaceToken(longUnicode)).toBe('tok-unicode-legacy');
    expect(await runAskpass(longUnicode)).toBe('tok-unicode-legacy');

    // Rollback -> token rotated in legacy file -> re-upgrade: newer legacy mtime wins over older per-space file.
    const oldPerSpace = path.join(perSpaceDir, credentialFileName('alreadyset'));
    await fs.utimes(oldPerSpace, older, older);
    await fs.writeFile(legacyFile, JSON.stringify({ alreadyset: { token: 'tok-rotated-during-rollback' } }));
    const reUpgrade = await migrateLegacyGitCredentials();
    expect(reUpgrade).toEqual({ migrated: 1, skipped: 0 });
    expect(await getSpaceToken('alreadyset')).toBe('tok-rotated-during-rollback');
    expect(await runAskpass('alreadyset')).toBe('tok-rotated-during-rollback');
    await expect(fs.stat(legacyFile)).rejects.toMatchObject({ code: 'ENOENT' });

    // Remove and rotate after migration: zero old secret bytes remain anywhere under dir.
    await removeSpaceToken('rmspace');
    await setSpaceToken('rotspace', newSecretRotate);

    expect(await hasSpaceToken('rmspace')).toBe(false);
    expect(await getSpaceToken('rotspace')).toBe(newSecretRotate);
    expect(await runAskpass('rotspace')).toBe(newSecretRotate);

    const walk = async (root: string): Promise<string[]> => {
      const entries = await fs.readdir(root, { withFileTypes: true });
      const out: string[] = [];
      for (const e of entries) {
        const abs = path.join(root, e.name);
        if (e.isDirectory()) out.push(...(await walk(abs)));
        else if (e.name !== 'askpass.mjs') out.push(await fs.readFile(abs, 'utf8'));
      }
      return out;
    };
    const allContents = (await walk(dir)).join('\n');
    expect(allContents).not.toContain(oldSecretRemove);
    expect(allContents).not.toContain(oldSecretRotate);
    expect(allContents).not.toContain('stale-legacy');
    expect(allContents).not.toContain('stale-removed');
    expect(allContents).toContain(newSecretRotate);
  });

  it('concurrent multi-pod removeSpaceToken on legacy store keeps both tokens removed without resurrection', async () => {
    const legacyInitial = JSON.stringify({ a: { token: 'tok-a' }, b: { token: 'tok-b' } });
    await fs.writeFile(legacyFile, legacyInitial);

    // Two independent module instances simulate two separate pods sharing the credentials directory.
    vi.resetModules();
    const podA = await import('./gitCredentials.js');
    vi.resetModules();
    const podB = await import('./gitCredentials.js');
    expect(podA).not.toBe(podB);
    podA.__setCredentialsFileForTests(legacyFile);
    podB.__setCredentialsFileForTests(legacyFile);

    try {
      await Promise.all([podA.removeSpaceToken('a'), podB.removeSpaceToken('b')]);

      expect(await podA.hasSpaceToken('a')).toBe(false);
      expect(await podA.hasSpaceToken('b')).toBe(false);
      expect(await podB.hasSpaceToken('a')).toBe(false);
      expect(await podB.hasSpaceToken('b')).toBe(false);
      expect(await runAskpass('a')).toBe('');
      expect(await runAskpass('b')).toBe('');
      expect(await fs.readFile(legacyFile, 'utf8')).toBe(legacyInitial);
    } finally {
      podA.__setCredentialsFileForTests(null);
      podB.__setCredentialsFileForTests(null);
    }
  });

  it('concurrent hasSpaceToken never overwrites setSpaceToken or resurrects removeSpaceToken on legacy entries', async () => {
    const legacyInitial = JSON.stringify({ rot: { token: 'old-rot' }, del: { token: 'old-del' } });
    await fs.writeFile(legacyFile, legacyInitial);

    for (let i = 0; i < 10; i++) {
      await fs.rm(perSpaceDir, { recursive: true, force: true });
      await Promise.all([
        hasSpaceToken('rot'),
        hasSpaceToken('rot'),
        setSpaceToken('rot', `fresh-${i}`),
        hasSpaceToken('del'),
        hasSpaceToken('del'),
        removeSpaceToken('del'),
      ]);

      expect(await getSpaceToken('rot')).toBe(`fresh-${i}`);
      expect(await runAskpass('rot')).toBe(`fresh-${i}`);
      expect(await hasSpaceToken('del')).toBe(false);
      expect(await getSpaceToken('del')).toBeNull();
      expect(await runAskpass('del')).toBe('');
    }
    expect(await fs.readFile(legacyFile, 'utf8')).toBe(legacyInitial);
  });

  it('concurrent independent multi-space writes with a barrier preserve both tokens without lost updates', async () => {
    let releaseBarrier!: () => void;
    const barrier = new Promise<void>((r) => {
      releaseBarrier = r;
    });
    let arrived = 0;
    const writeWithBarrier = async (space: string, token: string) => {
      arrived += 1;
      if (arrived === 2) releaseBarrier();
      await barrier;
      await setSpaceToken(space, token);
    };

    await Promise.all([writeWithBarrier('space-a', 'tok-a'), writeWithBarrier('space-b', 'tok-b')]);

    expect(await hasSpaceToken('space-a')).toBe(true);
    expect(await hasSpaceToken('space-b')).toBe(true);
    expect(JSON.parse(await fs.readFile(path.join(perSpaceDir, credentialFileName('space-a')), 'utf8'))).toEqual({
      token: 'tok-a',
    });
    expect(JSON.parse(await fs.readFile(path.join(perSpaceDir, credentialFileName('space-b')), 'utf8'))).toEqual({
      token: 'tok-b',
    });
  });

  it('ensureAskpassScript publishes atomically so concurrent readers never observe a truncated file', async () => {
    await setSpaceToken('concurrent-space', 'tok-concurrent');
    const expected = await fs.readFile(testAskpass, 'utf8');
    expect(expected.length).toBeGreaterThan(0);

    let stopped = false;
    const reader = (async () => {
      while (!stopped) {
        const raw = await fs.readFile(testAskpass, 'utf8');
        expect(raw).toBe(expected);
        const st = await fs.stat(testAskpass);
        expect(st.mode & 0o111).toBe(0o111);
      }
    })();

    const writerPromises = Array.from({ length: 4 }, async () => {
      for (let i = 0; i < 20; i++) {
        expect(await ensureAskpassScript()).toBe(testAskpass);
      }
    });
    // Wait for every individual writer to settle before stopping the reader or letting afterEach reset credentialsFile.
    const writersSettled = Promise.allSettled(writerPromises).finally(() => {
      stopped = true;
    });

    const [writerResults, readerResult] = await Promise.all([
      writersSettled,
      Promise.allSettled([reader]).then(([r]) => r),
    ]);
    for (const res of [...writerResults, readerResult]) {
      if (res.status === 'rejected') throw res.reason;
    }

    expect(await runAskpass('concurrent-space')).toBe('tok-concurrent');
    const leftovers = (await fs.readdir(dir)).filter((name) => name.includes('.tmp'));
    expect(leftovers).toEqual([]);
  });
});
