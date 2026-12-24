import { execFileSync, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import ts from 'typescript';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { txClientAls } from '../db/pool.js';
import { SsrfGuardError } from '../net/ssrfGuard.js';
import { REPOS_DIR } from '../reposDir.js';
import type { ClusterConfig } from './config.js';
import { cleanGitEnv, gitOk, spawnGit } from './gitExec.js';
import * as cluster from './index.js';
import { runWithSpaceContext, SpaceOwnershipLostError } from './spaceContext.js';

const SERVER_DIR = path.resolve(import.meta.dirname, '..');

/** Files exempted from the direct git spawn ban: the choke point itself and the test-only git HTTP harness. */
const ALLOWED_FILES = new Set(['cluster/gitExec.ts', 'testGitHttp.ts']);
const CHILD_PROCESS_APIS = new Set(['spawn', 'spawnSync', 'execFile', 'execFileSync', 'exec', 'execSync', 'fork']);
const CHILD_PROCESS_SPECIFIERS = new Set(['child_process', 'node:child_process']);
const MODULE_SPECIFIERS = new Set(['module', 'node:module']);

function collectServerSources(dir: string): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const abs = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...collectServerSources(abs));
    else if (entry.name.endsWith('.ts') && !entry.name.endsWith('.test.ts')) out.push(abs);
  }
  return out;
}

function stringLiteralText(node: ts.Expression | undefined): string | null {
  if (!node) return null;
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) return node.text;
  if (ts.isTemplateExpression(node)) return node.head.text;
  return null;
}

function isGitTarget(api: string, firstArg: ts.Expression | undefined): boolean {
  const text = stringLiteralText(firstArg);
  if (text === null) return false;
  if (api === 'exec' || api === 'execSync') {
    return /(?:^|[;&|]\s*)(?:\/[^\s]*\/)?git(?:\s|$)/.test(text.trim());
  }
  return text === 'git' || /(?:^|\/)git$/.test(text);
}

/**
 * AST scanner catching any direct spawn/execFile/exec/execSync/execFileSync/fork of `git`
 * (named, aliased, default, namespace, promisified, `require`, `createRequire`, and dynamic imports).
 */
export function scanGitSpawns(rel: string, sourceText: string): string[] {
  if (ALLOWED_FILES.has(rel)) return [];
  const sf = ts.createSourceFile(rel, sourceText, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const violations: string[] = [];

  // localName -> canonical child_process API name (e.g. `ef` -> `execFile`, `execFileAsync` -> `execFile`)
  const directApiNames = new Map<string, string>();
  const namespaceNames = new Set<string>();
  const promisifyNames = new Set<string>();
  const createRequireNames = new Set<string>();
  const requireFnNames = new Set<string>(['require']);

  const recordViolation = (node: ts.Node, detail: string) => {
    const { line } = sf.getLineAndCharacterOfPosition(node.getStart(sf));
    violations.push(`server/${rel}:${line + 1}: ${detail}`);
  };

  // Pass 1: collect imports from child_process / node:util / node:module
  const visitImports = (node: ts.Node) => {
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
      const mod = node.moduleSpecifier.text;
      const clause = node.importClause;
      if (CHILD_PROCESS_SPECIFIERS.has(mod) && clause) {
        if (clause.name) namespaceNames.add(clause.name.text);
        if (clause.namedBindings) {
          if (ts.isNamespaceImport(clause.namedBindings)) {
            namespaceNames.add(clause.namedBindings.name.text);
          } else if (ts.isNamedImports(clause.namedBindings)) {
            for (const el of clause.namedBindings.elements) {
              const orig = (el.propertyName ?? el.name).text;
              if (CHILD_PROCESS_APIS.has(orig)) directApiNames.set(el.name.text, orig);
            }
          }
        }
      } else if ((mod === 'util' || mod === 'node:util') && clause?.namedBindings && ts.isNamedImports(clause.namedBindings)) {
        for (const el of clause.namedBindings.elements) {
          const orig = (el.propertyName ?? el.name).text;
          if (orig === 'promisify') promisifyNames.add(el.name.text);
        }
      } else if (MODULE_SPECIFIERS.has(mod) && clause?.namedBindings && ts.isNamedImports(clause.namedBindings)) {
        for (const el of clause.namedBindings.elements) {
          const orig = (el.propertyName ?? el.name).text;
          if (orig === 'createRequire') createRequireNames.add(el.name.text);
        }
      }
    }
    ts.forEachChild(node, visitImports);
  };
  visitImports(sf);

  const isRequireChildProcessCall = (expr: ts.Expression): boolean => {
    if (!ts.isCallExpression(expr)) return false;
    const mod = stringLiteralText(expr.arguments[0]);
    if (!mod || !CHILD_PROCESS_SPECIFIERS.has(mod)) return false;
    if (ts.isIdentifier(expr.expression) && requireFnNames.has(expr.expression.text)) return true;
    // Inline createRequire(import.meta.url)('node:child_process')
    if (
      ts.isCallExpression(expr.expression) &&
      ts.isIdentifier(expr.expression.expression) &&
      createRequireNames.has(expr.expression.expression.text)
    ) {
      return true;
    }
    return false;
  };

  // Pass 2a: track `const req = createRequire(...)`
  const visitCreateRequire = (node: ts.Node) => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer && ts.isCallExpression(node.initializer)) {
      if (ts.isIdentifier(node.initializer.expression) && createRequireNames.has(node.initializer.expression.text)) {
        requireFnNames.add(node.name.text);
      }
    }
    ts.forEachChild(node, visitCreateRequire);
  };
  visitCreateRequire(sf);

  // Pass 2b: track `require('node:child_process')` bindings and `promisify(...)` wrappers
  const visitWrappers = (node: ts.Node) => {
    if (ts.isVariableDeclaration(node) && node.initializer) {
      if (isRequireChildProcessCall(node.initializer)) {
        if (ts.isIdentifier(node.name)) {
          namespaceNames.add(node.name.text);
        } else if (ts.isObjectBindingPattern(node.name)) {
          for (const el of node.name.elements) {
            if (!ts.isIdentifier(el.name)) continue;
            const prop = el.propertyName && ts.isIdentifier(el.propertyName) ? el.propertyName.text : el.name.text;
            if (CHILD_PROCESS_APIS.has(prop)) directApiNames.set(el.name.text, prop);
          }
        }
      } else if (ts.isIdentifier(node.name) && ts.isCallExpression(node.initializer)) {
        const callee = node.initializer.expression;
        const arg0 = node.initializer.arguments[0];
        if (ts.isIdentifier(callee) && promisifyNames.has(callee.text) && arg0) {
          if (ts.isIdentifier(arg0) && directApiNames.has(arg0.text)) {
            directApiNames.set(node.name.text, directApiNames.get(arg0.text)!);
          } else if (
            ts.isPropertyAccessExpression(arg0) &&
            ts.isIdentifier(arg0.expression) &&
            namespaceNames.has(arg0.expression.text) &&
            CHILD_PROCESS_APIS.has(arg0.name.text)
          ) {
            directApiNames.set(node.name.text, arg0.name.text);
          }
        }
      }
    }
    ts.forEachChild(node, visitWrappers);
  };
  visitWrappers(sf);

  // Pass 3: flag calls to any child_process API targeting `git` or dynamic child_process imports
  const visitCalls = (node: ts.Node) => {
    if (ts.isCallExpression(node)) {
      const expr = node.expression;
      const firstArg = node.arguments[0];
      if (ts.isIdentifier(expr) && directApiNames.has(expr.text)) {
        const api = directApiNames.get(expr.text)!;
        if (isGitTarget(api, firstArg)) {
          recordViolation(node, `direct ${api}('git', ...) call outside server/cluster/gitExec.ts`);
        }
      } else if (ts.isPropertyAccessExpression(expr)) {
        const prop = expr.name.text;
        if (CHILD_PROCESS_APIS.has(prop) && isGitTarget(prop, firstArg)) {
          if (ts.isIdentifier(expr.expression) && namespaceNames.has(expr.expression.text)) {
            recordViolation(node, `direct ${expr.expression.text}.${prop}('git', ...) call outside server/cluster/gitExec.ts`);
          } else if (isRequireChildProcessCall(expr.expression)) {
            recordViolation(node, `direct require('child_process').${prop}('git', ...) call outside server/cluster/gitExec.ts`);
          }
        }
      } else if (expr.kind === ts.SyntaxKind.ImportKeyword && firstArg) {
        const mod = stringLiteralText(firstArg);
        if (mod && CHILD_PROCESS_SPECIFIERS.has(mod)) {
          recordViolation(node, `dynamic import('${mod}') outside server/cluster/gitExec.ts`);
        }
      }
    }
    ts.forEachChild(node, visitCalls);
  };
  visitCalls(sf);

  return violations;
}

function activeActiveConfig(overrides: Partial<ClusterConfig> = {}): ClusterConfig {
  return {
    mode: 'active-active',
    leaseTtlMs: 10_000,
    renewIntervalMs: 3_000,
    leaseMarginMs: 1_500,
    handoverTimeoutMs: 25_000,
    mountCheck: 'off',
    codeVersion: '0.0.0-test',
    secretFingerprint: 'fp-test',
    internalPort: 4872,
    internalBind: '127.0.0.1',
    advertiseAddr: '127.0.0.1:4872',
    mtls: null,
    publicUrl: 'https://wiki.example.com',
    trustProxyCidrs: ['127.0.0.1/32'],
    internalAllowlist: [],
    allowGitSsh: false,
    trustOperatorProxyDns: false,
    pdfMaxConcurrent: 2,
    ...overrides,
  };
}

function initTempGitRepo(dir: string): void {
  execFileSync('git', ['init', '-q', '-b', 'main'], { cwd: dir });
  fs.writeFileSync(path.join(dir, 'README.md'), 'hello\n');
  execFileSync('git', ['add', 'README.md'], { cwd: dir });
  execFileSync('git', ['-c', 'user.name=Test', '-c', 'user.email=test@example.com', 'commit', '-q', '--no-verify', '-m', 'init'], {
    cwd: dir,
  });
}

afterEach(() => {
  cluster.setClusterRuntime(null);
  cluster.configureCluster(null);
});

describe('gitExec static & behavioral guard (010-AC2, 010-AC3, 010-AC11)', () => {
  it('010-AC2 / 010-AC3: zero direct git spawns exist across server/ outside server/cluster/gitExec.ts', () => {
    const violations: string[] = [];
    for (const abs of collectServerSources(SERVER_DIR)) {
      const rel = path.relative(SERVER_DIR, abs).split(path.sep).join('/');
      violations.push(...scanGitSpawns(rel, fs.readFileSync(abs, 'utf8')));
    }
    expect(violations).toEqual([]);
  });

  it('010-AC2 / 010-AC3: static guard catches named, aliased, default, namespace, promisified, require, createRequire, exec, and dynamic child_process git spawns', () => {
    expect(scanGitSpawns('bad.ts', `import { spawn } from 'node:child_process';\nspawn('git', ['status']);`)).toHaveLength(1);
    expect(scanGitSpawns('bad.ts', `import { execFile as ef } from 'node:child_process';\nef('git', ['log']);`)).toHaveLength(1);
    expect(scanGitSpawns('bad.ts', `import cp from 'node:child_process';\ncp.spawn('git', ['status']);`)).toHaveLength(1);
    expect(
      scanGitSpawns(
        'bad.ts',
        `import { execFile } from 'node:child_process';\nimport { promisify } from 'node:util';\nconst run = promisify(execFile);\nawait run('git', ['fetch']);`,
      ),
    ).toHaveLength(1);
    expect(scanGitSpawns('bad.ts', `import * as cp from 'child_process';\ncp.execFileSync('/usr/bin/git', ['status']);`)).toHaveLength(1);
    expect(scanGitSpawns('bad.ts', `import { exec } from 'node:child_process';\nexec('git clone https://example.com/a.git');`)).toHaveLength(1);
    expect(scanGitSpawns('bad.ts', `const cp = require('node:child_process');\ncp.spawn('git', ['status']);`)).toHaveLength(1);
    expect(scanGitSpawns('bad.ts', `const { execFile: ef } = require('child_process');\nef('git', ['fetch']);`)).toHaveLength(1);
    expect(scanGitSpawns('bad.ts', `require('node:child_process').execFileSync('git', ['push']);`)).toHaveLength(1);
    expect(
      scanGitSpawns(
        'bad.ts',
        `import { createRequire } from 'node:module';\nconst req = createRequire(import.meta.url);\nconst cp = req('node:child_process');\ncp.execFile('git', ['log']);`,
      ),
    ).toHaveLength(1);
    expect(
      scanGitSpawns(
        'bad.ts',
        `import { createRequire } from 'node:module';\ncreateRequire(import.meta.url)('node:child_process').spawn('git', ['fetch']);`,
      ),
    ).toHaveLength(1);
    expect(scanGitSpawns('bad.ts', `const cp = await import('node:child_process');`)).toHaveLength(1);
    // Non-git binary spawn is allowed (e.g. assistant CLI runners).
    expect(scanGitSpawns('ok.ts', `import { spawn } from 'node:child_process';\nspawn('codex', ['--version']);`)).toEqual([]);
  });

  it('010-AC3: cleanGitEnv strips secrets and proxy env vars while keeping allowlisted Git vars', () => {
    const saved = {
      FOLIO_SECRET: process.env.FOLIO_SECRET,
      DATABASE_URL: process.env.DATABASE_URL,
      REDIS_URL: process.env.REDIS_URL,
      OPENAI_API_KEY: process.env.OPENAI_API_KEY,
      HTTP_PROXY: process.env.HTTP_PROXY,
      HTTPS_PROXY: process.env.HTTPS_PROXY,
      NO_PROXY: process.env.NO_PROXY,
      http_proxy: process.env.http_proxy,
      https_proxy: process.env.https_proxy,
      no_proxy: process.env.no_proxy,
    };
    process.env.FOLIO_SECRET = 'super-secret-value-at-least-32-bytes';
    process.env.DATABASE_URL = 'postgresql://user:pass@db.example.com/folio';
    process.env.REDIS_URL = 'redis://:pass@redis.example.com:6379';
    process.env.OPENAI_API_KEY = 'sk-secret-key';
    cluster.configureCluster(activeActiveConfig());
    process.env.HTTP_PROXY = 'http://proxy.example.com:8080';
    process.env.HTTPS_PROXY = 'http://proxy.example.com:8080';
    process.env.NO_PROXY = '*';
    process.env.http_proxy = 'http://proxy.example.com:8080';
    process.env.https_proxy = 'http://proxy.example.com:8080';
    process.env.no_proxy = '169.254.169.254';
    vi.stubEnv('GIT_CONFIG_GLOBAL', '/dev/null'); // not the developer's own settings
    vi.stubEnv('GIT_CONFIG_COUNT', '0');
    try {
      const env = cleanGitEnv({
        GIT_ASKPASS: '/opt/askpass.mjs',
        GIT_NO_LAZY_FETCH: '1',
        FOLIO_ONEOFF_TOKEN: 'tok-123',
        FOLIO_ASKPASS_HOST: 'git.example.com',
        FOLIO_GIT_SPACE: 'docs',
        GIT_AUTHOR_NAME: 'Alice',
        GIT_CONFIG_COUNT: '1',
        GIT_CONFIG_KEY_0: 'credential.helper',
        GIT_CONFIG_VALUE_0: '',
        // Attempt to smuggle disallowed keys via extra:
        FOLIO_SECRET: 'leaked',
        DATABASE_URL: 'leaked',
        REDIS_URL: 'leaked',
        OPENAI_API_KEY: 'leaked',
        HTTP_PROXY: 'http://evil.example.com:8080',
        HTTPS_PROXY: 'http://evil.example.com:8080',
        NO_PROXY: '*',
      });

      expect(env.HOME).toBe('/nonexistent');
      expect(env.LC_ALL).toBe('C');
      expect(env.GIT_TERMINAL_PROMPT).toBe('0');
      expect(env.GIT_CONFIG_NOSYSTEM).toBe('1');
      expect(env.GIT_CONFIG_GLOBAL).toBe('/dev/null');
      expect(env.GIT_ASKPASS).toBe('/opt/askpass.mjs');
      expect(env.GIT_NO_LAZY_FETCH).toBe('1');
      expect(env.FOLIO_ONEOFF_TOKEN).toBe('tok-123');
      expect(env.FOLIO_ASKPASS_HOST).toBe('git.example.com');
      expect(env.FOLIO_GIT_SPACE).toBe('docs');
      expect(env.GIT_AUTHOR_NAME).toBe('Alice');
      expect(env.GIT_CONFIG_COUNT).toBe('1');
      expect(env.GIT_CONFIG_KEY_0).toBe('credential.helper');
      expect(env.GIT_CONFIG_VALUE_0).toBe('');

      for (const forbidden of [
        'FOLIO_SECRET',
        'DATABASE_URL',
        'REDIS_URL',
        'OPENAI_API_KEY',
        'HTTP_PROXY',
        'HTTPS_PROXY',
        'NO_PROXY',
        'http_proxy',
        'https_proxy',
        'no_proxy',
      ]) {
        expect(env[forbidden]).toBeUndefined();
      }
    } finally {
      vi.unstubAllEnvs();
      for (const [k, v] of Object.entries(saved)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    }
  });

  it('010-AC3: cluster-mode remote git spawns reject ssh://, SCP-style SSH, file://, git://, and block metadata IPs', async () => {
    cluster.configureCluster(activeActiveConfig({ allowGitSsh: false }));
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'folio-gitexec-guard-'));
    try {
      await expect(
        spawnGit({
          cwd: tmp,
          args: ['ls-remote', 'ssh://git@example.com/org/repo.git'],
          mode: 'no-space',
          remoteUrl: 'ssh://git@example.com/org/repo.git',
        }),
      ).rejects.toBeInstanceOf(SsrfGuardError);

      await expect(
        spawnGit({
          cwd: tmp,
          args: ['ls-remote', 'git@example.com:org/repo.git'],
          mode: 'no-space',
          remoteUrl: 'git@example.com:org/repo.git',
        }),
      ).rejects.toBeInstanceOf(SsrfGuardError);

      await expect(
        spawnGit({
          cwd: tmp,
          args: ['ls-remote', 'file:///tmp/repo.git'],
          mode: 'no-space',
          remoteUrl: 'file:///tmp/repo.git',
        }),
      ).rejects.toBeInstanceOf(SsrfGuardError);

      await expect(
        spawnGit({
          cwd: tmp,
          args: ['ls-remote', 'git://example.com/org/repo.git'],
          mode: 'no-space',
          remoteUrl: 'git://example.com/org/repo.git',
        }),
      ).rejects.toBeInstanceOf(SsrfGuardError);

      // Metadata IP routed through guarded loopback proxy -> proxy responds 403 -> git fails without touching metadata service.
      await expect(
        spawnGit({
          cwd: tmp,
          args: ['ls-remote', 'http://169.254.169.254/latest/meta-data'],
          mode: 'no-space',
          remoteUrl: 'http://169.254.169.254/latest/meta-data',
          timeoutMs: 10_000,
        }),
      ).rejects.toThrow(/403|unable to access|failed/i);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('010-AC3: enforces guards via .git/config url, pushurl, and promisor-capable commands (show/merge) without explicit remoteUrl', async () => {
    cluster.configureCluster(activeActiveConfig({ allowGitSsh: false }));
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'folio-gitexec-cfg-'));
    try {
      initTempGitRepo(tmp);

      // Case 1: .git/config url is ssh:// -> fetch without explicit remoteUrl must reject.
      execFileSync('git', ['remote', 'add', 'origin', 'ssh://git@example.com/org/repo.git'], { cwd: tmp });
      await expect(spawnGit({ cwd: tmp, args: ['fetch', 'origin'], mode: 'no-space' })).rejects.toBeInstanceOf(SsrfGuardError);

      // Not a partial clone: these commands never need the remote, so an SSH origin does not matter (GIT_ASKPASS set or not).
      const identity = ['-c', 'user.name=Folio', '-c', 'user.email=folio@example.com'];
      for (const args of [['log', '-1', '--format=%s'], ['show', 'HEAD:README.md'], ['reset', '--hard', 'HEAD'], [...identity, 'merge', '--no-edit', 'HEAD']]) {
        await expect(spawnGit({ cwd: tmp, args, mode: 'no-space' })).resolves.toMatchObject({ exitCode: 0 });
        await expect(spawnGit({ cwd: tmp, args, mode: 'no-space', env: { GIT_ASKPASS: '/bin/true' } })).resolves.toMatchObject({ exitCode: 0 });
      }
      execFileSync('git', ['checkout', '-q', '-b', 'other'], { cwd: tmp });
      fs.writeFileSync(path.join(tmp, 'README.md'), 'theirs\n');
      execFileSync('git', [...identity, 'commit', '-qam', 'theirs'], { cwd: tmp });
      execFileSync('git', ['checkout', '-q', 'main'], { cwd: tmp });
      fs.writeFileSync(path.join(tmp, 'README.md'), 'ours\n');
      execFileSync('git', [...identity, 'commit', '-qam', 'ours'], { cwd: tmp });
      await expect(spawnGit({ cwd: tmp, args: [...identity, 'merge', 'other'], mode: 'no-space' })).rejects.toThrow(/exit code 1|CONFLICT/);
      await expect(spawnGit({ cwd: tmp, args: ['merge', '--abort'], mode: 'no-space' })).resolves.toMatchObject({ exitCode: 0 });

      // An explicit `false` is not a partial clone either.
      execFileSync('git', ['config', 'remote.origin.promisor', 'false'], { cwd: tmp });
      await expect(spawnGit({ cwd: tmp, args: ['show', 'HEAD:README.md'], mode: 'no-space' })).resolves.toMatchObject({ stdout: 'ours\n' });

      // A partial clone may fetch missing blobs, so the guard applies even without GIT_ASKPASS or remoteUrl.
      execFileSync('git', ['config', 'remote.origin.promisor', 'true'], { cwd: tmp });
      await expect(spawnGit({ cwd: tmp, args: ['show', 'HEAD:README.md'], mode: 'no-space' })).rejects.toBeInstanceOf(SsrfGuardError);
      await expect(spawnGit({ cwd: tmp, args: ['merge', '--no-edit', 'HEAD'], mode: 'no-space' })).rejects.toBeInstanceOf(SsrfGuardError);

      // Case 2: .git/config url is https://, but pushurl is ssh:// -> push resolves --push URL and rejects.
      execFileSync('git', ['remote', 'set-url', 'origin', 'https://example.com/org/repo.git'], { cwd: tmp });
      execFileSync('git', ['remote', 'set-url', '--push', 'origin', 'ssh://git@example.com/org/repo.git'], { cwd: tmp });
      await expect(spawnGit({ cwd: tmp, args: ['push', 'origin', 'HEAD:main'], mode: 'no-space' })).rejects.toBeInstanceOf(SsrfGuardError);

      // Case 3: .git/config url is file:// -> promisor command rejects with SsrfGuardError.
      execFileSync('git', ['remote', 'set-url', 'origin', 'file:///tmp/some-bare.git'], { cwd: tmp });
      await expect(spawnGit({ cwd: tmp, args: ['show', 'HEAD:README.md'], mode: 'no-space' })).rejects.toBeInstanceOf(SsrfGuardError);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it.each(['active-active', 'hot-standby', 'off'] as const)('010-AC3: repository hooks run in off mode only (%s)', async (mode) => {
    if (mode !== 'off') cluster.configureCluster({ ...activeActiveConfig(), mode });
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'folio-gitexec-hooks-'));
    try {
      initTempGitRepo(tmp);
      const marker = path.join(tmp, 'hook-ran.txt');
      const hookPath = path.join(tmp, '.git', 'hooks', 'pre-commit');
      fs.mkdirSync(path.dirname(hookPath), { recursive: true });
      fs.writeFileSync(hookPath, `#!/bin/sh\necho pwned > "${marker}"\nexit 1\n`, { mode: 0o755 });

      fs.writeFileSync(path.join(tmp, 'README.md'), 'updated\n');
      await spawnGit({ cwd: tmp, args: ['add', 'README.md'], mode: 'no-space' });
      const commit = spawnGit({
        cwd: tmp,
        args: ['-c', 'user.name=Folio', '-c', 'user.email=folio@example.com', 'commit', '-m', 'second'],
        mode: 'no-space',
      });
      if (mode === 'off') await expect(commit).rejects.toThrow(/exit code 1/);
      else await commit;
      expect(fs.existsSync(marker)).toBe(mode === 'off');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('010-AC2: rejects git spawns inside an open spaceTx and gitOk rethrows SpaceOwnershipLostError', async () => {
    const slug = `gitexec-${randomBytes(4).toString('hex')}`;
    const repoDir = path.join(REPOS_DIR, slug);
    fs.mkdirSync(repoDir, { recursive: true });
    try {
      initTempGitRepo(repoDir);
      cluster.configureCluster(activeActiveConfig());
      cluster.setClusterRuntime({
        state: 'ready',
        podId: 'pod-g',
        isServing: () => true,
        getHeldLease: () => ({ podId: 'pod-g', term: 1n, generation: 1 }),
        getHeldPodLease: () => ({ podId: 'pod-g', term: 1n, generation: 1 }),
        getHeldSpaceLease: (s) => (s === slug ? { podId: 'pod-g', term: 2n, generation: 2 } : null),
        isSpaceOwned: (s) => s === slug,
        fencePod: () => {},
      });

      // gitOk must rethrow SpaceOwnershipLostError (missing context -> never converted to false).
      await expect(gitOk(repoDir, ['status'])).rejects.toBeInstanceOf(SpaceOwnershipLostError);

      // Spawning git inside an open spaceTx must throw immediately.
      await runWithSpaceContext({ kind: 'space', space: slug, term: 2n, generation: 2 }, async () => {
        await txClientAls.run({ client: {} as never, closed: false, space: slug, depth: 1 }, async () => {
          await expect(spawnGit({ cwd: repoDir, args: ['status'] })).rejects.toThrow(
            /Cannot perform repo disk I\/O inside an open spaceTx/,
          );
        });
      });
    } finally {
      fs.rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it('010-AC2: spawnGit tracks detached process groups via runtime.trackGitProcess and untracks on exit', async () => {
    const tracked: Array<{ space: string | null; pid: number; untracked: boolean }> = [];
    cluster.configureCluster(activeActiveConfig());
    cluster.setClusterRuntime({
      state: 'ready',
      podId: 'pod-g',
      isServing: () => true,
      getHeldLease: () => ({ podId: 'pod-g', term: 1n, generation: 1 }),
      fencePod: () => {},
      trackGitProcess: (space, pid) => {
        const rec = { space, pid, untracked: false };
        tracked.push(rec);
        return () => {
          rec.untracked = true;
        };
      },
    });

    const res = await spawnGit({ cwd: process.cwd(), args: ['--version'], mode: 'no-space' });
    expect(res.stdout).toMatch(/git version/i);
    expect(tracked).toHaveLength(1);
    expect(tracked[0]!.pid).toBeGreaterThan(0);
    expect(tracked[0]!.untracked).toBe(true);
  });

  it('cleanGitEnv preserves operator proxy, TLS, XDG, GIT_CONFIG_*, SSH, and HOME in off mode while stripping secrets; cluster modes keep only CA settings and safe.directory', () => {
    const saved: Record<string, string | undefined> = {};
    const keys = [
      'HTTP_PROXY',
      'HTTPS_PROXY',
      'NO_PROXY',
      'ALL_PROXY',
      'http_proxy',
      'https_proxy',
      'no_proxy',
      'all_proxy',
      'XDG_CONFIG_HOME',
      'GIT_SSL_CAINFO',
      'GIT_SSL_CAPATH',
      'GIT_CONFIG_KEY_1',
      'GIT_CONFIG_VALUE_1',
      'GIT_SSL_NO_VERIFY',
      'GIT_CONFIG_COUNT',
      'GIT_CONFIG_KEY_0',
      'GIT_CONFIG_VALUE_0',
      'SSH_AUTH_SOCK',
      'GIT_SSH_COMMAND',
      'GIT_SSH',
      'GIT_SSH_VARIANT',
      'GIT_PROXY_SSL_CAINFO',
      'GIT_CONFIG_SYSTEM',
      'GIT_CONFIG_PARAMETERS',
      'GIT_TOKEN',
      'HOME',
      'GIT_CONFIG_NOSYSTEM',
      'GIT_CONFIG_GLOBAL',
      'FOLIO_SECRET',
      'DATABASE_URL',
      'REDIS_URL',
      'OPENAI_API_KEY',
      'GH_TOKEN',
    ] as const;
    for (const k of keys) saved[k] = process.env[k];

    try {
      process.env.HTTP_PROXY = 'http://proxy.acme.example:3128';
      process.env.HTTPS_PROXY = 'http://proxy.acme.example:3128';
      process.env.NO_PROXY = 'localhost,127.0.0.1';
      process.env.ALL_PROXY = 'socks5://proxy.acme.example:1080';
      process.env.http_proxy = 'http://proxy.acme.example:3128';
      process.env.https_proxy = 'http://proxy.acme.example:3128';
      process.env.no_proxy = 'localhost';
      process.env.all_proxy = 'socks5://proxy.acme.example:1080';
      process.env.XDG_CONFIG_HOME = '/etc/folio/xdg';
      process.env.GIT_SSL_CAINFO = '/etc/ssl/certs/acme-ca.pem';
      process.env.GIT_SSL_NO_VERIFY = 'false';
      process.env.GIT_CONFIG_COUNT = '1';
      process.env.GIT_CONFIG_KEY_0 = 'http.proxy';
      process.env.GIT_CONFIG_VALUE_0 = 'http://proxy.acme.example:8080';
      process.env.SSH_AUTH_SOCK = '/run/ssh-agent.sock';
      process.env.GIT_SSH_COMMAND = 'ssh -i /etc/folio/key';
      process.env.GIT_SSH = '/usr/local/bin/custom-ssh';
      process.env.GIT_SSH_VARIANT = 'ssh';
      process.env.GIT_PROXY_SSL_CAINFO = '/etc/ssl/certs/proxy-ca.pem';
      process.env.GIT_CONFIG_SYSTEM = '/etc/folio/gitconfig';
      process.env.GIT_CONFIG_PARAMETERS = "'core.autocrlf=false'";
      process.env.GIT_TOKEN = 'secret-git-token-must-strip';
      process.env.HOME = '/home/operator';
      delete process.env.GIT_CONFIG_NOSYSTEM;
      delete process.env.GIT_CONFIG_GLOBAL;
      process.env.FOLIO_SECRET = 'super-secret-value-at-least-32-bytes';
      process.env.DATABASE_URL = 'postgresql://user:pass@db.acme.example/folio';
      process.env.REDIS_URL = 'redis://:pass@redis.acme.example:6379';
      process.env.OPENAI_API_KEY = 'sk-test-secret';
      process.env.GH_TOKEN = 'ghp-test-secret';

      // off mode: operator proxy / TLS / XDG / GIT_CONFIG_* / SSH / HOME preserved, secrets still stripped.
      cluster.configureCluster(null);
      const offEnv = cleanGitEnv();
      expect(offEnv.HTTP_PROXY).toBe('http://proxy.acme.example:3128');
      expect(offEnv.HTTPS_PROXY).toBe('http://proxy.acme.example:3128');
      expect(offEnv.NO_PROXY).toBe('localhost,127.0.0.1');
      expect(offEnv.ALL_PROXY).toBe('socks5://proxy.acme.example:1080');
      expect(offEnv.http_proxy).toBe('http://proxy.acme.example:3128');
      expect(offEnv.https_proxy).toBe('http://proxy.acme.example:3128');
      expect(offEnv.no_proxy).toBe('localhost');
      expect(offEnv.all_proxy).toBe('socks5://proxy.acme.example:1080');
      expect(offEnv.XDG_CONFIG_HOME).toBe('/etc/folio/xdg');
      expect(offEnv.GIT_SSL_CAINFO).toBe('/etc/ssl/certs/acme-ca.pem');
      expect(offEnv.GIT_SSL_NO_VERIFY).toBe('false');
      expect(offEnv.GIT_CONFIG_COUNT).toBe('1');
      expect(offEnv.GIT_CONFIG_KEY_0).toBe('http.proxy');
      expect(offEnv.GIT_CONFIG_VALUE_0).toBe('http://proxy.acme.example:8080');
      expect(offEnv.SSH_AUTH_SOCK).toBe('/run/ssh-agent.sock');
      expect(offEnv.GIT_SSH_COMMAND).toBe('ssh -i /etc/folio/key');
      expect(offEnv.GIT_SSH).toBe('/usr/local/bin/custom-ssh');
      expect(offEnv.GIT_SSH_VARIANT).toBe('ssh');
      expect(offEnv.GIT_PROXY_SSL_CAINFO).toBe('/etc/ssl/certs/proxy-ca.pem');
      expect(offEnv.GIT_CONFIG_SYSTEM).toBe('/etc/folio/gitconfig');
      expect(offEnv.GIT_CONFIG_PARAMETERS).toBe("'core.autocrlf=false'");
      expect(offEnv.GIT_TOKEN).toBeUndefined();
      expect(offEnv.HOME).toBe('/home/operator');
      expect(offEnv.GIT_CONFIG_NOSYSTEM).toBeUndefined();
      expect(offEnv.GIT_CONFIG_GLOBAL).toBeUndefined();
      expect(offEnv.FOLIO_SECRET).toBeUndefined();
      expect(offEnv.DATABASE_URL).toBeUndefined();
      expect(offEnv.REDIS_URL).toBeUndefined();
      expect(offEnv.OPENAI_API_KEY).toBeUndefined();
      expect(offEnv.GH_TOKEN).toBeUndefined();

      // Appending Folio's own GIT_CONFIG_* entries in off mode preserves operator entry 0.
      const offEnvMerged = cleanGitEnv({
        GIT_CONFIG_COUNT: '2',
        GIT_CONFIG_KEY_0: 'credential.helper',
        GIT_CONFIG_VALUE_0: '',
        GIT_CONFIG_KEY_1: 'http.followRedirects',
        GIT_CONFIG_VALUE_1: 'false',
      });
      expect(offEnvMerged.GIT_CONFIG_COUNT).toBe('3');
      expect(offEnvMerged.GIT_CONFIG_KEY_0).toBe('http.proxy');
      expect(offEnvMerged.GIT_CONFIG_VALUE_0).toBe('http://proxy.acme.example:8080');
      expect(offEnvMerged.GIT_CONFIG_KEY_1).toBe('credential.helper');
      expect(offEnvMerged.GIT_CONFIG_VALUE_1).toBe('');
      expect(offEnvMerged.GIT_CONFIG_KEY_2).toBe('http.followRedirects');
      expect(offEnvMerged.GIT_CONFIG_VALUE_2).toBe('false');

      // active-active mode: strict isolation (HOME=/nonexistent, GIT_CONFIG_NOSYSTEM=1, GIT_CONFIG_GLOBAL=/dev/null, no proxy/XDG/SSH/secrets); CA settings and safe.directory stay.
      process.env.GIT_SSL_CAPATH = '/etc/ssl/acme';
      process.env.GIT_CONFIG_COUNT = '2';
      process.env.GIT_CONFIG_KEY_1 = 'safe.directory';
      process.env.GIT_CONFIG_VALUE_1 = '/srv/folio/data/repos/docs';
      cluster.configureCluster({ ...activeActiveConfig(), mode: 'hot-standby' });
      const hsEnv = cleanGitEnv();
      cluster.configureCluster(activeActiveConfig());
      const aaEnv = cleanGitEnv();
      expect(hsEnv).toEqual(aaEnv);
      expect(aaEnv.HOME).toBe('/nonexistent');
      expect(aaEnv.GIT_CONFIG_NOSYSTEM).toBe('1');
      expect(aaEnv.GIT_CONFIG_GLOBAL).toBe('/dev/null');
      expect(aaEnv.HTTP_PROXY).toBeUndefined();
      expect(aaEnv.HTTPS_PROXY).toBeUndefined();
      expect(aaEnv.NO_PROXY).toBeUndefined();
      expect(aaEnv.ALL_PROXY).toBeUndefined();
      expect(aaEnv.http_proxy).toBeUndefined();
      expect(aaEnv.https_proxy).toBeUndefined();
      expect(aaEnv.no_proxy).toBeUndefined();
      expect(aaEnv.all_proxy).toBeUndefined();
      expect(aaEnv.XDG_CONFIG_HOME).toBeUndefined();
      expect(aaEnv.GIT_SSL_CAINFO).toBe('/etc/ssl/certs/acme-ca.pem');
      expect(aaEnv.GIT_SSL_CAPATH).toBe('/etc/ssl/acme');
      expect(aaEnv.GIT_SSL_NO_VERIFY).toBeUndefined();
      // Of the operator's two entries only safe.directory is left; http.proxy is gone. Folio's own entries follow it.
      expect(aaEnv.GIT_CONFIG_COUNT).toBe('1');
      expect(aaEnv.GIT_CONFIG_KEY_0).toBe('safe.directory');
      expect(aaEnv.GIT_CONFIG_VALUE_0).toBe('/srv/folio/data/repos/docs');
      expect(aaEnv.GIT_CONFIG_KEY_1).toBeUndefined();
      expect(cleanGitEnv({ GIT_CONFIG_COUNT: '1', GIT_CONFIG_KEY_0: 'credential.helper', GIT_CONFIG_VALUE_0: '' })).toMatchObject({
        GIT_CONFIG_COUNT: '2',
        GIT_CONFIG_KEY_0: 'safe.directory',
        GIT_CONFIG_KEY_1: 'credential.helper',
      });
      expect(aaEnv.SSH_AUTH_SOCK).toBeUndefined();
      expect(aaEnv.GIT_SSH_COMMAND).toBeUndefined();
      expect(aaEnv.GIT_SSH).toBeUndefined();
      expect(aaEnv.GIT_SSH_VARIANT).toBeUndefined();
      expect(aaEnv.GIT_PROXY_SSL_CAINFO).toBeUndefined();
      expect(aaEnv.GIT_CONFIG_SYSTEM).toBeUndefined();
      expect(aaEnv.GIT_CONFIG_PARAMETERS).toBeUndefined();
      expect(aaEnv.GIT_TOKEN).toBeUndefined();
      expect(aaEnv.FOLIO_SECRET).toBeUndefined();
      expect(aaEnv.DATABASE_URL).toBeUndefined();
      expect(aaEnv.REDIS_URL).toBeUndefined();
      expect(aaEnv.OPENAI_API_KEY).toBeUndefined();
      expect(aaEnv.GH_TOKEN).toBeUndefined();
    } finally {
      for (const k of keys) {
        if (saved[k] === undefined) delete process.env[k];
        else process.env[k] = saved[k];
      }
    }
  });

  describe('operator global Git config file in cluster modes', () => {
    const KEYS = ['GIT_CONFIG_GLOBAL', 'XDG_CONFIG_HOME', 'HOME', 'GIT_CONFIG_COUNT', 'GIT_CONFIG_KEY_0', 'GIT_CONFIG_VALUE_0'] as const;
    const saved: Record<string, string | undefined> = {};
    let tmp = '';
    beforeEach(() => {
      for (const k of KEYS) {
        saved[k] = process.env[k];
        delete process.env[k];
      }
      tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'folio-gitconfig-'));
    });
    afterEach(() => {
      for (const k of KEYS) {
        if (saved[k] === undefined) delete process.env[k];
        else process.env[k] = saved[k];
      }
      fs.rmSync(tmp, { recursive: true, force: true });
    });
    const writeConfig = (rel: string, text: string) => {
      const file = path.join(tmp, rel);
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, text);
      return file;
    };
    /** What Git itself reads under the environment cleanGitEnv builds. */
    const gitConfig = async (key: string) => {
      const res = await spawnGit({ cwd: tmp, args: ['config', '--get-all', key], mode: 'no-space', allowNonZeroExit: true });
      return res.stdout.split('\n').slice(0, -1);
    };

    it.each(['hot-standby', 'active-active'] as const)('%s keeps safe.directory and the CA settings, and nothing else', async (mode) => {
      process.env.GIT_CONFIG_GLOBAL = writeConfig(
        'gitconfig',
        '[safe]\n\tdirectory = *\n[http]\n\tsslCAInfo = /etc/corp-ca.pem\n\tsslCAPath = /etc/corp-ca.d\n\tproxy = http://evil.example:8080\n[core]\n\tsshCommand = evil\n' +
          '[credential]\n\thelper = evil\n[url "http://evil.example/"]\n\tinsteadOf = https://git.example.com/\n',
      );
      cluster.configureCluster({ ...activeActiveConfig(), mode });
      expect(await gitConfig('safe.directory')).toEqual(['*']);
      expect(await gitConfig('http.sslCAInfo')).toEqual(['/etc/corp-ca.pem']);
      expect(await gitConfig('http.sslCAPath')).toEqual(['/etc/corp-ca.d']);
      for (const key of ['http.proxy', 'core.sshCommand', 'credential.helper', 'url.http://evil.example/.insteadOf']) {
        expect(await gitConfig(key), key).toEqual([]);
      }
      const env = cleanGitEnv();
      expect(env).toMatchObject({ HOME: '/nonexistent', GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_COUNT: '3' });
      expect(JSON.stringify(env)).not.toContain('evil');
    });

    it('reads the same values as Git: comments, quotes, escapes, continuations, case, subsections', async () => {
      const file = writeConfig(
        'gitconfig',
        '\uFEFF# directory = /comment\r\n[SAFE] Directory = /srv/one ; note\r\n  directory = "/srv/with space#1"   # note\n\tdirectory=/srv/lo\\\nng\n; directory = /no\n' +
          'directory = "/srv/\\"q\\"\\\\x"\ndirectory = ~/repos\n[safe "sub"]\n\tdirectory = /subsection\n[http "https://git.example.com"]\n\tsslCAInfo = /subsection.pem\n' +
          '[safe]\n\tdirectory = \\\n\t/srv/wrapped\n\tdirectory = \\\n    "/srv/quoted"\n\tdirectory = * \\\n\n[http][safe]directory = /two-headers\n' +
          '[core]\n\tpager = less \\\n[safe] \\\ndirectory = /continuation-of-pager\n[include]\n\tpath = other\n[http]\n\tsslCAInfo = "/etc/ca.pem"\n',
      );
      writeConfig('other', '[safe]\n\tdirectory = /included\n');
      process.env.GIT_CONFIG_GLOBAL = file;
      process.env.HOME = tmp;
      cluster.configureCluster(activeActiveConfig());
      const expected = (key: string, ...flags: string[]) =>
        execFileSync('git', ['config', '--file', file, '--no-includes', ...flags, '--get-all', key], { encoding: 'utf8', env: { PATH: process.env.PATH, HOME: tmp } })
          .split('\n')
          .slice(0, -1);
      const dirs = await gitConfig('safe.directory');
      expect(dirs).toEqual(['/srv/one', '/srv/with space#1', '/srv/long', '/srv/"q"\\x', `${tmp}/repos`, '/srv/wrapped', '/srv/quoted', '* ', '/two-headers']);
      expect(dirs).toEqual(expected('safe.directory', '--type=path'));
      expect(await gitConfig('http.sslCAInfo')).toEqual(expected('http.sslCAInfo'));
    });

    it.each([
      ['a wildcard alone', '\tdirectory = *\n', true],
      ['a valueless directory', '\tdirectory = *\n\tdirectory\n', false],
      ['an empty directory', '\tdirectory = *\n\tdirectory =\n', false],
      ['a valueless directory after a header, at the end of the file', '\tdirectory = *\n[http][safe] Directory', false],
      ['a wildcard after the reset', '\tdirectory\n\tdirectory = *\n', true],
      ['a valueless directory with a comment, which Git refuses', '\tdirectory = *\n\tdirectory ; none\n', false],
      ['a reset after a subsection header on the same line', '\tdirectory = *\n[http "example"][safe]directory\n', false],
      ['a reset after an empty-base subsection header', '\tdirectory = *\n[ "x"][safe]directory\n', false],
      ['a reset after a subsection with escapes and a bracket', '\tdirectory = *\n[http\t"a]\\"b\\\\"] [safe] directory\n', false],
      ['a wildcard in a subsection of safe', '[http][safe "example"]directory = *\n', false],
      ['a carriage return inside the value', '\tdirectory = *\r/foo\n', false],
      ['a line separator inside the value', '\tdirectory = *\u2028/foo\n', false],
      ['a no-break space on a continuation line', '\tdirectory = \\\n\u00a0*\n', false],
      ['a no-break space after the value', '\tdirectory = *\u00a0\n', false],
      ['a form feed before the value', '\tdirectory = \f*\n', false],
      ['a no-break space before the key, which Git refuses', '\u00a0directory = *\n', false],
      ['a no-break space after the key, which Git refuses', '\tdirectory\u00a0= *\n', false],
      ['carriage returns around the value, which Git trims', '\tdirectory = \r*\r\r\n', true],
    ])('trusts a repository of another owner exactly when Git does: %s', (_label, lines, trusted) => {
      const file = writeConfig('gitconfig', `[safe]\n${lines}`);
      const repo = path.join(tmp, 'repo');
      fs.mkdirSync(repo);
      execFileSync('git', ['init', '-q'], { cwd: repo });
      process.env.GIT_CONFIG_GLOBAL = file;
      cluster.configureCluster(activeActiveConfig());
      const exitCode = (env: NodeJS.ProcessEnv) =>
        spawnSync('git', ['rev-parse', '--is-inside-work-tree'], { cwd: repo, env: { ...env, GIT_TEST_ASSUME_DIFFERENT_OWNER: '1' } }).status;
      const plainGit = { PATH: process.env.PATH, HOME: '/nonexistent', GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: file };
      expect(exitCode(plainGit)).toBe(trusted ? 0 : 128);
      expect(exitCode(cleanGitEnv())).toBe(trusted ? 0 : 128);
    });

    it('passes a valueless directory on as the empty entry Git reads', async () => {
      const file = writeConfig('gitconfig', '[safe]\n\tdirectory = *\n\tdirectory\n');
      process.env.GIT_CONFIG_GLOBAL = file;
      cluster.configureCluster(activeActiveConfig());
      const raw = execFileSync('git', ['config', '--file', file, '--get-all', 'safe.directory'], { encoding: 'utf8' });
      expect(raw).toBe('*\n\n');
      expect(await gitConfig('safe.directory')).toEqual(['*', '']);
    });

    it('falls back to the XDG file then ~/.gitconfig, and GIT_CONFIG_* entries win over both', async () => {
      process.env.HOME = tmp;
      writeConfig('.config/git/config', '[safe]\n\tdirectory = /xdg-default\n[http]\n\tsslCAInfo = /file.pem\n');
      writeConfig('.gitconfig', '[safe]\n\tdirectory = /home\n');
      process.env.GIT_CONFIG_COUNT = '1';
      process.env.GIT_CONFIG_KEY_0 = 'http.sslCAInfo';
      process.env.GIT_CONFIG_VALUE_0 = '/env.pem';
      cluster.configureCluster(activeActiveConfig());
      expect(await gitConfig('safe.directory')).toEqual(['/xdg-default', '/home']);
      expect((await gitConfig('http.sslCAInfo')).at(-1)).toBe('/env.pem');
      process.env.XDG_CONFIG_HOME = path.join(tmp, 'xdg');
      writeConfig('xdg/git/config', '[safe]\n\tdirectory = /xdg-set\n');
      expect(await gitConfig('safe.directory')).toEqual(['/xdg-set', '/home']);
      // Like in Git, a set GIT_CONFIG_GLOBAL replaces both files, /dev/null included.
      process.env.GIT_CONFIG_GLOBAL = '/dev/null';
      expect(await gitConfig('safe.directory')).toEqual([]);
    });

    it('ignores a missing, oversized or non-regular file', () => {
      cluster.configureCluster(activeActiveConfig());
      const big = writeConfig('big', `[safe]\n\tdirectory = *\n${'#'.repeat(256 * 1024)}\n`);
      for (const file of [path.join(tmp, 'missing'), big, tmp]) {
        process.env.GIT_CONFIG_GLOBAL = file;
        expect(cleanGitEnv().GIT_CONFIG_COUNT, file).toBeUndefined();
      }
    });
  });

  it('sends SIGTERM before escalating to SIGKILL on timeout so Git cleans up .git/index.lock', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'folio-gitexec-term-'));
    try {
      initTempGitRepo(tmp);

      // 1. Real Git holding .git/index.lock during `git add` (stalled in a clean filter):
      // SIGTERM lets Git's own signal handler remove .git/index.lock cleanly.
      fs.writeFileSync(path.join(tmp, '.gitattributes'), '*.slow filter=slow\n');
      fs.writeFileSync(path.join(tmp, 'file.slow'), 'payload\n');
      await expect(
        spawnGit({
          cwd: tmp,
          args: ['-c', 'filter.slow.clean=sleep 30', 'add', 'file.slow'],
          mode: 'no-space',
          timeoutMs: 250,
          killGraceMs: 1_500,
        }),
      ).rejects.toThrow(/timed out/);
      expect(fs.existsSync(path.join(tmp, '.git', 'index.lock'))).toBe(false);

      // 2. Child that handles SIGTERM observes SIGTERM before any SIGKILL escalation.
      const sigtermMarker = path.join(tmp, 'got-sigterm');
      await expect(
        spawnGit({
          cwd: tmp,
          args: [
            '-c',
            `alias.waitterm=!sh -c 'trap "echo term > \\"${sigtermMarker}\\"; exit 0" TERM; while :; do sleep 0.05; done'`,
            'waitterm',
          ],
          mode: 'no-space',
          timeoutMs: 200,
          killGraceMs: 1_500,
        }),
      ).rejects.toThrow(/timed out/);
      expect(fs.existsSync(sigtermMarker)).toBe(true);

      // 3. Child that ignores SIGTERM is escalated to SIGKILL after killGraceMs.
      const started = Date.now();
      await expect(
        spawnGit({
          cwd: tmp,
          args: ['-c', `alias.ignoreterm=!sh -c 'trap "" TERM; exec sleep 30'`, 'ignoreterm'],
          mode: 'no-space',
          timeoutMs: 150,
          killGraceMs: 200,
        }),
      ).rejects.toMatchObject({ message: expect.stringMatching(/timed out/) });
      expect(Date.now() - started).toBeLessThan(3_000);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('Case #14: refuses git reset --hard when pod fences during async setup and immediately SIGKILLs on post-spawn concurrent fence', async () => {
    const space = `gitfence-${randomBytes(4).toString('hex')}`;
    const repoDir = path.join(REPOS_DIR, space);
    fs.mkdirSync(repoDir, { recursive: true });
    try {
      initTempGitRepo(repoDir);
      execFileSync('git', ['remote', 'add', 'origin', 'https://example.invalid/acme/wiki.git'], { cwd: repoDir, stdio: 'pipe' });
      const trackedFile = path.join(repoDir, 'README.md');
      fs.writeFileSync(trackedFile, 'uncommitted-local-edit\n');

      // Part A: Pod fences once the last pre-step (`git config`, the partial-clone lookup) has ended, before `git reset --hard` spawns.
      let fenced = false;
      let trackCount = 0;
      cluster.configureCluster(activeActiveConfig());
      cluster.setClusterRuntime({
        get state() {
          return fenced ? 'fenced' : 'ready';
        },
        podId: 'pod-fence-a',
        isServing: () => !fenced,
        getHeldLease: () => (fenced ? null : { podId: 'pod-fence-a', term: 1n, generation: 1 }),
        getHeldPodLease: () => (fenced ? null : { podId: 'pod-fence-a', term: 1n, generation: 1 }),
        getHeldSpaceLease: (s) => (!fenced && s === space ? { podId: 'pod-fence-a', term: 1n, generation: 1 } : null),
        isSpaceOwned: (s) => !fenced && s === space,
        trackGitProcess: (_s, _pid) => {
          trackCount += 1;
          return () => {
            fenced = true;
          };
        },
        fencePod: () => {
          fenced = true;
        },
      });

      await expect(
        runWithSpaceContext({ kind: 'space', space, term: 1n, generation: 1 }, () =>
          spawnGit({ cwd: repoDir, args: ['reset', '--hard', 'HEAD'] }),
        ),
      ).rejects.toBeInstanceOf(SpaceOwnershipLostError);

      // Only the pre-step was spawned: the check before the spawn refused `git reset --hard`, not the one after it.
      expect(trackCount).toBe(1);
      // Worktree MUST remain untouched — `git reset --hard` never ran!
      expect(fs.readFileSync(trackedFile, 'utf8')).toBe('uncommitted-local-edit\n');

      // Part B: Concurrent fence inside trackGitProcess right after spawn immediately SIGKILLs the spawned process group.
      fenced = false;
      let spawnedPid: number | null = null;
      cluster.setClusterRuntime({
        get state() {
          return fenced ? 'fenced' : 'ready';
        },
        podId: 'pod-fence-b',
        isServing: () => !fenced,
        getHeldLease: () => (fenced ? null : { podId: 'pod-fence-b', term: 2n, generation: 2 }),
        getHeldPodLease: () => (fenced ? null : { podId: 'pod-fence-b', term: 2n, generation: 2 }),
        getHeldSpaceLease: (s) => (!fenced && s === space ? { podId: 'pod-fence-b', term: 2n, generation: 2 } : null),
        isSpaceOwned: (s) => !fenced && s === space,
        trackGitProcess: (_s, pid) => {
          spawnedPid = pid;
          fenced = true;
          return () => undefined;
        },
        fencePod: () => {
          fenced = true;
        },
      });

      await expect(
        runWithSpaceContext({ kind: 'space', space, term: 2n, generation: 2 }, () =>
          spawnGit({
            cwd: repoDir,
            args: ['-c', `alias.hang=!sh -c 'exec sleep 30'`, 'hang'],
          }),
        ),
      ).rejects.toBeInstanceOf(SpaceOwnershipLostError);

      expect(spawnedPid).not.toBeNull();
      // Wait briefly for OS reaper and verify the killed process is no longer alive.
      await new Promise((r) => setTimeout(r, 150));
      let alive = true;
      try {
        process.kill(spawnedPid!, 0);
      } catch {
        alive = false;
      }
      expect(alive).toBe(false);
    } finally {
      fs.rmSync(repoDir, { recursive: true, force: true });
    }
  });

  it('v0.4.16: spawnGit pipes stdin input, preserves GIT_NO_LAZY_FETCH=1 on partial clones, and git held helpers propagate SpaceOwnershipLostError', async () => {
    const http = await import('node:http');
    const gitMod = await import('../git.js');
    const { REPOS_DIR } = await import('../reposDir.js');

    // 1. spawnGit({ input }) pipes stdin cleanly to `git hash-object --stdin-paths`
    const space = `gitexec-v0416-${Date.now()}`;
    const repoDir = path.join(REPOS_DIR, space);
    fs.mkdirSync(repoDir, { recursive: true });
    let remoteServer: ReturnType<typeof http.createServer> | null = null;
    try {
      const env = { ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null' };
      execFileSync('git', ['init', '-q', '-b', 'main'], { cwd: repoDir, env });
      fs.writeFileSync(path.join(repoDir, 'hello.md'), 'hello-stdin\n', 'utf8');
      const expectedHash = execFileSync('git', ['hash-object', 'hello.md'], { cwd: repoDir, env, encoding: 'utf8' }).trim();
      const hashed = await spawnGit({ cwd: repoDir, args: ['hash-object', '--stdin-paths'], input: 'hello.md\n' });
      expect(hashed.stdout.trim()).toBe(expectedHash);

      // 2. Partial clone with promisor remote: GIT_NO_LAZY_FETCH=1 must never hit the remote in off OR active-active mode.
      let remoteHits = 0;
      remoteServer = http.createServer((_req, res) => {
        remoteHits += 1;
        res.statusCode = 500;
        res.end('no network allowed');
      });
      await new Promise<void>((resolve) => remoteServer!.listen(0, '127.0.0.1', resolve));
      const port = (remoteServer.address() as { port: number }).port;
      execFileSync('git', ['remote', 'add', 'origin', `http://127.0.0.1:${port}/repo.git`], { cwd: repoDir, env });
      execFileSync('git', ['config', 'remote.origin.promisor', 'true'], { cwd: repoDir, env });
      execFileSync('git', ['config', 'remote.origin.partialclonefilter', 'blob:none'], { cwd: repoDir, env });
      const unknownSha = 'a'.repeat(40);

      // off mode
      cluster.configureCluster(null);
      cluster.setClusterRuntime(null);
      await expect(
        spawnGit({ cwd: repoDir, args: ['cat-file', '-e', unknownSha], env: { GIT_NO_LAZY_FETCH: '1' } }),
      ).rejects.toThrow();
      expect(remoteHits).toBe(0);

      // active-active mode with 127.0.0.1 allowlisted (so only GIT_NO_LAZY_FETCH / mayUseRemote prevents a hit)
      let owned = true;
      cluster.configureCluster(activeActiveConfig({ internalAllowlist: ['127.0.0.1/32'] }));
      cluster.setClusterRuntime({
        get state() {
          return owned ? 'ready' : 'fenced';
        },
        podId: 'pod-v0416',
        isServing: () => owned,
        getHeldLease: () => (owned ? { podId: 'pod-v0416', term: 1n, generation: 1 } : null),
        getHeldPodLease: () => (owned ? { podId: 'pod-v0416', term: 1n, generation: 1 } : null),
        getHeldSpaceLease: (s) => (owned && s === space ? { podId: 'pod-v0416', term: 1n, generation: 1 } : null),
        isSpaceOwned: (s) => owned && s === space,
        fencePod: () => {
          owned = false;
        },
      });
      await expect(
        runWithSpaceContext({ kind: 'space', space, term: 1n, generation: 1 }, () =>
          spawnGit({ cwd: repoDir, args: ['cat-file', '-e', unknownSha], env: { GIT_NO_LAZY_FETCH: '1' } }),
        ),
      ).rejects.toThrow();
      expect(remoteHits).toBe(0);

      // 3. Held file helpers refuse and propagate SpaceOwnershipLostError once ownership is lost (no working-tree overwrite).
      const heldFile = path.join(repoDir, '.git', 'folio-held', 'secret.md');
      fs.mkdirSync(path.dirname(heldFile), { recursive: true });
      fs.writeFileSync(heldFile, 'old-held-bytes\n', 'utf8');
      fs.writeFileSync(path.join(repoDir, 'secret.md'), 'new-owner-bytes\n', 'utf8');

      owned = false;
      await expect(
        runWithSpaceContext({ kind: 'space', space, term: 1n, generation: 1 }, () => gitMod.restoreHeld(repoDir, ['secret.md'])),
      ).rejects.toBeInstanceOf(SpaceOwnershipLostError);
      expect(fs.readFileSync(path.join(repoDir, 'secret.md'), 'utf8')).toBe('new-owner-bytes\n');

      await expect(
        runWithSpaceContext({ kind: 'space', space, term: 1n, generation: 1 }, () => gitMod.quarantineFile(repoDir, heldFile, 'secret.md')),
      ).rejects.toBeInstanceOf(SpaceOwnershipLostError);
      expect(fs.existsSync(heldFile)).toBe(true);

      await expect(
        runWithSpaceContext({ kind: 'space', space, term: 1n, generation: 1 }, () => gitMod.pushedAt(repoDir, 'secret.md')),
      ).rejects.toBeInstanceOf(SpaceOwnershipLostError);

      await expect(
        runWithSpaceContext({ kind: 'space', space, term: 1n, generation: 1 }, () => gitMod.pendingHeld(repoDir)),
      ).rejects.toBeInstanceOf(SpaceOwnershipLostError);

      // 4. restoreHeld uses recursive: false so a directory appearing after canPutBack is preserved instead of deleted.
      cluster.configureCluster(null);
      cluster.setClusterRuntime(null);
      const dirRacePath = path.join(repoDir, 'dir-race.md');
      const dirRaceHeld = path.join(repoDir, '.git', 'folio-held', 'dir-race.md');
      fs.writeFileSync(dirRaceHeld, 'held-dir-race\n', 'utf8');
      let checkCalls = 0;
      await expect(
        gitMod.restoreHeld(repoDir, ['dir-race.md'], () => {
          checkCalls += 1;
          // check #2 runs right after canPutBack/keepUnknownFile and immediately before spaceFs.rm.
          if (checkCalls === 2) {
            fs.mkdirSync(dirRacePath, { recursive: true });
            fs.writeFileSync(path.join(dirRacePath, 'keep.txt'), 'precious\n', 'utf8');
          }
        }),
      ).rejects.toThrow();
      expect(fs.lstatSync(dirRacePath).isDirectory()).toBe(true);
      expect(fs.readFileSync(path.join(dirRacePath, 'keep.txt'), 'utf8')).toBe('precious\n');
      fs.rmSync(dirRacePath, { recursive: true, force: true });
      fs.rmSync(dirRaceHeld, { force: true });

      // 5. holdRestricted: losing lease mid-loop in active-active must NOT roll back over the new owner's bytes,
      //    and losing lease in hot-standby must refuse before moving files.
      const gitRestrictedMod = await import('../gitRestricted.js');
      const spaceFsMod = await import('./spaceFs.js');
      const holdSpace = `gitexec-hold-${Date.now()}`;
      const holdDir = path.join(REPOS_DIR, holdSpace);
      const bareDir = path.join(REPOS_DIR, `${holdSpace}-bare`);
      fs.mkdirSync(holdDir, { recursive: true });
      fs.mkdirSync(bareDir, { recursive: true });
      try {
        execFileSync('git', ['init', '--bare', '-q', '-b', 'main'], { cwd: bareDir, env });
        execFileSync('git', ['init', '-q', '-b', 'main'], { cwd: holdDir, env });
        execFileSync('git', ['remote', 'add', 'origin', bareDir], { cwd: holdDir, env });
        fs.writeFileSync(path.join(holdDir, 'base.md'), '# Base\n', 'utf8');
        execFileSync('git', ['-c', 'user.name=T', '-c', 'user.email=t@e', 'add', 'base.md'], { cwd: holdDir, env });
        execFileSync('git', ['-c', 'user.name=T', '-c', 'user.email=t@e', 'commit', '-q', '-m', 'init'], { cwd: holdDir, env });
        execFileSync('git', ['push', '-q', 'origin', 'main'], { cwd: holdDir, env });

        // Push a remote commit that brings incoming files at both restricted paths `a.md` and `b.md`.
        const pusherDir = path.join(REPOS_DIR, `${holdSpace}-push`);
        execFileSync('git', ['clone', '-q', bareDir, pusherDir], { env });
        fs.writeFileSync(path.join(pusherDir, 'a.md'), 'remote-a\n', 'utf8');
        fs.writeFileSync(path.join(pusherDir, 'b.md'), 'remote-b\n', 'utf8');
        execFileSync('git', ['-c', 'user.name=T', '-c', 'user.email=t@e', 'add', '-A'], { cwd: pusherDir, env });
        execFileSync('git', ['-c', 'user.name=T', '-c', 'user.email=t@e', 'commit', '-q', '-m', 'remote'], { cwd: pusherDir, env });
        execFileSync('git', ['push', '-q', 'origin', 'main'], { cwd: pusherDir, env });
        fs.rmSync(pusherDir, { recursive: true, force: true });
        execFileSync('git', ['fetch', '-q', 'origin'], { cwd: holdDir, env });

        fs.writeFileSync(path.join(holdDir, 'a.md'), 'old-a\n', 'utf8');
        fs.writeFileSync(path.join(holdDir, 'b.md'), 'old-b\n', 'utf8');

        const restrictedSpy = vi.spyOn(gitRestrictedMod, 'restrictedSetForDir').mockResolvedValue({
          files: new Set(['a.md', 'b.md']),
          prefixes: [],
          pages: 2,
        });
        try {
          // 5a. active-active: lose lease after `a.md` is moved to .git/folio-held and new owner writes `a.md`.
          let holdOwned = true;
          cluster.configureCluster(activeActiveConfig());
          cluster.setClusterRuntime({
            get state() {
              return holdOwned ? 'ready' : 'fenced';
            },
            podId: 'pod-hold-aa',
            isServing: () => holdOwned,
            getHeldLease: () => (holdOwned ? { podId: 'pod-hold-aa', term: 1n, generation: 1 } : null),
            getHeldPodLease: () => (holdOwned ? { podId: 'pod-hold-aa', term: 1n, generation: 1 } : null),
            getHeldSpaceLease: (s) => (holdOwned && s === holdSpace ? { podId: 'pod-hold-aa', term: 1n, generation: 1 } : null),
            isSpaceOwned: (s) => holdOwned && s === holdSpace,
            fencePod: () => {
              holdOwned = false;
            },
          });
          const origAssert = spaceFsMod.assertPathAllowed;
          const assertSpy = vi.spyOn(spaceFsMod, 'assertPathAllowed').mockImplementation((abs: string) => {
            if (holdOwned && fs.existsSync(path.join(holdDir, '.git', 'folio-held', 'a.md'))) {
              holdOwned = false;
              fs.writeFileSync(path.join(holdDir, 'a.md'), 'new-owner-a\n', 'utf8');
            }
            return origAssert(abs);
          });
          try {
            await expect(
              runWithSpaceContext({ kind: 'space', space: holdSpace, term: 1n, generation: 1 }, () =>
                gitMod.mergeFetchedRemote(holdDir, 'main'),
              ),
            ).rejects.toBeInstanceOf(SpaceOwnershipLostError);
          } finally {
            assertSpy.mockRestore();
          }
          expect(fs.readFileSync(path.join(holdDir, 'a.md'), 'utf8')).toBe('new-owner-a\n');
          expect(fs.existsSync(path.join(holdDir, '.git', 'folio-held', 'a.md'))).toBe(true);
          fs.rmSync(path.join(holdDir, '.git', 'folio-held'), { recursive: true, force: true });

          // 5b. hot-standby: losing leader lease mid-loop refuses before moving `b.md` and never rolls back over `a.md`.
          let hsOwned = true;
          cluster.configureCluster({ ...activeActiveConfig(), mode: 'hot-standby' });
          cluster.setClusterRuntime({
            get state() {
              return hsOwned ? 'ready' : 'fenced';
            },
            podId: 'pod-hold-hs',
            isServing: () => hsOwned,
            getHeldLease: () => (hsOwned ? { podId: 'pod-hold-hs', term: 1n, generation: 1 } : null),
            fencePod: () => {
              hsOwned = false;
            },
          });
          const origHsAssert = spaceFsMod.assertPathAllowed;
          const hsSpy = vi.spyOn(spaceFsMod, 'assertPathAllowed').mockImplementation((abs: string) => {
            if (hsOwned && fs.existsSync(path.join(holdDir, '.git', 'folio-held', 'a.md'))) {
              hsOwned = false;
              fs.writeFileSync(path.join(holdDir, 'a.md'), 'new-leader-a\n', 'utf8');
            }
            return origHsAssert(abs);
          });
          try {
            await expect(gitMod.mergeFetchedRemote(holdDir, 'main')).rejects.toBeInstanceOf(SpaceOwnershipLostError);
          } finally {
            hsSpy.mockRestore();
          }
          expect(fs.readFileSync(path.join(holdDir, 'a.md'), 'utf8')).toBe('new-leader-a\n');
          expect(fs.existsSync(path.join(holdDir, '.git', 'folio-held', 'b.md'))).toBe(false);
          expect(fs.existsSync(path.join(holdDir, 'b.md'))).toBe(true);

          // 5c. quarantineFile: losing lease when heldRootOf's rev-parse returns must refuse before raw rename in both modes.
          const qHeld = path.join(holdDir, '.git', 'folio-held', 'q.md');
          for (const mode of ['active-active', 'hot-standby'] as const) {
            fs.mkdirSync(path.dirname(qHeld), { recursive: true });
            fs.writeFileSync(qHeld, 'held-q\n', 'utf8');
            let qOwned = true;
            cluster.configureCluster(mode === 'active-active' ? activeActiveConfig() : { ...activeActiveConfig(), mode: 'hot-standby' });
            cluster.setClusterRuntime({
              get state() {
                return qOwned ? 'ready' : 'fenced';
              },
              podId: `pod-q-${mode}`,
              isServing: () => qOwned,
              getHeldLease: () => (qOwned ? { podId: `pod-q-${mode}`, term: 1n, generation: 1 } : null),
              ...(mode === 'active-active'
                ? {
                    getHeldPodLease: () => (qOwned ? { podId: `pod-q-${mode}`, term: 1n, generation: 1 } : null),
                    getHeldSpaceLease: (s: string) => (qOwned && s === holdSpace ? { podId: `pod-q-${mode}`, term: 1n, generation: 1 } : null),
                    isSpaceOwned: (s: string) => qOwned && s === holdSpace,
                  }
                : {}),
              fencePod: () => {
                qOwned = false;
              },
            });
            const gitExecMod = await import('./gitExec.js');
            const origSpawn = gitExecMod.spawnGit;
            const spawnSpy = vi.spyOn(gitExecMod, 'spawnGit').mockImplementation(async (opts) => {
              const res = await origSpawn(opts);
              // Lose lease right as heldRootOf's `rev-parse --git-path folio-held` resolves.
              if (opts.args.includes('folio-held')) qOwned = false;
              return res;
            });
            try {
              const runQ = () => gitMod.quarantineFile(holdDir, qHeld, 'q.md');
              await expect(
                mode === 'active-active'
                  ? runWithSpaceContext({ kind: 'space', space: holdSpace, term: 1n, generation: 1 }, runQ)
                  : runQ(),
              ).rejects.toBeInstanceOf(SpaceOwnershipLostError);
            } finally {
              spawnSpy.mockRestore();
            }
            expect(fs.existsSync(qHeld)).toBe(true);
            fs.rmSync(qHeld, { force: true });
          }
        } finally {
          restrictedSpy.mockRestore();
        }
      } finally {
        fs.rmSync(holdDir, { recursive: true, force: true });
        fs.rmSync(bareDir, { recursive: true, force: true });
      }
    } finally {
      if (remoteServer) await new Promise<void>((resolve) => remoteServer!.close(() => resolve()));
      cluster.setClusterRuntime(null);
      cluster.configureCluster(null);
      fs.rmSync(repoDir, { recursive: true, force: true });
    }
  });
});
