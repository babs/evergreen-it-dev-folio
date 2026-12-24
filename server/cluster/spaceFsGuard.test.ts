import * as fs from 'node:fs';
import * as path from 'node:path';
import ts from 'typescript';
import { describe, expect, it } from 'vitest';

/**
 * Spec 010 §4.1 (010-AC2) — Choke Point 1 static guard:
 * Bans runtime `fs` / `node:fs` / `node:fs/promises` / `fs/promises` imports across `server/`
 * outside `server/cluster/spaceFs.ts` and the audited non-repo / boot-lock allowlist.
 *
 * Notice `safeServe.ts`, `export/print.ts`, `linkPreviewImage.ts`, `routes.ts`, `artifact/serve.ts`,
 * and `fileAccess.ts` are intentionally NOT allowlisted: their repo reads go through `spaceFs`.
 */
const SERVER = path.resolve(import.meta.dirname, '..');

const TEST_ONLY_EXCLUDED = new Set(['db/testSchema.ts', 'testGitHttp.ts']);

const FS_MODULE_SPECIFIERS = new Set(['fs', 'node:fs', 'fs/promises', 'node:fs/promises']);

const LATE_WRITE_IO_HELPERS = new Set([
  'readRepoBytes',
  'readRepoTextFile',
  'readRepoTextFileOptional',
  'openValidatedRepoHandle',
  'renameRepoPath',
  'copyRepoPath',
  'removeRepoPath',
  'unlinkRepoFile',
  'replaceRepoDir',
  'physicalPath',
  'assertCopyInsideRepos',
]);

const ATOMIC_WRITE_IO_HELPERS = new Set([
  'writeFileAtomic',
  'writeFileAtomicExclusive',
  'writeFileAtomicExclusivePath',
  'rawWriteFileAtomic',
]);

const REPO_IO_HELPER_ALLOWLIST = new Set(['cluster/spaceFs.ts', 'assets.ts', 'cluster/lateWrite.ts', 'atomicWrite.ts']);

function classifyRepoIoModule(spec: string): 'lateWrite' | 'atomicWrite' | null {
  if (/(?:^|\/)lateWrite(?:\.(?:js|ts))?$/.test(spec)) return 'lateWrite';
  if (/(?:^|\/)atomicWrite(?:\.(?:js|ts))?$/.test(spec)) return 'atomicWrite';
  return null;
}

function bannedHelpersFor(kind: 'lateWrite' | 'atomicWrite'): ReadonlySet<string> {
  return kind === 'lateWrite' ? LATE_WRITE_IO_HELPERS : ATOMIC_WRITE_IO_HELPERS;
}

export const SPACE_FS_ALLOWLIST: ReadonlyMap<string, string> = new Map([
  // Gateway itself
  ['cluster/spaceFs.ts', 'the spaceFs gateway itself'],
  // Boot / config / SPA / cluster internals
  ['cluster/operatorGitConfig.ts', "read-only: the operator's global Git config file"],
  ['env.ts', 'env file loading outside data/repos'],
  ['serverText.ts', 'bundled locale JSON files outside data/repos'],
  ['appRoutes.ts', 'web/dist/index.html only'],
  ['cluster/config.ts', 'mTLS PEM files outside data/repos'],
  ['cluster/mtls.ts', 'mTLS PEM files and rotation mtime checks outside data/repos'],
  ['cluster/mountCheck.ts', 'mount-point verification at boot'],
  ['cluster/recovery.ts', '.git stale-lock quarantine and data/.trash existence checks'],
  ['cluster/lateWrite.ts', 'late-write protocol invoked by spaceFs'],
  ['repoBoundary.ts', 'the symlink boundary check behind spaceFs and lateWrite: realpath and lstat only'],
  ['atomicWrite.ts', 'temp+rename primitive invoked by spaceFs and assets.ts'],
  ['git.ts', 'git internals and .git/folio-held parking owned by git operations'],
  ['gitLocks.ts', '.git internals only (stale lock quarantine and the volume clock probe), under the lease'],
  // Non-repo data dirs (DATA_DIR / os.tmpdir, never REPOS_DIR)
  ['assets.ts', 'content-addressed data/assets store outside data/repos'],
  ['assistant/codexHome.ts', 'Codex run directories outside data/repos'],
  ['assistant/workspace.ts', 'assistant workspace outside data/repos'],
  ['assistant/cursorCliConfig.ts', 'Cursor CLI config outside data/repos'],
  ['assistant/cursorRuntime.ts', 'Cursor runtime directories outside data/repos'],
  ['auth/importJson.ts', 'boot-lock one-shot JSON import in data/'],
  ['trash/backfill.ts', 'boot-lock data/.trash backfill'],
  ['trash/paths.ts', 'data/.trash directory helpers'],
  ['trash/service.ts', 'data/.trash side only (repo side uses spaceFs)'],
  ['trash/restoring.ts', 'lstat of both ends of a restore, and mkdir under data/.trash; every move uses spaceFs'],
  ['export/pdf.ts', 'temp PDF files outside data/repos'],
  ['integrations/chat/manifests.ts', 'chat integration manifest templates outside data/repos'],
  ['demo.ts', 'demo seed files outside data/repos'],
  ['gitCredentials.ts', 'data/system git tokens and askpass outside data/repos'],
  ['gitTree.ts', 'shallow clones under os.tmpdir() for GET /api/git/tree'],
  // Boot-lock-only exemptions
  ['storage.ts', 'boot-lock-only migrateLegacySpaces, registerReposOnBoot, prepareSpacesRegistry'],
]);

function collectServerSources(dir: string): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const abs = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...collectServerSources(abs));
    } else if (entry.name.endsWith('.ts') && !entry.name.endsWith('.test.ts')) {
      out.push(abs);
    }
  }
  return out.sort();
}

function isFsSpecifier(spec: string): boolean {
  return FS_MODULE_SPECIFIERS.has(spec);
}

/**
 * Scans a TypeScript source string for:
 *  1. Any runtime import, re-export, dynamic `import()`, or `require()` of `fs` / `node:fs` /
 *     `fs/promises` / `node:fs/promises` outside `SPACE_FS_ALLOWLIST`.
 *  2. Any direct import, re-export, or namespace-member access to repo I/O helpers from
 *     `lateWrite.ts` or `atomicWrite.ts` outside `spaceFs.ts` / `assets.ts` / `lateWrite.ts` / `atomicWrite.ts`.
 * Pure compile-time `import type` statements (and named imports where every specifier is `type`) are permitted.
 */
export function scanSpaceFsSource(rel: string, text: string): string[] {
  if (TEST_ONLY_EXCLUDED.has(rel)) return [];
  const checkRawFs = !SPACE_FS_ALLOWLIST.has(rel);
  const checkRepoHelpers = !REPO_IO_HELPER_ALLOWLIST.has(rel);
  if (!checkRawFs && !checkRepoHelpers) return [];

  const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const violations: string[] = [];
  const nsImports = new Map<string, 'lateWrite' | 'atomicWrite'>();

  const record = (node: ts.Node, reason: string) => {
    const { line } = sf.getLineAndCharacterOfPosition(node.getStart(sf));
    violations.push(`server/${rel}:${line + 1}: ${reason}`);
  };

  const visit = (node: ts.Node): void => {
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
      const spec = node.moduleSpecifier.text;
      if (checkRawFs && isFsSpecifier(spec)) {
        const clause = node.importClause;
        if (!clause) {
          record(node, `side-effect fs import (${spec})`);
        } else if (!clause.isTypeOnly) {
          const hasDefault = Boolean(clause.name);
          const bindings = clause.namedBindings;
          const hasRuntimeBinding =
            hasDefault ||
            (bindings !== undefined &&
              (ts.isNamespaceImport(bindings) ||
                (ts.isNamedImports(bindings) && bindings.elements.some((el) => !el.isTypeOnly))));
          if (hasRuntimeBinding) {
            record(node, `runtime fs import from '${spec}'`);
          }
        }
      }
      const modKind = checkRepoHelpers ? classifyRepoIoModule(spec) : null;
      if (modKind && node.importClause && !node.importClause.isTypeOnly) {
        const bindings = node.importClause.namedBindings;
        const banned = bannedHelpersFor(modKind);
        if (bindings && ts.isNamedImports(bindings)) {
          for (const el of bindings.elements) {
            if (el.isTypeOnly) continue;
            const importedName = (el.propertyName ?? el.name).text;
            if (banned.has(importedName)) {
              record(el, `direct ${modKind} repo I/O helper import '${importedName}' (must go through spaceFs)`);
            }
          }
        } else if (bindings && ts.isNamespaceImport(bindings)) {
          nsImports.set(bindings.name.text, modKind);
        }
      }
    } else if (ts.isExportDeclaration(node) && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) {
      const spec = node.moduleSpecifier.text;
      if (checkRawFs && isFsSpecifier(spec) && !node.isTypeOnly) {
        record(node, `runtime fs re-export from '${spec}'`);
      }
      const modKind = checkRepoHelpers ? classifyRepoIoModule(spec) : null;
      if (modKind && !node.isTypeOnly) {
        const banned = bannedHelpersFor(modKind);
        if (!node.exportClause) {
          record(node, `wildcard re-export from '${spec}' exposes repo I/O helpers outside spaceFs`);
        } else if (ts.isNamedExports(node.exportClause)) {
          for (const el of node.exportClause.elements) {
            if (el.isTypeOnly) continue;
            const exportedName = (el.propertyName ?? el.name).text;
            if (banned.has(exportedName)) {
              record(el, `direct ${modKind} repo I/O helper re-export '${exportedName}' (must go through spaceFs)`);
            }
          }
        }
      }
    } else if (ts.isImportEqualsDeclaration(node) && ts.isExternalModuleReference(node.moduleReference)) {
      const expr = node.moduleReference.expression;
      if (checkRawFs && ts.isStringLiteral(expr) && isFsSpecifier(expr.text) && !node.isTypeOnly) {
        record(node, `runtime fs import= from '${expr.text}'`);
      }
    } else if (ts.isPropertyAccessExpression(node) && ts.isIdentifier(node.expression)) {
      const modKind = nsImports.get(node.expression.text);
      if (modKind && bannedHelpersFor(modKind).has(node.name.text)) {
        record(node, `direct ${modKind}.${node.name.text} call bypasses spaceFs`);
      }
    } else if (ts.isCallExpression(node)) {
      const firstArg = node.arguments[0];
      if (firstArg && ts.isStringLiteralLike(firstArg) && checkRawFs && isFsSpecifier(firstArg.text)) {
        if (node.expression.kind === ts.SyntaxKind.ImportKeyword) {
          record(node, `dynamic fs import('${firstArg.text}')`);
        } else if (ts.isIdentifier(node.expression) && node.expression.text === 'require') {
          record(node, `require('${firstArg.text}')`);
        }
      }
    }
    ts.forEachChild(node, visit);
  };

  visit(sf);
  return violations;
}

export function findSpaceFsViolations(): string[] {
  const violations: string[] = [];
  for (const abs of collectServerSources(SERVER)) {
    const rel = path.relative(SERVER, abs).split(path.sep).join('/');
    violations.push(...scanSpaceFsSource(rel, fs.readFileSync(abs, 'utf8')));
  }
  return violations;
}

describe('spaceFs static guard (010-AC2)', () => {
  it('010-AC2: zero runtime fs imports outside the audited allowlist', () => {
    expect(findSpaceFsViolations()).toEqual([]);
  });

  it('010-AC2: repo-reading modules (safeServe, export/print, linkPreviewImage, routes, artifact/serve, fileAccess) are NOT allowlisted', () => {
    for (const file of ['safeServe.ts', 'export/print.ts', 'linkPreviewImage.ts', 'routes.ts', 'artifact/serve.ts', 'fileAccess.ts']) {
      expect(SPACE_FS_ALLOWLIST.has(file)).toBe(false);
    }
  });

  it('010-AC2: self-test catches namespace, aliased, mixed type+value, bare fs, dynamic import, require, and re-export', () => {
    expect(scanSpaceFsSource('example.ts', `import * as f from 'node:fs';`)).toHaveLength(1);
    expect(scanSpaceFsSource('example.ts', `import * as fsp from 'node:fs/promises';`)).toHaveLength(1);
    expect(scanSpaceFsSource('example.ts', `import { readFile as rf } from 'node:fs/promises';`)).toHaveLength(1);
    expect(scanSpaceFsSource('example.ts', `import { type Stats, readFile } from 'node:fs/promises';`)).toHaveLength(1);
    expect(scanSpaceFsSource('example.ts', `import fs from 'fs';`)).toHaveLength(1);
    expect(scanSpaceFsSource('example.ts', `import fsp from 'fs/promises';`)).toHaveLength(1);
    expect(scanSpaceFsSource('example.ts', `export async function f() { return import('node:fs/promises'); }`)).toHaveLength(1);
    expect(scanSpaceFsSource('example.ts', `const f = require('node:fs');`)).toHaveLength(1);
    expect(scanSpaceFsSource('example.ts', `export { readFile } from 'node:fs/promises';`)).toHaveLength(1);

    // Allowed shapes: type-only imports and spaceFs itself.
    expect(scanSpaceFsSource('example.ts', `import type { Stats } from 'node:fs';`)).toEqual([]);
    expect(scanSpaceFsSource('example.ts', `import { type FileHandle } from 'node:fs/promises';`)).toEqual([]);
    expect(scanSpaceFsSource('example.ts', `import * as spaceFs from './cluster/spaceFs.js';`)).toEqual([]);
  });

  it('010-AC2: self-test catches direct lateWrite / atomicWrite repo I/O helper bypasses', () => {
    expect(scanSpaceFsSource('example.ts', `import { readRepoTextFile } from './cluster/lateWrite.js';`)).toHaveLength(1);
    expect(scanSpaceFsSource('example.ts', `import { replaceRepoDir as swap } from '../cluster/lateWrite.js';`)).toHaveLength(1);
    expect(scanSpaceFsSource('example.ts', `import { physicalPath } from './cluster/lateWrite.js';`)).toHaveLength(1);
    expect(scanSpaceFsSource('example.ts', `import { assertCopyInsideRepos } from './cluster/lateWrite.js';`)).toHaveLength(1);
    expect(scanSpaceFsSource('example.ts', `import { writeFileAtomic } from './atomicWrite.js';`)).toHaveLength(1);
    expect(scanSpaceFsSource('example.ts', `import { writeFileAtomicExclusive } from './atomicWrite.js';`)).toHaveLength(1);
    expect(scanSpaceFsSource('example.ts', `export { writeFileAtomic } from './atomicWrite.js';`)).toHaveLength(1);
    expect(
      scanSpaceFsSource(
        'storage.ts',
        `import * as lateWrite from './cluster/lateWrite.js'; export async function f(p: string) { return lateWrite.readRepoTextFile(p); }`,
      ),
    ).toHaveLength(1);
    expect(
      scanSpaceFsSource(
        'storage.ts',
        `import * as lateWrite from './cluster/lateWrite.js'; export async function f(a: string, b: string) { return lateWrite.renameRepoPath(a, b); }`,
      ),
    ).toHaveLength(1);

    // Non-I/O protocol helpers on lateWrite and atomicWrite temp helpers stay permitted.
    expect(
      scanSpaceFsSource(
        'storage.ts',
        `import * as lateWrite from './cluster/lateWrite.js'; import { isAtomicTempName } from './atomicWrite.js'; export async function f(s: string) { await lateWrite.beforePush(s, '/', 'main', async () => false); return isAtomicTempName('x'); }`,
      ),
    ).toEqual([]);
  });
});
