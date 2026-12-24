import * as fs from 'node:fs';
import * as path from 'node:path';
import ts from 'typescript';
import { describe, expect, it } from 'vitest';

/**
 * Spec 010 §4.3 (010-AC2) — Choke Point 3 static guard:
 * Scans ALL `query()`, `queryOne()`, `poolQuery()`, `poolQueryOne()`, and `*.query()` calls
 * across `server/**\/*.ts` mutating any of the 10 disk-derived tables or `DELETE FROM spaces`,
 * and verifies every write runs inside `spaceTx(...)`.
 */
const SERVER = path.resolve(import.meta.dirname, '..');

const EXCLUDED_FILES = new Set(['cluster/sweeper.ts', 'cluster/spaceTx.ts', 'db/pool.ts', 'db/testSchema.ts']);

/** Narrow, audited single-runner / non-active-active exemptions (never disk-state-dependent). */
const NARROW_EXEMPTIONS: ReadonlyArray<{ file: string; match: RegExp; why: string }> = [
  {
    file: 'collab.ts',
    match: /DELETE\s+FROM\s+page_text_backups\s+WHERE\s+created_at\s*</i,
    why: 'cross-space 30-day retention pruning guarded by runWithSingleRunnerLock("backup-pruning")',
  },
  {
    file: 'cluster/recovery.ts',
    // The whole statement of DELETE_ABANDONED_SPACE_SQL and DELETE_OFF_MODE_ABANDONED_SPACE_SQL, nothing before or after.
    match:
      /^\s*DELETE\s+FROM\s+spaces\s+WHERE\s+slug\s*=\s*\$1\s+AND\s+creating\s*=\s*true(?:\s+AND\s+creating_pod_id\s+IS\s+NULL\s+AND\s+creating_abandoned_at\s+IS\s+NOT\s+NULL)?\s+AND\s+NOT\s+EXISTS\s*\(\s*SELECT\s+1\s+FROM\s+trash_items\s+t\s+WHERE\s+t\.kind\s*=\s*'space'\s+AND\s+t\.restoring->>'space'\s*=\s*\$1\s*\)\s*$/i,
    why: 'reconcileAbandonedCreations hot-standby/off fallback under instance/boot lock (active-active uses spaceTx)',
  },
];

const DISK_DERIVED_MUTATION_RE =
  /\b(?:INSERT\s+INTO|UPDATE|DELETE\s+FROM)\s+(?:pages_index|ydoc_state|space_files|page_links|page_tags|page_headings|page_blocks|artifact_state|page_text_backups|page_change_history)\b|\bDELETE\s+FROM\s+spaces\b/i;

const QUERY_FN_NAMES = new Set(['query', 'queryOne', 'poolQuery', 'poolQueryOne']);

function collectServerSources(dir: string): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const abs = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (path.relative(SERVER, abs).split(path.sep).join('/') === 'db/migrations') continue;
      out.push(...collectServerSources(abs));
    } else if (entry.name.endsWith('.ts') && !entry.name.endsWith('.test.ts')) {
      out.push(abs);
    }
  }
  return out.sort();
}

function isQueryCall(node: ts.CallExpression): boolean {
  if (ts.isIdentifier(node.expression)) return QUERY_FN_NAMES.has(node.expression.text);
  if (ts.isPropertyAccessExpression(node.expression)) {
    const method = node.expression.name.text;
    return method === 'query' || QUERY_FN_NAMES.has(method);
  }
  return false;
}

/** True for calls that bypass `txClientAls` (`poolQuery`, `poolQueryOne`, `getPool().query`). */
function isPoolBypassQueryCall(node: ts.CallExpression): boolean {
  if (ts.isIdentifier(node.expression)) {
    return node.expression.text === 'poolQuery' || node.expression.text === 'poolQueryOne';
  }
  if (ts.isPropertyAccessExpression(node.expression)) {
    const method = node.expression.name.text;
    if (method === 'poolQuery' || method === 'poolQueryOne') return true;
    if (method === 'query') {
      const recv = node.expression.expression;
      if (ts.isCallExpression(recv)) {
        if (ts.isIdentifier(recv.expression) && recv.expression.text === 'getPool') return true;
        if (ts.isPropertyAccessExpression(recv.expression) && recv.expression.name.text === 'getPool') return true;
      }
    }
  }
  return false;
}

function hasExportModifier(node: ts.Node): boolean {
  const mods = ts.canHaveModifiers(node) ? ts.getModifiers(node) : undefined;
  return Boolean(mods?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword));
}

function extractStaticText(expr: ts.Expression, constStrings: ReadonlyMap<string, string>): string | null {
  if (ts.isStringLiteral(expr) || ts.isNoSubstitutionTemplateLiteral(expr)) return expr.text;
  if (ts.isTemplateExpression(expr)) {
    return expr.head.text + expr.templateSpans.map((s) => `\${...}${s.literal.text}`).join('');
  }
  if (ts.isIdentifier(expr)) return constStrings.get(expr.text) ?? null;
  if (ts.isBinaryExpression(expr) && expr.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    const left = extractStaticText(expr.left, constStrings);
    const right = extractStaticText(expr.right, constStrings);
    if (left !== null || right !== null) return `${left ?? ''}${right ?? ''}`;
  }
  if (ts.isParenthesizedExpression(expr)) return extractStaticText(expr.expression, constStrings);
  if (ts.isConditionalExpression(expr)) {
    const whenTrue = extractStaticText(expr.whenTrue, constStrings);
    const whenFalse = extractStaticText(expr.whenFalse, constStrings);
    if (whenTrue !== null || whenFalse !== null) return `${whenTrue ?? ''} ${whenFalse ?? ''}`;
  }
  return null;
}

function isInsideSpaceTx(node: ts.Node): boolean {
  let cur: ts.Node | undefined = node.parent;
  while (cur) {
    if (ts.isCallExpression(cur)) {
      if (ts.isIdentifier(cur.expression) && cur.expression.text === 'spaceTx') return true;
      if (ts.isPropertyAccessExpression(cur.expression) && cur.expression.name.text === 'spaceTx') return true;
    }
    cur = cur.parent;
  }
  return false;
}

/** Finds the innermost enclosing named local function/const-arrow, if any, up to module scope. */
function enclosingLocalFunctionName(node: ts.Node): string | null {
  let cur: ts.Node | undefined = node.parent;
  while (cur) {
    if (ts.isFunctionDeclaration(cur) && cur.name) return cur.name.text;
    if ((ts.isArrowFunction(cur) || ts.isFunctionExpression(cur)) && ts.isVariableDeclaration(cur.parent) && ts.isIdentifier(cur.parent.name)) {
      return cur.parent.name.text;
    }
    cur = cur.parent;
  }
  return null;
}

export function scanSpaceTxSource(rel: string, text: string): string[] {
  if (EXCLUDED_FILES.has(rel) || rel.startsWith('db/migrations/')) return [];
  const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);

  // Collect module/local string constants (`const sql = '...'`) so indirect query(sql, ...) is inspected too.
  const constStrings = new Map<string, string>();
  const collectConsts = (node: ts.Node): void => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
      const val = extractStaticText(node.initializer, constStrings);
      if (val !== null) constStrings.set(node.name.text, val);
    }
    ts.forEachChild(node, collectConsts);
  };
  collectConsts(sf);

  // Collect exported function/const names so exported helpers can never use the allCallsInsideSpaceTx exemption.
  const exportedNames = new Set<string>();
  const declaredLocalFns = new Set<string>();
  const collectDecls = (node: ts.Node): void => {
    if (ts.isFunctionDeclaration(node) && node.name) {
      if (hasExportModifier(node)) exportedNames.add(node.name.text);
      else declaredLocalFns.add(node.name.text);
    } else if (ts.isVariableStatement(node)) {
      const isExp = hasExportModifier(node);
      for (const decl of node.declarationList.declarations) {
        if (ts.isIdentifier(decl.name) && decl.initializer && (ts.isArrowFunction(decl.initializer) || ts.isFunctionExpression(decl.initializer))) {
          if (isExp) exportedNames.add(decl.name.text);
          else declaredLocalFns.add(decl.name.text);
        }
      }
    } else if (ts.isExportDeclaration(node) && node.exportClause && ts.isNamedExports(node.exportClause)) {
      for (const el of node.exportClause.elements) {
        exportedNames.add((el.propertyName ?? el.name).text);
      }
    } else if (ts.isExportAssignment(node) && ts.isIdentifier(node.expression)) {
      exportedNames.add(node.expression.text);
    }
    ts.forEachChild(node, collectDecls);
  };
  collectDecls(sf);

  // Track which non-exported local helper names are called ONLY inside spaceTx (or passed directly as spaceTx(_, fn))
  // and NEVER escaped via any non-call value reference.
  const helperCallSites = new Map<string, { total: number; insideSpaceTx: number }>();
  const escapedHelpers = new Set<string>();
  const recordHelperRef = (name: string, inside: boolean) => {
    const entry = helperCallSites.get(name) ?? { total: 0, insideSpaceTx: 0 };
    entry.total += 1;
    if (inside) entry.insideSpaceTx += 1;
    helperCallSites.set(name, entry);
  };
  const isDirectSpaceTxCallback = (id: ts.Identifier): boolean => {
    const p = id.parent;
    if (!ts.isCallExpression(p)) return false;
    const isSpaceTxCallee =
      (ts.isIdentifier(p.expression) && p.expression.text === 'spaceTx') ||
      (ts.isPropertyAccessExpression(p.expression) && p.expression.name.text === 'spaceTx');
    return isSpaceTxCallee && p.arguments[1] === id;
  };
  const isDeclName = (id: ts.Identifier): boolean => {
    const p = id.parent;
    if (ts.isFunctionDeclaration(p) && p.name === id) return true;
    if (ts.isVariableDeclaration(p) && p.name === id) return true;
    if (ts.isParameter(p) && p.name === id) return true;
    if (ts.isPropertyAssignment(p) && p.name === id) return true;
    if (ts.isPropertyAccessExpression(p) && p.name === id) return true;
    if (ts.isImportSpecifier(p) || ts.isImportClause(p) || ts.isNamespaceImport(p)) return true;
    return false;
  };
  const collectHelperRefs = (node: ts.Node): void => {
    if (ts.isIdentifier(node) && declaredLocalFns.has(node.text) && !isDeclName(node)) {
      const p = node.parent;
      if (ts.isCallExpression(p) && p.expression === node) {
        recordHelperRef(node.text, isInsideSpaceTx(p));
      } else if (isDirectSpaceTxCallback(node)) {
        recordHelperRef(node.text, true);
      } else {
        escapedHelpers.add(node.text);
      }
    }
    ts.forEachChild(node, collectHelperRefs);
  };
  collectHelperRefs(sf);

  const violations: string[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node) && isQueryCall(node) && node.arguments.length > 0) {
      const sql = extractStaticText(node.arguments[0]!, constStrings);
      if (sql && DISK_DERIVED_MUTATION_RE.test(sql)) {
        const exempted = NARROW_EXEMPTIONS.some((ex) => ex.file === rel && ex.match.test(sql));
        if (exempted) {
          ts.forEachChild(node, visit);
          return;
        }
        const { line } = sf.getLineAndCharacterOfPosition(node.getStart(sf));
        const preview = sql.replace(/\s+/g, ' ').trim().slice(0, 100);
        if (isPoolBypassQueryCall(node)) {
          violations.push(`server/${rel}:${line + 1}: pool-bypass disk-derived mutation ignores spaceTx: ${preview}`);
        } else if (!isInsideSpaceTx(node)) {
          const helperName = enclosingLocalFunctionName(node);
          const stats = helperName ? helperCallSites.get(helperName) : undefined;
          const allCallsInsideSpaceTx =
            helperName !== null &&
            !exportedNames.has(helperName) &&
            !escapedHelpers.has(helperName) &&
            stats !== undefined &&
            stats.total > 0 &&
            stats.total === stats.insideSpaceTx;
          if (!allCallsInsideSpaceTx) {
            violations.push(`server/${rel}:${line + 1}: unguarded disk-derived mutation outside spaceTx: ${preview}`);
          }
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return violations;
}

export function findSpaceTxViolations(): string[] {
  const violations: string[] = [];
  for (const abs of collectServerSources(SERVER)) {
    const rel = path.relative(SERVER, abs).split(path.sep).join('/');
    violations.push(...scanSpaceTxSource(rel, fs.readFileSync(abs, 'utf8')));
  }
  return violations;
}

describe('spaceTx static guard (010-AC2)', () => {
  it('010-AC2: every disk-derived table mutation and DELETE FROM spaces runs inside spaceTx', () => {
    expect(findSpaceTxViolations()).toEqual([]);
  });

  it('010-AC2: the recovery.ts exemption covers its two reconciliation statements only', () => {
    const keepRestores = "AND NOT EXISTS (SELECT 1 FROM trash_items t WHERE t.kind = 'space' AND t.restoring->>'space' = $1)";
    const scan = (sql: string) => scanSpaceTxSource('cluster/recovery.ts', `await db.query(\`${sql}\`, [slug]);`);
    for (const sql of [
      `DELETE FROM spaces WHERE slug = $1 AND creating = true ${keepRestores}`,
      `DELETE FROM spaces WHERE slug = $1 AND creating = true AND creating_pod_id IS NULL AND creating_abandoned_at IS NOT NULL ${keepRestores}`,
    ]) {
      expect(scan(sql)).toEqual([]);
    }
    for (const sql of [
      'DELETE FROM spaces WHERE creating = true',
      'DELETE FROM spaces WHERE slug = $1 AND creating = true',
      'DELETE FROM spaces WHERE slug = $1 AND creating = true AND creating_pod_id IS NULL',
      `DELETE FROM spaces WHERE slug = $1 AND creating = true AND creating_pod_id IS NULL ${keepRestores}`,
      `DELETE FROM spaces WHERE slug = $1 AND creating = true ${keepRestores} OR deleting = true`,
    ]) {
      expect(scan(sql), sql).toHaveLength(1);
    }
  });

  it('010-AC2: self-test catches unguarded mutations across query, queryOne, poolQuery, and getPool().query', () => {
    expect(
      scanSpaceTxSource('example.ts', `await query('UPDATE pages_index SET title = $2 WHERE id = $1', [id, t]);`),
    ).toHaveLength(1);
    expect(
      scanSpaceTxSource('example.ts', `await queryOne('INSERT INTO ydoc_state (page_id, snapshot) VALUES ($1, $2)', [id, s]);`),
    ).toHaveLength(1);
    expect(
      scanSpaceTxSource('example.ts', `await poolQuery('DELETE FROM space_files WHERE space_slug = $1', [space]);`),
    ).toHaveLength(1);
    expect(
      scanSpaceTxSource('example.ts', `await getPool().query('DELETE FROM spaces WHERE slug = $1', [space]);`),
    ).toHaveLength(1);
    expect(
      scanSpaceTxSource('example.ts', `const sql = \`DELETE FROM page_links WHERE source_page_id = $1\`; await query(sql, [id]);`),
    ).toHaveLength(1);

    // Pool-bypass calls MUST fail even when syntactically inside spaceTx(...).
    expect(
      scanSpaceTxSource(
        'example.ts',
        `await spaceTx(space, () => poolQuery('UPDATE pages_index SET title = $2 WHERE id = $1', [id, t]));`,
      ),
    ).toHaveLength(1);
    expect(
      scanSpaceTxSource(
        'example.ts',
        `await spaceTx(space, () => poolQueryOne('DELETE FROM space_files WHERE space_slug = $1', [space]));`,
      ),
    ).toHaveLength(1);
    expect(
      scanSpaceTxSource(
        'example.ts',
        `await spaceTx(space, () => getPool().query('DELETE FROM spaces WHERE slug = $1', [space]));`,
      ),
    ).toHaveLength(1);

    // Exported helper or helper passed as a non-call reference MUST NOT be exempted via allCallsInsideSpaceTx.
    expect(
      scanSpaceTxSource(
        'example.ts',
        `export async function helper(id: string) { await query('UPDATE pages_index SET title = $2 WHERE id = $1', [id, 'x']); }
         export async function caller(space: string, id: string) { await spaceTx(space, () => helper(id)); }`,
      ),
    ).toHaveLength(1);
    expect(
      scanSpaceTxSource(
        'example.ts',
        `async function helper(id: string) { await query('UPDATE pages_index SET title = $2 WHERE id = $1', [id, 'x']); }
         export function expose() { return helper; }
         export async function caller(space: string, id: string) { await spaceTx(space, () => helper(id)); }`,
      ),
    ).toHaveLength(1);

    // Guarded inside spaceTx (or non-exported local helper called exclusively inside spaceTx) -> passes.
    expect(
      scanSpaceTxSource(
        'example.ts',
        `await spaceTx(space, () => query('UPDATE pages_index SET title = $2 WHERE id = $1', [id, t]));`,
      ),
    ).toEqual([]);
    expect(
      scanSpaceTxSource(
        'example.ts',
        `async function localHelper(id: string) { await query('UPDATE pages_index SET title = $2 WHERE id = $1', [id, 'x']); }
         export async function caller(space: string, id: string) { await spaceTx(space, () => localHelper(id)); }`,
      ),
    ).toEqual([]);
    expect(
      scanSpaceTxSource(
        'example.ts',
        `await spaceTx(space, async () => { await query('DELETE FROM spaces WHERE slug = $1', [space]); });`,
      ),
    ).toEqual([]);
  });
});
