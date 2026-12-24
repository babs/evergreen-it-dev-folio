/**
 * Round 23 (EXPORT), Stage 2 — the print document and the chromium PDF path.
 *
 * The print-document half is deterministic and always runs. The chromium
 * half is guarded by `isChromiumAvailable()` and SKIPS (loudly, via a
 * reported skip — never a fake pass) when the machine has no browser: the
 * production image installs one, a dev box may not have one, and a test that
 * quietly asserts nothing would be worse than no test at all.
 */
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { encodeScenePayload } from '../confluenceWhiteboard.js';
import * as authStore from '../auth/store.js';
import { configureCluster } from '../cluster/index.js';
import type { ClusterConfig } from '../cluster/config.js';
import { getPool } from '../db/pool.js';
import { setUpTestSchema, deleteTestSpace, allowDelete } from '../db/testSchema.js';
import { HttpError } from '../errors.js';
import * as storage from '../storage.js';
import { singlePage } from './collect.js';
import { assembleMarkdown } from './markdown.js';
import { acquirePdfSlot, allowRemoteAssets, closeBrowser, clusterSlotWaitMs, findChromium, isChromiumAvailable, renderPdf } from './pdf.js';
import { buildPrintDocument, markdownToHtml } from './print.js';

const BASE = 'https://folio.example.com';

describe('R23 export — print document + PDF', () => {
  let teardownSchema: () => Promise<void>;
  let space: string;
  let chromium: string | undefined;

  beforeAll(async () => {
    teardownSchema = await setUpTestSchema();
    const user = await authStore.createUser({ email: `export-pdf-${Date.now()}@test.local`, name: 'Pdf', passwordHash: 'x', isAdmin: false });
    const created = await storage.createSpace(`Export PDF ${Date.now()}`, user.id);
    space = created.slug;
    chromium = await findChromium();
  }, 30_000);

  afterAll(async () => {
    await closeBrowser();
    await deleteTestSpace(space);
    await teardownSchema();
  }, 30_000);

  // -------------------------------------------------------------------------
  // print document (always runs)
  // -------------------------------------------------------------------------

  it('renders GFM tables and repeats the header row on every printed page', async () => {
    const meta = await storage.createPage({ space, parentPath: '', title: `Print Table ${Date.now()}`, kind: 'doc' });
    await storage.writeDocBody(meta.id, '# Print Table\n\n| A | B |\n| --- | --- |\n| 1 | 2 |\n');
    const entry = await storage.requireEntry(meta.id);

    const { markdown } = await assembleMarkdown(singlePage(entry), { baseUrl: BASE });
    const doc = await buildPrintDocument({ markdown, entry, baseUrl: BASE, mayReadFile: async () => true });

    expect(doc.html).toContain('<table>');
    expect(doc.html).toContain('<thead>');
    // R23 addendum 4's explicit requirement.
    expect(doc.html).toContain('thead { display: table-header-group; }');
    await storage.deletePage(meta.id, null, allowDelete);
  });

  it('prints a status tag as a coloured badge span, not as raw :status[…] text', async () => {
    const html = await markdownToHtml('Level: :status[Must have]{color=red} and :status[Plain]\n');
    expect(html).toContain('<span class="folio-status folio-status--red">Must have</span>');
    expect(html).toContain('<span class="folio-status folio-status--grey">Plain</span>');
    expect(html).not.toContain(':status[');

    const meta = await storage.createPage({ space, parentPath: '', title: `Print Status ${Date.now()}`, kind: 'doc' });
    const entry = await storage.requireEntry(meta.id);
    const doc = await buildPrintDocument({ markdown: '# T\n\n:status[x]{color=blue}\n', entry, baseUrl: BASE, mayReadFile: async () => true });
    expect(doc.html).toContain('.folio-status--blue { background-color: #deebff; color: #0747a6; }');
    await storage.deletePage(meta.id, null, allowDelete);
  });

  it('tags a wide table so the stylesheet can shrink it (the documented wide-table strategy)', async () => {
    const header = `| ${['a', 'b', 'c', 'd', 'e', 'f', 'g'].join(' | ')} |`;
    const sep = `| ${['---', '---', '---', '---', '---', '---', '---'].join(' | ')} |`;
    const html = await markdownToHtml(`${header}\n${sep}\n| 1 | 2 | 3 | 4 | 5 | 6 | 7 |\n`);
    expect(html).toContain('<table>');

    const meta = await storage.createPage({ space, parentPath: '', title: `Wide ${Date.now()}`, kind: 'doc' });
    await storage.writeDocBody(meta.id, `# Wide\n\n${header}\n${sep}\n| 1 | 2 | 3 | 4 | 5 | 6 | 7 |\n`);
    const entry = await storage.requireEntry(meta.id);
    const doc = await buildPrintDocument({ markdown: (await assembleMarkdown(singlePage(entry), { baseUrl: BASE })).markdown, entry, baseUrl: BASE, mayReadFile: async () => true });
    expect(doc.html).toContain('<table class="folio-wide">');
    await storage.deletePage(meta.id, null, allowDelete);
  });

  it("inlines a board's SVG into the flow (vector, break-inside: avoid) rather than linking it", async () => {
    const board = await storage.createPage({ space, parentPath: '', title: `Print Board ${Date.now()}`, kind: 'board' });
    const scene = {
      type: 'excalidraw',
      version: 2,
      source: 'test',
      elements: [{ id: 't1', type: 'text', x: 0, y: 0, width: 80, height: 20, text: 'hello board', originalText: 'hello board', frameId: null, isDeleted: false }],
      appState: {},
      files: {},
    };
    const svg =
      `<svg xmlns="http://www.w3.org/2000/svg" width="40" height="20" viewBox="0 0 40 20"><metadata>` +
      `<!-- payload-start -->${encodeScenePayload(scene as never)}<!-- payload-end --></metadata>` +
      `<rect x="0" y="0" width="40" height="20" fill="#eee"/></svg>\n`;
    await storage.writeBoardSvg(board.id, svg, true);
    const entry = await storage.requireEntry(board.id);

    const { markdown } = await assembleMarkdown(singlePage(entry), { baseUrl: BASE });
    const doc = await buildPrintDocument({ markdown, entry, baseUrl: BASE, mayReadFile: async () => true });

    expect(doc.html).toContain('<figure class="folio-board">');
    expect(doc.html).toContain('<svg'); // real vector markup, not a data: URI or a remote <img>
    expect(doc.html).not.toContain(`<img src="${BASE}/files/`);
    expect(doc.html).toContain('figure.folio-board { margin: 1em 0; text-align: center; break-inside: avoid;');
    await storage.deletePage(board.id, null, allowDelete);
  });

  it('always emits running headers/footers, with page numbers by default', async () => {
    const meta = await storage.createPage({ space, parentPath: '', title: `Footer ${Date.now()}`, kind: 'doc' });
    const entry = await storage.requireEntry(meta.id);
    const doc = await buildPrintDocument({ markdown: '# Footer\n\nbody\n', entry, baseUrl: BASE, mayReadFile: async () => true });
    expect(doc.footerTemplate).toContain('<span class="pageNumber"></span>');
    expect(doc.footerTemplate).toContain('<span class="totalPages"></span>');
    await storage.deletePage(meta.id, null, allowDelete);
  });

  it('strips anything executable out of the print body', async () => {
    const meta = await storage.createPage({ space, parentPath: '', title: `Exec ${Date.now()}`, kind: 'doc' });
    await storage.writeDocBody(meta.id, '# Exec\n\n<script>fetch("https://evil.example")</script>\n\n<div onload="x()">hi</div>\n');
    const entry = await storage.requireEntry(meta.id);
    const doc = await buildPrintDocument({ markdown: (await assembleMarkdown(singlePage(entry), { baseUrl: BASE })).markdown, entry, baseUrl: BASE, mayReadFile: async () => true });
    expect(doc.html).not.toContain('evil.example');
    expect(doc.html).not.toContain('onload');
    expect(doc.html).toContain('hi');
    await storage.deletePage(meta.id, null, allowDelete);
  });

  // -------------------------------------------------------------------------
  // real chromium (skipped, never faked, when there is none)
  // -------------------------------------------------------------------------

  describe('chromium', () => {
    it('reports whether a system chromium was found on this machine', async () => {
      const available = await isChromiumAvailable();
      // Informational, and the guard the skipped tests below use.
      expect(typeof available).toBe('boolean');
      if (!available) {
        // eslint-disable-next-line no-console
        console.warn('[R23] no system chromium on this machine — PDF rendering tests skipped (set CHROMIUM_PATH to run them)');
      }
    });

    it('produces a real PDF from a page with text, a table and a board', async (ctx) => {
      if (!chromium) return ctx.skip();

      const meta = await storage.createPage({ space, parentPath: '', title: `Real PDF ${Date.now()}`, kind: 'doc' });
      await storage.writeDocBody(
        meta.id,
        ['# Real PDF', '', 'Some prose that must land on the page.', '', '| A | B |', '| --- | --- |', '| 1 | 2 |', ''].join('\n'),
      );
      const entry = await storage.requireEntry(meta.id);
      const { markdown } = await assembleMarkdown(singlePage(entry), { baseUrl: BASE });

      const pdf = await renderPdf({ markdown, entry, baseUrl: BASE, mayReadFile: async () => true });
      expect(pdf.subarray(0, 5).toString('latin1')).toBe('%PDF-');
      expect(pdf.length).toBeGreaterThan(1000);
      expect(pdf.subarray(-1024).toString('latin1')).toContain('%%EOF');

      await storage.deletePage(meta.id, null, allowDelete);
    }, 120_000);

    it('keeps the print document off the network by default; EXPORT_ALLOW_REMOTE_ASSETS lifts that for it alone (F-06)', async (ctx) => {
      if (!chromium) return ctx.skip();
      const http = await import('node:http');
      const requests: string[] = [];
      let connections = 0;
      const server = http.createServer((req, res) => {
        requests.push(req.url ?? '');
        res.writeHead(200, { 'content-type': 'image/svg+xml' }).end('<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"/>');
      });
      server.on('connection', () => {
        connections += 1;
      });
      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
      const remote = `http://127.0.0.1:${(server.address() as { port: number }).port}`;

      const meta = await storage.createPage({ space, parentPath: '', title: `Remote Refs ${Date.now()}`, kind: 'doc' });
      try {
        const entry = await storage.requireEntry(meta.id);
        const markdown = [
          '# Remote refs',
          '',
          `<img src="${remote}/pdf-img.png">`,
          '',
          `<link rel="prerender" href="${remote}/pdf-prerender.html">`,
          `<link rel="preconnect" href="${remote}">`,
          `<iframe src="${remote}/pdf-frame.html"></iframe>`,
          '',
        ].join('\n');

        const locked = await renderPdf({ markdown, entry, baseUrl: BASE, mayReadFile: async () => true });
        expect(locked.subarray(0, 5).toString('latin1')).toBe('%PDF-');
        await new Promise((resolve) => setTimeout(resolve, 150));
        expect(requests).toEqual([]);
        expect(connections).toBe(0);

        // The operator's explicit opt-in is unchanged: the print document may then fetch what it links to.
        process.env.EXPORT_ALLOW_REMOTE_ASSETS = '1';
        await renderPdf({ markdown, entry, baseUrl: BASE, mayReadFile: async () => true });
        expect(requests).toContain('/pdf-img.png');
      } finally {
        delete process.env.EXPORT_ALLOW_REMOTE_ASSETS;
        server.closeAllConnections(); // the browser keeps sockets open after the opt-in render
        await new Promise<void>((resolve) => server.close(() => resolve()));
        await storage.deletePage(meta.id, null, allowDelete);
      }
    }, 120_000);

    it('rasterizes a board SVG to PNG for the DOCX path', async (ctx) => {
      if (!chromium) return ctx.skip();
      const { rasterizeSvg } = await import('./pdf.js');
      const png = await rasterizeSvg('<svg xmlns="http://www.w3.org/2000/svg" width="80" height="40"><rect width="80" height="40" fill="#333"/></svg>', 200);
      expect(png).not.toBeNull();
      expect(png!.subarray(1, 4).toString('latin1')).toBe('PNG');
    }, 120_000);
  });

  describe('cluster-wide PDF concurrency slots & remote asset lock (010-AC3, 010-AC11)', () => {
    const makeClusterCfg = (pdfMaxConcurrent = 2): ClusterConfig => ({
      mode: 'active-active',
      leaseTtlMs: 10_000,
      renewIntervalMs: 3_000,
      leaseMarginMs: 1_500,
      handoverTimeoutMs: 25_000,
      mountCheck: 'off',
      codeVersion: '0.0.0-test',
      secretFingerprint: '1'.repeat(64),
      internalPort: 4872,
      internalBind: '0.0.0.0',
      advertiseAddr: '10.0.0.1:4872',
      mtls: null,
      publicUrl: 'https://folio.example.com',
      trustProxyCidrs: ['10.0.0.0/8'],
      internalAllowlist: [],
      allowGitSsh: false,
      trustOperatorProxyDns: false,
      pdfMaxConcurrent,
    });

    afterEach(() => {
      configureCluster(null);
      delete process.env.EXPORT_ALLOW_REMOTE_ASSETS;
      delete process.env.EXPORT_PDF_SLOT_WAIT_MS;
    });

    it('never enables EXPORT_ALLOW_REMOTE_ASSETS in cluster mode, while preserving off mode (010-AC3, 010-AC11)', () => {
      process.env.EXPORT_ALLOW_REMOTE_ASSETS = '1';
      configureCluster(null);
      expect(allowRemoteAssets()).toBe(true);

      configureCluster(makeClusterCfg());
      expect(allowRemoteAssets()).toBe(false);

      configureCluster({ ...makeClusterCfg(), mode: 'hot-standby' });
      expect(allowRemoteAssets()).toBe(false);
    });

    it('enforces max 1 local render per pod and cluster-wide schema-scoped PG advisory lock slots with 503 Retry-After (010-AC3)', async () => {
      configureCluster(makeClusterCfg(2));
      process.env.EXPORT_PDF_SLOT_WAIT_MS = '300';

      // 1. Local max 1 concurrent render per pod: a second call on this pod gets 503 Retry-After once its wait is over.
      const releaseFirst = await acquirePdfSlot();
      try {
        await expect(acquirePdfSlot()).rejects.toMatchObject({ status: 503, retryAfter: 5 });
      } finally {
        await releaseFirst();
      }

      // 2. Cluster-wide cap via schema-scoped PG session advisory locks: another pod holds both slots 0 and 1.
      const holderA = await getPool().connect();
      const holderB = await getPool().connect();
      const lockSql = "SELECT pg_try_advisory_lock(hashtextextended('folio-pdf-slot:' || $1 || ':' || COALESCE(current_schema(), ''), 0)) AS ok";
      const unlockSql = "SELECT pg_advisory_unlock(hashtextextended('folio-pdf-slot:' || $1 || ':' || COALESCE(current_schema(), ''), 0))";
      try {
        expect((await holderA.query<{ ok: boolean }>(lockSql, ['0'])).rows[0]?.ok).toBe(true);
        expect((await holderB.query<{ ok: boolean }>(lockSql, ['1'])).rows[0]?.ok).toBe(true);

        // All 2 cluster slots are held by peers -> fails with 503 Retry-After.
        let caught: unknown;
        try {
          await acquirePdfSlot();
        } catch (err) {
          caught = err;
        }
        expect(caught).toBeInstanceOf(HttpError);
        expect((caught as HttpError).status).toBe(503);
        expect((caught as HttpError).retryAfter).toBe(5);

        // Once peer B releases slot 1, this pod acquires slot 1 and releases it cleanly.
        await holderB.query(unlockSql, ['1']);
        const releaseSecond = await acquirePdfSlot();
        // While held by this pod, peer B cannot steal slot 1.
        expect((await holderB.query<{ ok: boolean }>(lockSql, ['1'])).rows[0]?.ok).toBe(false);
        await releaseSecond();
        // After release, peer B can acquire slot 1 again.
        expect((await holderB.query<{ ok: boolean }>(lockSql, ['1'])).rows[0]?.ok).toBe(true);
        await holderB.query(unlockSql, ['1']);
      } finally {
        await holderA.query(unlockSql, ['0']).catch(() => {});
        await holderB.query(unlockSql, ['1']).catch(() => {});
        holderA.release();
        holderB.release();
      }
    });

    it('waits for a slot, in arrival order on this pod and across pods, before giving up', async () => {
      configureCluster(makeClusterCfg(1));
      process.env.EXPORT_PDF_SLOT_WAIT_MS = '3000';

      const first = await acquirePdfSlot();
      const order: number[] = [];
      const waiters = [1, 2, 3].map(async (n) => {
        const release = await acquirePdfSlot();
        order.push(n);
        await release();
      });
      await new Promise((r) => setTimeout(r, 50));
      expect(order).toEqual([]);
      await first();
      await Promise.all(waiters);
      expect(order).toEqual([1, 2, 3]);

      // Another pod holds the only cluster-wide slot for a while.
      const peer = await getPool().connect();
      const slot = "hashtextextended('folio-pdf-slot:0:' || COALESCE(current_schema(), ''), 0)";
      try {
        await peer.query(`SELECT pg_advisory_lock(${slot})`);
        const pending = acquirePdfSlot();
        setTimeout(() => void peer.query(`SELECT pg_advisory_unlock(${slot})`), 200);
        await (await pending)();
      } finally {
        peer.release();
      }
    });

    it('an unusable EXPORT_PDF_SLOT_WAIT_MS falls back to 30 s', () => {
      for (const raw of ['30s', '-5', 'NaN', 'Infinity', '0', '']) {
        process.env.EXPORT_PDF_SLOT_WAIT_MS = raw;
        expect(clusterSlotWaitMs()).toBe(30_000);
      }
      process.env.EXPORT_PDF_SLOT_WAIT_MS = '1500';
      expect(clusterSlotWaitMs()).toBe(1_500);
    });

    it('past its budget an export neither tries again nor keeps a slot that came too late', async () => {
      configureCluster(makeClusterCfg(1));
      process.env.EXPORT_PDF_SLOT_WAIT_MS = '300';
      const pool = getPool();
      const slot = "hashtextextended('folio-pdf-slot:0:' || COALESCE(current_schema(), ''), 0)";
      const peer = await pool.connect();
      const connect = pool.connect.bind(pool) as () => ReturnType<typeof pool.connect>;
      let checkoutMs = 0;
      const starts: number[] = [];
      const spy = vi.spyOn(pool, 'connect').mockImplementation((async () => {
        starts.push(performance.now());
        const client = await connect();
        await new Promise((r) => setTimeout(r, checkoutMs));
        return client;
      }) as never);
      try {
        // The slot is taken, and a busy process wakes the export up after its budget: no second attempt.
        await peer.query(`SELECT pg_advisory_lock(${slot})`);
        process.env.EXPORT_PDF_SLOT_WAIT_MS = '200';
        const late = acquirePdfSlot();
        setTimeout(() => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 200), 100);
        await expect(late).rejects.toMatchObject({ status: 503, retryAfter: 5 });
        expect(starts).toHaveLength(1);
        process.env.EXPORT_PDF_SLOT_WAIT_MS = '300';
        await peer.query(`SELECT pg_advisory_unlock(${slot})`);

        // The slot is free, but the pool hands out a connection after the budget: 503, and the slot is free for others.
        checkoutMs = 400;
        await expect(acquirePdfSlot()).rejects.toMatchObject({ status: 503, retryAfter: 5 });
        const { rows } = await peer.query<{ ok: boolean }>(`SELECT pg_try_advisory_lock(${slot}) AS ok`);
        expect(rows[0]!.ok).toBe(true);
        await peer.query(`SELECT pg_advisory_unlock(${slot})`);

        // This pod's own slot was given back exactly once: one export at a time again.
        checkoutMs = 0;
        const release = await acquirePdfSlot();
        await expect(acquirePdfSlot()).rejects.toMatchObject({ status: 503 });
        await release();
      } finally {
        spy.mockRestore();
        peer.release(true);
      }
    });

    it('stops probing busy slots once the budget is spent, and gives back a slot granted too late', async () => {
      configureCluster(makeClusterCfg(8));
      process.env.EXPORT_PDF_SLOT_WAIT_MS = '40';
      let checkoutMs = 0;
      let granted = false;
      const queries: string[] = [];
      const release = vi.fn();
      const client = {
        on: () => undefined,
        off: () => undefined,
        release,
        query: async (sql: string) => {
          queries.push(/pg_advisory_unlock/.test(sql) ? 'unlock' : 'lock');
          await new Promise((r) => setTimeout(r, granted ? 60 : 25));
          return { rows: [{ ok: granted }] };
        },
      };
      const spy = vi.spyOn(getPool(), 'connect').mockImplementation((async () => {
        await new Promise((r) => setTimeout(r, checkoutMs));
        return client;
      }) as never);
      try {
        await expect(acquirePdfSlot()).rejects.toMatchObject({ status: 503, retryAfter: 5 });
        // 25 ms each: a third one would start after the 40 ms budget.
        expect(queries.length).toBeGreaterThan(0);
        expect(queries.length).toBeLessThanOrEqual(2);
        expect(release).toHaveBeenCalledTimes(1);

        // The pool took the whole budget: no slot is probed at all.
        queries.length = 0;
        checkoutMs = 60;
        await expect(acquirePdfSlot()).rejects.toMatchObject({ status: 503 });
        expect(queries).toEqual([]);
        expect(release).toHaveBeenCalledTimes(2);

        checkoutMs = 0;
        granted = true;
        await expect(acquirePdfSlot()).rejects.toMatchObject({ status: 503 });
        expect(queries).toEqual(['lock', 'unlock']);
        expect(release).toHaveBeenCalledTimes(3);
      } finally {
        spy.mockRestore();
      }
    });

    it('preserves multi-slot local concurrency in off mode (010-AC11)', async () => {
      configureCluster(null);
      const r1 = await acquirePdfSlot();
      const r2 = await acquirePdfSlot();
      await r1();
      await r2();
    });
  });
});
