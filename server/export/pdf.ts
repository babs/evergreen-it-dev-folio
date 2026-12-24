/**
 * Round 23 (EXPORT), Stage 2 — PDF via a SYSTEM chromium driven by
 * puppeteer-core.
 *
 * WHY CHROMIUM AND NOT PANDOC (orchestrator's decision, DEV-PLAN R23): the
 * owner asked for running headers/footers on every page, and Chrome does not
 * implement CSS Paged Media running headers — but CDP printing does exactly
 * that through `displayHeaderFooter` + `headerTemplate`/`footerTemplate`.
 * A browser is also the only renderer that produces the same picture as
 * Reading mode: our own styles, already-rendered mermaid, excalidraw SVG,
 * webfonts.
 *
 * Operational shape the round asks for: ONE browser per process (pages per
 * request), a hard concurrency limit, and timeouts everywhere — a headless
 * browser is the single most expensive thing this server can be asked to do,
 * and an unbounded queue of them is how a wiki turns into an OOM.
 *
 * The executable is NEVER downloaded (puppeteer-core, not puppeteer): it is
 * `CHROMIUM_PATH` if set, otherwise the first of the usual system locations
 * that exists. When there is none, `isChromiumAvailable()` is false and the
 * route says so plainly instead of hanging.
 */
import fs from 'node:fs/promises';
import type { PoolClient } from 'pg';
import type { Browser, Page } from 'puppeteer-core';
import { clusterConfig, isClusterMode } from '../cluster/index.js';
import { getPool } from '../db/pool.js';
import { HttpError } from '../errors.js';
import type { PageIndexEntry } from '../storage.js';
import type { MayReadFile } from '../fileAccess.js';
import { buildPrintDocument } from './print.js';

const LINUX_CANDIDATES = [
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
  '/usr/bin/google-chrome-stable',
  '/usr/bin/google-chrome',
  '/snap/bin/chromium',
];
const MAC_CANDIDATES = [
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  '/Applications/Chromium.app/Contents/MacOS/Chromium',
  '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
];

async function exists(p: string): Promise<boolean> {
  try {
    await fs.access(p);
    return true;
  } catch {
    return false;
  }
}

/** `CHROMIUM_PATH` wins; otherwise the first system location that exists. undefined when this box has no chromium. */
export async function findChromium(): Promise<string | undefined> {
  const fromEnv = process.env.CHROMIUM_PATH?.trim();
  if (fromEnv) return (await exists(fromEnv)) ? fromEnv : undefined;
  for (const candidate of [...LINUX_CANDIDATES, ...MAC_CANDIDATES]) {
    if (await exists(candidate)) return candidate;
  }
  return undefined;
}

export async function isChromiumAvailable(): Promise<boolean> {
  return (await findChromium()) !== undefined;
}

// ---------------------------------------------------------------------------
// one browser per process
// ---------------------------------------------------------------------------

let browserPromise: Promise<Browser> | null = null;

async function getBrowser(): Promise<Browser> {
  if (browserPromise) {
    const existing = await browserPromise.catch(() => null);
    if (existing && existing.connected) return existing;
    browserPromise = null;
  }
  browserPromise = (async () => {
    const executablePath = await findChromium();
    if (!executablePath) throw new HttpError(503, 'PDF export is unavailable: no chromium executable found (set CHROMIUM_PATH)');
    const { launch } = await import('puppeteer-core');
    const browser = await launch({
      executablePath,
      headless: true,
      // --no-sandbox is required in the container (no user namespaces); the
      // pages we open are our OWN generated HTML with JS disabled and no
      // network, so the sandbox is not the boundary that matters here.
      args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage', '--disable-gpu', '--font-render-hinting=none'],
    });
    browser.once('disconnected', () => {
      browserPromise = null;
    });
    return browser;
  })();
  return browserPromise;
}

/** Closes the cached browser — called from tests; a server shutdown simply exits the process. */
export async function closeBrowser(): Promise<void> {
  const current = browserPromise;
  browserPromise = null;
  if (!current) return;
  await current.then((b) => b.close()).catch(() => {});
}

// ---------------------------------------------------------------------------
// concurrency limit
// ---------------------------------------------------------------------------

const MAX_CONCURRENT = Number(process.env.EXPORT_PDF_CONCURRENCY ?? 2);
const QUEUE_LIMIT = Number(process.env.EXPORT_PDF_QUEUE_LIMIT ?? 20);
let active = 0;
const waiting: (() => void)[] = [];

// Cluster mode: max 1 local Chromium render per pod, bounded cluster-wide by schema-scoped PG advisory lock slots.
let clusterLocalActive = false;
const clusterWaiting: Array<() => void> = [];
const CLUSTER_SLOT_POLL_MS = 250;
const PDF_SLOT_LOCK_SQL = "SELECT pg_try_advisory_lock(hashtextextended('folio-pdf-slot:' || $1 || ':' || COALESCE(current_schema(), ''), 0)) AS ok";
const PDF_SLOT_UNLOCK_SQL = "SELECT pg_advisory_unlock(hashtextextended('folio-pdf-slot:' || $1 || ':' || COALESCE(current_schema(), ''), 0))";
const PDF_BUSY_RETRY_AFTER_SECONDS = 5;

function pdfBusyError(): HttpError {
  const err = new HttpError(503, 'PDF export slots are currently busy, try again shortly', 'pdf_export_busy');
  err.retryAfter = PDF_BUSY_RETRY_AFTER_SECONDS;
  return err;
}

/** How long a cluster-mode export waits for a slot before it answers 503 (read per call, so tests can shorten it). */
export function clusterSlotWaitMs(): number {
  const ms = Number(process.env.EXPORT_PDF_SLOT_WAIT_MS || 30_000);
  // 0 falls back too: with no budget at all, every slot would come too late.
  return Number.isFinite(ms) && ms > 0 ? ms : 30_000;
}

/** Takes this pod's only render slot, in arrival order; 503 past `deadline`. */
async function enterClusterLocal(deadline: number): Promise<void> {
  if (!clusterLocalActive) {
    clusterLocalActive = true;
    return;
  }
  if (clusterWaiting.length >= QUEUE_LIMIT) throw pdfBusyError();
  await new Promise<void>((resolve, reject) => {
    const grant = () => {
      clearTimeout(timer);
      resolve();
    };
    const timer = setTimeout(() => {
      clusterWaiting.splice(clusterWaiting.indexOf(grant), 1);
      reject(pdfBusyError());
    }, Math.max(0, deadline - performance.now()));
    clusterWaiting.push(grant);
  });
}

/** Hands the pod's slot to the next waiter, or frees it. */
function leaveClusterLocal(): void {
  const next = clusterWaiting.shift();
  if (next) next();
  else clusterLocalActive = false;
}

async function acquireLocal(): Promise<() => Promise<void>> {
  if (active >= MAX_CONCURRENT) {
    if (waiting.length >= QUEUE_LIMIT) throw new HttpError(503, 'export queue is full, try again shortly');
    await new Promise<void>((resolve) => waiting.push(resolve));
  }
  active++;
  let released = false;
  return async () => {
    if (released) return;
    released = true;
    active--;
    waiting.shift()?.();
  };
}

/**
 * Acquires a PDF rendering slot.
 *  - In single-instance (`off`) mode: local semaphore (`EXPORT_PDF_CONCURRENCY` / `EXPORT_PDF_QUEUE_LIMIT`).
 *  - In cluster mode: max 1 concurrent render per pod + one of `0 .. pdfMaxConcurrent - 1` 64-bit schema-scoped
 *    PostgreSQL session advisory locks on a dedicated checked-out `PoolClient`. Waits up to `EXPORT_PDF_SLOT_WAIT_MS`
 *    for both, then fails with `503 Retry-After`.
 */
export async function acquirePdfSlot(): Promise<() => Promise<void>> {
  if (!isClusterMode()) return acquireLocal();

  const deadline = performance.now() + clusterSlotWaitMs();
  await enterClusterLocal(deadline);
  try {
    for (;;) {
      const release = await tryClusterSlot(deadline);
      if (release) return release;
      const remaining = deadline - performance.now();
      if (remaining <= 0) throw pdfBusyError();
      await new Promise((resolve) => setTimeout(resolve, Math.min(remaining, CLUSTER_SLOT_POLL_MS)));
      if (performance.now() >= deadline) throw pdfBusyError();
    }
  } catch (err) {
    leaveClusterLocal();
    throw err;
  }
}

/** One pass over the cluster-wide slots; null when all are taken, or when `deadline` passed meanwhile. No pool connection is held between two passes. */
async function tryClusterSlot(deadline: number): Promise<(() => Promise<void>) | null> {
  const maxSlots = clusterConfig()?.pdfMaxConcurrent ?? 2;
  let lost: Error | undefined;
  const onLost = (e: Error) => {
    lost ??= e;
  };
  const client: PoolClient = await getPool().connect();
  client.on('error', onLost);
  const free = (err?: Error) => {
    client.off('error', onLost);
    // A broken connection is destroyed, so Postgres drops its session advisory lock immediately.
    client.release(err);
  };
  const unlock = async (slot: number) => {
    if (!lost) await client.query(PDF_SLOT_UNLOCK_SQL, [String(slot)]).catch(onLost);
    free(lost);
  };

  try {
    for (let slot = 0; slot < maxSlots; slot++) {
      // The pool checkout or the slots before this one may have used up the budget.
      if (performance.now() >= deadline) break;
      const res = await client.query<{ ok: boolean }>(PDF_SLOT_LOCK_SQL, [String(slot)]);
      if (res.rows[0]?.ok !== true) continue;
      // The query itself may have outlasted the budget: the caller answers 503.
      if (performance.now() >= deadline) {
        await unlock(slot);
        return null;
      }
      let released = false;
      return async () => {
        if (released) return;
        released = true;
        await unlock(slot).finally(leaveClusterLocal);
      };
    }
  } catch (err) {
    free(lost ?? (err instanceof Error ? err : new Error(String(err))));
    throw err;
  }
  free(lost);
  return null;
}

// ---------------------------------------------------------------------------
// rendering
// ---------------------------------------------------------------------------

const RENDER_TIMEOUT_MS = Number(process.env.EXPORT_PDF_TIMEOUT_MS ?? 60_000);
// Read per call, not once at import: tests can toggle it, and cluster mode always enforces false as defense in depth.
export const allowRemoteAssets = (): boolean => !isClusterMode() && process.env.EXPORT_ALLOW_REMOTE_ASSETS === '1';

/**
 * Sent with every locked page, inside the document: the same "data: and
 * nothing else" the interception below enforces, but also covering what
 * Chromium starts OUTSIDE a page's request interception (see openLockedPage).
 * Markup spliced into the body cannot undo a policy that precedes it in <head>.
 */
const LOCKED_PAGE_CSP = "default-src data:; style-src 'unsafe-inline' data:";
const LOCKED_PAGE_CSP_META = `<meta http-equiv="Content-Security-Policy" content="${LOCKED_PAGE_CSP}">`;

/** Puts the policy first in <head>. Every document this module loads is generated here and has one. */
function withLockedPolicy(html: string): string {
  return html.replace(/<head(?:\s[^>]*)?>/i, (open) => `${open}${LOCKED_PAGE_CSP_META}`);
}

/**
 * A closed local port, used as the browser context's proxy. A request that
 * reaches the network stack then fails at the PROXY (ERR_PROXY_CONNECTION_FAILED,
 * never a fall-back to direct) and the target host is not contacted at all.
 */
const BLOCKED_PROXY = 'http://127.0.0.1:1';

interface LockedPage {
  page: Page;
  /** The only way to put markup on a locked page: the policy is added to it here, so a caller cannot forget it. */
  setHtml(html: string): Promise<void>;
  /** Closes the page and, if it got one, its private browser context. */
  close(): Promise<void>;
}

/**
 * The ONE way this module opens a page for markup that somebody else wrote
 * (a print document, a board or repository SVG). Both renderPdf and
 * rasterizeSvg go through it, so they cannot drift apart again — rasterizeSvg
 * once had JavaScript off but no request interception (F-06).
 *
 * JavaScript is off. Unless `allowRemote`, three independent layers apply:
 *  1. Every request except a `data:` URL or about:blank is aborted. It is
 *     installed here, before the caller's first `setHtml`, so not even the
 *     document's first load can get out. Only allowed requests are continued,
 *     so a redirect chain never starts and nested resources (an @import, a
 *     font, a frame's subresources) are never reached.
 *  2. The document carries LOCKED_PAGE_CSP.
 *  3. The page lives in its own browser context whose proxy is dead (including
 *     for loopback, which Chromium otherwise exempts). Layers 1 and 2 do not
 *     see everything: measured against a local server, `<link rel=preconnect>`
 *     and the navigation preconnect of an <iframe> or <meta refresh> opened a
 *     TCP connection, and `<link rel=prerender>` sent a real HTTP request,
 *     all while every intercepted request was being aborted. Layer 3 stops
 *     those at the network stack.
 *
 * `allowRemote` exists for the print document alone (EXPORT_ALLOW_REMOTE_ASSETS):
 * an operator's decision about their own page content, with the page exactly as
 * it was before F-06. SVG that authors can edit never gets it.
 */
async function openLockedPage(browser: Browser, opts: { allowRemote: boolean }): Promise<LockedPage> {
  const context = opts.allowRemote ? null : await browser.createBrowserContext({ proxyServer: BLOCKED_PROXY, proxyBypassList: ['<-loopback>'] });
  let page: Page | undefined;
  const close = async (): Promise<void> => {
    await page?.close().catch(() => {});
    await context?.close().catch(() => {});
  };
  try {
    page = await (context ?? browser).newPage();
    // Nothing on these pages needs to run, and a document that CAN run code
    // is a document that can be made to do something else.
    await page.setJavaScriptEnabled(false);

    if (!opts.allowRemote) {
      // Second line of defence behind css.ts's sanitizer: even a url() the
      // regex somehow missed cannot become an outbound request.
      await page.setRequestInterception(true);
      page.on('request', (req) => {
        const url = req.url();
        // A page closed mid-flight rejects these; there is nobody left to tell.
        void (url.startsWith('data:') || url === 'about:blank' ? req.continue() : req.abort()).catch(() => {});
      });
    }
    const target = page;
    return {
      page: target,
      setHtml: (html) => target.setContent(opts.allowRemote ? html : withLockedPolicy(html), { waitUntil: 'load', timeout: RENDER_TIMEOUT_MS }),
      close,
    };
  } catch (err) {
    await close();
    throw err;
  }
}

export interface RenderPdfOptions {
  markdown: string;
  entry: PageIndexEntry;
  baseUrl: string;
  mayReadFile: MayReadFile;
  landscape?: boolean;
}

export async function renderPdf(opts: RenderPdfOptions): Promise<Buffer> {
  const doc = await buildPrintDocument(opts);
  const release = await acquirePdfSlot();
  try {
    const browser = await getBrowser();
    const { page, setHtml, close } = await openLockedPage(browser, { allowRemote: allowRemoteAssets() });
    try {
      await setHtml(doc.html);
      const pdf = await page.pdf({
        format: 'A4',
        landscape: opts.landscape ?? false,
        printBackground: true,
        displayHeaderFooter: true,
        headerTemplate: doc.headerTemplate,
        footerTemplate: doc.footerTemplate,
        margin: { top: '20mm', bottom: '18mm', left: '16mm', right: '16mm' },
        timeout: RENDER_TIMEOUT_MS,
      });
      return Buffer.from(pdf);
    } finally {
      await close();
    }
  } finally {
    await release();
  }
}

/**
 * Rasterizes one board SVG to PNG with the same browser — DOCX cannot be
 * trusted with SVG (R23 addendum 3), so Stage 3 embeds a bitmap instead.
 * `width` is the CSS pixel width the SVG is laid out at before capture; the
 * deviceScaleFactor doubles the actual pixels so labels stay readable.
 */
export async function rasterizeSvg(svg: string, width = 1000): Promise<Buffer | null> {
  if (!(await isChromiumAvailable())) return null;
  const release = await acquirePdfSlot();
  try {
    const browser = await getBrowser();
    // Always locked, whatever EXPORT_ALLOW_REMOTE_ASSETS says: the SVG is author-controlled, and the
    // PNG goes straight back to whoever asked for the export.
    const { page, setHtml, close } = await openLockedPage(browser, { allowRemote: false });
    try {
      await page.setViewport({ width, height: 600, deviceScaleFactor: 2 });
      const html = `<!doctype html><html><head><meta charset="utf-8"><style>html,body{margin:0;padding:0;background:#fff}#w{display:inline-block}#w svg{max-width:${width}px;height:auto;display:block}</style></head><body><div id="w">${svg}</div></body></html>`;
      await setHtml(html);
      const el = await page.$('#w');
      if (!el) return null;
      const shot = await el.screenshot({ type: 'png' });
      return Buffer.from(shot);
    } finally {
      await close();
    }
  } catch {
    return null; // a board that will not rasterize must not fail the whole DOCX
  } finally {
    await release();
  }
}
