/**
 * Public-demo limits for /mcp (see demo.ts for the mode itself). The demo's OAuth connectors
 * keep the same rights as the shared "sam" login in the UI, so instead of narrowing them the
 * demo caps how hard they can be driven. All of it is inert unless FOLIO_DEMO_MODE is on.
 *
 *   FOLIO_DEMO_MCP_RPM              /mcp requests per minute per user+IP        (default 60)
 *   FOLIO_DEMO_MCP_WRITES_PER_HOUR  writing tool calls (readOnlyHint=false)
 *                                   per hour per IP                             (default 100)
 *
 * Fixed caps (not env-tunable): a /mcp request body of at most 1 MiB, the arguments of one
 * writing tool call (page markdown, board scene, table rows) at most 200 KiB, and 30 requests
 * a minute per IP on POST /oauth/authorize and POST /oauth/token (oauth/routes.ts).
 *
 * Storage: delegates to `checkClusterRateLimit` (`server/rateLimit.ts`), which uses Redis
 * when available, falls back to PostgreSQL (`cluster_rate_limits`) in cluster modes without
 * Redis, and uses in-process memory in single-instance (`off`) mode without Redis. The IP is
 * request.ip, which is the real client address only with TRUST_PROXY set.
 */
import { isDemoMode } from './demo.js';
import { __resetRateLimitBucketForTests, checkClusterRateLimit } from './rateLimit.js';

const DEFAULT_MCP_RPM = 60;
const DEFAULT_MCP_WRITES_PER_HOUR = 100;
const MINUTE_MS = 60_000;
const HOUR_MS = 3_600_000;

/** Largest /mcp request body in demo mode. Fastify's own default is the same 1 MiB; this pins it so the demo does not depend on that default. */
export const DEMO_MCP_MAX_BODY_BYTES = 1024 * 1024;
/** Largest /mcp body outside the demo (was 1 MB): room for publish_artifact with its data inlined. Bigger bundles go through the web upload (50 MB). */
export const MCP_MAX_BODY_BYTES = 25 * 1024 * 1024;
/** Largest `arguments` of ONE writing tool call in demo mode (what update_page/create_page would write, and a board scene or a batch of table rows). */
export const DEMO_MCP_MAX_WRITE_ARGS_BYTES = 200 * 1024;
/** POST /oauth/authorize and POST /oauth/token, per IP per minute, in demo mode. */
export const DEMO_OAUTH_PER_MINUTE = 30;

function positiveInt(raw: string | undefined, fallback: number): number {
  const n = Number((raw ?? '').trim());
  return Number.isFinite(n) && n >= 1 ? Math.floor(n) : fallback;
}

export function demoMcpRpm(): number {
  return positiveInt(process.env.FOLIO_DEMO_MCP_RPM, DEFAULT_MCP_RPM);
}
export function demoMcpWritesPerHour(): number {
  return positiveInt(process.env.FOLIO_DEMO_MCP_WRITES_PER_HOUR, DEFAULT_MCP_WRITES_PER_HOUR);
}

export interface DemoLimitResult {
  limited: boolean;
  retryAfterSeconds: number;
}

/** An authenticated /mcp request: FOLIO_DEMO_MCP_RPM per minute per user+IP. */
export async function checkDemoMcpRate(userId: string, ip: string): Promise<DemoLimitResult> {
  if (!isDemoMode()) return { limited: false, retryAfterSeconds: 0 };
  return checkClusterRateLimit('demo:mcp-rpm', `${userId}|${ip}`, demoMcpRpm(), MINUTE_MS);
}

/** A /mcp request that failed authentication: the same per-minute cap per IP, so token guessing is throttled too. */
export async function checkDemoMcpAnonymousRate(ip: string): Promise<DemoLimitResult> {
  if (!isDemoMode()) return { limited: false, retryAfterSeconds: 0 };
  return checkClusterRateLimit('demo:mcp-anon', ip, demoMcpRpm(), MINUTE_MS);
}

/** `writeCalls` writing tool calls in one request: FOLIO_DEMO_MCP_WRITES_PER_HOUR per hour per IP. All or nothing. */
export async function checkDemoMcpWrites(ip: string, writeCalls: number): Promise<DemoLimitResult> {
  if (!isDemoMode() || writeCalls <= 0) return { limited: false, retryAfterSeconds: 0 };
  return checkClusterRateLimit('demo:mcp-writes', ip, demoMcpWritesPerHour(), HOUR_MS, writeCalls);
}

export function __resetDemoLimitsForTests(): void {
  __resetRateLimitBucketForTests('demo:', true);
}

export interface McpBodyInspection {
  /** Tool calls in the request whose tool is a writing one. */
  writeCalls: number;
  /** True when any single writing tool call carries more than DEMO_MCP_MAX_WRITE_ARGS_BYTES of arguments. */
  oversizedWrite: boolean;
  /** JSON-RPC id of the first request, echoed in a refusal (null for a notification, a batch without ids or junk). */
  id: string | number | null;
}

/** Reads a parsed /mcp body (one JSON-RPC message or a batch) without trusting its shape. */
export function inspectMcpBody(body: unknown, writeToolNames: ReadonlySet<string>): McpBodyInspection {
  const messages = Array.isArray(body) ? body : [body];
  const out: McpBodyInspection = { writeCalls: 0, oversizedWrite: false, id: null };
  for (const m of messages) {
    if (typeof m !== 'object' || m === null) continue;
    const msg = m as { id?: unknown; method?: unknown; params?: unknown };
    if (out.id === null && (typeof msg.id === 'string' || typeof msg.id === 'number')) out.id = msg.id;
    if (msg.method !== 'tools/call' || typeof msg.params !== 'object' || msg.params === null) continue;
    const params = msg.params as { name?: unknown; arguments?: unknown };
    if (typeof params.name !== 'string' || !writeToolNames.has(params.name)) continue;
    out.writeCalls++;
    if (Buffer.byteLength(JSON.stringify(params.arguments ?? null)) > DEMO_MCP_MAX_WRITE_ARGS_BYTES) out.oversizedWrite = true;
  }
  return out;
}
