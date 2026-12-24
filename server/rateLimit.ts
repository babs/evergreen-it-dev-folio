/**
 * Unified async rate limiter across unauthenticated and abuse-sensitive endpoints.
 *
 * Backend selection:
 *   1. Redis sorted-set sliding window (atomic Lua script) when Redis is ready.
 *   2. PostgreSQL UNLOGGED `cluster_rate_limits` fixed-window upsert via poolQuery
 *      when running in cluster mode without Redis.
 *   3. Fast in-memory sliding window in single-instance (`off`) mode without Redis.
 */
import { randomBytes } from 'node:crypto';
import { isClusterMode } from './cluster/index.js';
import { poolQuery, poolQueryOne } from './db/pool.js';
import { getRedis, isRedisReady } from './db/redis.js';

export interface ClusterRateLimitResult {
  limited: boolean;
  retryAfterSeconds: number;
}

const hits = new Map<string, number[]>();
const PRUNE_ABOVE = 5000;
const PRUNE_IDLE_MS = 3_600_000;

/** Atomic sliding-window check in Redis: records `cost` hits only when within `max`. */
const REDIS_SLIDING_WINDOW_SCRIPT = `
local key = KEYS[1]
local now = tonumber(ARGV[1])
local windowMs = tonumber(ARGV[2])
local max = tonumber(ARGV[3])
local cost = tonumber(ARGV[4])
local prefix = ARGV[5]

redis.call('ZREMRANGEBYSCORE', key, '-inf', now - windowMs)
local count = redis.call('ZCARD', key)
if count + cost > max then
  local needFree = count + cost - max
  local idx = math.min(needFree, count) - 1
  local retryMs = windowMs
  if idx >= 0 then
    local entry = redis.call('ZRANGE', key, idx, idx, 'WITHSCORES')
    if entry[2] then
      retryMs = tonumber(entry[2]) + windowMs - now
    end
  end
  return { 1, math.max(1, math.ceil(retryMs / 1000)) }
end
for i = 1, cost do
  redis.call('ZADD', key, now, prefix .. '-' .. i)
end
redis.call('PEXPIRE', key, windowMs)
return { 0, 0 }
`;

function fixedWindowEndMs(now: number, windowMs: number): number {
  return Math.ceil((now + 1) / windowMs) * windowMs;
}

function checkMemoryRateLimit(
  bucket: string,
  key: string,
  max: number,
  windowMs: number,
  cost: number,
  now: number,
): ClusterRateLimitResult {
  const mapKey = `${bucket}|${key}`;
  const recent = (hits.get(mapKey) ?? []).filter((t) => t > now - windowMs);
  if (recent.length + cost > max) {
    hits.set(mapKey, recent);
    const needFree = recent.length + cost - max;
    const oldest = recent[Math.min(needFree, recent.length) - 1] ?? now;
    return { limited: true, retryAfterSeconds: Math.max(1, Math.ceil((oldest + windowMs - now) / 1000)) };
  }
  for (let i = 0; i < cost; i++) recent.push(now);
  hits.set(mapKey, recent);
  if (hits.size > PRUNE_ABOVE) {
    for (const [k, v] of hits) if (v.every((t) => t <= now - PRUNE_IDLE_MS)) hits.delete(k);
  }
  return { limited: false, retryAfterSeconds: 0 };
}

async function checkPgRateLimit(
  bucket: string,
  key: string,
  max: number,
  windowMs: number,
  cost: number,
  now: number,
): Promise<ClusterRateLimitResult> {
  const windowEndMs = fixedWindowEndMs(now, windowMs);
  const retryAfter = () => Math.max(1, Math.ceil((windowEndMs - now) / 1000));
  if (max <= 0 || cost > max) return { limited: true, retryAfterSeconds: retryAfter() };
  // poolQuery bypasses txClientAls so rate-limit accounting commits independently of any ambient spaceTx.
  const rows = await poolQuery<{ hits: number }>(
    `INSERT INTO cluster_rate_limits (bucket, key, window_end, hits)
     VALUES ($1, $2, $3, $4)
     ON CONFLICT (bucket, key, window_end)
     DO UPDATE SET hits = cluster_rate_limits.hits + $4
     WHERE cluster_rate_limits.hits + $4 <= $5
     RETURNING hits`,
    [bucket, key, new Date(windowEndMs), cost, max],
  );
  if (rows.length === 0) {
    return { limited: true, retryAfterSeconds: retryAfter() };
  }
  return { limited: false, retryAfterSeconds: 0 };
}

/**
 * Atomically checks and records `cost` hits (default 1) for `key` in `bucket` against `max` per `windowMs`.
 * A rejected call records nothing so retrying clients are let back in as soon as the window clears.
 */
export async function checkClusterRateLimit(
  bucket: string,
  key: string,
  max: number,
  windowMs: number,
  cost = 1,
  now = Date.now(),
): Promise<ClusterRateLimitResult> {
  if (cost <= 0 || windowMs <= 0) return { limited: false, retryAfterSeconds: 0 };
  if (isRedisReady()) {
    try {
      const redis = getRedis();
      const redisKey = `folio:ratelimit:${bucket}:${key}`;
      const prefix = `${now}-${randomBytes(4).toString('hex')}`;
      const raw = (await redis.eval(REDIS_SLIDING_WINDOW_SCRIPT, 1, redisKey, now, windowMs, max, cost, prefix)) as [number, number];
      return { limited: Number(raw[0]) === 1, retryAfterSeconds: Number(raw[1]) || 0 };
    } catch {
      // Transient Redis error mid-request: fall through to PG (cluster mode) or memory (off mode).
    }
  }
  if (isClusterMode()) {
    return checkPgRateLimit(bucket, key, max, windowMs, cost, now);
  }
  return checkMemoryRateLimit(bucket, key, max, windowMs, cost, now);
}

/**
 * Records one hit for `key` in `bucket` and returns true when that hit is over
 * the limit (the caller should answer 429). A rejected hit is not recorded,
 * so a client that keeps retrying is let back in as soon as its window clears.
 */
export async function rateLimited(bucket: string, key: string, max: number, windowMs: number): Promise<boolean> {
  return (await checkClusterRateLimit(bucket, key, max, windowMs)).limited;
}

/** Seconds until the oldest hit in the window expires — the value for a `Retry-After` header. At least 1. */
export async function retryAfterSeconds(bucket: string, key: string, windowMs: number): Promise<number> {
  const now = Date.now();
  if (isRedisReady()) {
    try {
      const redis = getRedis();
      const redisKey = `folio:ratelimit:${bucket}:${key}`;
      const oldest = await redis.zrange(redisKey, '0', '0', 'WITHSCORES');
      if (oldest.length >= 2) {
        return Math.max(1, Math.ceil((Number(oldest[1]) + windowMs - now) / 1000));
      }
      return 1;
    } catch {
      // Transient Redis error: fall through below.
    }
  }
  if (isClusterMode()) {
    const windowEndMs = fixedWindowEndMs(now, windowMs);
    const row = await poolQueryOne<{ window_end: Date }>(
      `SELECT window_end FROM cluster_rate_limits
       WHERE bucket = $1 AND key = $2 AND window_end > now()
       ORDER BY window_end ASC
       LIMIT 1`,
      [bucket, key],
    );
    const targetMs = row ? new Date(row.window_end).getTime() : windowEndMs;
    return Math.max(1, Math.ceil((targetMs - now) / 1000));
  }
  const recent = hits.get(`${bucket}|${key}`) ?? [];
  if (recent.length === 0) return 1;
  const oldest = Math.min(...recent);
  return Math.max(1, Math.ceil((oldest + windowMs - now) / 1000));
}

export function __resetRateLimitsForTests(): void {
  hits.clear();
}

export function __resetRateLimitBucketForTests(bucketOrPrefix: string, prefixMatch = false): void {
  const matchPrefix = prefixMatch ? bucketOrPrefix : `${bucketOrPrefix}|`;
  for (const key of hits.keys()) {
    if (key.startsWith(matchPrefix)) hits.delete(key);
  }
}
