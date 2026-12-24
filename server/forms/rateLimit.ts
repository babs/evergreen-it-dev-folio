/**
 * Rate limit for anonymous (share-token) form submissions.
 * Keyed by `${shareToken}:${ip}` so neither a shared link behind a NAT nor an
 * IP-rotating script bypasses the guard. Routed through the unified cluster
 * rate limiter (Redis / PostgreSQL `cluster_rate_limits` / in-memory in `off` mode).
 */
import { __resetRateLimitBucketForTests, checkClusterRateLimit } from '../rateLimit.js';

export interface RateLimitResult {
  limited: boolean;
  retryAfterSeconds?: number;
}

const WINDOW_MS = 60_000;
const MAX_SUBMISSIONS = 5;
const BUCKET = 'form-submit';

export async function checkAnonymousSubmitRateLimit(shareToken: string, ip: string): Promise<RateLimitResult> {
  const result = await checkClusterRateLimit(BUCKET, `${shareToken}:${ip}`, MAX_SUBMISSIONS, WINDOW_MS);
  return result.limited ? { limited: true, retryAfterSeconds: result.retryAfterSeconds } : { limited: false };
}

/** Test-only escape hatch — mirrors session.__resetLoginRateLimitForTests. */
export function __resetFormRateLimitForTests(): void {
  __resetRateLimitBucketForTests(BUCKET);
}
