# Spec 010 — Active/Active Multi-Replica Clustering: Per-Space Ownership & Relay (Issue #39, Stage 3)

- **Requested by:** babs
- **Upstream issue:** [evergreen-it-dev/folio#39](https://github.com/evergreen-it-dev/folio/issues/39)
- **Upstream agreements:** `specs/39-replicas/proposal.md`, `specs/39-replicas/response.md` (incl. 17 Dec 2026 follow-up & 23 Dec 2026 Stage 3 review `56866ac`), issue #39 comments through 23 Dec 2026
- **Base commit / prerequisite:** `86dd5f0` (PR #91 merged with `119ee11` fixes & `079_cluster_mutation_sources.sql`) + Stage 1 remaining items 3, 4, and restore-undo item 8 (carried by `@skravtsov`)
- **Status:** Aligned on `86dd5f0` (`080_cluster_active_active.sql`), incorporating `@skravtsov` Stage 3 review `56866ac` — NOT to be coded or opened as a PR until Gate 2 passes
- **Label at ship:** **Experimental** (`FOLIO_CLUSTER_MODE=active-active`)

---

## 0. Goal, Scope & Gate 2 Preconditions

Stage 2 (`FOLIO_CLUSTER_MODE=hot-standby`, PR #91) delivers availability with one active leader owning every space and warm standbys returning `503` on `/readyz`. **Stage 3 (`FOLIO_CLUSTER_MODE=active-active`)** spreads traffic and space ownership across all pods:

- Every pod serves clients (`/readyz` = `200` when the pod holds a valid pod lease, is not `draining`/`outdated`/`fenced`, and PostgreSQL answers within 2 s).
- **One owner per space:** Each space's Git repository, live Yjs rooms, file writes, scans, and disk-derived index writes run exclusively on the single pod that owns that space (`space_owners`).
- **Transparent relay:** Any pod receiving an HTTP request, `/collab/<pageId>` WebSocket upgrade, or MCP tool call targeting a space owned by another pod authenticates and authorizes the caller first, then relays the request over a **mutual-TLS, HMAC-signed internal port** to the space's owner.
- **Zero disruption to unrelated spaces:** A pod crash, network partition, or graceful drain interrupts only the spaces owned by that pod; spaces owned by other pods keep serving uninterrupted.

### Gate 2 Preconditions (must hold before Stage 3 merges)

Per `specs/39-replicas/response.md` (17 Dec 2026 follow-up):

1. Stage 2 failure scenarios pass in CI on Docker Compose (two app containers, shared volume, PostgreSQL, network cut, stalled write).
2. Stage 2 cold acquisition (`<= 15 s` at 1 000 pages, `<= 90 s` at 10 000 pages) and handover (`<= 60 s` / `<= 3 min`) are confirmed in bounds.
3. All **10 security requirements** (§5) are met and the internal port receives a separate security review.
4. Stage 2 completes at least a **two-week soak** under real load (NFS `hard,actimeo=0` or CephFS; EFS M3 explained/fixed before EFS soak) with zero data-loss and zero split-brain incidents.
5. Stage 1 items 3, 4 (`gitCredentials` in PG, `askpass.mjs` in image with host binding, clean Git env, single Git spawn helper) and item 8 (restore-undo) are merged on `main`.

### Stage 3 vs Stage 4 Boundary

- **In Stage 3 (this spec):** `active-active` opt-in mode, mode-coexistence lock, per-space ownership (`space_owners`) with bidirectional `term` continuity, per-space acquisition/drain/fencing/sweeper, single-runner periodic jobs, the three fencing choke points (`spaceFs`, `gitExec`, `spaceTx`), internal mTLS port + HMAC relay + `/internal/rpc/*`, all 10 security requirements, declarative route + 4 non-route surface + 58 MCP tool routing with completeness tests, PG-backed public site/SEO metadata (`unlisted`, `site.json`, `site.css`), PG-backed cross-pod operational state needed for Stage 3 routes to work (`cluster_print_tickets`, `cluster_import_jobs`, `cluster_space_import_progress`, `spaces.last_scan_report`, `ai_runs` active queries), crash-safe space creation (`creating`) and durable trash restore/purge (`restoring_by_pod` / `restoring_target_slug`), all remaining `response.md` gaps, and active/active Docker Compose failure tests.
- **Deferred to Stage 4:** Full user-scoped `folio_bus` fan-out (`notify`, `refresh`, `timer`, `disconnect`, `properties` across pods — Stage 3 emits `owner(space)` and `invalidate(kind, key)` hints on the existing `LISTEN/NOTIFY` connection, with a 60 s full socket re-authorization fallback), remaining Stage 4 ephemeral state (Slack `seenEvents`, `codex_logins`, `codex_user_locks`), reference Kubernetes manifests (`runAsNonRoot` + `fsGroup`), and final GA documentation.
- **Explicit non-goals (unchanged from #39):** Replicated Yjs rooms, database sharding, proactive load rebalancing, SMB/CIFS or object-store FUSE mounts, zero-downtime mixed-version schema migrations.

### Upstream Division of Mechanical Work

Per `response.md` ("I would do the wide mechanical changes upstream myself, following your spec"):

- **Maintainer (`@skravtsov`) upstream mechanical passes** (or coordinated PRs following §4 and §6 verbatim): migrating the ~43 `fs` callers onto `spaceFs` and annotating the Fastify route files with `config.clusterSpace`.
- **Author (`babs`) core PRs:** migration `080`, `server/cluster/` ownership/coordinator/relay/mTLS/RPC/sweeper, `spaceFs` + `spaceTx` + `gitExec` modules and static guard tests, completeness test harness, SSRF guard consolidation, PG-backed print/import/SEO state, and active/active Docker Compose failure suite.

---

## 1. Mode, Configuration & Fail-Fast Boot Checks

`ClusterMode` in `server/cluster/config.ts` extends from `'off' | 'hot-standby'` to:

```ts
export type ClusterMode = 'off' | 'hot-standby' | 'active-active';
```

- `off` (default): single-instance behavior unchanged; migration 080 is applied harmlessly on boot.
- `hot-standby`: Stage 2 behavior unchanged (one global `cluster_instance_lease`; internal port not opened), plus the Stage 2 `term` continuity update (§2), symmetric `cluster_mode` / `space_owners` coexistence checks in `ClusterCoordinator.tryClaim()` and `runClusterBootMigrations()` (§3.1), and boot reconciliation of abandoned `creating = true` markers (§7 #12).
- `active-active`: logs `[cluster] active-active mode is EXPERIMENTAL` on startup and enforces every check below fail-fast **before** opening the public port:

| Env var | Default (`active-active`) | Validation / Rule |
| --- | --- | --- |
| `FOLIO_CLUSTER_MODE` | `off` | `off \| hot-standby \| active-active`. Refuses to boot or claim if any live pod (`lease_until > now() AND fenced_at IS NULL`, including `draining = true`) runs a different `cluster_mode`, if a Stage 2 `cluster_instance_lease` is still live (even when its `cluster_pods` heartbeat expired!), or — when starting `hot-standby` — if any `space_owners` row is still held by a live pod (switching modes requires a full stop, enforced in code!). |
| `FOLIO_SECRET` | *(required)* | `>= 32` UTF-8 bytes; HKDF `secretFingerprint` must match `cluster_meta.secret_fingerprint` while any other pod is live (Req #10). Rotation requires a full stop. |
| `PUBLIC_URL` | *(required)* | Valid `http://` or `https://` URL with non-empty host (Req #8). Refuses to start if unset or invalid. |
| `TRUST_PROXY` | *(required)* | Explicit comma-separated IP/CIDR list only (Req #8). Refuses `unset`, `false`, `true`/`yes`/`on`, hop counts, and wildcard names (`loopback`, `linklocal`, `uniquelocal`) so peer pods cannot spoof `X-Forwarded-For`. |
| `FOLIO_CLUSTER_INTERNAL_PORT` | `4872` | Integer `1..65535`, must differ from public `PORT` (avoids colliding with Vite dev `4871` and server `4870`). Bound to `FOLIO_CLUSTER_INTERNAL_BIND` (default `0.0.0.0`). Never exposed on the public Service. |
| `FOLIO_CLUSTER_ADVERTISE_ADDR` | *(required)* | `host:port` (or `[ipv6]:port`) reachable by peer pods on the internal port (e.g. `$(POD_IP):4872`). Stored in `cluster_pods.addr`. Rejects loopback unless `FOLIO_CLUSTER_ALLOW_LOOPBACK_ADDR=1` (tests only). |
| `FOLIO_CLUSTER_MTLS_CA` | *(required)* | Path to PEM CA certificate bundle verifying peer pod client & server certs (Req #1, #5). |
| `FOLIO_CLUSTER_MTLS_CERT` | *(required)* | Path to PEM leaf certificate (with both `serverAuth` and `clientAuth` EKU, valid now, signed by CA). |
| `FOLIO_CLUSTER_MTLS_KEY` | *(required)* | Path to PEM private key matching leaf cert. |
| `FOLIO_CLUSTER_MOUNT_CHECK` | `enforce` | Same NFS (`hard`, `actimeo=0`) / reject SMB & FUSE rules as Stage 2 (`server/cluster/mountCheck.ts`). |
| `FOLIO_CLUSTER_INTERNAL_ALLOWLIST` | `""` | Optional comma-separated CIDRs / exact hostnames that SSRF-guarded user-supplied fetchers (Confluence, Git providers, custom OpenAI) may reach despite being private (Req #7). Cloud metadata, link-local, and the cluster's own internal port remain unconditionally blocked. |
| `FOLIO_CLUSTER_ALLOW_GIT_SSH` | `0` | In cluster mode, `ssh://` and SCP-style `git@host:path` Git remotes are refused by default (only `http://`/`https://` are allowed) because the loopback HTTP CONNECT proxy does not cover SSH. Setting `1` permits SSH only through a guarded `GIT_SSH_COMMAND` wrapper that resolves & validates the host against `ssrfGuard` + `FOLIO_CLUSTER_INTERNAL_ALLOWLIST` and pins `-o HostName=<ip> -o HostKeyAlias=<host>`. |
| `FOLIO_CLUSTER_TRUST_OPERATOR_PROXY_DNS` | `0` | Only relevant when an operator `HTTP_PROXY`/`HTTPS_PROXY` is configured for Git egress. Default `0` pins validated IPs via `CONNECT <ip>:<port>` (failing closed on air-gapped DNS or proxy IP refusal); `1` explicitly delegates egress DNS/SSRF filtering to the corporate proxy. |
| `EXPORT_ALLOW_REMOTE_ASSETS` | `0` | Refused if truthy in cluster mode (`hot-standby` or `active-active`) unless CDP SSRF interception is active (prevents Chromium SSRF to internal ports/metadata, Req #7). |
| `FOLIO_CLUSTER_LEASE_TTL_MS` | `10000` | `3000..120000` (same bounds as Stage 2). |
| `FOLIO_CLUSTER_RENEW_INTERVAL_MS` | `3000` | `500..floor(TTL/2)`. |
| `FOLIO_CLUSTER_LEASE_MARGIN_MS` | `1500` | `250..(TTL - renew - 250)`. |
| `FOLIO_CLUSTER_HANDOVER_TIMEOUT_MS` | `25000` | `2000..120000`. |
| `FOLIO_CLUSTER_PDF_MAX_CONCURRENT` | `2` | Integer `1..32`: max cluster-wide concurrent Chromium PDF renders via PG session advisory lock slots (max 1 local Chromium per pod). |

**Zero fallback on missing mTLS:** If any of `FOLIO_CLUSTER_MTLS_CA`, `FOLIO_CLUSTER_MTLS_CERT`, or `FOLIO_CLUSTER_MTLS_KEY` is missing, unreadable, expired, or fails CA verification, `active-active` refuses to start. Plain HTTP or body-hash fallback is never permitted (Req #1, Dec 17 update).

**Safe Certificate Rotation Order (zero-restart with cert-manager):**
On `SIGHUP` or periodic mtime check (every 60 s), when new valid CA/cert/key files are detected with `newFp !== currentFp`:
1. **Publish first in PostgreSQL:** `UPDATE cluster_pods SET prev_cert_fp = cert_fp, cert_fp = $newFp, cert_rotated_at = now() WHERE id = $me` and emit `NOTIFY folio_bus, '{"type":"invalidate","kind":"pod-cert","key":"<me>"}'`.
2. **Swap TLS server context:** `tlsServer.setSecureContext({ ca, cert, key })` (inbound peers immediately trust `newFp` via PG/bus, and both `cert_fp` and `prev_cert_fp` are accepted symmetrically during a 5-minute grace window!).
3. **Recycle outbound agents:** Replace outbound per-peer `https.Agent` instances (with `maxCachedSessions: 0` so TLS session resumption never bypasses `checkServerIdentity`), draining old keep-alive sockets within 60 s (well before the 5-minute `prev_cert_fp` grace window expires) so no keep-alive socket ever presents an expired `prev_cert_fp` and triggers `401`.

---

## 2. Database Schema (`db/migrations/080_cluster_active_active.sql`)

Forward-only migration building directly on `078_cluster_hot_standby.sql` and `079_cluster_mutation_sources.sql` (`119ee11`, which added `source_space` / `source_path` and `op = 'swap'` to `page_inflight_writes`). **Invariant:** No `pod_id` column carries a foreign key to `cluster_pods`, so the sweeper can delete expired pod rows once their resources are clean.

```sql
-- 1. Extend cluster_pods with cluster mode, outdated flag, internal address, and leaf cert pinning
ALTER TABLE cluster_pods
  ADD COLUMN IF NOT EXISTS cluster_mode    text NOT NULL DEFAULT 'hot-standby',
  ADD COLUMN IF NOT EXISTS outdated        boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS addr            text,
  ADD COLUMN IF NOT EXISTS cert_fp         text,
  ADD COLUMN IF NOT EXISTS prev_cert_fp    text,
  ADD COLUMN IF NOT EXISTS cert_rotated_at timestamptz;

-- 2. Per-space ownership table (replaces global cluster_instance_lease in active-active)
CREATE TABLE IF NOT EXISTS space_owners (
  space_slug   text PRIMARY KEY,
  pod_id       text,
  term         bigint NOT NULL DEFAULT 0,
  claimed_at   timestamptz,
  released_at  timestamptz
);
CREATE INDEX IF NOT EXISTS space_owners_pod_idx ON space_owners (pod_id) WHERE pod_id IS NOT NULL;

-- Seed existing spaces' term >= every Stage 2 term source
INSERT INTO space_owners (space_slug, pod_id, term)
SELECT s.slug, NULL, GREATEST(
  COALESCE((SELECT term FROM cluster_instance_lease WHERE id = 1), 0),
  COALESCE((SELECT MAX(lease_term) FROM page_file_generations WHERE space_slug = s.slug), 0),
  COALESCE((SELECT MAX(lease_term) FROM page_inflight_writes WHERE space_slug = s.slug), 0),
  COALESCE((SELECT MAX(lease_term) FROM cluster_accepted_hashes WHERE space_slug = s.slug), 0)
)
FROM spaces s
ON CONFLICT (space_slug) DO NOTHING;

-- 3. Space creation reservation, deletion state, PG-backed conflict summary, scan report, and public site meta
ALTER TABLE spaces
  ADD COLUMN IF NOT EXISTS creating              boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS deleting              boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS origin                text,
  ADD COLUMN IF NOT EXISTS creating_pod_id       text,
  ADD COLUMN IF NOT EXISTS creating_dir_owned    boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS creating_abandoned_at timestamptz,
  ADD COLUMN IF NOT EXISTS git_conflicts         jsonb,
  ADD COLUMN IF NOT EXISTS last_scan_report      jsonb,
  ADD COLUMN IF NOT EXISTS public_site_meta      jsonb;

-- 4. PG-indexed SEO / unlisted flags on pages_index (NULLABLE: NULL = fail-closed unlisted+noindex until post-080 scan!)
ALTER TABLE pages_index
  ADD COLUMN IF NOT EXISTS seo_unlisted    boolean,
  ADD COLUMN IF NOT EXISTS seo_title       text,
  ADD COLUMN IF NOT EXISTS seo_description text,
  ADD COLUMN IF NOT EXISTS seo_image       text;

-- 5. Durable crash-safe trash restore, delete & purge claim (both space and non-space/page restores)
ALTER TABLE trash_items
  ADD COLUMN IF NOT EXISTS restoring_by_pod      text,
  ADD COLUMN IF NOT EXISTS claim_op              text, -- 'delete' | 'purge' | 'restore' (written and cleared atomically with restoring_by_pod)
  ADD COLUMN IF NOT EXISTS restoring_target_slug text,
  ADD COLUMN IF NOT EXISTS restoring_target_rel  text,
  ADD COLUMN IF NOT EXISTS restoring_actor_id    text;
CREATE INDEX IF NOT EXISTS trash_items_restoring_pod_idx
  ON trash_items (restoring_by_pod) WHERE restoring_by_pod IS NOT NULL;
-- trash_items.kind is doc|board|table|pdf|office|form|canvas|base|artifact|folder|space (051_page_kind_artifact.sql):
-- every non-space entry uses kind <> 'space'.
CREATE INDEX IF NOT EXISTS trash_items_pending_page_restore_idx
  ON trash_items (space_slug) WHERE kind <> 'space' AND restoring_target_rel IS NOT NULL;

-- 6. Cross-pod pageIdClaims (matches storage.ts claimPageId(abs, id) / takeIdClaim(abs))
CREATE TABLE IF NOT EXISTS page_id_claims (
  space_slug  text NOT NULL,
  rel_path    text NOT NULL,
  page_id     text NOT NULL UNIQUE,
  pod_id      text NOT NULL,
  claimed_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (space_slug, rel_path)
);
CREATE INDEX IF NOT EXISTS page_id_claims_pod_idx ON page_id_claims (pod_id);

-- 7. Cross-pod auditability (response.md security note)
ALTER TABLE audit_log
  ADD COLUMN IF NOT EXISTS client_ip text,
  ADD COLUMN IF NOT EXISTS pod_id    text;

-- 8. Ephemeral cross-pod operational state needed by Stage 3 routes (UNLOGGED: zero WAL overhead)
CREATE UNLOGGED TABLE IF NOT EXISTS cluster_rate_limits (
  bucket      text NOT NULL,
  key         text NOT NULL,
  window_end  timestamptz NOT NULL,
  hits        integer NOT NULL DEFAULT 1,
  PRIMARY KEY (bucket, key, window_end)
);
CREATE INDEX IF NOT EXISTS cluster_rate_limits_expiry_idx ON cluster_rate_limits (window_end);

CREATE UNLOGGED TABLE IF NOT EXISTS cluster_print_tickets (
  ticket      text PRIMARY KEY,
  payload     jsonb NOT NULL,
  expires_at  timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS cluster_print_tickets_expiry_idx ON cluster_print_tickets (expires_at);

CREATE UNLOGGED TABLE IF NOT EXISTS cluster_import_jobs (
  id          text PRIMARY KEY,
  user_id     text NOT NULL,
  pod_id      text,
  status      jsonb NOT NULL,
  updated_at  timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS cluster_import_jobs_expiry_idx ON cluster_import_jobs (expires_at);

CREATE UNLOGGED TABLE IF NOT EXISTS cluster_space_import_progress (
  id          text PRIMARY KEY,
  user_id     text NOT NULL,
  progress    jsonb NOT NULL,
  updated_at  timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS cluster_space_import_progress_expiry_idx ON cluster_space_import_progress (expires_at);
```

### Bidirectional Stage 2 ↔ Stage 3 `term` Continuity Invariant

Stage 2's late-write tables (`page_file_generations`, `page_inflight_writes`, `cluster_accepted_hashes`) compare `lease_term` monotonically per `(space_slug, rel_path)`. Both modes MUST compute their next term strictly above **all** sources:

1. **Stage 3 (`active-active`) `space_owners` claim & creation** (§3.2 `INSERT ... DO NOTHING` -> `FOR UPDATE` -> `UPDATE`, and `createSpace` / `createSpaceFromRepo` upsert onto any preserved `space_owners` row):
   ```sql
   GREATEST(
     COALESCE(space_owners.term, 0),
     COALESCE((SELECT term FROM cluster_instance_lease WHERE id = 1), 0),
     COALESCE((SELECT MAX(lease_term) FROM page_file_generations WHERE space_slug = $1), 0),
     COALESCE((SELECT MAX(lease_term) FROM page_inflight_writes WHERE space_slug = $1), 0),
     COALESCE((SELECT MAX(lease_term) FROM cluster_accepted_hashes WHERE space_slug = $1), 0)
   ) + 1
   ```
2. **Stage 2 (`hot-standby`) `cluster_instance_lease` claim** (updated in `server/cluster/coordinator.ts` alongside Stage 3):
   ```sql
   SET term = GREATEST(
     cluster_instance_lease.term,
     COALESCE((SELECT MAX(term) FROM space_owners), 0),
     COALESCE((SELECT MAX(lease_term) FROM page_file_generations), 0),
     COALESCE((SELECT MAX(lease_term) FROM page_inflight_writes), 0),
     COALESCE((SELECT MAX(lease_term) FROM cluster_accepted_hashes), 0)
   ) + 1
   ```
3. **`deleteSpace` never deletes the `space_owners` row:** it clears ownership (`UPDATE space_owners SET pod_id = NULL, released_at = now() WHERE space_slug = $1 AND pod_id = $2 AND term = $3`) so recreating the same slug later keeps its monotonic `term`.

---

## 3. Pod Lease, Version Gate, Per-Space Ownership, Drain & Sweeper

### 3.1 Pod Lease, Mode Lock, Pre-080 Upgrade Bootstrap & Version Gate

- **Pre-080 upgrade bootstrap (explicit two-path rule):**
  - **Path A — Rolling upgrade from Stage 2 (`078`/`079`) to a Stage 3 binary while still in `FOLIO_CLUSTER_MODE=hot-standby`:** Before `080` is applied, `cluster_pods` lacks `cluster_mode`, `outdated`, `addr`, and `cert_fp`, and `space_owners` does not exist. The new binary checks `schema_migrations` (or catches `42703 undefined_column`), registers using `078` columns only, and uses Stage 2's existing **`waitForOlderLeader`** handshake (waiting until `cluster_instance_lease` is released by the old `078`/`079` leader — never querying `outdated` or `space_owners` before `080`!) before running `withBootLock` migrations (`080`). Once `080` commits, it populates `cluster_mode = 'hot-standby'` and operates normally.
  - **Path B — Switching from `hot-standby` to `active-active` (full stop enforced in code — checking BOTH `cluster_pods` AND `cluster_instance_lease` inside `registerPod()`!):** Every mode-coexistence check runs directly inside **`registerPod()`** BEFORE inserting into `cluster_pods` (covering boot at `server/index.ts:562` AND all re-registrations at `coordinator.ts:320, 530`!), AND any post-registration boot/migration refusal runs the `stopNotHolding()` cleanup sequence (`coordinator.ts:563-570`: `clearTimers()` → `await renewInFlight` → `deregister()` → `dropClient()`) before exiting so a refused pod never leaves a live `cluster_pods` row that blocks claims in the active cluster. Under `withBootLock`, an `active-active` pod checks **both** tables (catching `42P01` only when `078` has not yet been applied on a fresh database):
    1. **Instance lease check (even if the Stage 2 leader's pod heartbeat expired!):**
       ```sql
       SELECT 1 FROM cluster_instance_lease
       WHERE id = 1 AND holder_pod_id IS NOT NULL AND lease_until > now()
       ```
       If 1 row is returned, boot **refuses immediately** (`cannot start active-active while a Stage 2 instance lease is still live`) — matching Stage 2's invariant (`server/cluster/coordinator.test.ts:214-228`) that an expired `cluster_pods` heartbeat alone never invalidates a live `cluster_instance_lease`.
    2. **Pre-`080` live pod check:** If `080` is not yet applied AND **any** live pre-`080` pod (`lease_until > now() AND fenced_at IS NULL`) exists in `cluster_pods`, boot **refuses immediately** (`cannot start active-active while pre-080 pods are live; stop all pods first or upgrade in hot-standby mode first`).
    3. **Post-`080` symmetric mode check (both directions!):**
       - When `$myMode = 'active-active'`, boot (under `withBootLock`) and every `claimSpace` check **both**:
         ```sql
         SELECT 1 FROM cluster_pods
         WHERE id <> $me AND lease_until > now() AND fenced_at IS NULL AND cluster_mode <> 'active-active'
         LIMIT 1
         ```
         AND `EXISTS (SELECT 1 FROM cluster_instance_lease WHERE id = 1 AND holder_pod_id IS NOT NULL AND lease_until > now())`. If either holds, boot refuses to start and any in-flight claim aborts.
       - **Symmetric `active-active -> hot-standby` guard:** Inside `registerPod()` (before inserting into `cluster_pods`) AND inside `ClusterCoordinator.tryClaim()` and `runClusterBootMigrations()` (`server/cluster/coordinator.ts`), `hot-standby` pods check (WITHOUT `readLivePods()`'s `AND NOT draining` filter!) both `EXISTS (SELECT 1 FROM cluster_pods WHERE id <> $me AND lease_until > now() AND fenced_at IS NULL AND cluster_mode <> 'hot-standby')` AND `EXISTS (SELECT 1 FROM space_owners o JOIN cluster_pods p ON p.id = o.pod_id WHERE p.lease_until > now() AND p.fenced_at IS NULL)` (catching `42703`/`42P01` only pre-`080`). If either holds, `hot-standby` refuses boot (running `stopNotHolding()` if already registered) / aborts claiming `cluster_instance_lease`.
- **Pod lease renewal (preserving Stage 2's expiry guard!):** Runs on `newClusterLeaseClient()` every `renewIntervalMs`:
  ```sql
  UPDATE cluster_pods
  SET lease_until = now() + ($2 || ' milliseconds')::interval
  WHERE id = $1
    AND fenced_at IS NULL
    AND lease_until > now()
  RETURNING lease_until;
  ```
  If 0 rows returned -> immediately call `fencePod('pod_lease_expired')` (a frozen pod can **never** revive an expired lease!). Local monotonic deadline = `sentAtMs + leaseTtlMs - leaseMarginMs`.
- **Readiness (`/readyz`):** `200` iff pod state is `'ready'` (`localDeadlineMs > performance.now()`, not `draining`, not `outdated`, not `fenced`) AND `pgReachable()` succeeds within 2 s; `503` otherwise. `/healthz` and `/api/health` always return `200`.
- **Version gate (`active-active` → `active-active` upgrades, full traffic cut for `outdated` pods!):**
  - When an `active-active` pod sees a live pod in `cluster_pods` with a strictly newer `(code_version, migration_count, max_migration)` or a `schema_migrations` floor higher than its own:
    1. Marks itself `outdated`: sets local state `'outdated'` and `UPDATE cluster_pods SET outdated = true, draining = true WHERE id = $me`.
    2. **Rejects ALL external traffic (including `none` routes!) with `503`** (only `/healthz`, `/api/health`, and `/readyz` stay open) so an old binary can never run SQL against a migrated schema.
    3. Drains all spaces in `ownedSpaces` (§3.3).
  - The newer `active-active` pod waits before running `withBootLock` migrations until **zero** live older pods (`lease_until > now() AND fenced_at IS NULL`) have `outdated = false` OR hold any row in `space_owners`.
  - If the newer pod dies before running migrations (its `lease_until` expires), older pods automatically clear `outdated = false, draining = false` and resume serving.

### 3.2 Per-Space Ownership Claim & Acquisition

When a pod needs to serve an authorized operation for `space` and `resolveLiveOwner(space)` returns `{ status: 'unowned' }`:

0. **Pre-claim active-space existence check on front pod:** Before calling `claimSpace(space)`, verify the space exists and is active (`NOT creating AND NOT deleting` in PG — even for `instance-admin` routes such as `DELETE /api/admin/spaces/:space`!); if missing, `creating = true`, or `deleting = true`, return `404` immediately without claiming or acquiring.

1. **Atomic Claim Transaction (`claimSpace(space)` — deadlock-free, race-free on missing rows, never starves own renew!):**
   - Local guard: abort immediately if local state is not `'ready'` or `localDeadlineMs <= performance.now()`.
   - Per-pod concurrency semaphore: at most `MAX_CONCURRENT_CLAIMS = 8` claim transactions run concurrently per pod so a failover burst never saturates pool connections or lease renewals.
   - Single PostgreSQL transaction pinned to **one session/connection through `COMMIT`** (preserving `119ee11`'s invariant: never reconnect mid-transaction and assert `commit.command === 'COMMIT'`) with `SET LOCAL lock_timeout = '2s'`:
     1. Acquire **shared** boot lock: `SELECT pg_try_advisory_xact_lock_shared(BOOT_LOCK_ID_SQL)`. If `false` -> rollback & retry/503.
     2. **Ensure row exists before locking (closes concurrent-insert steal race!):**
        `INSERT INTO space_owners (space_slug, pod_id, term) VALUES ($space, NULL, 0) ON CONFLICT (space_slug) DO NOTHING;`
     3. **Lock `space_owners` FIRST** (before locking `$me`, so a 2 s lock wait here NEVER blocks `$me`'s own `UPDATE cluster_pods` heartbeat renew!):
        `SELECT pod_id, term FROM space_owners WHERE space_slug = $space FOR UPDATE;`
     4. **Verify prior owner (if any) is dead:**
        If `pod_id IS NOT NULL`, run `SELECT lease_until > now() AND fenced_at IS NULL AS live FROM cluster_pods WHERE id = $oldPod FOR SHARE;`. If `live` is true -> rollback and return `{ won: false, ownerPodId: $oldPod }`.
     5. **Transactional schema, version & mode gate:**
        - Read `schema_migrations` (`COUNT(*), MAX(name)`); rollback & abort if `appliedFloor > myVersion`.
        - Check `NOT EXISTS (SELECT 1 FROM cluster_instance_lease WHERE id = 1 AND holder_pod_id IS NOT NULL AND lease_until > now())` (refuses claims while any Stage 2 instance lease is live, even if its `cluster_pods` heartbeat expired!) AND `NOT EXISTS (SELECT 1 FROM cluster_pods WHERE id <> $me AND lease_until > now() AND fenced_at IS NULL AND (cluster_mode <> 'active-active' OR is_newer_version))`; rollback & abort if either fails.
     6. **Lock and verify candidate pod (`$me`) LAST** (held only for microseconds right before commit — zero wait after it!):
        `SELECT 1 FROM cluster_pods WHERE id = $me AND lease_until > now() AND fenced_at IS NULL AND NOT draining AND NOT outdated FOR SHARE;`
        If 0 rows -> rollback & abort.
     7. **Compute monotonic `nextTerm` across all 5 sources (§2) and update the already-locked row:**
        ```sql
        UPDATE space_owners
        SET pod_id = $me,
            term = GREATEST(
              space_owners.term,
              COALESCE((SELECT term FROM cluster_instance_lease WHERE id = 1), 0),
              COALESCE((SELECT MAX(lease_term) FROM page_file_generations WHERE space_slug = $space), 0),
              COALESCE((SELECT MAX(lease_term) FROM page_inflight_writes WHERE space_slug = $space), 0),
              COALESCE((SELECT MAX(lease_term) FROM cluster_accepted_hashes WHERE space_slug = $space), 0)
            ) + 1,
            claimed_at = now(),
            released_at = NULL
        WHERE space_slug = $space
        RETURNING term;
        ```
     8. Commit transaction.
2. **Per-space acquisition (single-flight per `space`, abortable via `AbortController`):**
   - Held in `acquiringSpaces: Map<string, Promise<OwnedSpace>>`; local state for `space` is `'acquiring'` (allowed by `spaceFs`, `spaceTx`, and `LIVE_SQL`).
   - Steps (reusing Stage 2's `server/cluster/recovery.ts`, scoped to one space):
     1. Evict any stale local caches for `space` (`rootPathCache`, `lightFootprintCache`, `derivedIdCache`, `indexOnlyOrphanClaims`, `spaceAppearanceCache`, public site cache).
     2. Load space row from PG (`root_path`, `light_footprint`, `status`, `creating`, `deleting`). If the row is **missing**, `creating = true`, or `deleting = true`, abort acquisition immediately and release `space_owners` (never scan a `creating = true` clone/restore dir or a `deleting = true` space!).
     3. **Interrupted `deleteSpace` check & empty-dir-with-full-index safety guard:**
        - **First (regardless of whether `pages_index` has 0 rows or > 0 rows!):** if `creating = false` and `REPOS_DIR/<space>` is missing or empty, check whether a `trash_items` row (`kind = 'space'`, matching `space` slug, **`claim_op = 'delete'`**, `restoring_target_slug IS NULL`, AND `restoring_by_pod IS NOT NULL` pointing to a dead pod — unambiguously distinguishing an interrupted `deleteSpace` from a finished delete, a `backfill.ts` legacy collision, a dead `purge`, or a dead `restore`!) already has its moved files on disk in `data/.trash`: if so, the prior owner crashed between `moveSpaceToTrash` and `spaces.deleting = true`; set `spaces.deleting = true` + `trash_items.restoring_by_pod = NULL, claim_op = NULL` and abort acquisition (the PG-only sweeper finishes chunked PG deletion!). Without `claim_op = 'delete'` held by a dead pod, fall through to the broken-mount guard below and never delete `pages_index`/`ydoc_state`!
        - **Conversely, if `REPOS_DIR/<space>` IS present and intact:** clean up any orphaned unmoved `trash_items` row (`kind = 'space'`, matching `space`, `claim_op = 'delete'`, `restoring_target_slug IS NULL`, `restoring_by_pod` dead, `deleting = false`) whose `trash_path` was never created (crash before `moveSpaceToTrash`), keeping the sweeper 100% PG-only and preventing premature purge!
        - **Broken-mount guard:** otherwise, if `creating = false`, `pages_index` has `> 0` rows for `space`, and `REPOS_DIR/<space>` is missing or empty, **refuse acquisition** with a critical error (prevents a broken mount from running `git init` + wiping `pages_index`!).
     4. Reconcile prior terms' `page_inflight_writes` for `space` (`reconcileInflightWritesOnAcquire(space, term)`), including `119ee11`'s `restoreParkedBundles(term, space)` for interrupted `op = 'swap'` bundle directory swaps before interpreting missing files as deletions.
     5. Run `recoverSpaceGit(space)` (init only if new/empty-index, quarantine stale `.lock`, abort `MERGE_HEAD`, restore `.git/folio-held`).
     6. **Prepare any interrupted non-space restores BEFORE scanning (keep `trash_items` rows until step 7 commits!):**
        - Query `SELECT * FROM trash_items WHERE kind <> 'space' AND space_slug = $space AND restoring_target_rel IS NOT NULL` (only the space owner restores its pages/folders, so ANY row seen during acquisition is orphaned even if the sweeper has not run yet!).
        - For each row, atomically take over `UPDATE trash_items SET restoring_by_pod = $me, claim_op = 'restore' WHERE id = $1`. On any error in step 6 or step 7, release `UPDATE trash_items SET restoring_by_pod = NULL, claim_op = NULL WHERE id = ANY($claimedIds) AND restoring_by_pod = $me` in `catch` so the row is never stuck at `409`!
        - **Check BOTH pairs (`srcAbs`/`destAbs` and optional child dir `srcChildDirAbs`/`destChildDirAbs`, `service.ts:489-498`) BEFORE the first rename:**
          - **Primary pair (`srcAbs`/`destAbs`):** conflict if BOTH exist OR NEITHER exists.
          - **Optional child-dir pair (`srcChildDirAbs`/`destChildDirAbs`):** conflict ONLY if BOTH exist (`NEITHER exists` is the normal case for a leaf page without children — nothing to move!).
          - Only move a pair when `src` exists in `data/.trash` and `dest` does not. On any conflict, **do NOT overwrite**, log an error, release `restoring_by_pod = NULL, claim_op = NULL`, and keep the `trash_items` row (not added to `resumedTrashIds`).
          - **Fail-closed partial-destination rule:** Even if one pair hit a conflict (e.g. parent file already at `destAbs` while child dir conflicted) and the row is kept, whenever **any** file of the item is already at `destAbs`/`destChildDirAbs`, **still** compute and merge its `RestoredAccess` into `mergedRestoredAccess` so step 7 can NEVER index a restricted page without its access rules!
        - Replay `claimPageId` / `claimTrashedIds` (`service.ts:483-486`), restore sidecars, and call `resolveRestoredAccess(row, space, actorFrom(row.restoring_actor_id), restoredPathMapper(row, row.restoring_target_rel))` (using `restoredPathMapper(row, destRel)` from `server/trash/service.ts`). If `restoring_actor_id` was deleted, pick a deterministic concrete `uuid NOT NULL` fallback owner for `page_access.owner_id`: the oldest active (`disabled = false`) admin of the space, else the oldest active instance admin (`is_admin = true`); if no active admin exists at all, fail closed by aborting space acquisition before step 7 (keeping the `trash_items` row, releasing `restoring_by_pod = NULL, claim_op = NULL`, and never running step 7 scan on an unprotected page!).
        - **Merge** every returned `RestoredAccess` (`{ byId, byPath }`) into `mergedRestoredAccess` and collect fully reconciled `resumedTrashIds` — **do NOT delete `trash_items` yet!**
     7. **Scan with merged `RestoredAccess`, THEN delete resumed `trash_items`:**
        - Call `scanSpaceForBoot(space, { signal, restoredAccess: mergedRestoredAccess })` (extended signature passes `restoredAccess` to `scanSpace` / `reconcileRestoredAccess` so every page ID and `byId`/`byPath` `page_access` rule is written atomically during indexing; `INDEX_META_VERSION` bumped in `shared/contracts.ts` so existing pages re-index `seo_unlisted`, `seo_title`, `seo_description`, `seo_image`; updates `spaces.last_scan_report`, `spaces.public_site_meta`).
        - **Only AFTER step 7 commits:** `DELETE FROM trash_items WHERE id = ANY($resumedTrashIds) AND restoring_by_pod = $me`.
        - A second crash during step 7 scan leaves `trash_items` intact so the next owner replays both `claimPageId` and `RestoredAccess` cleanly!
     8. Start per-space periodic Git fetch timer (`gitSync.startPeriodicFetchForSpace(space)`) and register space cleanup callbacks in `PodRegistry`.
     9. Transition `space` to `'owned'` in `ownedSpaces: Map<string, OwnedSpace>` (`{ space, podId, term, generation, state: 'owned' | 'draining', inFlight: number }`).
     10. Emit `NOTIFY folio_bus, '{"type":"owner","space":"<slug>","podId":"<id>","term":<n>}'`.
   - If the pod loses its lease or starts draining mid-acquisition: abort `signal`, roll back partial space registrations, release `space_owners` (only if still holding `pod_id = $me AND term = $term` and unfenced), and throw `AcquisitionAborted`.
   - **Boot change:** In `active-active`, pods do **not** run a boot scan over all spaces. Under `withBootLock` they run only: migrations, `syncEnvProviders`, `prepareSpacesRegistry` (honoring durable markers: `registerReposOnBoot` queries raw `spaces` — active rows `NOT creating AND NOT deleting` push to `registered`, whereas `creating OR deleting` rows and `trash_items.restoring_target_slug` dirs `continue` **without** pushing to `registered`!), `importJsonIfNeeded`, `backfillTrashFromDisk`, `cleanupCodexRunRoot`, and pod registration. Spaces are acquired lazily on first authorized request. *(Cleanup of abandoned `creating = true` markers in other modes — per §7 #12: in `off`, runs under `withBootLock` right before `prepareSpacesRegistry()` at `server/index.ts:412` ONLY for rows already marked `creating_pod_id IS NULL AND creating_abandoned_at IS NOT NULL`; in `hot-standby`, NEVER under `withBootLock` — `runClusterBootMigrations` is PG-only per `coordinator.ts:682` — instead `runSweeperOnce` runs step 4 and the active leader reconciles abandoned rows inside `acquireAllSpaces()` right before `storage.prepareSpacesRegistry()` at `recovery.ts:149` using its already-held `cluster_instance_lease` without calling `claimSpace` or `spaceTx`, logging per-slug errors without aborting acquisition!)*

### 3.3 Per-Space Graceful Handover (Drain)

Triggered per space on `SIGTERM`, version-gate step-down, or `deleteSpace`:

1. Set `owned.state = 'draining'` (new **internal relayed** requests answer `421 Misdirected Request`; direct external requests hitting the draining pod are retried/relayed or answered `503 Retry-After`, **never** leaking `421` to external clients; `noteActivity(space)` becomes a no-op) and stop `space`'s Git fetch & quiet timers. **Note:** `spaceFs`, `spaceTx`, and `LIVE_SQL` explicitly allow local `'draining'` state (matching Stage 2's `LEASE_HOLDING_STATES`) so steps 3–4 and `deleteSpace` execute cleanly!
2. Await in-flight requests/jobs for `space` (`inFlight === 0`, excluding the deleting request itself during `deleteSpace`), any in-flight `performSync(space)`, and `collab.seedingPromises` for `space` (bounded by `handoverTimeoutMs`; space mutex not held yet).
3. Enter `runWithSpaceContext({ space, term: owned.term, generation: owned.generation })` for steps 3–4 (drain runs outside HTTP requests on `SIGTERM` / version-gate!). Stop incoming room edits first (preserving `119ee11`'s pre-flush cutoff), mark all Yjs rooms of `space` `closing`, cancel their debounced writers and await in-flight persists, close their WebSockets (`1012 Service Restart`), persist each dirty room once (`collab.flushSpace(space)`) without triggering `maybeAutoRenameSlug`, and await any already-started slug renames. Also preserve `119ee11`'s HTTP request admission-generation pinning (`withLeaseGeneration`) per owned space generation.
4. Acquire `withLocalSpaceMutex(space)` then `withGitSpaceLock(space)` (fixed lock order `localMutex -> gitLock`, excluding both space mutations and `performSync`/`commitNow`); call the exported `gitSync.commitVerified(space, dir, 'folio:update', authorFor(space))` (`server/gitSync.ts:123-126`, which wraps `git.commitAll` in `lateWrite.commitAllVerified`, with **no push** — next owner pushes). Never bypass `commitVerified` with a direct `git.commitAll` call: a late rename landing during staging is caught, repaired, and rebuilt before handover so the next owner can never push stale bytes. If `commitVerified` throws, log the error (matching `gitSync.ts:119`) and still proceed to steps 5–6 so ownership is never leaked; then call `lateWrite.flushPendingRetries(space, remainingMs)` (matching Stage 2 `server/index.ts:486`). During `deleteSpace`, skip step 4 if the repo directory is not a valid Git repo.
5. Evict `space` from `docs`, `writers`, `seededDocs`, `seedingPromises`, `rootPathCache`, `lightFootprintCache`, `page_id_claims` (DB rows for `(space, podId)`), and `ownedSpaces`.
6. Execute `UPDATE space_owners SET pod_id = NULL, released_at = now() WHERE space_slug = $1 AND pod_id = $2 AND term = $3`, and publish `owner(space)` hint on `folio_bus`.

**`deleteSpace` (and `deletePage` on a space root):**
1. Runs drain steps 1–4 while keeping ownership (`owned.state = 'draining'`).
2. Inserts the `trash_items` row **already claimed** (`restoring_by_pod = $me, claim_op = 'delete'`, preventing any concurrent `purge` on another pod from touching the row before files arrive!), then executes `spaceFs.moveSpaceToTrash(space, trashAbs)`. Once `moveSpaceToTrash` succeeds, deletion is irreversible — never rolled back!
3. Immediately after `moveSpaceToTrash` succeeds, runs a short `spaceTx`: `UPDATE spaces SET deleting = true WHERE slug = $1` AND `UPDATE trash_items SET restoring_by_pod = NULL, claim_op = NULL WHERE id = $trashId AND restoring_by_pod = $me`.
4. **Chunked cascade delete (prevents `statement_timeout` & long `FOR SHARE` holds):** Deletes `pages_index`, `ydoc_state`, `space_files`, `page_links`, `page_tags`, `page_headings`, `page_blocks`, `artifact_state`, `page_text_backups`, `page_change_history` in batches of 500 rows via short `spaceTx` calls (each `< 1 s`, well below `leaseTtlMs`!), followed by the final `spaceTx(space, () => DELETE FROM spaces WHERE slug = $1)`.
5. Runs steps 5–6 (keeps `space_owners` row with `pod_id = NULL` to preserve monotonic `term`!).
6. **Interrupted `deleteSpace` recovery:**
   - Crash *before* `moveSpaceToTrash`: `spaces.deleting` is still `false` and `REPOS_DIR/<slug>` is intact; sweeper does **NOT** touch `data/.trash` and leaves `restoring_by_pod` claimed ONLY on interrupted deletions (`kind = 'space' AND claim_op = 'delete' AND restoring_target_slug IS NULL AND EXISTS (SELECT 1 FROM spaces s WHERE s.slug = trash_items.space_slug AND NOT s.creating AND NOT s.deleting)` — never on dead `purge` or `restore` claims!) so the next space acquisition (§3.2 step 3) reconciles it cleanly once `REPOS_DIR/<slug>` is verified intact.
   - Crash *between* `moveSpaceToTrash` and step 3 (`deleting = true`): next acquisition (§3.2 step 3, even for an empty space with 0 indexed pages!) sees `REPOS_DIR/<slug>` absent + `claim_op = 'delete'` dead claim + moved files in `data/.trash`, sets `spaces.deleting = true` + `restoring_by_pod = NULL, claim_op = NULL`, and hands off to the PG-only sweeper.
   - Crash *after* step 3 (`spaces.deleting = true`): `listSpaces`/`getSpaceInfo`/acquisition all skip `deleting = true` spaces; the **100% PG-only sweeper** claims `space_owners` first, finishes chunked PG deletion in `spaceTx`, and releases `space_owners` (never touches `data/repos`!).

**`SIGTERM` pod shutdown:**
1. Set pod state `draining` (`/readyz` -> `503`), `UPDATE cluster_pods SET draining = true WHERE id = $1` (refuses all new space claims).
2. Drain all spaces in `ownedSpaces` concurrently (max 4 in parallel, within `handoverTimeoutMs`).
3. Close public listener and internal mTLS listener (after relayed in-flight calls drain or timeout).
4. Walk `PodRegistry` for remaining pod-bound resources (assistant runs, Codex runs/logins, warm slots, timers, local `/events` sockets with `1012`).
5. Stop renew timer, await in-flight renew, expire own pod lease (`UPDATE cluster_pods SET lease_until = now() WHERE id = $1`), exit cleanly. If drain exceeds `handoverTimeoutMs`, run bounded local fence cleanup and `process.exit(1)`.

### 3.4 Fencing, Sweeper & Single-Runner Periodic Jobs

- **`fencePod(reason)`:** Same fail-closed discipline as Stage 2: synchronously flips local state to `'fenced'` and zeroes `localDeadlineMs = 0`; drops `ownedSpaces` without persisting rooms, cancels all writers/retry timers, closes collab and `/events` sockets (`1012`), kills all tracked Git process groups, aborts assistant/Codex runs & `creating` reservations, discards `lateWrite` retries, clears all per-space caches; re-registers under a **fresh UUID `pod_id`** with exponential backoff (500 ms -> 15 s).
- **Single-runner periodic jobs:** Every cluster-wide background job (`sweeper`, `verification.ts` review reminders, `collab.ts` text-backup pruning, `assistant/runs.ts` maintenance timer) acquires its own **64-bit schema-scoped** non-blocking session advisory lock `pg_try_advisory_lock(hashtextextended('folio-job:' || $name || ':' || COALESCE(current_schema(), ''), 0))` (same 64-bit pattern as `BOOT_LOCK_ID_SQL` in `server/bootLock.ts:21`) on a dedicated `PoolClient` (released in `finally`) on every tick so at most one pod runs each job at a time (and parallel test schemas on one PG never block each other!).
- **Sweeper (`server/cluster/sweeper.ts`):**
  - Identifies dead pods: `cluster_pods` rows where `lease_until <= now() OR fenced_at IS NOT NULL` (plus orphan `pod_id`s in resource tables with no live row in `cluster_pods`).
  - **100% PG-only — NEVER reads or deletes anything under `data/repos`:**
    1. Marks `ai_runs` with `status = 'running'` and dead `pod_id` as `status = 'error'`.
    2. Clears `space_owners.pod_id = NULL, released_at = now()` for dead `pod_id`s and publishes `owner(space)` hints.
    3. Deletes `page_id_claims` rows for dead `pod_id`s.
    4. Detaches dead creators WITHOUT deleting `creating = true` rows:
       - For `spaces` rows where `creating = true`, `creating_pod_id` is dead, and referenced by `trash_items.restoring_target_slug`: sets `UPDATE spaces SET creating_pod_id = NULL WHERE slug = $1 AND creating = true AND creating_pod_id = $deadPod` (**without** setting `creating_abandoned_at` — the restore stays resumable, `reconcileAbandonedCreations` ignores it, and step 8 can cleanly purge the dead `cluster_pods` row!).
       - For all other `spaces` rows where `creating = true` and `creating_pod_id` is dead: sets `UPDATE spaces SET creating_pod_id = NULL, creating_abandoned_at = COALESCE(creating_abandoned_at, now()) WHERE slug = $1 AND creating = true AND creating_pod_id = $deadPod`. Keeping the `spaces` row (`creating = true`) as a durable PG marker guarantees `registerReposOnBoot` (`server/storage.ts:873-912`) never mistakes a half-cloned directory for a newly dropped folder on restart. Disk cleanup happens strictly in a separate owner-side reconciler (§7 item 12) that claims `space_owners`, deletes `REPOS_DIR/<slug>` via `spaceFs` **first**, and deletes the `spaces` row only after disk removal succeeds.
    5. Clears `trash_items.restoring_by_pod = NULL, claim_op = NULL` for dead `pod_id`s (**preserving** `restoring_target_slug` and `restoring_target_rel`!), **except** rows matching an interrupted `deleteSpace`:
       `kind = 'space' AND claim_op = 'delete' AND restoring_target_slug IS NULL AND EXISTS (SELECT 1 FROM spaces s WHERE s.slug = trash_items.space_slug AND NOT s.creating AND NOT s.deleting)`
       (so dead `purge` claims and dead `restore` claims — including before `restoring_target_slug` is written, on both original and `-restored` slugs — ALWAYS have their `restoring_by_pod`/`claim_op` cleared by the sweeper, while interrupted `deleteSpace` rows wait for §3.2 step 3!).
    6. Finishes orphaned `spaces WHERE deleting = true` rows (after claiming `space_owners` first; never touches `data/repos`!).
    7. Purges expired rows from `cluster_rate_limits`, `cluster_print_tickets`, `cluster_import_jobs`, `cluster_space_import_progress`.
    8. Deletes `cluster_pods` rows only once zero live references remain in `space_owners`, `ai_runs (running)`, `spaces (creating_pod_id)`, `trash_items (restoring_by_pod)`, and `page_id_claims`.

---

## 4. The Three Fencing Choke Points

**Core invariant:** A pod that does not currently own `space` (in state `'owned' | 'acquiring' | 'draining'` with a valid monotonic deadline and matching `AsyncLocalStorage` context) **never** reads or writes `data/repos/<space>`, **never** runs `git` in `data/repos/<space>`, and **never** mutates a disk-derived PostgreSQL row of `space`.

### 4.1 Choke Point 1 — `server/cluster/spaceFs.ts` (Disk Access)

- **Single gateway** for every filesystem operation under `REPOS_DIR`, including streaming reads: `readFile`, `openRead`, `createReadStream`, `writeFileAtomic`, `writeFileAtomicExclusive`, `rename`, `copyFile`, `rm`/`unlink`, `mkdir`, `readdir`, `lstat`/`stat`, `realpath`, `moveSpaceToTrash`.
- Every call maps `absPath -> spaceSlug` via `resolveRepoRelPath(abs)` / `isUnderOrEqualRepoRoot(abs)` and enforces **three runtime checks**:
  1. **No disk I/O inside `spaceTx`:** Throws immediately if `txClientAls` currently holds an open transaction (prevents `lateWrite.ts` transaction mixing and long PG locks!).
  2. **Ownership check:** `spaceSlug` is in local `ownedSpaces` (`'owned' | 'draining'`) or `acquiringSpaces` (`'acquiring'`) with `localDeadlineMs > performance.now()`. On failure -> throws `SpaceOwnershipLostError` (NEVER swallowed by callers!).
  3. **AsyncLocalStorage context check (`spaceContextAls`):**
     - `none` -> allows **zero** spaces (accidental repo disk touches fail single-process route tests immediately!).
     - `space = S` -> allows **only** `S`.
     - `creating` -> allows **only** the slug reserved by `reserveCreatingSpace()` after the reservation transaction commits (or claimed by `reconcileAbandonedCreations()` for disk cleanup of an abandoned `creating = true` reservation).
     - Detached work (`runImportJob`, timers, acquisition scans, persist writers, drain steps 3–4, `reconcileAbandonedCreations`) MUST enter `runWithSpaceContext({ space, term, generation })` explicitly and never inherit an HTTP request's ALS store.
- **Stage 2 late-write integration (`server/cluster/index.ts` & `server/cluster/lateWrite.ts`):**
  - **`isClusterMode()`, pod-level `getHeldPodLease()`, and per-space `getHeldLease(space)` / `requireLease(space)` (mandatory wiring!):**
    - `cluster.isClusterMode()` (`server/cluster/index.ts:33-35`) MUST return `true` for **both** `'hot-standby'` AND `'active-active'` (never `'hot-standby'`-only, otherwise `lateWrite.ts` silently degrades to plain `fs.readFile` / `commit()`!).
    - **Pod-level vs space-level lease & generation separation:**
      - `cluster.getHeldPodLease()` (or `getHeldLease()` with no `space`): returns the live pod lease in `active-active` (used by pod-level guards: `httpGate.ts:27`, `collab.ts:4761` before page resolution, `notifications/socket.ts:159`, `assistant/runs.ts:116,319,501,536`) and the singleton instance lease in `hot-standby`.
      - `cluster.getHeldLease(space)` / `lateWrite.requireLease(space)`: resolves the per-space held lease `{ podId, term, generation }` in `active-active` (accepting local `'acquiring' | 'owned' | 'draining'` states and matching `spaceContextAls`'s per-space `generation`, kept strictly separate from `httpGate.ts:42`'s pod-level admission generation so the two counters never collide!) and the singleton instance lease in `hot-standby`. Used by all space-level callers: `lateWrite.ts` (`readRepoBytes`, `writeFileAtomic` hook, `repairIfStaleLateWrite`, `commitAllVerified`, `beforePush`, `flushPendingRetries`), `spaceWrites.ts:19`, `gitSync.ts:130,216,344`, and `collab.ts:1369,3534` (plus `collab.ts` after `entry.space` is resolved).
      - `server/index.ts:203` (`readiness()`), `:384`, and `:612` dispatch explicitly on `clusterConfig.mode` (`'off' | 'hot-standby' | 'active-active'`).
  - `LIVE_SQL` in `active-active`:
    ```sql
    EXISTS (
      SELECT 1 FROM space_owners o
      JOIN cluster_pods p ON p.id = o.pod_id
      WHERE o.space_slug = $space AND o.pod_id = $pod AND o.term = $term
        AND p.lease_until > now() AND p.fenced_at IS NULL
    )
    ```
    (Permits `p.draining = true` so graceful drain flushes succeed!)
  - `lateWrite.ts` **always** runs via `poolQuery()` (`getPool().query`, bypassing `txClientAls`) so `insertInflight` and `commitGenerations` commit independently of any application transaction.
  - **TOCTOU-proof validated reads & streams (preserving Stage 2's read guarantee at `server/cluster/lateWrite.ts:800-812`!):**
    - **`spaceFs.readFile(abs)`:** Delegates to `readRepoBytes(abs)` — returns the **exact validated `Buffer`** (`disk`) inspected under `withLateWritePathLock`, never re-opening `abs` by path.
    - **`spaceFs.openRead(abs)` & `spaceFs.createReadStream(abs, opts)`:** Must validate and serve the **same open file descriptor (`FileHandle`)** AND handle `ENOENT` / tombstones / large files `> 4 MiB` without TOCTOU:
      1. Under `withLateWritePathLock([loc])`, check whether prior-term `page_inflight_writes` rows (or parked `op = 'swap'` bundles) exist for `loc`.
      2. Open `fh = await fs.open(abs, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW)` (preserving anti-symlink confinement + `fh.stat().isFile()`).
         - **If `fs.open` throws `ENOENT` while prior-term inflight rows exist** (stale `unlink`, `rename_from`, or parked `swap` bundle): run `restoreParkedBundles` / `repairInner(loc, abs, lease)` FIRST. If `repairInner` confirms absence/tombstone (`disk === null`), throw `ENOENT` (`404`). If `repairInner` restored the file on disk, open `fh` once (bounded retry = 1) and verify its hash against the restored generation (failing closed with `503 pageSaving()` if still mismatched).
      3. **If `fh` opened and prior-term inflight rows exist:** hash `fh` in streaming chunks (never `fh.readFile()` on files `> 4 MiB`!). If `fh`'s hash does not match the current generation, run `repairInner(loc, abs, lease)` (closing `fh` first only when `repairInner` modifies disk, or closing before `repairInner` and re-opening once):
         - If `repairInner` removed a resurrected tombstone (`disk === null`, `action === 'removed'`), throw **`ENOENT` (`404`, never `503`!)**.
         - If `repairInner` returned **`repaired: false`** with a present file (legitimate external edit whose hash differs from the stored generation, matching `readRepoBytes`), serve `fh` when `fh`'s hash matches the inspected bytes (do NOT return `503`!).
         - If `repairInner` restored the authoritative file (`repaired: true`), re-open `fh` **once** (bounded to 1 repair + 1 re-verify) and re-hash `fh`; if still mismatched or unrecoverable `> 4 MiB`, close `fh` and throw `503 pageSaving()`.
         - If no prior-term inflight rows exist for `loc`, `fh` is already validated with zero extra hash I/O.
      4. Return that **exact validated `FileHandle`** (`openRead`) or construct the stream directly from **`fh.createReadStream({ start, end, autoClose: true })`** (handling `stat.size === 0` by sending an empty buffer/body instead of `{ start: 0, end: -1 }`, which throws `ERR_OUT_OF_RANGE` in Node!).
    - Preserves `119ee11`'s `source_space`/`source_path` rename tracking, `restoreParkedBundles`, and fail-closed `503` (`pageSaving()`) when a file `> 4 MiB` cannot be restored from a hash-matching Git `HEAD` copy.
- **Caches & path computation (`response.md` gaps):**
  - `rootPathCache` and `lightFootprintCache` (`storage.ts:126-128`) are strictly owner-local (populated on acquisition, evicted on drain/fence); `refreshRootPathCache` (`storage.ts:916`), `startPeriodicFetchForAllSpaces` (`gitSync.ts:709`), and **all** `spaces` queries in `publicSites.ts` (`:92, :99, :133-136`, and `resolvePublicSiteByHost` at `:210, :218`) filter `NOT creating AND NOT deleting`.
  - `rowToEntry` (`storage.ts:706`) computes `absPath` from the `root_path` joined from `spaces` in PG (never from `rootPathCache` on non-owners!), so non-owner PG reads never produce silently wrong paths when `root_path != ''`.
  - `adoptAcrossSpaces` drops its cross-space disk probe (PG `pages_index` only).
  - **Streaming repo callers (`fileAccess.ts`, `safeServe.ts`, `routes.ts:1137`, `artifact/serve.ts:181`, `export/print.ts`):**
    - Replace `serveHeadersForPath` (`safeServe.ts:242`) with `serveHeadersForHandle(fh, stat, filename)` reading sniff bytes via `fh.read(head, 0, len, 0)` on the **exact same validated `fh`** (zero TOCTOU between sniffing and streaming; only swallow `ENOENT` -> `null`, propagating DB/lease errors!).
    - `fileAccess.ts` opens via `spaceFs.openRead` (running `O_NOFOLLOW` + `fstat().isFile()` + path confinement *after* `openRead` so a stale `unlink` is repaired before returning `404`!), preserves full HTTP semantics (`Range`, `206`, `416`, `304`, `HEAD`, `size === 0`), **closes `fh` in `finally`** on every non-streaming exit (`HEAD`, `304`, `416`, `size === 0`, error before `reply.send`), migrates `readRepositoryCover` (`fileAccess.ts:450-471`) onto `spaceFs.openRead`/`spaceFs.readFile`, and fixes `pageReferences` (`fileAccess.ts:225-228`) to only swallow `ENOENT` (never caching an empty reference list on a transient PG/lease error!).
    - `routes.ts:1137`, `artifact/serve.ts:181`, and `export/print.ts` (`inlineLocalAssets`) route repo reads through `spaceFs.openRead` / `spaceFs.readFile` (all removed from the raw-`fs` allowlist!).
  - `storage.ts:createPage` and `journal.ts` use exclusive file creation (`writeFileAtomicExclusive` / `O_CREAT | O_EXCL`, `EEXIST -> 409`).
- **Static guard test (`server/cluster/spaceFsGuard.test.ts`):**
  - Positive allowlist over `server/**/*.ts` (excluding `*.test.ts` and test-only helpers `server/db/testSchema.ts`, `server/testGitHttp.ts`): bans `fs` / `node:fs` / `node:fs/promises` imports outside `server/cluster/spaceFs.ts` and an audited list of **non-repo** modules:
    - Boot/config/SPA: `env.ts`, `serverText.ts`, `index.ts` (`web/dist/index.html` only), `cluster/config.ts`, `cluster/mountCheck.ts`, `cluster/recovery.ts` (`.git` lock quarantine only), `cluster/lateWrite.ts` (called by `spaceFs.ts`), `atomicWrite.ts` (primitive called by `spaceFs.ts` and `assets.ts`).
    - Non-repo data dirs (`DATA_DIR`, never `REPOS_DIR`): `assets.ts` (`data/assets`), `assistant/codexHome.ts`, `assistant/workspace.ts`, `assistant/cursorCliConfig.ts`, `assistant/cursorRuntime.ts`, `auth/importJson.ts` (boot lock only), `trash/backfill.ts` (boot lock only), `trash/paths.ts`, `trash/service.ts` (`data/.trash` side only; repo side uses `spaceFs`), `export/pdf.ts` (temp PDF files only), `integrations/chat/manifests.ts`, `demo.ts`.
    - Boot-lock-only exemptions: `storage.ts` (`migrateLegacySpaces`, `registerReposOnBoot`, `prepareSpacesRegistry`).
  - Notice `safeServe.ts`, `export/print.ts`, and `linkPreviewImage.ts` are **NOT** allowlisted — their repo file reads go through `spaceFs`!

### 4.2 Choke Point 2 — `server/cluster/gitExec.ts` (Git Processes)

- Builds on Stage 1 item 4 (single Git spawn helper + clean env from `@skravtsov`).
- Every Git call runs through `spawn('git', args, { detached: true, env: cleanGitEnv(...) })`:
  - **Clean environment (Req #2):** Whitelist-only env carrying every variable Folio actually needs for commits, config, custom CAs, and askpass: `PATH`, `HOME=/nonexistent`, `LC_ALL=C`, `GIT_TERMINAL_PROMPT=0`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_ASKPASS`, `FOLIO_ONEOFF_TOKEN`, `FOLIO_ASKPASS_HOST`, `FOLIO_GIT_SPACE`, `GIT_AUTHOR_NAME`, `GIT_AUTHOR_EMAIL`, `GIT_COMMITTER_NAME`, `GIT_COMMITTER_EMAIL`, `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_*` / `GIT_CONFIG_VALUE_*` (when set explicitly by Folio), `GIT_SSH_COMMAND` (only when set internally by `gitExec` under `FOLIO_CLUSTER_ALLOW_GIT_SSH=1`), plus operator CA vars (`SSL_CERT_FILE`, `SSL_CERT_DIR`, `NODE_EXTRA_CA_CERTS`). **Never** passes `FOLIO_SECRET`, `DATABASE_URL`, `REDIS_URL`, `*_API_KEY`, or `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` (proxy chaining is handled strictly inside the local guarded proxy below so `NO_PROXY` or `https_proxy` can never bypass SSRF enforcement!).
  - **SSRF protection for Git subprocesses (Req #7):**
    - Passes `-c protocol.file.allow=never` and `-c http.followRedirects=false` on every remote operation (`clone`, `fetch`, `push`, `ls-remote`, and partial-clone promisor fetches).
    - **Unified HTTP/HTTPS guarded loopback proxy (works identically across ALL Git versions and with operator proxies!):** Because Git's `https_proxy` / `NO_PROXY` env vars bypass `http.curloptResolve` and `-c http.proxy=...`, `gitExec` strips all proxy env vars from the child Git process and routes every cluster-mode HTTP/HTTPS Git call through a pod-local loopback proxy (`-c http.proxy=http://folio:<per-call-token>@127.0.0.1:<ephemeral>`). The local proxy handles **both** `CONNECT host:port` (sent by Git for `https://` remotes) **and** absolute-URI HTTP forwarding (`GET/POST http://host/path`, sent by Git for `http://` remotes):
      - When no operator proxy is configured: the local proxy resolves DNS via `ssrfGuard`, blocks metadata / internal port / non-allowlisted private IPs, and connects directly to the pinned validated IP (closing DNS rebinding on every Git version, verified inside the built Docker container!).
      - When an operator `HTTP_PROXY`/`HTTPS_PROXY` is configured: the local proxy evaluates the operator's `NO_PROXY` internally, resolves and validates the target host via `ssrfGuard` + `FOLIO_CLUSTER_INTERNAL_ALLOWLIST`, and tunnels to the operator proxy via **`CONNECT <validated_ip>:<port>`** (preserving the original `Host` header and TLS SNI `servername: <original_host>`, so the operator proxy never performs a second divergent DNS resolution!). Note: many corporate proxies refuse `CONNECT` on non-443 ports (such as plain `http://` port 80); if local DNS resolution fails (air-gapped pod) or the operator proxy rejects IP/non-443 `CONNECT`, the call **fails closed** by default unless the administrator explicitly opts in via `FOLIO_CLUSTER_TRUST_OPERATOR_PROXY_DNS=1` (explicitly delegating egress SSRF enforcement to the corporate proxy).
    - **SSH transport (`ssh://` and SCP-style `git@host:path`):** Refused by default in cluster mode (`FOLIO_CLUSTER_ALLOW_GIT_SSH=0`). When an administrator explicitly sets `FOLIO_CLUSTER_ALLOW_GIT_SSH=1`, `gitExec` validates the SSH host against `ssrfGuard` + `FOLIO_CLUSTER_INTERNAL_ALLOWLIST` and sets `GIT_SSH_COMMAND` to a guarded wrapper pinning `-o HostName=<validated_ip> -o HostKeyAlias=<original_host>` (so host-key verification still checks the real hostname while blocking metadata, internal port, and non-allowlisted private IPs for both `ssh://` and `git@host:path` syntaxes!).
  - **Ownership check & process-group tracking:** Maps `cwd` -> `spaceSlug` and calls `spaceFs.assertOwned(spaceSlug)` unless explicit `mode: 'no-space'` (`ls-remote` or `creating`-reserved clone target). Registers `-child.pid` in `PodRegistry` under `spaceSlug`; `fencePod()` sends `SIGKILL` to `-pid`.
- **Static guard test (`gitExecGuard.test.ts`):** Bans any other `spawn`/`execFile`/`exec`/`fork` of `git` across `server/`.

### 4.3 Choke Point 3 — `server/cluster/spaceTx.ts` (Disk-Derived PostgreSQL Rows)

- Every mutation of a **disk-derived table** runs inside `spaceTx(space, fn)`:
  1. Checks local ownership (`'owned' | 'acquiring' | 'draining'` with `localDeadlineMs > performance.now()`).
  2. Checks out a pooled client, starts `BEGIN`, sets:
     ```sql
     SET LOCAL lock_timeout = '2s';
     SET LOCAL idle_in_transaction_session_timeout = '<min(leaseTtlMs - leaseMarginMs - 500, 8000)>ms';
     ```
  3. Takes a row-level ownership share lock:
     ```sql
     SELECT 1 FROM space_owners
     WHERE space_slug = $1 AND pod_id = $2 AND term = $3
     FOR SHARE;
     ```
     If 0 rows -> `ROLLBACK` and throw `SpaceOwnershipLostError`.
  4. Runs `fn()` inside `txClientAls.run({ client, closed: false, space, depth: 1 }, fn)`.
  5. `server/db/pool.ts` routes `query()` / `queryOne()` to `txClientAls.getStore().client`; nested `withTransaction()` becomes `SAVEPOINT` / `RELEASE SAVEPOINT` / `ROLLBACK TO SAVEPOINT`.
  6. Marks `store.closed = true` on `COMMIT`/`ROLLBACK`. **Both in tests AND in production**, any `query()`/`queryOne()` against a closed store throws `SpaceTxClosedError` (never falls back to the pool!). Explicit non-transactional callers (`recordAudit`, `lateWrite.ts`, `sweeper.ts`, `coordinator.ts`) call a dedicated `poolQuery()` helper.
- **Complete list of disk-derived tables fenced by `spaceTx`:**
  1. `pages_index`
  2. `ydoc_state`
  3. `space_files`
  4. `page_links`
  5. `page_tags`
  6. `page_headings`
  7. `page_blocks`
  8. `artifact_state`
  9. `page_text_backups`
  10. `page_change_history`
  11. `page_access` and `page_access_grants` (when inserted/restored from frontmatter by `scanSpace`)
  12. `spaces` (`DELETE FROM spaces`, `UPDATE spaces SET git_conflicts / last_scan_report / public_site_meta / status`)
- **Static + runtime guard test (`server/cluster/spaceTxGuard.test.ts`):** Scans ALL `query()`, `queryOne()`, `poolQuery()`, and `getPool().query()` calls across `server/` mutating tables 1–10 (plus `DELETE FROM spaces`) and enforces that every non-migration, non-sweeper write runs inside `spaceTx` (plus runtime assertion in test mode).
- **Two-connection PG partition test:** Holds an open `spaceTx` on connection A, attempts `claimSpace` on connection B -> claim waits on `FOR SHARE` and succeeds within `TTL + idle_in_transaction_session_timeout` after simulating a packet-drop partition on A.

---

## 5. Internal Port, Mutual TLS, Relay & Internal RPC (All 10 Security Requirements)

### 5.1 Security Requirements Traceability Matrix

| # | Requirement (`response.md`) | Exact Stage 3 Design & Verification |
| --- | --- | --- |
| **1** | Signature covers method, path, query, significant headers, timestamp (`<= 30 s`), nonce, sender pod ID, target pod ID; **mandatory mutual TLS** (no body hash -> uploads stream without buffering; no plain HTTP fallback). | Dedicated `https.Server` (`requestCert: true, rejectUnauthorized: true, ca, cert, key, minVersion: 'TLSv1.2'`). HMAC-SHA256 via `deriveSecretKey('folio-cluster-rpc-v1')` over `v1\nMETHOD\nPATH_AND_QUERY\nCANONICAL_SIGNED_HEADERS\nTS\nNONCE\nSENDER_POD\nTARGET_POD`. Exact fixed sorted lowercase `CANONICAL_SIGNED_HEADERS` list (§5.2); CR/LF rejected with `400`; clock skew `<= 30 s`; per-sender nonce LRU cache (TTL 60 s, cap 100k) rejects replays with `401`. Boot fails if mTLS missing/invalid. |
| **2** | Clean Git env + domain-separated HKDF keys per use of `FOLIO_SECRET`. | Shared `deriveSecretKey(label, bytes = 32)` in `server/secretCrypto.ts` (`hkdfSync('sha256', secret, '', label, bytes)`). Distinct labels: `folio-cluster-keyid-v1`, `folio-cluster-rpc-v1`, `folio-cluster-actor-v1`, `folio-artifact-token-v1`, `folio-sso-cookie-v1`, `folio-teams-card-v1`, `folio-chat-ticket-v1`. Legacy AES-256-GCM ciphertexts stay readable without forced re-encryption. Clean Git env enforced by `gitExec.ts` + static test. |
| **3** | Public listener strips every `x-folio-client-*` and actor/RPC header; `/internal/*` exists only on the internal listener. | Global `onRequest` hook on public Fastify app **and** raw HTTP `upgrade` handlers (`/collab`, `/events`) delete every header matching `/^x-folio-(client\|actor\|rpc\|relay)(-|$)/i`. This strips exact `x-folio-actor` AND all `x-folio-{client,actor,rpc,relay}-*` while **preserving legitimate `x-folio-visitor`** (`server/analytics.ts:21`). Separate internal Fastify/HTTP server on `FOLIO_CLUSTER_INTERNAL_PORT` mounts `/internal/rpc/*` and internal relay; public app never mounts `/internal/*` (`404`). |
| **4** | Front pod authenticates & authorizes **before** resolving or claiming a space. Anonymous routes claim only `visibility = 'public'` spaces (with documented capability-token nuance). No existence or owner oracle. | Front-pod middleware reuses existing resolvers (`session.requireInstanceAdmin` checking `user.isAdmin`, `session.requireSpaceAdministratorForUser`, `canAdministerSpace`, `session.effectiveRole`, `effectivePageRole`, `publicSites.ts`, `shares.ts` `resolveShareScope`, `trash/service.ts` `requireVisibleRow`/`trashScopeFor`, `artifact/token.ts` — **zero third role resolver**, preserving `AGENTS.md`!). Driven by typed route metadata `authz: 'member' \| 'space-admin' \| 'editor-or-instance-admin' \| 'editor-or-cookie-instance-admin' \| 'instance-admin' \| 'trash-visible' \| 'public' \| 'capability' \| 'none'` and `cookieOnly?: boolean`:<br>• `instance-admin` (`cookieOnly: true`, `requireInstanceAdmin` — `user.isAdmin`, no space membership): `PATCH/DELETE /api/admin/spaces/:space`, `POST /api/spaces/:space/connect-git`, `GET /api/spaces/:space/git/restricted-count`.<br>• `space-admin` (`cookieOnly: true`, `requireSpaceAdministratorForUser`, permits `user.isAdmin` or space admin): `POST /api/spaces/:space/git/reset-to-remote`, `PATCH /api/spaces/:space`, `GET/PUT /api/spaces/:space/public-settings`, `/api/spaces/:space/assistant-key`, `/api/spaces/:space/assistant-providers/*`.<br>• `editor-or-instance-admin` (`requireSpaceRole('editor')` OR `canAdministerSpace`, matching `routes.ts:705`): `POST /api/spaces/:space/sync`.<br>• `editor-or-cookie-instance-admin` (**NOT `cookieOnly`!** Permits PAT/OAuth with `write` scope when caller holds `editor+` in the space, and restricts the `canAdministerSpace` non-member bypass to cookie sessions where `request.tokenScopes === undefined`, matching `routes.ts:716-725` and `reviewModeRest.test.ts:515-531`!): `POST /api/spaces/:space/git/resolve-conflict`.<br>• `member` + `cookieOnly: true` (strictly `requireSpaceRole('admin')`, **NO** `isAdmin` non-member bypass — preserves `AGENTS.md`!): `GET /api/admin/spaces/:space/export.zip`, `PUT /api/spaces/:space/git/token`, `PATCH /api/spaces/:space/scan-settings`.<br>• `trash-visible` (`requireVisibleRow` / `trashScopeFor`, supporting instance-admin `scope='all'` and former admin of deleted space): `POST /api/trash/:id/restore`.<br>• Any `cookieOnly: true` route rejects PAT/OAuth Bearer on the front pod BEFORE any claim.<br>• **Explicit Req #4 nuance for `capability` anonymous routes** (`GET /api/share/:token*`, `PUT /api/share/:token/board`, `GET /share/:token.md`, `GET /art/*`, `GET /files/:space/*?share=`, `GET /api/link-preview/image.png?share=`, `GET/POST /api/forms/:id/*`, `GET /a/teams-card/*`): front pod cryptographically verifies the unguessable/signed token & target space + enforces IP rate limiting **before** any claim (flagged explicitly for `@skravtsov` sign-off in security review).<br>Unauthorized/unauthenticated callers receive identical `404`/`403` with zero claim and zero `pod_id`/`421` leakage. |
| **5** | Relay only to pods with a live lease; address cache TTL `<= lease`; peer identity proven before sending cookies/tokens. | `resolveLiveOwner(space)` returns `{ status: 'live', owner } \| { status: 'draining', podId } \| { status: 'unowned' }` from local cache (TTL `<= min(leaseMarginMs, 2000 ms)`, invalidated on `owner(space)` bus hint and on `421`/socket error). Outbound mTLS `checkServerIdentity` (with `maxCachedSessions: 0`!) verifies CA-signed leaf cert AND matches SHA-256 cert fingerprint against `cert_fp` (or `prev_cert_fp` within 5 min of `cert_rotated_at`) **during the TLS handshake, before any cookies/tokens/body bytes are sent**. |
| **6** | Signature + mTLS sufficient on their own; zero unsigned routes on internal port; zero dependence on `NetworkPolicy`. | Single `onRequest` + raw `upgrade` verifier on internal listener rejects any request without valid mTLS client cert (matching sender pod's `cert_fp` or valid `prev_cert_fp` in `cluster_pods`, cached TTL `<= min(leaseMarginMs, 2000 ms)` with cache-miss PG refresh & bus invalidation) AND valid HMAC signature with `401`. Zero unsigned routes (`/healthz`/`/metrics` absent on internal port). |
| **7** | Server-side fetchers enforce a private-address SSRF guard with an admin allowlist. | Promote `server/assistant/endpointGuard.ts` + `guardedFetch.ts` to shared `server/net/ssrfGuard.ts` (DNS-pinning `lookup`, literal IP check, redirect refusal or per-hop re-validation). Applied to: `confluenceImport.ts`, `confluenceWhiteboard.ts`, `gitProviders.ts`, `auth/oidc.ts` (`client.discovery`), `assistant/runtime/*`, and Git subprocesses (`gitExec.ts`: `-c protocol.file.allow=never`, `-c http.followRedirects=false`, unified loopback guarded HTTP CONNECT proxy chaining optional operator proxy with stripped child proxy env, plus SSH refused by default or guarded via `GIT_SSH_COMMAND` with `-o HostName=<ip> -o HostKeyAlias=<host>`). Blocks metadata, link-local, loopback, RFC1918/ULA, and the cluster's own internal port unless permitted by `FOLIO_CLUSTER_INTERNAL_ALLOWLIST`. `oauth/cimd.ts` and `artifact/fetchUrl.ts` stay strictly public-only (never allowlisted). `endpointGuard.ts` `instance` scope never bypasses the internal-port/metadata block in cluster mode. `EXPORT_ALLOW_REMOTE_ASSETS=1` refused at boot in cluster mode. |
| **8** | `TRUST_PROXY` requires explicit ingress CIDR list in cluster mode; `PUBLIC_URL` mandatory. | Enforced fail-fast at boot (§1). Internal listener sets `trustProxy: false`, ignores `X-Forwarded-*`, and centrally overrides Fastify's `request.ip`, `request.hostname`, `request.host`, `request.protocol`, and `request.headers.host` from HMAC-signed `x-folio-client-*` (§5.2) so every existing handler sees the true client identity. |
| **9** | Bus messages are hints; receiver always re-reads truth from PG; 60 s revocation fallback documented. | `folio_bus` `owner(space)` and `invalidate(...)` only invalidate local caches; next lookup re-reads PG. Each `/collab` socket records its admission kind (`'session' \| 'share' \| 'public'`, including `publicVisitor` sockets not in `trackConnection`) and re-checks against PG every 60 s: `'session'` (session validity, `user.disabled === false`, `effectivePageRole >= 'viewer'`), `'share'` (share token & page scope), and `'public'` (reloads `storage.getEntry(docName)` + `isPublicPage(entry)`, closing with `4401` if space became private/instance, page/ancestor became restricted, moved to `.agent/**`/`_templates/`, or deleted; keeps legitimate public visitors connected!). `/events` sockets re-check session + `user.disabled` every 60 s. |
| **10** | `FOLIO_SECRET >= 32` random bytes; secret rotation documented as full stop. | Enforced at boot via `MIN_SECRET_BYTES = 32` + `cluster_meta.secret_fingerprint` check (reused from Stage 2). Documented in `docs/HANDOFF.md`. |

### 5.2 Wire Protocol — Client Relay (HTTP & `/collab` WebSocket)

1. **Canonical HMAC Header Set (`CANONICAL_SIGNED_HEADERS`):**
   - Sorted, lowercase, fixed list — serialized as `name:value\n` (missing header -> `name:\n`; multiple values joined with `, `; any `\r` or `\n` in header value rejected with `400` before signing):
     - HTTP relay & RPC: `authorization`, `content-length`, `content-type`, `cookie`, `host`, `if-match`, `if-none-match`, `origin`, `transfer-encoding`, `x-folio-actor`, `x-folio-client-host`, `x-folio-client-ip`, `x-folio-client-proto`, `x-folio-rpc-v`.
     - `/collab` WS upgrade adds: `connection`, `sec-websocket-extensions`, `sec-websocket-key`, `sec-websocket-protocol`, `sec-websocket-version`, `upgrade`.
   - **HTTP relay header forwarding (preserve all safe client headers!):** Forward **all** incoming request headers EXCEPT:
     - RFC 9110 hop-by-hop headers (`connection`, `keep-alive`, `proxy-authenticate`, `proxy-authorization`, `te`, `trailer`, `transfer-encoding` managed by Node HTTP, `upgrade` managed on WS),
     - Public-stripped internal headers (`/^x-folio-(client|actor|rpc|relay)(-|$)/i`),
     - `x-forwarded-*` and `forwarded` (replaced by signed `x-folio-client-*`).
     This automatically preserves `x-folio-offline-account` (`web/src/app/api.ts:365`), `x-folio-visitor`, `Accept-Language`, `If-Range`, `If-Modified-Since`, `Range`, etc., without a fragile allowlist.
   - Internal auth headers sent on every internal call: `x-folio-rpc-v: 1`, `x-folio-rpc-sender`, `x-folio-rpc-target`, `x-folio-rpc-ts`, `x-folio-rpc-nonce`, `x-folio-rpc-sig`.

2. **Client Identity Injection on the Internal Listener:**
   - After mTLS + HMAC verification succeeds, a single `onRequest` hook on the internal Fastify server overrides Fastify's `request.ip`, `request.hostname`, `request.host`, and `request.protocol` (via `Object.defineProperty` on the request instance) from `x-folio-client-ip`, `x-folio-client-host`, `x-folio-client-proto`, and sets `request.headers.host = x-folio-client-host`.
   - Result: all existing handlers (`rateLimit.ts`, `auth/session.ts`, `publicUrl.ts`, `publicSiteRoutes.ts`, `publicLlms.ts`, `publicSeo.ts`, `mcpRoutes.ts` `issuerFor(request)`, `audit.ts`) transparently see the true external client IP, custom site Host, and scheme with zero per-handler patches!

3. **Connection Pooling & Streaming:**
   - Two separate outbound `https.Agent` pools per peer pod (both with `maxCachedSessions: 0` and cert-fp pinning):
     - Short HTTP/RPC pool: `keepAlive: true, maxSockets: 64, keepAliveMsecs: 30_000` (keeps relay added latency `p95 <= 10 ms`).
     - Long-lived stream pool (SSE assistant runs, `/collab` WS, large uploads > 1 MiB): dedicated unpooled or high-cap agent so long-lived streams never starve short HTTP RPCs.
   - Request bodies stream directly (`request.raw.pipe(upstreamReq)`) with zero buffering (50 MB multipart & 72 MB artifacts stream end-to-end).

4. **Strict Retry Policy (Zero Duplicate Mutations!):**
   - **Never loop:** Internal listener never relays; if it does not own `space` (or `space` is `draining`), it immediately returns `421 Misdirected Request` before executing any handler logic.
   - **When `resolveLiveOwner(space)` returns `{ status: 'draining', podId }`:** Front pod does **not** spin on `claimSpace`; it awaits `owner(space)` hint on `folio_bus` with bounded jittered backoff (50 ms, 150 ms, 300 ms, capped at `handoverTimeoutMs`) until the space becomes `'unowned'` (then claims) or `'live'` on a new owner (then relays).
   - **When relay gets `421 Misdirected Request`:** Guaranteed zero execution on peer! Front pod invalidates owner cache, resolves/claims new owner, and replays **if** the request body was not yet streamed away (empty body, or buffered `<= 1 MiB` JSON; for large streams whose bytes already left, returns `503 Retry-After: 2`).
   - **When relay gets a connect-before-send error (`ECONNREFUSED`, TLS handshake error before bytes written):** Guaranteed zero execution on peer; same bounded retry as `421`.
   - **When relay gets a mid-flight socket drop / peer crash AFTER bytes were sent:**
     - Safe/idempotent methods (`GET`, `HEAD`, `OPTIONS`): retry up to 2 times.
     - **Mutating methods (`POST`, `PUT`, `PATCH`, `DELETE`) and mutating `/internal/rpc/mcp` calls: NEVER blindly replay!** Return `503 Service Unavailable` with `Retry-After: 2` so committed creates/inserts/comments can never duplicate.
   - External clients **never** see `421`; exhausted retries always translate to external `503 Retry-After: 2`.

5. **WebSocket `/collab/<pageId>` Relay (preserving anonymous public table viewing!):**
   - Front pod resolves `entry` from PG (`pages_index`) and authorizes the upgrade **before** owner lookup or claim, in the exact same order as `server/collab.ts:4820-4870`:
     1. Session cookie (`session.upgradeSessionToken` -> `effectivePageRole >= 'viewer'`), else
     2. Share token (`?share=` -> `shares.resolveShareToken` / `shareGrantsPage`), else
     3. **Anonymous public site (`await isPublicPage(entry)`, `server/collab.ts:4856-4866`, PG-only check verifying `visibility = 'public'`, no restriction on page or ancestors, not `.agent/**`, not a template — satisfies Req #4 because it can only claim a `visibility = 'public'` space!).**
     Unauthorized upgrades (including anonymous visitors targeting a restricted child under a public space) close immediately via `collab.ts:4787` `deny()` (`401` anonymous, `404` authenticated — never `403`, preserving the `offlineOwner` check before `kind`) without claiming or looking up the owner.
   - Resolves `entry.space` and live owner (or claims if unowned).
   - If owned by peer `P`: opens mTLS WS upgrade to `P`'s internal port `/collab/<pageId>` with signed headers + `Cookie` + query + `Sec-WebSocket-*`, verifies `P`'s `cert_fp`, forwards `101 Switching Protocols` to client, pipes raw sockets bidirectionally. Retries up to 3 times on `421` before closing client with `503`.
   - **On the owner (both local and relayed):** `collab.ts` re-runs the full authorization check — including `isPublicPage(entry)` for anonymous visitors — attaches **`makeSilentViewer(conn)`** (`server/collab.ts:4915`) for public visitors so tables stream strictly read-only without broadcasting awareness or edits, and registers the socket's admission kind (`'session' | 'share' | 'public'`) in the 60 s periodic re-check loop (Req #9).

### 5.3 Internal RPC (`/internal/rpc/*`) & Complete `McpActor` Serialization

Routes registered exclusively on the internal mTLS listener:

- `POST /internal/rpc/mcp` — executes a single MCP tool call (from `/mcp`, assistant, or Codex run) on the target space's owner.
- `POST /internal/rpc/spaces/:space/copy-payload` — builds cross-space copy payload (files, live overrides, sidecars, artifacts, restricted pages excluded for actor) on the source space owner.
- `POST /internal/rpc/spaces/:space/chat-card` — builds a Slack/Teams link-preview card (`buildCard`) on the target page's space owner.

**Preserving Authentication Context from `McpAuth` (`server/mcpRoutes.ts:32-66`) and `buildAssistantTools` (`server/assistant/tools.ts:191-204`) into the RPC Serializer:**
- Extend `McpAuth` (`server/mcpRoutes.ts`), `ResolvedOAuthAccess` (`server/oauth/store.ts:281-294`), `resolveExternalMcpJwt` (`server/mcpJwt.ts:840-859`), and `McpActor` (`server/mcp.ts:200-222`) so the front pod never discards the auth kind, OAuth access token hash, verified JWT expiry, or assistant `runId`:
  ```ts
  export type McpAuthContext =
    | { authKind: 'pat'; tokenId: string }
    | { authKind: 'oauth'; grantId: string; tokenHash: string }
    | { authKind: 'external-jwt'; tokenId: string; exp: number };

  export type McpActorAuthContext =
    | McpAuthContext
    | { authKind: 'assistant'; runId: string }
    | { authKind: 'assistant-public'; runId: string };

  export interface McpAuth {
    user: User;
    scopes: ApiTokenScope[];
    /** PAT id, OAuth grant id, or deterministic external-JWT token id. */
    tokenId: string;
    authContext: McpAuthContext;
  }
  ```
  - `oauthStore.resolveAccessToken(raw)` returns `tokenHash: hashSecret(raw)` (purely additive — `integrations/chat/links.ts:255,275` stays compatible; never returns the raw token!) alongside `grantId`, `userId`, `scopes`, `resource`.
  - `resolveExternalMcpJwt` returns `exp: payload.exp!` (guaranteed present by `requiredClaims: ['exp']` at `mcpJwt.ts:819`) inside `authContext: { authKind: 'external-jwt', tokenId, exp }`.
  - `resolveMcpAuthOutcome` populates `authContext` for all 3 `/mcp` branches (`'pat'`, `'oauth'`, `'external-jwt'`), and `buildAssistantTools` (`server/assistant/tools.ts:191-204`, also used by `codexRunMcp.ts`) populates `{ authKind: 'assistant' | 'assistant-public', runId: context.runId }`. `McpActor.authContext` is optional for single-instance / `mcpStdio.ts:111` / unit tests, and **mandatory (fail-closed)** when serializing `/internal/rpc/mcp` in cluster mode.

**Signed `x-folio-actor` Contract (100% `McpActor` & `McpAuth` fidelity!):**
- Base64url JSON included in `CANONICAL_SIGNED_HEADERS`, using a discriminated union covering **all 6** authentication variants in `server/mcpRoutes.ts` (`McpAuth`), `server/mcpJwt.ts` (`ext:<hash>`), and `server/assistant/tools.ts` (`McpActor`):
  ```ts
  export type SerializedRpcActor =
    | { authKind: 'session'; userId: string }
    | { authKind: 'pat'; userId: string; tokenId: string }
    | { authKind: 'oauth'; userId: string; grantId: string; tokenHash: string }
    | { authKind: 'external-jwt'; userId: string; tokenId: string; scopes: ApiTokenScope[]; exp: number }
    | { authKind: 'assistant'; userId: string; runId: string; confineSpace?: string }
    | { authKind: 'assistant-public'; publicSpace: string; runId: string };
  ```
- **Authoritative PG re-verification on the owner & symmetric local/remote expiry policy (exact schema alignment with `008`, `024`, `034`, `039`!):**
  - `session`: reloads `users` (`disabled = false`), builds full user context.
  - `pat`: reloads `users` (`disabled = false`) + `api_tokens` (`WHERE id = $tokenId AND user_id = $userId AND revoked_at IS NULL`, per `008_api_tokens.sql:5-17` — no `expires_at` column) and takes authoritative `scopes` from `api_tokens`.
  - `oauth`: reloads `users` (`disabled = false`) + `oauth_tokens t JOIN oauth_grants g ON g.id = t.grant_id WHERE t.token_hash = $tokenHash AND t.kind = 'access' AND t.expires_at > now() AND g.id = $grantId AND g.user_id = $userId AND g.revoked_at IS NULL` (per `034_oauth.sql:64-70` & `oauth/store.ts:288-290` — rejects refresh token hashes, checks token expiry on `oauth_tokens` and revocation on `oauth_grants`!), and takes authoritative `scopes` from `oauth_grants`.
  - `external-jwt`: in `active-active` mode (`clusterConfig.mode === 'active-active'`), compares `exp` against PostgreSQL's single clock (`SELECT EXTRACT(EPOCH FROM now()) AS now_epoch`, eliminating the 30 s inter-pod clock skew!) with the **same strict rule (`exp > now_epoch`) applied symmetrically in the central MCP wrapper BEFORE every local AND remote tool execution** (and inside the owner RPC handler, alongside reloading `users` with `disabled = false` — preserving signed `scopes` + synthetic `tokenId` `ext:<hash>` verified by the front pod's JWKS check and protected in transit by mTLS + HMAC). A token that expires after front-pod admission is rejected (`401`) identically whether the target space is owned locally or remotely, while `off` and `hot-standby` keep existing `CLOCK_TOLERANCE_SECONDS = 60` behavior unchanged (AC11)!
  - `assistant`: reloads `users` (`disabled = false`), queries `ai_runs WHERE id = $runId AND user_id = $userId AND pod_id = $senderPod AND status = 'running'`, **derives `scopes` authoritatively from `ai_runs.run_mode`** (`'ask' -> ['read']`, `'agent' -> ['read', 'write']`, matching `024_ai_runs.sql:11` & `server/assistant/tools.ts:200`!), and **re-applies `confineSpace` verbatim** (`outsideConfinement` in `server/mcp.ts:245` rejects any cross-space call outside `confineSpace` even if the user personally has access!).
  - `assistant-public`: verifies `publicSpace` has public assistant enabled + queries `ai_runs r JOIN ai_conversations c ON c.id = r.conversation_id WHERE r.id = $runId AND r.pod_id = $senderPod AND r.status = 'running' AND c.public_space = $publicSpace` (matching `039_public_assistant.sql:35`!), forces `scopes = ['read']` and `publicSpace` confinement.
- **Compile-time + unit test guard:** Exhaustive type check + test over every `SerializedRpcActor` variant AND `keyof McpActor` fails CI if a new field is added to `McpActor` without being serialized and verified.

---

## 6. Complete Route, Non-Route & MCP Tool Declarations

Typed `SpaceDeclaration` on every Fastify route (`config: { clusterSpace: SpaceDeclaration }`):

```ts
export type SpaceDeclaration =
  | { kind: 'none' }
  | { kind: 'param'; name: string }
  | { kind: 'page'; param: string }
  | { kind: 'table'; param: string }
  | { kind: 'share'; param: string }
  | { kind: 'shareId'; param: string }
  | { kind: 'trash'; param: string }              // page -> space_slug; space -> creating
  | { kind: 'proposal'; param: string }
  | { kind: 'form'; param: string }
  | { kind: 'comment'; param: string }
  | { kind: 'thread'; param: string }
  | { kind: 'artWildcard' }                       // GET /art/* -> parse first segment token -> pageId -> space
  | { kind: 'teamsCardWildcard' }                 // GET /a/teams-card/* -> verify signed JWT -> pageId/space
  | { kind: 'queryPageOrShare'; pageParam: string; shareParam: string } // GET /api/link-preview/image.png
  | { kind: 'confluenceImport' }                  // POST /api/import/confluence: mirrors routes.ts:1880-1893 targetSpaceMode
  | { kind: 'body'; field: string; fallbackPageField?: string; optionalNone?: boolean }
  | { kind: 'creating' }
  | { kind: 'site' }                              // Host or /public/:slug -> resolve public space -> owner relay
  | { kind: 'run'; param: string }                // ai_runs.pod_id (or DB terminal fallback)
  | { kind: 'conversationRun'; param: string }    // active ai_runs.pod_id (or DB)
  | { kind: 'codexLogin' };                       // user's active codex login pod

export interface RouteClusterConfig {
  clusterSpace: SpaceDeclaration;
  authz: 'member' | 'space-admin' | 'editor-or-instance-admin' | 'editor-or-cookie-instance-admin' | 'instance-admin' | 'trash-visible' | 'public' | 'capability' | 'none';
  cookieOnly?: boolean;
}
```

### 6.1 Fastify Route Declaration Table (All 47 Route Files, ~355 Routes)

| Route file(s) | Routes | Declaration & Special Rules |
| --- | --- | --- |
| `cluster/httpGate.ts` | `/healthz`, `/api/health`, `/readyz` | `none` (always local; bypasses `outdated` 503) |
| `auth/routes.ts`, `auth/oidc.ts`, `auth/saml.ts`, `auth/githubConnect.ts`, `auth/providerRoutes.ts`, `auth/sessionRoutes.ts`, `groups/routes.ts`, `scim/routes.ts`, `oauth/routes.ts`, `auditRoutes.ts`, `savedSearchesRoutes.ts`, `notifications/routes.ts`, `pwa.ts` | Auth, SSO, OAuth, SCIM, users, groups, sessions, tokens, stars, preferences, audit, notifications, `/sw.js` | `none` (PG-only) |
| `access/routes.ts` | `/api/access/matrix`, `/api/access/bulk`, `/api/users/:id/access`, `/api/spaces/:space/access-log` (`none`); `PATCH /api/spaces/:space` (`param('space')`, cookie-only) | `PATCH /api/spaces/:space` updates space metadata & invalidates caches |
| `artifact/routes.ts` | `POST /api/spaces/:space/artifacts` (`param('space')`); `PUT/GET /api/pages/:id/artifact*` (`page('id')`) | Owner executes bundle writes/downloads and `spaceTx` on `artifact_state` |
| `artifact/serve.ts` | `GET /art/*` | `artWildcard` — front pod verifies signed token (Req #4 nuance) -> `pageId` -> relays to owner |
| `assetRoute.ts` | `GET /a/:sha/:filename` | `none` — content-addressed under `data/assets` (atomic RWX writes, Stage 1 item 5) or S3 |
| `fileAccess.ts` | `GET /files/:space/*` | `param('space')` — front pod checks session or `?share=` (`resolveShareScope`) -> relays to owner -> `spaceFs.assertOwned(space)` |
| `linkPreviewImage.ts` | `GET /api/link-preview/image.png` | `queryPageOrShare('page', 'share')` — front pod checks session/share/public access -> relays to owner (reads `.excalidraw.svg` via `spaceFs`) |
| `integrations/chat/teamsCardImage.ts` | `GET /a/teams-card/*` | `teamsCardWildcard` — front pod verifies signed JWT -> extracts page/space -> relays to owner (reads repo cover / board via `spaceFs`) |
| `bases/routes.ts` | `/api/pages/:id/base*` (`page('id')`); `POST /api/spaces/:space/base/preview` (`param('space')`) | Owner evaluates & writes `.base` files |
| `commentsRoutes.ts` | `GET /api/pages/:id/comments` (`none`, PG-only); **`POST /api/pages/:id/comments` (`page('id')` mandatory!)**; `POST /api/comment-threads/:threadId/comments`, `PATCH/DELETE /api/comments/:commentId`, `PATCH /api/comment-threads/:threadId` (`none`, PG-only) | `POST /api/pages/:id/comments` reads live Yjs boards/tables (`boardElementTarget` / `tableCellTarget`) so MUST route to space owner |
| `export/routes.ts` | `/api/pages/:id/export.*`, `/api/pages/:id/print` (`page('id')`); `/api/spaces/:space/export-settings` (`param('space')`); `/share/:token.md` (`share('token')`); `/api/public/spaces/:slug/pages/:id/export.*` (`param('slug')`); `GET /api/export/print/:ticket` (`none` — reads & atomically deletes from `cluster_print_tickets` in PG!) | Owner reads live Yjs room + repo assets via `spaceFs`; print tickets shared in PG (`080`) |
| `forms/routes.ts` | `POST /api/pages/:id/create-form` (`page('id')`); `GET /api/forms/:id/table`, `POST /api/forms/:id/submit` (`form('id')`) | Form submission writes table row on owning pod |
| `journalRoutes.ts` | `/api/spaces/:space/journal*` | `param('space')` |
| `pageChangesRoutes.ts` | `GET /api/spaces/:space/changes` (`none`), `POST /api/spaces/:space/changes/:id/undo` (`param('space')`) | Undo writes repo on owner |
| `pageTimerRoutes.ts` | `/api/pages/:id/timer` (`page('id')`), `/api/spaces/:space/timer` (`param('space')`) | Timer state lives on space owner |
| `propertiesRoutes.ts` | `/api/pages/:id/properties`, `/api/pages/:id/verification` (`page('id')`); `/api/spaces/:space/property-types` (`param('space')`) | Writes frontmatter / `.props.yaml` / `properties.json` on owner |
| `proposalsRoutes.ts` | `/api/spaces/:space/agent-settings`, `/api/spaces/:space/proposals` (`param('space')`); `/api/pages/:id/proposals` (`page('id')`); `/api/proposals/:id*` (`proposal('id')`) | Accept/reject applies edits on space owner |
| `spaceAppearanceRoutes.ts` | `/api/spaces/:space/appearance*` | `param('space')` (updates `.folio/site.json`, `.folio/site.css`, `spaces.public_site_meta`) |
| `spaceFilesRoutes.ts` | `GET /api/spaces/:space/files` | `none` (PG `space_files` index) |
| `tables/routes.ts` | All 15 `/api/tables/:pageId*` routes | `table('pageId')` |
| `tagsRoutes.ts` | `GET /api/spaces/:space/tags/*` (`none`), `POST /api/spaces/:space/tags/rename` (`param('space')`) | Tag rename mutates repo files on owner |
| `trash/routes.ts` | `GET /api/trash`, `GET/PUT /api/trash/settings`, `DELETE /api/trash`, `DELETE /api/trash/:id` (`none` — PG-claimed `UPDATE -> rm -> DELETE` purge, §7.12); `POST /api/trash/:id/restore` (`trash('id')`, `authz: 'trash-visible'`: page/folder restore -> space owner; space restore -> `creating` locally); `POST /api/trash/:id/abandon-restore` (`trash('id')`, `authz: 'instance-admin'`, `cookieOnly: true` — safe admin escape hatch, §7.12) | Atomic `restoring_by_pod` + `claim_op` + `restoring_target_slug` / `restoring_target_rel` / `restoring_actor_id` protocol (§7.12) |
| `publicSiteRoutes.ts` | `GET/PUT /api/spaces/:space/public-settings` (`param('space')`, `authz: 'space-admin'`, `cookieOnly: true`); `GET /api/public/site`, `GET /api/public/spaces/:slug`, `/tree`, `/links`, `/resolve`, `/search` (`site` / `param('slug')` fallback if `public_site_meta IS NULL`, else PG-only!); `GET /api/public/spaces/:slug/pages/:id`, `/embed`, `/site.css`, `/site-assets/:name` (`param('slug')`, `authz: 'public'` — owner reads live room / repo files) | Front pod verifies `visibility = 'public'` before any claim (Req #4); `pageSeoFields` / `readSiteSettings` fail closed on `NULL` or `SpaceOwnershipLostError` |
| `publicSeo.ts` | `GET /robots.txt`, `GET /sitemap.xml`, `GET /public/:slug/sitemap.xml` | PG-only when `public_site_meta IS NOT NULL` and no page has `seo_unlisted IS NULL`; otherwise triggers/relays to owner so first post-080 scan backfills PG (and any remaining `NULL` is treated fail-closed as `unlisted = true` + `noindex`!) |
| `publicLlms.ts` | 8 routes: `/(public/:slug/)?(llms.txt\|llms-full.txt\|index.md\|p/:id.md)` | `site` (Host-based) / `param('slug')` — relays to space owner (reads live Yjs rooms via `assembleMarkdown` and respects `"llms": false` without swallowing errors!) |
| `mcpRoutes.ts` | `POST /mcp` | `none` at HTTP layer; per-tool dispatch inside `buildFolioMcpServer` (§6.3) |
| `assistant/codexRunMcp.ts` | `${ROUTE_PREFIX}/:id/mcp` (loopback-only per-run token) | `none` at HTTP layer; tool calls dispatch via `buildFolioMcpServer` -> `/internal/rpc/mcp` |
| `assistant/adminRoutes.ts` | All 13 `/api/admin/assistant/*` routes | `none` (PG-only) |
| `assistant/routes.ts` | Settings/keys/models/conversations/chat/active/feedback/survey (`none` — reads active runs from PG `ai_runs`!); `POST /api/assistant/runs`, `POST /api/assistant/chat/stream`, `POST /api/assistant/warm` (`body('space', { fallbackPageField: 'pageId', optionalNone: true })` — resolves `space` or `pageId -> space`; runs locally if both null, §7.1); `GET/POST /api/assistant/runs/:runId/events\|stop\|approvals/:approvalId` (`run('runId')`); `POST /api/assistant/chat/:conversationId/stop` (`conversationRun('conversationId')`); `/api/spaces/:space/assistant-*` (`param('space')`); Codex login routes (`codexLogin`) | See §7.1 |
| `assistant/publicRoutes.ts` | `POST /api/public/spaces/:slug/assistant/runs` (`param('slug')`); `GET/POST .../runs/:runId/events\|stop` (`run('runId')`); `GET .../conversations/:id` (`none`) | Front pod checks public space + public assistant enabled before claim (Req #4) |
| `integrations/chat/connect.ts`, `teamsSsoRoutes.ts`, `routes.ts` | OAuth/connect/admin/links/webhooks (`none`); link-preview `buildCard` calls `/internal/rpc/spaces/:space/chat-card` when remote | Zero direct `data/repos` touch on webhook pod |
| `routes.ts` (81 routes) | Config, invites, git provider browse (`/api/git/*`), `GET /api/spaces`, `GET /api/admin/spaces` (filter `spaces.git_conflicts` per viewer!), `GET /api/admin/boot-scan` (reads `spaces.last_scan_report` from PG!), `GET /api/search`, `GET /api/resolve`, `POST /api/pages/validate-recents`, `GET /api/import/jobs/:id` (reads `cluster_import_jobs`!), `GET /api/spaces/import-progress/:id` (reads `cluster_space_import_progress`!) (`none`); `POST /api/spaces` (`creating`); `POST /api/import/confluence` (`confluenceImport` — mirrors `routes.ts:1880-1893` `targetSpaceMode`, never leaking existence of an unreadable private slug); `DELETE/PATCH /api/admin/spaces/:space`, `POST /api/spaces/:space/connect-git`, `GET /api/spaces/:space/git/restricted-count` (`param('space')`, `authz: 'instance-admin'`, `cookieOnly: true`); `GET /api/admin/spaces/:space/export.zip`, `PUT /api/spaces/:space/git/token`, `PATCH /api/spaces/:space/scan-settings` (`param('space')`, `authz: 'member'`, `cookieOnly: true` — strict `requireSpaceRole('admin')`, no `isAdmin` non-member bypass!); `POST /api/spaces/:space/git/reset-to-remote` (`param('space')`, `authz: 'space-admin'`, `cookieOnly: true`); `POST /api/spaces/:space/sync` (`param('space')`, `authz: 'editor-or-instance-admin'`); `POST /api/spaces/:space/git/resolve-conflict` (`param('space')`, `authz: 'editor-or-cookie-instance-admin'` — NOT `cookieOnly`, admin bypass cookie-only per `routes.ts:716-725`); all other `/api/spaces/:space/*` (`param('space')`); `POST /api/pages`, `POST /api/pages/from-template` (`body('space')`); `POST /api/pages/:id/copy` (`body('toSpace')` + internal RPC `copy-payload` to source owner); **`POST /api/pages/:id/move` (`page('id')` — same-space only!)**; all other `/api/pages/:id*` (`page('id')`); `/api/shares/:id` (`shareId('id')`); `/api/share/:token*` (`share('token')`, `authz: 'capability'`) | All in-memory maps moved to PG (`080`); `git_conflicts` viewer-filtered via `effectivePageRole` |

### 6.2 The Four Non-Route Surfaces (`response.md` 17 Dec Correction)

| # | Surface | Location | Stage 3 Routing & Enforcement |
| --- | --- | --- | --- |
| 1 | WebSocket `/collab/<pageId>` | `server/collab.ts:4741` | Front pod authenticates + authorizes page access via session cookie, `?share=`, or anonymous `isPublicPage(entry)` (`collab.ts:4856-4866`, Req #4; `deny()` returns `401`/`404`) before owner lookup/claim; resolves `pageId -> space`, serves locally if owned or relays over mTLS WS (§5.2); owner re-runs the same check (incl. `isPublicPage(entry)`), applies `makeSilentViewer(conn)` (`collab.ts:4915`) for public visitors, and re-checks admission kind (`session`/`share`/`public`) every 60 s (Req #9). |
| 2 | WebSocket `/events` | `server/notifications/socket.ts:147` | Terminated locally per user (`none` for space ownership; 60 s PG session/disabled recheck; cross-pod fan-out in Stage 4). |
| 3 | `onRequest` hook for `/` & `/index.html` | `server/index.ts:353` | Reads `web/dist/index.html` (allowlisted) + **PG-only** `resolvePublicSiteHead` (reading `spaces.public_site_meta` + `pages_index.seo_*` — zero `data/repos` disk read!). |
| 4 | `@fastify/static` (`web/dist`) + SPA `setNotFoundHandler` | `server/index.ts:141, 366` | Serves `web/dist/*` (allowlisted) + **PG-only** `resolvePublicSiteHead` / `renderShareIndexHtml` (reading `spaces.public_site_meta` + `pages_index.seo_*` — zero `data/repos` read!). |

### 6.3 All 58 MCP Tools + `prompts/get` (`server/mcp.ts`)

Dispatched inside one central wrapper in `buildFolioMcpServer` (wrapping `guardReviewMode`, shared by `/mcp`, `buildAssistantTools`, and `codexRunMcp`). Callers from `/mcp` pass `McpAuth.authContext` and `buildAssistantTools` passes `{ authKind: 'assistant' | 'assistant-public', runId }` into `McpActor.authContext` (§5.3); in `active-active` mode (`clusterConfig.mode === 'active-active'`), the central wrapper enforces symmetric `exp > pgNow` for `external-jwt` before both local and remote execution; remote spaces dispatch over `POST /internal/rpc/mcp` with `SerializedRpcActor` (§5.3); local spaces run inside `spaceContextAls`.

| Resolver | Count | Exact Tool Names & Input Keys (verified against `server/mcp.ts` at `86dd5f0`) |
| --- | --- | --- |
| **`none` (PG-only)** | 6 | `list_spaces` (`{}`), `search_pages` (`query`), `search` (`query`), `resolve_folio_url` (`url`), `list_skills` (`{}`), `folio_table_list` (`space?`, PG-only even when omitted) |
| **`creating`** | 1 | `create_space` (`name`) |
| **`skill` (`findSkill` -> space)** | 1 (+ `prompts/get`) | `get_skill` (`skill`), plus `prompts/get` (`name`) |
| **`space` (`args.space`)** | 17 | `list_tree`, `create_board`, `create_page`, `journal_day`, `list_templates`, `create_page_from_template` (`space`, `templateId`), `create_template`, `list_unresolved_links`, `list_orphans`, `get_graph` (`space`, `page?`), `list_tags`, `list_properties`, `folio_table_create`, `create_form`, `rename_tag`, `save_base` (`space`, `path?`/`id?`), `publish_artifact` (`space`, `id?`) |
| **`page` (`args.id`)** | 28 | `read_page`, `fetch`, `update_board`, `board_ops`, `save_page_as_template`, `move_page` *(same-space only)*, `delete_page`, `rename_page`, `update_page`, `get_backlinks`, `get_page_metadata`, `query_base`, `page_history`, `page_at_sha`, `folio_table_schema`, `folio_table_query`, `folio_table_insert`, `folio_table_update`, `folio_table_move_row`, `folio_table_delete`, `folio_table_add_column`, `folio_table_update_column`, `folio_table_delete_column`, `folio_table_save_view`, `folio_table_delete_view`, `update_form`, `convert_canvas_to_board`, `set_page_properties` |
| **`page` (`args.page`)** | 3 | `list_comments` (`page`), `check_page_writing_rules` (`page`), `add_comment` (`page`) |
| **`thread` (`args.threadId`)** | 2 | `reply_comment` (`threadId`), `resolve_comment` (`threadId`) |
| **Total** | **58 tools + `prompts/get`** | `6 + 1 + 1 + 17 + 28 + 3 + 2 = 58` (zero duplicates, zero missing) |

### 6.4 Automated Completeness Tests (CI Gate)

1. **`server/cluster/routeCompleteness.test.ts`:** Boots full `registerAppRoutes` with an `onRoute` collector and asserts:
   - **100%** of registered Fastify routes carry a valid `config.clusterSpace` declaration.
   - Every parameterized declaration (`param`, `page`, `table`, `share`, `shareId`, `trash`, `proposal`, `form`, `comment`, `thread`, `run`, `conversationRun`) names a parameter that exists in that route's Fastify URL pattern; wildcard routes (`/art/*`, `/a/teams-card/*`) use `artWildcard` / `teamsCardWildcard`.
   - Zero `/internal/*` routes exist on the public Fastify instance.
   - The 4 non-route surfaces match the audited manifest (fails if a new `upgrade` listener or `onRequest` repo reader is added).
2. **`server/cluster/mcpCompleteness.test.ts`:** Instantiates `buildFolioMcpServer`, asserts **58/58** tools + `prompts/get` have a resolver entry (zero stale entries), AND validates every resolver's declared argument key (`space`, `id`, `page`, `threadId`, `skill`) against the tool's real Zod `inputSchema` (fails immediately if a resolver names an arg that does not exist or is optional without fallback!).

---

## 7. Closing Every Remaining Gap from `response.md`

| # | Gap from `response.md` | Resolution in Stage 3 |
| --- | --- | --- |
| 1 | **Assistant runs without a space** (`space = null`, or `{ space: null, pageId }`) | `POST /api/assistant/runs`, `/chat/stream`, and `/warm` resolve `space ?? pageSpace(pageId)`. If resolved to a space, relay to its owner. If both `space` and `pageId` are `null`, run on the **originating pod**. Record `ai_runs.pod_id`. All follow-up routes (`events`, `stop`, `approvals`, `chat/:conversationId/stop`) relay via `ai_runs.pod_id` (or `loadTerminalFromDb` if ended/dead). `GET /api/assistant/runs/active`, `/chat`, `/conversations` query PG `ai_runs` (not process memory!). Any cross-space MCP tool call routes via `/internal/rpc/mcp` with full `confineSpace` enforcement. |
| 2 | **`pageIdClaims` (`storage.ts:1135`)** | Replaced by `page_id_claims(space_slug, rel_path, page_id UNIQUE, pod_id)` in PG (`PRIMARY KEY (space_slug, rel_path)`). Matches `claimPageId(abs, id)` and `takeIdClaim(abs)` semantics across pods and cleans up via drain/sweeper. |
| 3 | **`rootPathCache` & `lightFootprintCache` (`storage.ts:126-128`)** | Strictly owner-local (evicted on drain/fence); `rowToEntry` derives `absPath` from the `root_path` joined from PG (`spaces`), never from `rootPathCache` on non-owners. |
| 4 | **Disk-derived tables & public SEO/site metadata** | `spaceTx` guards all 12 tables (§4.3). `INDEX_META_VERSION` (`shared/contracts.ts`) is bumped so post-080 acquisition scans re-parse unchanged files once and persist `spaces.public_site_meta` (`.folio/site.json`, `.folio/site.css`, asset manifest, `llms` flag) and `pages_index.seo_unlisted / seo_title / seo_description / seo_image` in PG under `spaceTx`. While `public_site_meta IS NULL` or `seo_unlisted IS NULL` (right after 080), public reads trigger owner acquisition/relay and treat any remaining `NULL` fail-closed as `unlisted = true` (`noindex`, excluded from sitemap) and `{ llms: false }` — never swallowing `SpaceOwnershipLostError`! |
| 5 | **`scanSpace` mutates disk** | Runs strictly on space owner inside `spaceFs` + `spaceTx`; persists scan summary to `spaces.last_scan_report` so `GET /api/admin/boot-scan` works across pods. |
| 6 | **`backfillTrashFromDisk` races at boot** | Runs only under `withBootLock` (`skipBootBackfill: true` on route registration). |
| 7 | **PG-backed `spaces.git_conflicts` security** | `performSync` / `resolveConflict` persist conflict entries in `spaces.git_conflicts jsonb` under `spaceTx`; `GET /api/spaces` and `GET /api/admin/spaces` filter every entry through `effectivePageRole` (identical to `getSpaceConflicts(space, viewer)`) so restricted pages and `.agent/**` never leak paths or titles. |
| 8 | **`askpass.mjs` rewritten at boot** | Shipped read-only in image with host binding (Stage 1 item 3); static check confirms `active-active` never writes `askpass.mjs` under `data/`. |
| 9 | **Per-process rate limiters (incl. `chat/connect.ts:227`) & sync -> async migration** | Unified `async checkClusterRateLimit(bucket, key, limit, windowMs): Promise<boolean>` covering `rateLimit.ts`, `demoLimits.ts`, `auth/session.ts` login, `forms/rateLimit.ts`, `oauth/routes.ts`, `assistant/warm.ts`, `integrations/chat/teamsSsoRoutes.ts`, and `integrations/chat/connect.ts:227`. Uses Redis sorted set when available, else atomic upsert on `cluster_rate_limits` (`UNLOGGED` PG table). **Mandatory conversion rule:** All callers of `rateLimited()` convert to `await` (TypeScript return type + ESLint `no-floating-promises` prevents an unawaited `Promise` from being truthy and blocking 100% of requests!). |
| 10 | **PDF export Chromium queue (`export/pdf.ts`)** | Bounded cluster-wide by `FOLIO_CLUSTER_PDF_MAX_CONCURRENT` (default `2`) via **64-bit schema-scoped** PG session advisory lock slots `hashtextextended('folio-pdf-slot:' || i || ':' || COALESCE(current_schema(), ''), 0)` (`i = 0..max-1`), max 1 local Chromium per pod, answering `503 Retry-After` when all slots are busy. Every pod can render PDFs for the spaces it owns. |
| 11 | **Audit log `client_ip` & `pod_id`** | `recordAudit` uses `poolQuery()` (never `txClientAls`), attaching `client_ip` (from request ALS, already injected from `x-folio-client-ip` on relayed calls) and `pod_id` into `audit_log(client_ip, pod_id)`. |
| 12 | **Crash-safe space creation & durable trash purge/restore protocol** | **Mode scope:** `space_owners` writes during creation and `trash_items.restoring_by_pod`/`claim_op` claims (and all `AND restoring_by_pod = $me` predicates below) apply strictly in **`active-active`** mode (in `hot-standby`, the singleton `cluster_instance_lease` already serializes all spaces, so `hot-standby` never populates `space_owners.pod_id` — preventing self-blocking of standbys under §3.1 — and `off`/`hot-standby` omit `restoring_by_pod`/`claim_op` predicates while still persisting `restoring_target_*` for crash-resumable restores). In `off` mode, `$me` for `creating_pod_id` is a non-null per-process ephemeral UUID so the guarded `creating = false` `UPDATE` works identically.<br>**Space creation** (`createSpace`, `createSpaceFromRepo`): (1) short TX inserts `spaces(creating=true, creating_dir_owned=false, origin, creating_pod_id=$me)` and (in `active-active` only) upserts `space_owners(space_slug, pod_id=$me, term=nextTerm)` (preserving monotonic `term` if the slug had a prior row from `deleteSpace`!; `listSpaces`/`getSpaceInfo`/`spaceExists`/`refreshRootPathCache`/`startPeriodicFetchForAllSpaces`/all `publicSites.ts` queries incl. `:210, :218` filter `NOT creating AND NOT deleting`, while **`registerReposOnBoot` (`storage.ts:873-912`) checks raw `spaces`** — pushing active rows to `registered` and `continue`-ing **without pushing** on `creating OR deleting` rows! — and **`isSpaceSlugTaken` (`storage.ts:3448`) / `uniqueSpaceSlug`** check raw `spaces` AND `trash_items.restoring_target_slug`); (2) non-recursive `mkdir(REPOS_DIR/slug)`: on `EEXIST`, deletes ONLY the `spaces` reservation row (`WHERE creating AND creating_pod_id = $me AND NOT creating_dir_owned`) and releases `space_owners` (if `active-active`) **without ever touching disk**, then tries next suffix; **ONLY AFTER `mkdir` succeeds**, immediately runs `UPDATE spaces SET creating_dir_owned = true WHERE slug = $1 AND creating = true AND creating_pod_id = $2` BEFORE writing/cloning any file! (3) populate/clone; (4) publish (inside `spaceTx(slug, ...)` in `active-active`, direct TX in `hot-standby`/`off`) with guarded `UPDATE spaces SET creating = false, creating_pod_id = NULL, creating_dir_owned = false WHERE slug = $1 AND creating = true AND creating_pod_id = $2 RETURNING slug` + memberships — if 0 rows returned (creator froze past TTL and lost reservation), abort creation! If creation fails while the creating pod is still live and unfenced: if **`creating_dir_owned = true`**, removes `REPOS_DIR/slug` via `spaceFs.rm` + `removeSpaceToken(slug)` **first** and deletes the `spaces` reservation row ONLY if disk removal succeeds (on disk-removal failure, marks `creating_pod_id = NULL, creating_abandoned_at = now()` so the partial dir stays hidden!); if **`creating_dir_owned = false`**, deletes ONLY the `spaces` row (never touching disk; if that PG `DELETE` fails, leaves `creating_dir_owned = false` so cleanup still never touches disk!), and releases `space_owners` (if `active-active`) in `finally`. On `SIGKILL` mid-create, the PG-only sweeper (§3.4 step 4, also invoked by `runSweeperOnce` in `hot-standby`) **never deletes** the `spaces` row and never touches `data/repos`; it clears `creating_pod_id = NULL` (setting `creating_abandoned_at = COALESCE(creating_abandoned_at, now())` on non-restore reservations, and leaving `creating_abandoned_at = NULL` on restore reservations), preserving the durable PG marker while unblocking `cluster_pods` cleanup.<br>**Mode-specific abandoned-creation reconciliation (`reconcileAbandonedCreations`):** always filters `creating = true AND creating_pod_id IS NULL AND creating_abandoned_at IS NOT NULL AND NOT EXISTS (SELECT 1 FROM trash_items WHERE restoring_target_slug = slug)`, removes `REPOS_DIR/<slug>` recursively + `removeSpaceToken(slug)` **ONLY when `creating_dir_owned = true`** — when `creating_dir_owned = false`, runs only a **non-recursive `rmdir(REPOS_DIR/<slug>)`** (ignoring `ENOENT`/`ENOTEMPTY`/`EEXIST`/`ENOTDIR`, so an empty directory created by a crash between `mkdir` and `UPDATE creating_dir_owned = true` is removed and the exact slug is released, while any pre-existing non-empty directory stays 100% untouched!), and deletes the `spaces` row ONLY AFTER disk cleanup succeeds:<br>• **`active-active`:** single-runner job outside the PG-only sweeper; runs **only** the `space_owners` claim TX (§3.2 step 1, never `recoverSpaceGit` or `scanSpaceForBoot`), enters the `creating` `spaceFs` context, re-verifies the predicate after claim, runs `spaceFs.rm` + `removeSpaceToken(slug)` **outside any PG transaction** (when `creating_dir_owned = true`, obeying §4.1's no-disk-I/O-inside-`spaceTx` rule!), **then** executes `DELETE FROM spaces` inside `spaceTx` after disk removal succeeds, and **always releases `space_owners` in `finally`** even if `rm` fails.<br>• **`hot-standby`:** runs exclusively on the active leader inside `acquireAllSpaces()` right after `runSweeperOnce` (which runs step 4) and right before `prepareSpacesRegistry` (`recovery.ts:149`), using the **already-held `cluster_instance_lease`** (NO `claimSpace`, NO `space_owners` write, NO `spaceTx`!), logging per-slug failures without aborting `acquireAllSpaces`.<br>• **`off`:** runs under `withBootLock` before `prepareSpacesRegistry` (`index.ts:412`), touching **only** rows already marked `creating_pod_id IS NULL AND creating_abandoned_at IS NOT NULL` (never touching a row with an active `creating_pod_id` during a rolling update, and logging a boot `warn` if any `creating = true` row with non-null `creating_pod_id` remains after a `SIGKILL` in `off` mode so operators know it stays safely hidden).<br>**Pre-claimed trash insert on delete (`deletePage` / `deleteSpace`):** Inserts `trash_items` with **`restoring_by_pod = $me, claim_op = 'delete'`**, moves files into `data/.trash`, and clears `restoring_by_pod = NULL, claim_op = NULL` ONLY AFTER the move completes (prevents a concurrent `purge` on another pod from deleting the row before files arrive!).<br>**Durable trash purge (preserves `purge.test.ts:259` `rm`-before-`DELETE` security invariant!):** `purgeTrashItem`, `emptyTrash`, `purgeExpiredLazily`, and `purgeDeletedSpaceLeftovers` (`trash/service.ts:766`) (1) atomically claim rows in PG: `UPDATE trash_items SET restoring_by_pod = $me, claim_op = 'purge' WHERE ... AND restoring_by_pod IS NULL AND restoring_target_slug IS NULL AND restoring_target_rel IS NULL RETURNING *`; (2) `fs.rm` the claimed files under `data/.trash` (if `rm` fails, clear `restoring_by_pod = NULL, claim_op = NULL` and keep the row so `backfillTrashFromDisk` can NEVER resurrect restricted pages with `payload = NULL`!); (3) only after `rm` succeeds, `DELETE FROM trash_items WHERE id = $1 AND restoring_by_pod = $me`. Zero `rm -r` vs `rename` race AND zero restricted-page leak!<br>**Durable trash restore (`restoreTrashItem`):**<br>• **Claim:** `UPDATE trash_items SET restoring_by_pod = $me, claim_op = 'restore' WHERE id = $1 AND restoring_by_pod IS NULL RETURNING *` (0 rows -> `409 Conflict`).<br>• **`requireTrashContent` guard:** NEVER deletes a `trash_items` row while `restoring_by_pod IS NOT NULL OR restoring_target_slug IS NOT NULL OR restoring_target_rel IS NOT NULL`.<br>• **Non-space (page/folder) restore (`kind <> 'space'`, crash-resumable!):** persists `restoring_target_rel = $targetRel, restoring_actor_id = $actorId` **before** `rename`, moves `srcAbs -> destAbs` (and child dir `srcChildDirAbs -> destChildDirAbs` when present), replays `claimPageId`/`claimTrashedIds`, restores sidecars + `page_access` rules from `payload`, scans, then deletes `trash_items` row. On live-pod exception after `rename`, moves files back before clearing `restoring_by_pod = NULL, claim_op = NULL, restoring_target_rel = NULL, restoring_actor_id = NULL`. On `SIGKILL` (before 1st rename, between 1st and 2nd rename, or after both renames), next space acquisition (§3.2 step 6) reconciles both renames and finishes applying sidecars + access rules **before** `scanSpaceForBoot` runs (even if the sweeper has not run yet!).<br>• **Space restore (`kind = 'space'`, supports both `fullRepo` and legacy non-empty `rootPath` via `restoreTargetFor(snapshot, slug)`!):**<br>  - Fresh (`restoring_target_slug IS NULL`): reserves `spaces(creating=true, origin='restore', creating_pod_id=$me)` + `space_owners`, records `UPDATE trash_items SET restoring_target_slug = $slug, restoring_actor_id = $actorId WHERE id = $1 AND restoring_by_pod = $me` **before** `mkdir`/`rename`, moves `srcAbs` into `restoreTargetFor(snapshot, slug)`, restores members/groups/access/public settings/remote/`rootPath`/`light_footprint`, scans, then commits `creating = false` + `DELETE FROM trash_items` in one TX.<br>  - Resume (`restoring_target_slug IS NOT NULL`): skips `INSERT INTO spaces` (updates existing `spaces.creating_pod_id = $me` and claims `space_owners`), checks if `srcAbs` still exists in `data/.trash`: if yes (crash between `mkdir` and `rename`!), moves `srcAbs` to `restoreTargetFor(snapshot, slug)` (reusing the reservation dir); if no, verifies `restoreTargetFor(snapshot, slug)` exists; then resumes Git/members/access/settings/scan and commits `creating = false` + `DELETE FROM trash_items` in one TX.<br>• **`registerReposOnBoot`** skips every directory matching any `trash_items.restoring_target_slug`.<br>• **Safe stuck-restore escape hatch (`POST /api/trash/:id/abandon-restore`, `instance-admin`, `cookieOnly`):**<br>  - **Atomically claims the row first** (scoped strictly to stuck restores — never touches an interrupted `deleteSpace`!): `UPDATE trash_items SET restoring_by_pod = $me, claim_op = 'restore' WHERE id = $1 AND (restoring_target_slug IS NOT NULL OR restoring_target_rel IS NOT NULL) AND (restoring_by_pod IS NULL OR NOT EXISTS (SELECT 1 FROM cluster_pods p WHERE p.id = trash_items.restoring_by_pod AND p.lease_until > now() AND p.fenced_at IS NULL)) RETURNING *;` (0 rows -> **`409 Conflict`**). Releases `restoring_by_pod = NULL, claim_op = NULL` in `finally` on error or when keeping the row.<br>  - For `kind <> 'space'`: routes to the **space owner**, which moves any already-moved target files back to `trash_path` (if `trash_path` is free) or runs `scanSpace` with `resolveRestoredAccess(..., restoredPathMapper(row, row.restoring_target_rel))` before clearing `restoring_target_rel = NULL, restoring_actor_id = NULL, restoring_by_pod = NULL, claim_op = NULL` (so a restricted page can NEVER become readable without its access rules!).<br>  - For `kind = 'space'`: claims `space_owners` + enters the `creating` context for `restoring_target_slug`; if `trash_path` is free, moves `restoreTargetFor(snapshot, slug)` back to `trash_path` via `spaceFs`, OR if `trash_path` still holds the source (crash between `mkdir` and `rename`) and the reserved target dir is empty, removes the empty reserved dir via non-recursive `rmdir`; in either clean case, in **one transaction** deletes the hidden `creating = true` space row AND clears `restoring_target_slug = NULL, restoring_actor_id = NULL, restoring_by_pod = NULL, claim_op = NULL` on `trash_items`. If `trash_path` is not free while a non-empty target dir still exists on disk, keeps the `trash_items` row & boot exclusion intact rather than exposing an unprotected directory to `registerReposOnBoot`. |
| 13 | **Exclusive page creation (`journal.ts`, `storage.ts:createPage`)** | Uses `writeFileAtomicExclusive` / `O_CREAT \| O_EXCL` (`EEXIST -> 409`). |
| 14 | **In-memory print/import state** | `cluster_print_tickets`, `cluster_import_jobs`, and `cluster_space_import_progress` (`UNLOGGED` tables in `080`) make `GET /api/export/print/:ticket`, `GET /api/import/jobs/:id`, and `GET /api/spaces/import-progress/:id` work on any pod in Stage 3. |
| 15 | **Cursor agent store (`data/assistant/state`)** | Stays on shared RWX volume (guarded by `073_ai_runs_one_active.sql` unique index); `CODEX_RUN_ROOT` defaults to a pod-local path under `os.tmpdir()` (or an operator-mounted `emptyDir`); `CURSOR_AGENT_WORKSPACE_ROOT` stays under shared `data/` by default, and an `emptyDir` override must use the same path on every pod. |

---

## 8. Acceptance Criteria & Verification Plan

| ID | Criterion | Verification |
| --- | --- | --- |
| **AC1** | **Per-space ownership, mode lock, concurrent claim safety & bidirectional `term` continuity:** Two pods serve different spaces simultaneously; two pods racing to claim a space with **no row yet in `space_owners`** elect exactly one owner (zero steal!); a burst of 20 claims against a dead owner's open `spaceTx` never blocks or self-fences the surviving pod's lease renew; mixing `hot-standby` and `active-active` pods (both directions — including `hot-standby` refusing boot/claim while any `active-active` pod is live even if `draining = true` or holds `space_owners`, checked BEFORE `registerPod()` with `deregister()` on refusal so a refused pod never blocks active-cluster claims, and `active-active` refusing while pre-080 pods are live) is refused; **mode-switch regression (`coordinator.test.ts:214-228` shape):** expiring a Stage 2 leader's `cluster_pods.lease_until` while its `cluster_instance_lease` (`id = 1`) remains live still refuses `active-active` startup AND blocks `claimSpace` until the instance lease expires/releases; pre-080 rolling upgrade in `hot-standby` succeeds against a real `078`/`079` leader + standby; round-trip `Stage 2 -> 080 -> Stage 2 -> Stage 3 -> Stage 2 -> Stage 3` strictly increases `lease_term`; `deleteSpace` preserves `space_owners.term`; drain state produces bounded wait (zero livelock) and never leaks `421` externally. | PG integration test (`server/cluster/ownership.test.ts`). |
| **AC2** | **Three fencing choke points, `active-active` `lateWrite` wiring, verified handover commit & TOCTOU-proof streams:** All tests run in real `FOLIO_CLUSTER_MODE=active-active` (`isClusterMode() === true`, pod-level `getHeldPodLease()` + per-space `getHeldLease(space)` active across `lateWrite.ts`/`spaceWrites.ts`/`gitSync.ts`/`collab.ts`!); raw `fs` import outside non-repo allowlist (incl. `safeServe.ts`, `export/print.ts`, `linkPreviewImage.ts`, `routes.ts:1137`, `artifact/serve.ts:181`, `fileAccess.ts:450`) fails `spaceFsGuard.test.ts`; calling `spaceFs` inside open `txClientAls` throws; raw `git` spawn fails `gitExecGuard.test.ts`; disk-derived PG write outside `spaceTx` or on closed `spaceTx` throws in BOTH test and prod (`spaceTxGuard.test.ts`); open `spaceTx` blocks claim until commit or `idle_in_transaction_session_timeout` after packet-drop; **handover verified commit regression:** injecting a late rename during handover staging (`gitSync.commitVerified` in §3.3 step 4, under `withLocalSpaceMutex -> withGitSpaceLock`) catches/repairs the stale file so the next owner can never push stale bytes, and a failing `commitVerified` still releases `space_owners`; **TOCTOU stream & `openRead` regressions:** replacing a repo path between validation and the first streamed read of `spaceFs.createReadStream` (and `fileAccess.ts`/`serveHeadersForHandle`) serves only the validated open-fd bytes; stale `unlink` is restored before `404`; resurrected tombstone returns `404` (not `503`); legitimate external edit (`repaired: false`) is served cleanly without `503`; unrecoverable `> 4 MiB` returns `503`; HTTP `Range`/`206`/`416`/`304`/`HEAD`/`size === 0` work with zero fd leak, and `pageReferences` does not cache empty refs on PG error. | Static guard suites + 2-connection PG partition test (`spaceTx.test.ts`) + `spaceFsStream.test.ts` + `handoverCommit.test.ts`. |
| **AC3** | **All 10 security requirements:** Missing/invalid mTLS refuses boot; wrong peer `cert_fp` rejected before cookies sent; cert rotation succeeds across already-open keep-alive pools with `maxCachedSessions: 0` and symmetric `prev_cert_fp`; tampered method/path/query/signed header or stale timestamp (> 30 s) or replayed nonce rejected with `401`; public listener strips exact `x-folio-actor` and `x-folio-{client,actor,rpc,relay}-*` (HTTP + WS) while preserving `x-folio-visitor` and `x-folio-offline-account`, and returns `404` on `/internal/*`; relayed requests preserve real client IP/Host/protocol in `rateLimit`, `session`, custom-domain sites, and OAuth audience; unauthenticated/unauthorized callers never claim spaces and leak zero existence/owner info; typed `authz` (`instance-admin`, `space-admin`, `editor-or-instance-admin`, `editor-or-cookie-instance-admin`, `member`, `trash-visible`, `public`, `capability`) and `cookieOnly` enforced on front pod via `user.isAdmin` and existing role helpers (incl. strict `member` on `export.zip`/`git/token`/`scan-settings`, `editor-or-instance-admin` on `sync`, and `editor-or-cookie-instance-admin` on `resolve-conflict` so editor PAT succeeds while outsider admin PAT gets `404` without claim!); SSRF guard blocks metadata, internal port, non-allowlisted RFC1918, `EXPORT_ALLOW_REMOTE_ASSETS=1`, **Git HTTP/HTTPS DNS rebinding & redirects via the unified loopback guarded proxy (covering both `CONNECT` and `GET http://`, plus operator-proxy `CONNECT <validated_ip>` pinning with divergent DNS answers tested inside the built container)**, and **both `ssh://` and `git@host:path` SSH transports** (unless guarded opt-in with `HostKeyAlias`); `TRUST_PROXY=true` or unset `PUBLIC_URL` refused at boot; HKDF domain separation verified; 60 s socket recheck disconnects revoked sessions, disabled users, revoked page access, deleted share links, **and `publicVisitor` sockets whose space became private or page/ancestor became restricted (while keeping still-public visitors connected)**. | Dedicated security test suite (`server/cluster/internalSecurity.test.ts`) + separate security review before merge. |
| **AC4** | **100% route, non-route & MCP completeness:** Every Fastify route (incl. `linkPreviewImage.ts`, `teamsCardImage.ts`, `POST /api/pages/:id/comments` = `page('id')`, `publicLlms.ts`), all 4 non-route surfaces, and all 58 MCP tools + `prompts/get` (validated against real Zod `inputSchema` keys!) pass completeness tests. | `routeCompleteness.test.ts` + `mcpCompleteness.test.ts`. |
| **AC5** | **Streaming uploads & zero duplicate mutations:** 50 MB multipart upload and 72 MB artifact upload relay over mTLS without full-body buffering; mid-flight socket drop after sending a `POST /api/pages` or `POST /api/tables/:id/rows` returns `503` (never duplicates!), while `421` retries cleanly. | `relay.test.ts`. |
| **AC6** | **WebSocket `/collab` relay (incl. anonymous public table viewing & 60 s revocation), public SEO fail-closed & isolated failover:** Two browsers connect via pod A while pod B owns S1 and pod A owns S2. Edits on S1 converge with zero duplication; `SIGTERM` on pod B hands S1 over to pod A while S2 editing never disconnects. **Anonymous public table & revocation regressions:** a visitor without a cookie or `?share=` token connects via non-owner pod A to `/collab/<pageId>` on (a) a published public table page and (b) a restricted child page in the same public space -> only the published page connects and streams read-only (`makeSilentViewer` enforced on owner; writes dropped), while the restricted child is rejected (`401`) on pod A without claiming; during the 60 s re-check, a still-public visitor stays connected, whereas turning the space private OR restricting the page/an ancestor closes the socket (`4401`). Right after migration 080 (before scan, `seo_unlisted IS NULL` / `public_site_meta IS NULL`) AND after scan, an `unlisted: true` page keeps `noindex` and stays out of `sitemap.xml` / `llms.txt`, `seo_image` (`og:image`) survives on non-owner pod, `"llms": false` stays enforced, and `spaces.git_conflicts` hides restricted pages from unauthorized viewers. | `activeActive.integration.test.ts`. |
| **AC7** | **Internal RPC + complete `McpAuth` / `McpActorAuthContext` / `SerializedRpcActor` fidelity & symmetric JWT expiry:** Cross-space copy, assistant/Codex cross-space MCP tool calls (carrying `runId` via `buildAssistantTools`), and chat link previews succeed via `/internal/rpc/*`; **end-to-end `/mcp` → owner regression across all 3 `/mcp` auth kinds** carrying `McpAuth.authContext`: valid PAT accepted, valid OAuth access token (carrying `grantId` + `tokenHash`) accepted (and refresh token hash / expired token / revoked grant rejected!), valid `external-jwt` (carrying `tokenId` + verified `exp`) accepted; **post-admission revocation/expiry & clock-parity regressions:** revoking the OAuth grant (or PAT) OR expiring the `external-jwt` (`exp <= pgNow`, checked identically against PG clock before both local AND remote tool execution!) *after* front-pod `/mcp` admission rejects with `401` before the tool runs (with zero local-vs-remote asymmetry and unaffected by 30 s inter-pod clock skew!); valid `assistant` `agent` write accepted (`run_mode = 'agent' -> ['read', 'write']`), `ask` write rejected, `assistant-public` verified via `ai_conversations.public_space`; disabled user or call outside `confineSpace` rejected on owner even when user personally has access; exhaustive `keyof McpActor` & `McpActorAuthContext` serialization test passes. | `internalRpc.test.ts`. |
| **AC8** | **Crash-safe create, durable purge & restore (`kind <> 'space'` + space `fullRepo` & `rootPath`):** **Interrupted clone hiding & `creating_dir_owned` regressions:** kill a `createSpaceFromRepo` clone after `creating_dir_owned = true` and the first file lands on disk, run the PG-only sweeper (clears `creating_pod_id = NULL`, sets `creating_abandoned_at = now()` without deleting the `spaces` row), and restart (`registerReposOnBoot` in `active-active`, `hot-standby`, and `off`) -> the partial repo stays hidden (never pushed to `registered`, never scanned, never exposed by `publicSites.ts` incl. `resolvePublicSiteByHost`, and acquisition refuses `creating = true` even on `DELETE /api/admin/spaces/:space`!); **mode-specific reconciliation regressions:** in `hot-standby`, the leader cleans up an abandoned `creating = true` reservation inside `acquireAllSpaces()` using its `cluster_instance_lease` (never calling `claimSpace`), reaches `active` cleanly, and a standby boots cleanly after a space creation in `hot-standby` (zero `space_owners` self-block!); in `off`, boot only cleans rows already marked `creating_pod_id IS NULL AND creating_abandoned_at IS NOT NULL`; **pre-existing dir safety (`creating_dir_owned = false`):** when `data/repos/docs` already exists non-empty and unregistered on disk and `createSpace("Docs")` either crashes before `EEXIST` handling OR hits a PG error on reservation `DELETE`, neither live cleanup nor `reconcileAbandonedCreations` ever deletes the pre-existing folder or its files; conversely, when `mkdir` succeeds (creating an empty dir) and the pod crashes before `creating_dir_owned = true` is recorded, `reconcileAbandonedCreations` removes the empty dir via non-recursive `rmdir` and releases the exact slug for reuse; a frozen creator trying to publish `creating = false` after losing its reservation aborts (0 rows); `reconcileAbandonedCreations` releases `space_owners` even on `rm` failure, runs `spaceFs.rm` on `REPOS_DIR/<slug>` **outside any PG transaction** first (when `creating_dir_owned = true`, obeying §4.1) and only then runs `DELETE FROM spaces` inside `spaceTx`; an interrupted space restore's dead `creating_pod_id` is cleared without `creating_abandoned_at` so `cluster_pods` is purged while the restore stays resumable; failed `rm` during purge preserves the `trash_items` row (`purge.test.ts:259`); concurrent `purgeTrashItem` vs `deletePage`/`deleteSpace` vs `restoreTrashItem` across two pods cannot race; killing a pod mid-page-restore (real `TrashKind` `'doc'` leaf without child dir AND `'folder'` with child dir, sweeper deliberately delayed, tested at ALL 4 crash points: before 1st rename, between 1st and 2nd child-dir rename, after both renames, AND a **second crash during step 7 scan** after claims were prepared — including a restricted PDF inside a `-restored` folder and a partial-destination conflict on the child dir!) reconciles files (never treating missing optional child dir as conflict, never overwriting if both source & dest exist, still merging `RestoredAccess` whenever any file is already at destination), replays `claimPageId`, passes merged `RestoredAccess` (`byId` + `byPath` via `restoredPathMapper`) into `scanSpaceForBoot`, and deletes `trash_items` ONLY after scan commits; killing a pod mid-space-restore (between `mkdir` and `rename` AND after `rename`, for both `fullRepo` and legacy non-empty `rootPath`, on **both** the original slug and a `-restored` slug when a live space occupies the original slug) loses zero files under `data/repos`, `requireTrashContent` keeps the row, `registerReposOnBoot` skips `restoring_target_slug`, **the sweeper clears the dead `restoring_by_pod`/`claim_op`**, and retrying restores all members/access/remote/settings; killing a `purge` or a `restore` before `restoring_target_slug` is written while a live space shares the same slug (`claim_op <> 'delete'`) clears the dead claim in the sweeper and keeps the live space intact even if `REPOS_DIR/<slug>` is absent; `POST /api/trash/:id/abandon-restore` atomically claims only stuck restores (`409` on live restore, concurrent resume, or interrupted `deleteSpace`), preserves access restrictions even after `rename` on a restricted page, and clears `creating` + `restoring_target_slug`/`restoring_actor_id` atomically on space abandon; interrupted `deleteSpace` (`claim_op = 'delete'`) after `moveSpaceToTrash` (including on an empty space with 0 indexed pages!) transitions cleanly to `spaces.deleting = true`, and `spaces.deleting = true` finishes cleanly in the 100% PG-only sweeper; empty repo dir with non-empty `pages_index` (without dead-pod `claim_op = 'delete'` moved trash) refuses acquisition. | `createRestoreRecovery.test.ts`. |
| **AC9** | **Relay latency budget & cross-pod operational state:** Pooled mTLS HTTP + WS relay p95 added latency `<= 10 ms` (100+ requests after warm-up); print ticket created on pod A works on pod B; Confluence import job & Git import progress polled on pod B succeed; `GET /api/assistant/runs/active` returns pod A's run from pod B; async rate limiters enforce cluster-wide caps with Redis or `cluster_rate_limits`. | `relay.test.ts` + `operationalState.test.ts`. |
| **AC10** | **Docker Compose CI failure suite (`active-active`):** Extends `deploy/cluster-test/` with `FOLIO_CLUSTER_MODE=active-active` + ephemeral test CA/mTLS certs running all 5 scenarios: owner `SIGKILL` during live edits (unrelated space uninterrupted!), network cut from PG (`claim` within `TTL + timeout`, stalled write repaired, zero duplicate content), kill during `git merge`, kill mid-create/mid-restore, version-gate rolling update + rollback (including `outdated` cutting `none` routes!). | `node deploy/cluster-test/run.mjs --mode active-active` green in CI. |
| **AC11** | **Zero regression on `off` and `hot-standby`:** `npm run typecheck`, all Stage 2 `server/cluster/` tests, targeted server suites, and `npm run build` pass. | Full gate run. |

---

## 9. Phased Implementation Plan (Post-Gate 2)

1. **Phase 1 — Migration 080, Config, Mode Lock, HKDF Keys, SSRF Guard, Async Rate Limits & Audit Context:**
   - `db/migrations/080_cluster_active_active.sql`, `server/cluster/config.ts`, `server/secretCrypto.ts` (`deriveSecretKey`), `server/net/ssrfGuard.ts` (Node + unified Git loopback guarded HTTP CONNECT proxy + guarded SSH opt-in + OIDC + `EXPORT_ALLOW_REMOTE_ASSETS` gate), `server/audit.ts` (`client_ip`, `pod_id`), `server/rateLimit.ts` (async Redis/PG conversion across all callers incl. `chat/connect.ts`), PG-backed `cluster_print_tickets` / `cluster_import_jobs` / `cluster_space_import_progress` / `public_site_meta` / `pages_index.seo_*` + `INDEX_META_VERSION` bump.
2. **Phase 2 — Three Choke Points, Ownership Engine & Durable Create/Restore:**
   - `server/cluster/spaceFs.ts` (incl. `openRead`/`createReadStream`), `server/cluster/spaceTx.ts` (`poolQuery` separation, strict closed-store throw), `server/cluster/gitExec.ts` (clean env + SSRF flags), `server/cluster/spaceOwners.ts` (shared boot lock, transactional version gate, bidirectional `term` continuity), per-space `recovery.ts` (empty-dir-with-index guard) + drain + chunked `deleteSpace` + single-runner jobs + sweeper, `page_id_claims`, durable `creating` / `restoring_by_pod` / `claim_op` / `restoring_target_slug` / `restoring_target_rel` / `restoring_actor_id`.
   - Static guard tests (`spaceFsGuard.test.ts`, `gitExecGuard.test.ts`, `spaceTxGuard.test.ts`).
   - *(Coordinated mechanical pass with `@skravtsov`: migrate ~43 `fs` files onto `spaceFs`.)*
3. **Phase 3 — Internal mTLS Listener, Signed Client Relay, `/collab` WS Relay & Internal RPC:**
   - `server/cluster/mtls.ts` (cert-fp pinning, `maxCachedSessions: 0`, PG-first rotation & socket recycling), `server/cluster/internalServer.ts` (client identity injection onto `request.ip/hostname/host/protocol`), `server/cluster/relay.ts` (safe retry policy, separate short/long pools), `server/cluster/internalRpc.ts` (full `McpActor` incl. `confineSpace` + PG re-verification).
   - `server/cluster/internalSecurity.test.ts` (all 10 security requirements — ready for dedicated security review!).
4. **Phase 4 — Declarative Routing, Completeness Tests & Docker Compose CI Failure Suite:**
   - Route declarations (`config: { clusterSpace, authz, cookieOnly }`) across all 47 route files *(coordinated mechanical pass with `@skravtsov`)* + 4 non-route surfaces + 58 MCP tool declarations in `server/mcp.ts`.
   - `routeCompleteness.test.ts`, `mcpCompleteness.test.ts` (Zod schema arg check!), `activeActive.integration.test.ts`, and `deploy/cluster-test/` `active-active` mode.
   - `docs/HANDOFF.md`, `CHANGELOG.md` (marked **experimental**).

## Logged deviations

- **Claude:L3 (Low, waived):** `getInternalUpgradeMeta` (`server/cluster/internalServer.ts`), `claimSpace` (`server/cluster/spaceOwners.ts`), and the `clusterActor` HKDF label (`server/secretCrypto.ts`) are retained for test and contract completeness.
- **Claude:R4-L2 (Low, test, logged):** Boot-level wiring of `migrateLegacyGitCredentials()` in `server/cluster/recovery.ts` is directly unit-tested in `server/cluster/recovery.test.ts`; the top-level `server/index.ts` boot calls are exercised by integration/Docker runs rather than isolated boot-harness unit tests.
- **Claude:R5-L1 (Low, exotic, logged):** After an upgrade → rollback with backup restore → token removal in legacy `git-credentials.json` → re-upgrade, the mtime rule covers rotated tokens but not deleted entries absent from the legacy file; deleting per-space files absent from legacy would risk erasing valid tokens created on the newer version.
- **Claude:R6-L1 (Low, test, logged):** The superseded-pod sentinel in `activeActive.integration.test.ts` guards the `data/`-untouched invariant rather than forcing a custom `CODEX_RUN_ROOT` under `data/`; `cleanupCodexRunRoot()` itself is guarded by `migrationsApplied && olderState !== 'superseded'` in `server/index.ts`.
- **Claude:R7-L1 (Low, exotic, logged):** A pod that starts `superseded` and later recovers to `ready` via `onReady` does not re-run `cleanupCodexRunRoot()` until its next boot (requires a crash during a Codex run + persistent `CODEX_RUN_ROOT` + version rollback; leftovers stay inside a `0700` directory).
