-- Active/active multi-replica clustering (issue #39, stage 3).
-- None of the pod_id / creating_pod_id columns carries a foreign key
-- to cluster_pods so the sweeper can remove expired pod rows once their resources are clean.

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

-- 4. PG-indexed SEO / unlisted flags on pages_index (NULLABLE: NULL = fail-closed unlisted+noindex until post-085 scan)
ALTER TABLE pages_index
  ADD COLUMN IF NOT EXISTS seo_unlisted    boolean,
  ADD COLUMN IF NOT EXISTS seo_title       text,
  ADD COLUMN IF NOT EXISTS seo_description text,
  ADD COLUMN IF NOT EXISTS seo_image       text;

-- 5. Cross-pod pageIdClaims (matches storage.ts claimPageId(abs, id) / takeIdClaim(abs))
CREATE TABLE IF NOT EXISTS page_id_claims (
  space_slug  text NOT NULL,
  rel_path    text NOT NULL,
  page_id     text NOT NULL UNIQUE,
  pod_id      text NOT NULL,
  claimed_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (space_slug, rel_path)
);
CREATE INDEX IF NOT EXISTS page_id_claims_pod_idx ON page_id_claims (pod_id);

-- 6. Cross-pod auditability
ALTER TABLE audit_log
  ADD COLUMN IF NOT EXISTS client_ip text,
  ADD COLUMN IF NOT EXISTS pod_id    text;

-- 7. Ephemeral cross-pod operational state needed by Stage 3 routes (UNLOGGED: zero WAL overhead)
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

CREATE UNLOGGED TABLE IF NOT EXISTS cluster_codex_logins (
  user_id     uuid PRIMARY KEY,
  pod_id      text NOT NULL,
  expires_at  timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS cluster_codex_logins_expiry_idx ON cluster_codex_logins (expires_at);
