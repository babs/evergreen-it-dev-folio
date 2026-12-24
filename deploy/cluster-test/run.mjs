#!/usr/bin/env node
// Cluster failure harness (issue #39, stage 2 hot-standby & stage 3 active-active, 010-AC10):
// runs failure scenarios against real Folio containers sharing one PostgreSQL and one data volume.
//
//   node deploy/cluster-test/run.mjs                          # hot-standby: build, run, tear down
//   node deploy/cluster-test/run.mjs --mode active-active     # active-active (010-AC10): all 5 scenarios
//   node deploy/cluster-test/run.mjs --keep                   # leave the stack up afterwards
//   node deploy/cluster-test/run.mjs --soak N                 # repeat the failover scenarios N times
//
// Needs Docker with Compose v2, OpenSSL (for active-active mTLS certs), and Node 22+. No npm dependency:
// WebSocket collaboration scenarios live in server/cluster/failover.integration.test.ts and
// server/cluster/activeActive.integration.test.ts; this harness drives containers over HTTP and Docker CLI.
import { execFile, execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PODS = { 'folio-a': 48701, 'folio-b': 48702, 'folio-canary': 48703 };
const args = process.argv.slice(2);
const keep = args.includes('--keep');
const soakIdx = args.indexOf('--soak');
const rounds = soakIdx >= 0 ? Math.max(1, Number(args[soakIdx + 1]) || 1) : 1;

function parseMode(argv) {
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--mode' && argv[i + 1]) return argv[i + 1];
    if (a.startsWith('--mode=')) return a.slice('--mode='.length);
  }
  return 'hot-standby';
}

const mode = parseMode(args);
if (mode !== 'hot-standby' && mode !== 'active-active') {
  throw new Error(`--mode must be "hot-standby" or "active-active", got "${mode}"`);
}

const COMPOSE =
  mode === 'active-active'
    ? ['compose', '-f', path.join(HERE, 'docker-compose.yml'), '-f', path.join(HERE, 'docker-compose.active-active.yml')]
    : ['compose', '-f', path.join(HERE, 'docker-compose.yml')];

let mtlsDir = null;
let cookie = '';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const step = (msg) => console.log(`- ${msg}`);

function createEphemeralMtlsDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'folio-cluster-mtls-'));
  try {
    fs.chmodSync(dir, 0o755);
    const openssl = (argv) => execFileSync('openssl', argv, { stdio: 'pipe' });
    const caKey = path.join(dir, 'ca.key');
    const caCert = path.join(dir, 'ca.pem');
    openssl([
      'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
      '-keyout', caKey, '-out', caCert, '-days', '10', '-subj', '/CN=Folio Cluster Harness CA',
    ]);
    fs.chmodSync(caCert, 0o644);
    for (const service of ['folio-a', 'folio-b', 'folio-canary']) {
      const keyPath = path.join(dir, `${service}.key`);
      const csrPath = path.join(dir, `${service}.csr`);
      const certPath = path.join(dir, `${service}.pem`);
      const extPath = path.join(dir, `${service}.ext`);
      fs.writeFileSync(
        extPath,
        `basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=DNS:${service},IP:127.0.0.1\n`,
        'utf8',
      );
      openssl([
        'req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
        '-keyout', keyPath, '-out', csrPath, '-subj', `/CN=${service}.acme.example`,
      ]);
      openssl([
        'x509', '-req', '-in', csrPath, '-CA', caCert, '-CAkey', caKey, '-CAcreateserial',
        '-out', certPath, '-days', '10', '-extfile', extPath,
      ]);
      fs.chmodSync(certPath, 0o644);
      fs.chmodSync(keyPath, 0o644);
    }
    return dir;
  } catch (err) {
    fs.rmSync(dir, { recursive: true, force: true });
    throw err;
  }
}

function docker(argv, { allowFail = false } = {}) {
  const env = mtlsDir ? { ...process.env, FOLIO_CLUSTER_MTLS_DIR: mtlsDir } : process.env;
  return new Promise((resolve, reject) => {
    execFile('docker', argv, { maxBuffer: 64 * 1024 * 1024, env }, (err, stdout, stderr) => {
      if (err && !allowFail) reject(new Error(`docker ${argv.join(' ')} failed: ${stderr || err.message}`));
      else resolve(String(stdout).trim());
    });
  });
}
const compose = (...a) => docker([...COMPOSE, ...a]);
const containerOf = (service) => compose('ps', '-q', service);
const psql = (sql) => compose('exec', '-T', 'postgres', 'psql', '-U', 'folio', '-d', 'folio', '-tAc', sql);

async function waitFor(fn, timeoutMs, label) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const v = await fn().catch(() => undefined);
    if (v) return v;
    if (Date.now() > deadline) throw new Error(`timed out after ${timeoutMs} ms waiting for ${label}`);
    await sleep(250);
  }
}

async function readyz(service) {
  const res = await fetch(`http://127.0.0.1:${PODS[service]}/readyz`, { signal: AbortSignal.timeout(3_000) });
  return { status: res.status, body: await res.json() };
}

async function activeAmong(services, timeoutMs = 120_000) {
  return waitFor(async () => {
    for (const s of services) if ((await readyz(s).catch(() => null))?.status === 200) return s;
    return undefined;
  }, timeoutMs, `an active pod among ${services.join(', ')}`);
}

async function waitReady(service, timeoutMs = 120_000) {
  return waitFor(async () => {
    const r = await readyz(service).catch(() => null);
    return r?.status === 200 ? r : undefined;
  }, timeoutMs, `${service} ready`);
}

async function stateOf(service) {
  return (await readyz(service).catch(() => null))?.body?.state;
}

async function callRaw(service, method, url, body, { timeoutMs = 60_000 } = {}) {
  const res = await fetch(`http://127.0.0.1:${PODS[service]}${url}`, {
    method,
    headers: { ...(cookie ? { cookie } : {}), ...(body !== undefined ? { 'content-type': 'application/json' } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(timeoutMs),
  });
  for (const c of res.headers.getSetCookie?.() ?? []) if (c.startsWith('folio_session=')) cookie = c.split(';')[0];
  const text = await res.text();
  return { status: res.status, ok: res.ok, text, json: text ? (() => { try { return JSON.parse(text); } catch { return null; } })() : null };
}

async function call(service, method, url, body) {
  const r = await callRaw(service, method, url, body);
  if (!r.ok) throw new Error(`${method} ${url} on ${service} -> ${r.status} ${r.text.slice(0, 200)}`);
  return r.json;
}

function assert(cond, message) {
  if (!cond) throw new Error(`assertion failed: ${message}`);
}

const other = (s) => (s === 'folio-a' ? 'folio-b' : 'folio-a');

async function backendNetworkName() {
  const name = (await compose('config', '--format', 'json').then((j) => JSON.parse(j).name)) ?? 'folio-cluster-test';
  return `${name}_backend`;
}

async function spaceOwnerInfo(slug) {
  const row = await psql(`SELECT COALESCE(pod_id, '') || '|' || term FROM space_owners WHERE space_slug = '${slug}'`);
  if (!row) return { podId: '', term: '' };
  const [podId, term] = row.split('|');
  return { podId: podId ?? '', term: term ?? '' };
}

async function serviceOfPodId(podId) {
  for (const s of ['folio-a', 'folio-b', 'folio-canary']) {
    const r = await readyz(s).catch(() => null);
    if (r?.body?.podId === podId) return s;
  }
  return null;
}

// --- Stage 2 hot-standby scenarios (unchanged) ----------------------------------

async function scenarioKill(space) {
  const leader = await activeAmong(['folio-a', 'folio-b']);
  const page = await call(leader, 'POST', '/api/pages', { space, parentPath: '', title: `Kill ${crypto.randomBytes(2).toString('hex')}` });
  await call(leader, 'PUT', `/api/pages/${page.id}`, { markdown: '# Kill\n\nSaved before SIGKILL.\n' });
  const t0 = Date.now();
  await docker(['kill', '-s', 'KILL', await containerOf(leader)]);
  const next = await activeAmong([other(leader)]);
  step(`SIGKILL ${leader}: ${next} active after ${Date.now() - t0} ms`);
  const back = await call(next, 'GET', `/api/pages/${page.id}`);
  assert(back.markdown.includes('Saved before SIGKILL.'), 'the saved page survives a SIGKILL takeover');
  await compose('start', leader);
  await waitFor(async () => (await stateOf(leader)) === 'standby', 120_000, `${leader} standby again`);
}

async function scenarioTerm(space) {
  const leader = await activeAmong(['folio-a', 'folio-b']);
  const page = await call(leader, 'POST', '/api/pages', { space, parentPath: '', title: `Term ${crypto.randomBytes(2).toString('hex')}` });
  await call(leader, 'PUT', `/api/pages/${page.id}`, { markdown: '# Term\n\nSaved before SIGTERM.\n' });
  const t0 = Date.now();
  await compose('stop', '-t', '35', leader);
  const next = await activeAmong([other(leader)]);
  step(`SIGTERM ${leader}: graceful handover, ${next} active after ${Date.now() - t0} ms`);
  const log = await compose('exec', '-T', next, 'git', '-C', `/app/data/repos/${space}`, 'log', '-p', '--format=%s');
  assert(log.includes('Saved before SIGTERM.'), 'the drain committed the last edit locally');
  await compose('start', leader);
  await waitFor(async () => (await stateOf(leader)) === 'standby', 120_000, `${leader} standby again`);
}

async function scenarioCutAndStall(space) {
  const leader = await activeAmong(['folio-a', 'folio-b']);
  const oldPod = (await readyz(leader)).body.podId;
  const page = await call(leader, 'POST', '/api/pages', { space, parentPath: '', title: `Stall ${crypto.randomBytes(2).toString('hex')}` });
  const stalled = call(leader, 'PUT', `/api/pages/${page.id}`, { markdown: '# Stall\n\nV1 from the fenced leader CLUSTER-TEST-STALL\n' }).catch((err) => err);
  await waitFor(async () => Number(await psql('SELECT count(*) FROM page_inflight_writes WHERE repaired_at IS NULL')) > 0, 10_000, 'the stalled write recorded');
  const network = await backendNetworkName();
  const container = await containerOf(leader);
  await docker(['network', 'disconnect', network, container]);
  const t0 = Date.now();
  const next = await activeAmong([other(leader)]);
  step(`network cut on ${leader}: ${next} active after ${Date.now() - t0} ms`);
  await call(next, 'PUT', `/api/pages/${page.id}`, { markdown: '# Stall\n\nV2 from the new leader\n' });
  await stalled; // V1 lands on the shared volume now
  const back = await call(next, 'GET', `/api/pages/${page.id}`);
  assert(back.markdown.includes('V2 from the new leader') && !back.markdown.includes('V1 from the fenced leader'), 'V2 survives the late V1');
  await call(next, 'POST', `/api/spaces/${space}/sync`);
  const history = await compose('exec', '-T', next, 'git', '-C', `/app/data/repos/${space}`, 'log', '-p');
  assert(!history.includes('V1 from the fenced leader'), 'the stale V1 never reaches a commit');
  await docker(['network', 'connect', network, container]);
  const again = await waitFor(async () => {
    const r = await readyz(leader).catch(() => null);
    return r?.body?.state === 'standby' ? r : undefined;
  }, 120_000, `${leader} re-registered`);
  assert(again.body.podId !== oldPod, 'the fenced pod re-registers under a new pod id');
  step(`${leader} re-registered as ${again.body.podId} (was ${oldPod})`);
}

async function scenarioVersionGate() {
  await compose('--profile', 'canary', 'up', '-d', 'folio-canary');
  const t0 = Date.now();
  await activeAmong(['folio-canary'], 180_000);
  await waitFor(async () => (await stateOf('folio-a')) === 'outdated' && (await stateOf('folio-b')) === 'outdated', 60_000, 'old pods outdated');
  step(`version gate: canary active after ${Date.now() - t0} ms, old pods outdated`);
  await docker(['kill', '-s', 'KILL', await containerOf('folio-canary')]);
  const back = await activeAmong(['folio-a', 'folio-b']);
  step(`failed canary: ${back} recovered`);
  await compose('--profile', 'canary', 'rm', '-f', '-s', 'folio-canary');
}

// --- Stage 3 active-active scenarios (010-AC10) ---------------------------------

async function aaScenario1KillUnrelatedUninterrupted(s1, s2) {
  const s1OwnerBefore = await spaceOwnerInfo(s1);
  const s2OwnerBefore = await spaceOwnerInfo(s2);
  const s1OwnerSvc = await serviceOfPodId(s1OwnerBefore.podId);
  const s2OwnerSvc = await serviceOfPodId(s2OwnerBefore.podId);
  assert(s1OwnerSvc && s2OwnerSvc && s1OwnerSvc !== s2OwnerSvc, `expected S1 and S2 on different pods (got ${s1OwnerSvc} vs ${s2OwnerSvc})`);

  const s1Page = await call(s1OwnerSvc, 'POST', '/api/pages', { space: s1, parentPath: '', title: `AA Kill ${crypto.randomBytes(2).toString('hex')}` });
  await call(s1OwnerSvc, 'PUT', `/api/pages/${s1Page.id}`, { markdown: '# AA Kill\n\nSaved before owner SIGKILL.\n' });
  const s2Page = await call(s2OwnerSvc, 'POST', '/api/pages', { space: s2, parentPath: '', title: `AA Steady ${crypto.randomBytes(2).toString('hex')}` });

  // Continuously read & write S2 on its owner while SIGKILLing S1's owner.
  let keepRunning = true;
  let s2Ops = 0;
  const s2Errors = [];
  const s2Loop = (async () => {
    while (keepRunning) {
      try {
        s2Ops += 1;
        await call(s2OwnerSvc, 'PUT', `/api/pages/${s2Page.id}`, { markdown: `# AA Steady\n\nSteady op ${s2Ops}\n` });
        const readBack = await call(s2OwnerSvc, 'GET', `/api/pages/${s2Page.id}`);
        assert(readBack.markdown.includes(`Steady op ${s2Ops}`), 'S2 read-your-own-write mismatch');
      } catch (err) {
        s2Errors.push(err instanceof Error ? err.message : String(err));
      }
      await sleep(150);
    }
  })();

  const t0 = Date.now();
  await docker(['kill', '-s', 'KILL', await containerOf(s1OwnerSvc)]);

  // Claim S1 on s2OwnerSvc while S2 loop keeps running uninterrupted.
  const recovered = await waitFor(async () => {
    const r = await callRaw(s2OwnerSvc, 'GET', `/api/pages/${s1Page.id}`);
    return r.ok ? r.json : undefined;
  }, 30_000, 'S1 failover to surviving pod');

  keepRunning = false;
  await s2Loop;

  assert(recovered.markdown.includes('Saved before owner SIGKILL.'), 'S1 edit survived owner SIGKILL');
  assert(s2Errors.length === 0, `S2 suffered errors during peer SIGKILL: ${s2Errors.join('; ')}`);
  assert(s2Ops >= 2, `expected continuous S2 ops during failover, got ${s2Ops}`);

  const s2OwnerAfter = await spaceOwnerInfo(s2);
  assert(s2OwnerAfter.podId === s2OwnerBefore.podId, `S2 owner changed from ${s2OwnerBefore.podId} to ${s2OwnerAfter.podId}`);
  assert(s2OwnerAfter.term === s2OwnerBefore.term, `S2 term changed from ${s2OwnerBefore.term} to ${s2OwnerAfter.term}`);

  const s1OwnerAfter = await spaceOwnerInfo(s1);
  assert(s1OwnerAfter.podId === s2OwnerBefore.podId, 'S1 is now owned by surviving pod');
  step(`010-AC10 #1 SIGKILL ${s1OwnerSvc}: S1 failed over to ${s2OwnerSvc} in ${Date.now() - t0} ms; S2 ran ${s2Ops} uninterrupted ops at term ${s2OwnerAfter.term}`);

  await compose('start', s1OwnerSvc);
  await waitReady(s1OwnerSvc);
}

async function aaScenario2CutAndStall(s1) {
  const ownerInfo = await spaceOwnerInfo(s1);
  const ownerSvc = (await serviceOfPodId(ownerInfo.podId)) ?? 'folio-b';
  const survivorSvc = other(ownerSvc);
  const oldPodId = (await readyz(ownerSvc)).body.podId;

  const page = await call(ownerSvc, 'POST', '/api/pages', { space: s1, parentPath: '', title: `AA Stall ${crypto.randomBytes(2).toString('hex')}` });
  const stalled = call(ownerSvc, 'PUT', `/api/pages/${page.id}`, { markdown: '# AA Stall\n\nV1 from the fenced owner CLUSTER-TEST-STALL\n' }).catch((err) => err);
  await waitFor(
    async () => Number(await psql(`SELECT count(*) FROM page_inflight_writes WHERE space_slug = '${s1}' AND repaired_at IS NULL`)) > 0,
    10_000,
    'stalled write inflight row',
  );

  const network = await backendNetworkName();
  const container = await containerOf(ownerSvc);
  await docker(['network', 'disconnect', network, container]);
  const t0 = Date.now();

  // Claim S1 on surviving pod within TTL (5 s) + handover timeout (15 s).
  // Bound each probe to 4 s so an early request relayed while the partitioned owner's
  // lease is still live cannot stall the retry loop past the TTL expiry.
  await waitFor(async () => {
    const r = await callRaw(survivorSvc, 'GET', `/api/pages/${page.id}`, undefined, { timeoutMs: 4_000 });
    return r.ok ? r.json : undefined;
  }, 25_000, 'survivor claims S1 after owner PG cut');
  const claimElapsed = Date.now() - t0;
  assert(claimElapsed <= 25_000, `claim exceeded TTL + handover timeout (${claimElapsed} ms)`);
  step(`010-AC10 #2 PG cut on ${ownerSvc}: ${survivorSvc} claimed S1 in ${claimElapsed} ms`);

  await call(survivorSvc, 'PUT', `/api/pages/${page.id}`, { markdown: '# AA Stall\n\nV2 from the new owner\n' });
  await stalled; // late V1 lands on the shared volume

  const back = await call(survivorSvc, 'GET', `/api/pages/${page.id}`);
  assert(back.markdown.includes('V2 from the new owner') && !back.markdown.includes('V1 from the fenced owner'), 'V2 survived late V1');
  assert(back.markdown.split('V2 from the new owner').length === 2, 'zero duplicate content');

  await call(survivorSvc, 'POST', `/api/spaces/${s1}/sync`);
  const history = await compose('exec', '-T', survivorSvc, 'git', '-C', `/app/data/repos/${s1}`, 'log', '-p');
  assert(!history.includes('V1 from the fenced owner'), 'late V1 never entered a Git commit');
  assert(history.includes('V2 from the new owner'), 'V2 committed cleanly');

  await docker(['network', 'connect', network, container]);
  const again = await waitFor(async () => {
    const r = await readyz(ownerSvc).catch(() => null);
    return r?.status === 200 && r.body?.podId && r.body.podId !== oldPodId ? r : undefined;
  }, 120_000, `${ownerSvc} re-registered under new podId`);
  step(`010-AC10 #2 ${ownerSvc} re-registered as ${again.body.podId} (was ${oldPodId})`);
}

async function aaScenario3KillDuringGitMerge(s1) {
  const ownerInfo = await spaceOwnerInfo(s1);
  const ownerSvc = (await serviceOfPodId(ownerInfo.podId)) ?? 'folio-a';
  const survivorSvc = other(ownerSvc);

  const page = await call(ownerSvc, 'POST', '/api/pages', { space: s1, parentPath: '', title: `AA Merge ${crypto.randomBytes(2).toString('hex')}` });
  await call(ownerSvc, 'PUT', `/api/pages/${page.id}`, { markdown: '# AA Merge\n\nCommitted baseline before interrupted merge.\n' });
  await call(ownerSvc, 'POST', `/api/spaces/${s1}/sync`);

  // Prepare a real interrupted merge state (.git/MERGE_HEAD + .git/index.lock) on the owner and SIGKILL it.
  const headSha = await compose('exec', '-T', ownerSvc, 'git', '-C', `/app/data/repos/${s1}`, 'rev-parse', 'HEAD');
  await compose(
    'exec', '-T', ownerSvc, 'sh', '-c',
    `printf '%s\\n' "${headSha}" > "/app/data/repos/${s1}/.git/MERGE_HEAD" && printf 'stale-lock\\n' > "/app/data/repos/${s1}/.git/index.lock"`,
  );
  await docker(['kill', '-s', 'KILL', await containerOf(ownerSvc)]);

  // Surviving pod claims S1 -> recoverSpaceGit quarantines index.lock and aborts MERGE_HEAD.
  const recovered = await waitFor(async () => {
    const r = await callRaw(survivorSvc, 'GET', `/api/pages/${page.id}`);
    return r.ok ? r.json : undefined;
  }, 30_000, 'survivor claims S1 after interrupted merge kill');
  assert(recovered.markdown.includes('Committed baseline before interrupted merge.'), 'page intact after merge recovery');

  const leftovers = await compose(
    'exec', '-T', survivorSvc, 'sh', '-c',
    `test ! -e "/app/data/repos/${s1}/.git/MERGE_HEAD" && test ! -e "/app/data/repos/${s1}/.git/index.lock" && ls "/app/data/repos/${s1}/.git/folio-stale-locks" | wc -l`,
  );
  assert(Number(leftovers) >= 1, 'stale index.lock was quarantined under folio-stale-locks');

  await call(survivorSvc, 'PUT', `/api/pages/${page.id}`, { markdown: '# AA Merge\n\nClean edit after merge recovery.\n' });
  await call(survivorSvc, 'POST', `/api/spaces/${s1}/sync`);
  const log = await compose('exec', '-T', survivorSvc, 'git', '-C', `/app/data/repos/${s1}`, 'log', '-n', '1', '-p');
  assert(log.includes('Clean edit after merge recovery.'), 'clean Git commit succeeds after merge recovery');
  step(`010-AC10 #3 SIGKILL during git merge: ${survivorSvc} recovered repo and committed cleanly`);

  await compose('start', ownerSvc);
  await waitReady(ownerSvc);
}

async function aaScenario4KillMidCreateAndMidRestore(s1) {
  // Part A: Mid-create crash -> partial space stays hidden and is swept/reconciled cleanly.
  const victim = 'folio-a';
  const survivor = 'folio-b';
  const victimPodId = (await readyz(victim)).body.podId;
  const partialSlug = `abandoned-${crypto.randomBytes(3).toString('hex')}`;

  await compose(
    'exec', '-T', victim, 'sh', '-c',
    `mkdir -p "/app/data/repos/${partialSlug}" && printf '# Partial\\n' > "/app/data/repos/${partialSlug}/index.md"`,
  );
  await psql(
    `INSERT INTO spaces (slug, name, visibility, creating, creating_dir_owned, creating_pod_id)
     VALUES ('${partialSlug}', 'Abandoned Space', 'private', true, true, '${victimPodId}')`,
  );
  await psql(
    `INSERT INTO space_owners (space_slug, pod_id, term, claimed_at)
     VALUES ('${partialSlug}', '${victimPodId}', 1, now())
     ON CONFLICT (space_slug) DO UPDATE SET pod_id = EXCLUDED.pod_id`,
  );
  await docker(['kill', '-s', 'KILL', await containerOf(victim)]);

  // Partial space must stay completely invisible on surviving pod.
  const listed = await call(survivor, 'GET', '/api/spaces');
  assert(!listed.spaces.some((s) => s.slug === partialSlug), 'creating=true space must not appear in GET /api/spaces');
  const hiddenRes = await callRaw(survivor, 'GET', `/api/spaces/${partialSlug}/tree`);
  assert(hiddenRes.status === 404, `expected 404 for creating=true space, got ${hiddenRes.status}`);

  // Wait for sweeper + reconcileAbandonedCreations to remove both the PG row and partial repo dir.
  await waitFor(
    async () => Number(await psql(`SELECT count(*) FROM spaces WHERE slug = '${partialSlug}'`)) === 0,
    45_000,
    'abandoned creating=true space row cleaned up',
  );
  const dirGone = await compose('exec', '-T', survivor, 'sh', '-c', `test ! -d "/app/data/repos/${partialSlug}" && echo gone`);
  assert(dirGone === 'gone', 'abandoned partial repo directory was removed');
  step(`010-AC10 #4a mid-create SIGKILL: ${partialSlug} stayed hidden (404) and was reconciled cleanly`);

  await compose('start', victim);
  await waitReady(victim);

  // Part B: Mid-restore crash -> surviving owner acquires S1, reconciles interrupted restore, content intact.
  const ownerInfo = await spaceOwnerInfo(s1);
  const ownerSvc = (await serviceOfPodId(ownerInfo.podId)) ?? 'folio-b';
  const nextSvc = other(ownerSvc);

  const rPage = await call(ownerSvc, 'POST', '/api/pages', { space: s1, parentPath: '', title: `AA Restore ${crypto.randomBytes(2).toString('hex')}` });
  await call(ownerSvc, 'PUT', `/api/pages/${rPage.id}`, { markdown: '# AA Restore\n\nRestored content survives mid-restore SIGKILL.\n' });
  await call(ownerSvc, 'DELETE', `/api/pages/${rPage.id}`);

  const trashRow = await psql(
    `SELECT id || '|' || trash_path || '|' || orig_path FROM trash_items WHERE space_slug = '${s1}' AND page_id = '${rPage.id}' ORDER BY deleted_at DESC LIMIT 1`,
  );
  assert(trashRow.includes('|'), 'expected trash_items row after page delete');
  const [trashId, trashPath, origPath] = trashRow.split('|');

  // Simulate crash mid-restore: file moved back from trash to repo, the marker still on the trash_items row, owner SIGKILLed.
  await compose(
    'exec', '-T', ownerSvc, 'sh', '-c',
    `mv "/app/data/.trash/${trashPath}" "/app/data/repos/${s1}/${origPath}"`,
  );
  await psql(
    `UPDATE trash_items
        SET restoring = jsonb_build_object(
              'version', 1, 'space', '${s1}', 'item', '${s1}/${origPath}', 'destRel', '${origPath}', 'rootPath', '', 'lightFootprint', false,
              'rules', '[]'::jsonb, 'claims', '[]'::jsonb, 'inserted', '[]'::jsonb)
      WHERE id = '${trashId}'`,
  );
  await docker(['kill', '-s', 'KILL', await containerOf(ownerSvc)]);

  // Surviving pod claims S1 (via space-scoped route since the trashed page is not yet in pages_index)
  // and reconciles the interrupted restore during acquisition.
  await waitFor(async () => {
    const r = await callRaw(nextSvc, 'GET', `/api/spaces/${s1}/tree`, undefined, { timeoutMs: 4_000 });
    return r.ok ? r.json : undefined;
  }, 30_000, 'surviving pod claims S1 after mid-restore SIGKILL');

  const restored = await waitFor(async () => {
    const r = await callRaw(nextSvc, 'GET', `/api/pages/${rPage.id}`, undefined, { timeoutMs: 4_000 });
    return r.ok ? r.json : undefined;
  }, 15_000, 'restored page readable after mid-restore SIGKILL');
  assert(restored.markdown.includes('Restored content survives mid-restore SIGKILL.'), 'restored page content intact');
  await waitFor(
    async () => Number(await psql(`SELECT count(*) FROM trash_items WHERE id = '${trashId}'`)) === 0,
    10_000,
    'resumed trash_items row removed',
  );
  step(`010-AC10 #4b mid-restore SIGKILL: ${nextSvc} reconciled restore and served ${rPage.id} intact`);

  await compose('start', ownerSvc);
  await waitReady(ownerSvc);
}

async function aaScenario5VersionGateAndRollback(s1, s2) {
  await compose('--profile', 'canary', 'up', '-d', 'folio-canary');
  const t0 = Date.now();
  await waitReady('folio-canary', 180_000);
  await waitFor(
    async () => (await stateOf('folio-a')) === 'outdated' && (await stateOf('folio-b')) === 'outdated',
    60_000,
    'folio-a and folio-b enter outdated state',
  );
  step(`010-AC10 #5 version gate: folio-canary ready in ${Date.now() - t0} ms; folio-a & folio-b outdated`);

  // Outdated pods MUST return 503 even on kind:'none' routes (GET /api/auth/state) while /healthz stays 200!
  for (const oldSvc of ['folio-a', 'folio-b']) {
    const rdy = await readyz(oldSvc);
    assert(rdy.status === 503, `expected ${oldSvc} /readyz 503 when outdated, got ${rdy.status}`);
    const authState = await callRaw(oldSvc, 'GET', '/api/auth/state');
    assert(authState.status === 503, `expected ${oldSvc} GET /api/auth/state (kind:none) -> 503 when outdated, got ${authState.status}`);
    const health = await callRaw(oldSvc, 'GET', '/healthz');
    assert(health.status === 200, `expected ${oldSvc} /healthz 200 when outdated, got ${health.status}`);
  }

  // Canary serves both S1 and S2 cleanly.
  assert((await callRaw('folio-canary', 'GET', `/api/spaces/${s1}/tree`)).status === 200, 'canary serves S1');
  assert((await callRaw('folio-canary', 'GET', `/api/spaces/${s2}/tree`)).status === 200, 'canary serves S2');

  // Rollback: SIGKILL canary -> folio-a & folio-b recover to ready (200) and serve S1 & S2.
  await docker(['kill', '-s', 'KILL', await containerOf('folio-canary')]);
  await Promise.all([waitReady('folio-a', 60_000), waitReady('folio-b', 60_000)]);
  assert((await callRaw('folio-a', 'GET', `/api/spaces/${s1}/tree`)).status === 200, 'folio-a serves S1 after rollback');
  assert((await callRaw('folio-b', 'GET', `/api/spaces/${s2}/tree`)).status === 200, 'folio-b serves S2 after rollback');
  await compose('--profile', 'canary', 'rm', '-f', '-s', 'folio-canary');
  step('010-AC10 #5 rollback: folio-a & folio-b recovered to ready and serve S1 & S2');
}

async function runHotStandby() {
  step('building and starting the hot-standby stack');
  await compose('up', '-d', '--build', 'postgres', 'redis', 'folio-a', 'folio-b');
  const leader = await activeAmong(['folio-a', 'folio-b'], 300_000);
  await waitFor(async () => (await stateOf(other(leader))) === 'standby', 120_000, 'the standby');
  step(`${leader} active, ${other(leader)} standby`);
  const state = await call(leader, 'GET', '/api/auth/state');
  if (state?.needsSetup !== false) {
    await call(leader, 'POST', '/api/auth/setup', { email: `cluster-${crypto.randomBytes(3).toString('hex')}@example.com`, name: 'Cluster Test', password: crypto.randomBytes(12).toString('hex') });
  }
  const space = (await call(leader, 'POST', '/api/spaces', { name: `Cluster ${crypto.randomBytes(2).toString('hex')}` })).slug;
  for (let i = 1; i <= rounds; i++) {
    if (rounds > 1) step(`round ${i}/${rounds}`);
    await scenarioKill(space);
    await scenarioTerm(space);
    await scenarioCutAndStall(space);
  }
  await scenarioVersionGate();
  step('all hot-standby scenarios passed');
}

async function runActiveActive() {
  mtlsDir = createEphemeralMtlsDir();
  step(`generated ephemeral mTLS certs in ${mtlsDir}`);
  step('building and starting the active-active stack (010-AC10)');
  await compose('up', '-d', '--build', 'postgres', 'redis', 'folio-a', 'folio-b');
  await Promise.all([waitReady('folio-a', 300_000), waitReady('folio-b', 300_000)]);
  step('folio-a and folio-b both ready');

  const state = await call('folio-a', 'GET', '/api/auth/state');
  if (state?.needsSetup !== false) {
    await call('folio-a', 'POST', '/api/auth/setup', {
      email: `cluster-${crypto.randomBytes(3).toString('hex')}@example.com`,
      name: 'Cluster Test',
      password: crypto.randomBytes(12).toString('hex'),
    });
  }

  for (let i = 1; i <= rounds; i++) {
    if (rounds > 1) step(`round ${i}/${rounds}`);
    // Create fresh S1 on folio-a and S2 on folio-b so ownership starts split cleanly across both pods.
    const s1 = (await call('folio-a', 'POST', '/api/spaces', { name: `AA One ${crypto.randomBytes(2).toString('hex')}` })).slug;
    const s2 = (await call('folio-b', 'POST', '/api/spaces', { name: `AA Two ${crypto.randomBytes(2).toString('hex')}` })).slug;
    await aaScenario1KillUnrelatedUninterrupted(s1, s2);
    await aaScenario2CutAndStall(s1);
    await aaScenario3KillDuringGitMerge(s1);
    await aaScenario4KillMidCreateAndMidRestore(s1);
    if (i === rounds) {
      await aaScenario5VersionGateAndRollback(s1, s2);
    }
  }
  step('all 5 active-active scenarios (010-AC10) passed');
}

try {
  if (mode === 'active-active') await runActiveActive();
  else await runHotStandby();
} catch (err) {
  console.error(err instanceof Error ? err.message : err);
  console.error(await compose('logs', '--tail', '80').catch(() => ''));
  process.exitCode = 1;
} finally {
  if (!keep) {
    await compose('--profile', 'canary', 'down', '-v', '--remove-orphans').catch(() => undefined);
    if (mtlsDir) fs.rmSync(mtlsDir, { recursive: true, force: true });
  } else if (mtlsDir) {
    step(`kept mTLS dir: ${mtlsDir}`);
  }
}
