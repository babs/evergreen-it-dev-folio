/**
 * Choke Point 2 — single Git subprocess gateway (issue #39, docs/HANDOFF.md).
 *
 * Every Git invocation across the server goes through `spawnGit`:
 *  - Whitelist-only clean environment (never leaks FOLIO_SECRET, DATABASE_URL, REDIS_URL, or API keys;
 *    in cluster modes also strips proxy vars and isolates HOME/global Git config).
 *  - Per-space ownership check (`spaceFs.assertOwned`) for repo paths unless `mode: 'no-space'`.
 *  - Detached process group (`detached: true`) tracked as `-pid` in the cluster runtime so `fencePod()` sends SIGKILL.
 *  - In cluster mode, every invocation with a recognized subcommand prepends `-c protocol.allow=never -c http.followRedirects=false`.
 *    Only one that needs a remote or a promisor fetch adds its transport: `-c protocol.ssh.allow=always` behind the SSH guard
 *    (`validateAndBuildGitSshCommand`), or `-c protocol.http.allow=always -c protocol.https.allow=always` through the guarded
 *    loopback proxy. The internal read-only probes (`remote get-url`, `config --get-regexp`) run directly through `runRawGit`.
 */
import { spawn, type ChildProcess } from 'node:child_process';
import {
  parseGitSshTarget,
  startGitLoopbackProxy,
  validateAndBuildGitSshCommand,
  type GitLoopbackProxy,
} from '../net/gitLoopbackProxy.js';
import { SsrfGuardError } from '../net/ssrfGuard.js';
import * as cluster from './index.js';
import { OPERATOR_CONFIG_KEYS, operatorGlobalGitConfig } from './operatorGitConfig.js';
import { SpaceOwnershipLostError } from './spaceContext.js';
import { assertPathAllowed, spaceSlugForPath } from './spaceFs.js';

const DEFAULT_TIMEOUT_MS = 60_000;
const TERMINATE_GRACE_MS = 2_000;
const DEFAULT_MAX_BUFFER_TEXT = 64 * 1024 * 1024;
const DEFAULT_MAX_BUFFER_BYTES = 256 * 1024 * 1024;

const ALLOWLISTED_EXTRA_KEYS = new Set([
  'GIT_ASKPASS',
  'GIT_NO_LAZY_FETCH',
  'FOLIO_ONEOFF_TOKEN',
  'FOLIO_ASKPASS_HOST',
  'FOLIO_GIT_SPACE',
  'GIT_AUTHOR_NAME',
  'GIT_AUTHOR_EMAIL',
  'GIT_COMMITTER_NAME',
  'GIT_COMMITTER_EMAIL',
  'GIT_CONFIG_COUNT',
  'GIT_SSH_COMMAND',
  'SSL_CERT_FILE',
  'SSL_CERT_DIR',
  'NODE_EXTRA_CA_CERTS',
]);

const GIT_CONFIG_KV_RE = /^GIT_CONFIG_(?:KEY|VALUE)_\d+$/;
const REMOTE_SUBCOMMANDS = new Set(['clone', 'fetch', 'push', 'ls-remote', 'pull']);
const PROMISOR_SUBCOMMANDS = new Set(['merge', 'diff', 'log', 'show', 'cat-file', 'reset', 'checkout', 'rev-list', 'diff-tree']);
const GLOBAL_VALUE_FLAGS = new Set(['-c', '-C', '--git-dir', '--work-tree', '--namespace', '--super-prefix', '--config-env']);
const CLONE_VALUE_FLAGS = new Set([
  '-b',
  '--branch',
  '-o',
  '--origin',
  '-u',
  '--upload-pack',
  '--depth',
  '--shallow-since',
  '--shallow-exclude',
  '--filter',
  '--reference',
  '--reference-if-able',
  '--separate-git-dir',
  '--template',
  '-c',
  '--config',
  '-j',
  '--jobs',
  '--server-option',
  '--bundle-uri',
]);
const LS_REMOTE_VALUE_FLAGS = new Set(['--upload-pack', '--sort', '-o', '--server-option']);
const FETCH_PUSH_VALUE_FLAGS = new Set([
  '-o',
  '--server-option',
  '--depth',
  '--deepen',
  '--shallow-since',
  '--shallow-exclude',
  '--filter',
  '--upload-pack',
  '--receive-pack',
  '--exec',
  '--repo',
  '--refmap',
  '--negotiation-tip',
  '-j',
  '--jobs',
]);

const OFF_MODE_OPERATOR_VARS = [
  'HTTP_PROXY',
  'HTTPS_PROXY',
  'NO_PROXY',
  'ALL_PROXY',
  'http_proxy',
  'https_proxy',
  'no_proxy',
  'all_proxy',
  'XDG_CONFIG_HOME',
  'SSH_AUTH_SOCK',
  'HOME',
] as const;

const SECRET_ENV_SUFFIX_RE = /(?:_TOKEN|_SECRET|_PASSWORD|_API_KEY)$/i;

export function appendGitConfig(env: NodeJS.ProcessEnv, entries: ReadonlyArray<readonly [string, string]>): void {
  if (entries.length === 0) return;
  const parsed = Number.parseInt(env.GIT_CONFIG_COUNT ?? '0', 10);
  let n = Number.isInteger(parsed) && parsed > 0 ? parsed : 0;
  for (const [key, value] of entries) {
    env[`GIT_CONFIG_KEY_${n}`] = key;
    env[`GIT_CONFIG_VALUE_${n}`] = value;
    n += 1;
  }
  env.GIT_CONFIG_COUNT = String(n);
}

function extractGitConfigEntries(source: Record<string, string | undefined>): Array<readonly [string, string]> {
  const parsed = Number.parseInt(source.GIT_CONFIG_COUNT ?? '', 10);
  if (!Number.isInteger(parsed) || parsed <= 0) return [];
  const limit = Math.min(parsed, 1024);
  const entries: Array<readonly [string, string]> = [];
  for (let i = 0; i < limit; i++) {
    const key = source[`GIT_CONFIG_KEY_${i}`];
    const value = source[`GIT_CONFIG_VALUE_${i}`];
    if (key !== undefined && value !== undefined) {
      entries.push([key, value]);
    }
  }
  return entries;
}

/**
 * Builds a whitelist-only environment for Git child processes.
 * Never inherits secrets (`FOLIO_SECRET`, `DATABASE_URL`, `REDIS_URL`, `*_API_KEY`, `*_TOKEN`).
 * In cluster modes (`hot-standby`, `active-active`), also isolates `HOME`/global Git config and strips proxy/SSH/operator config vars,
 * except the operator's CA settings (`GIT_SSL_CAINFO`, `GIT_SSL_CAPATH`, `http.sslCAInfo`, `http.sslCAPath`) and `safe.directory`
 * entries, taken from `GIT_CONFIG_*` and from the global config file.
 * In single-instance (`off`) mode, preserves operator proxy, `XDG_CONFIG_HOME`, `SSH_AUTH_SOCK`, `HOME`, and non-secret `GIT_*` settings while still stripping secrets.
 */
export function cleanGitEnv(extra?: Record<string, string | undefined>): NodeJS.ProcessEnv {
  const clusterMode = cluster.isClusterMode();
  const env: NodeJS.ProcessEnv = {
    PATH: process.env.PATH ?? '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
    LC_ALL: 'C',
    GIT_TERMINAL_PROMPT: '0',
    ...(clusterMode
      ? {
          HOME: '/nonexistent',
          GIT_CONFIG_NOSYSTEM: '1',
          GIT_CONFIG_GLOBAL: '/dev/null',
        }
      : {}),
  };
  if (!clusterMode) {
    for (const opVar of OFF_MODE_OPERATOR_VARS) {
      if (process.env[opVar] !== undefined) env[opVar] = process.env[opVar];
    }
    for (const [key, value] of Object.entries(process.env)) {
      if (
        value !== undefined &&
        key.startsWith('GIT_') &&
        key !== 'GIT_TERMINAL_PROMPT' &&
        key !== 'GIT_CONFIG_COUNT' &&
        !GIT_CONFIG_KV_RE.test(key) &&
        !SECRET_ENV_SUFFIX_RE.test(key)
      ) {
        env[key] = value;
      }
    }
    appendGitConfig(env, extractGitConfigEntries(process.env));
  }
  if (clusterMode) {
    // Without these a private CA or a shared volume owned by another uid breaks every sync; neither can redirect traffic.
    // File entries first: like in Git, GIT_CONFIG_* wins over them.
    appendGitConfig(env, operatorGlobalGitConfig());
    appendGitConfig(env, extractGitConfigEntries(process.env).filter(([key]) => OPERATOR_CONFIG_KEYS.has(key.toLowerCase())));
  }
  for (const caVar of ['SSL_CERT_FILE', 'SSL_CERT_DIR', 'NODE_EXTRA_CA_CERTS', 'GIT_SSL_CAINFO', 'GIT_SSL_CAPATH'] as const) {
    if (process.env[caVar]) env[caVar] = process.env[caVar];
  }
  if (extra) {
    for (const [key, value] of Object.entries(extra)) {
      if (value === undefined || key === 'GIT_CONFIG_COUNT' || GIT_CONFIG_KV_RE.test(key)) continue;
      if (ALLOWLISTED_EXTRA_KEYS.has(key)) {
        env[key] = value;
      }
    }
    appendGitConfig(env, extractGitConfigEntries(extra));
  }
  return env;
}

export interface GitExecFailure extends Error {
  exitCode: number | null;
  signal: NodeJS.Signals | null;
  stderr: string;
  stdout: string | Buffer;
}

export interface SpawnGitBaseOptions {
  cwd: string;
  args: string[];
  env?: Record<string, string | undefined>;
  input?: string | Buffer;
  timeoutMs?: number;
  killGraceMs?: number;
  maxBuffer?: number;
  signal?: AbortSignal;
  mode?: 'space' | 'no-space';
  remoteUrl?: string;
  onStderrChunk?: (chunk: Buffer) => void;
  /** When true, resolves with non-zero exitCode instead of rejecting (e.g. `git grep` exit 1). */
  allowNonZeroExit?: boolean;
}

export interface SpawnGitTextOptions extends SpawnGitBaseOptions {
  encoding?: 'utf8';
}

export interface SpawnGitBytesOptions extends SpawnGitBaseOptions {
  encoding: 'buffer';
}

export type SpawnGitOptions = SpawnGitTextOptions | SpawnGitBytesOptions;

export interface SpawnGitResult<T extends string | Buffer = string> {
  stdout: T;
  stderr: string;
  exitCode: number;
}

interface ParsedGitInvocation {
  subcommand: string | null;
  subcommandIndex: number;
}

function parseGitInvocation(args: readonly string[]): ParsedGitInvocation {
  for (let i = 0; i < args.length; i++) {
    const tok = args[i]!;
    if (tok === '--') return { subcommand: null, subcommandIndex: -1 };
    if (GLOBAL_VALUE_FLAGS.has(tok)) {
      i++;
      continue;
    }
    if (tok.startsWith('-')) continue;
    return { subcommand: tok, subcommandIndex: i };
  }
  return { subcommand: null, subcommandIndex: -1 };
}

function firstPositionalAfter(args: readonly string[], startIndex: number, valueFlags: ReadonlySet<string>): string | null {
  let pastDoubleDash = false;
  for (let i = startIndex + 1; i < args.length; i++) {
    const tok = args[i]!;
    if (!pastDoubleDash) {
      if (tok === '--') {
        pastDoubleDash = true;
        continue;
      }
      if (valueFlags.has(tok)) {
        i++;
        continue;
      }
      if (tok.startsWith('-')) continue;
    }
    return tok;
  }
  return null;
}

function looksLikeRemoteUrl(token: string): boolean {
  return /^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(token) || /^[^/]+@[^/:]+:/.test(token) || token.startsWith('/') || token.startsWith('./') || token.startsWith('../');
}

function killProcessGroup(pid: number | undefined, sig: NodeJS.Signals = 'SIGKILL'): void {
  if (!pid) return;
  try {
    process.kill(-pid, sig);
  } catch {
    try {
      process.kill(pid, sig);
    } catch {
      /* already exited */
    }
  }
}

/** Every git this process started and that has not exited yet: each may hold lock files. */
const runningGit = new Set<ChildProcess>();

/**
 * Shutdown: a git still running when the process exits is SIGKILLed by the container and leaves its lock files.
 * Waits up to `waitMs`, then sends SIGTERM to its process group, on which git removes them itself.
 */
export async function finishRunningGit(waitMs: number): Promise<void> {
  const exited = (ms: number) => {
    let timer: NodeJS.Timeout | undefined;
    return Promise.race([
      Promise.all([...runningGit].map((child) => new Promise((resolve) => child.once('exit', resolve).once('error', resolve)))),
      new Promise((resolve) => (timer = setTimeout(resolve, ms))),
    ]).finally(() => clearTimeout(timer));
  };
  await exited(waitMs);
  if (runningGit.size === 0) return;
  for (const child of runningGit) killProcessGroup(child.pid, 'SIGTERM');
  await exited(1_000);
}

function assertGitAllowed(cwd: string, spaceSlug: string | null): cluster.HeldLease | null {
  if (spaceSlug !== null) {
    assertPathAllowed(cwd);
  }
  if (!cluster.isClusterMode()) return null;
  const rt = cluster.clusterRuntime();
  if (rt && (rt.state === 'fenced' || rt.state === 'stopped')) {
    throw new SpaceOwnershipLostError(spaceSlug ?? '', `pod is ${rt.state}; refusing to spawn git`);
  }
  if (spaceSlug !== null) {
    const lease = cluster.getHeldLease(spaceSlug);
    if (!lease) {
      throw new SpaceOwnershipLostError(spaceSlug, `cluster lease lost before git execution for "${spaceSlug}"`);
    }
    return lease;
  }
  return null;
}

function isLeaseStillValidAfterTrack(spaceSlug: string | null, preLease: cluster.HeldLease | null): boolean {
  if (!cluster.isClusterMode()) return true;
  const rt = cluster.clusterRuntime();
  if (rt && (rt.state === 'fenced' || rt.state === 'stopped')) return false;
  if (spaceSlug === null) return true;
  if (rt?.isSpaceOwned && !rt.isSpaceOwned(spaceSlug)) return false;
  const postLease = cluster.getHeldLease(spaceSlug);
  if (!postLease) return false;
  if (
    preLease &&
    (postLease.podId !== preLease.podId ||
      postLease.term !== preLease.term ||
      postLease.generation !== preLease.generation)
  ) {
    return false;
  }
  return true;
}

async function runRawGit(
  cwd: string,
  args: string[],
  env: NodeJS.ProcessEnv,
  spaceSlug: string | null,
  opts: {
    timeoutMs: number;
    killGraceMs: number;
    maxBuffer: number;
    encoding: 'utf8' | 'buffer';
    input?: string | Buffer;
    signal?: AbortSignal;
    onStderrChunk?: (chunk: Buffer) => void;
    allowNonZeroExit?: boolean;
  },
): Promise<SpawnGitResult<string | Buffer>> {
  if (opts.signal?.aborted) {
    const err = Object.assign(new Error(`git ${args.join(' ')} aborted`), {
      exitCode: null,
      signal: null,
      stderr: '',
      stdout: opts.encoding === 'buffer' ? Buffer.alloc(0) : '',
    }) as GitExecFailure;
    throw err;
  }

  // Re-check ownership/fence immediately before spawn so async setup (origin lookup, DNS, loopback proxy)
  // cannot allow a fenced pod to start a new git process.
  const preLease = assertGitAllowed(cwd, spaceSlug);

  return new Promise((resolve, reject) => {
    const child = spawn('git', args, {
      cwd,
      detached: true,
      env,
      stdio: [opts.input !== undefined ? 'pipe' : 'ignore', 'pipe', 'pipe'],
    });
    runningGit.add(child);
    const exitedGit = () => runningGit.delete(child);
    child.once('exit', exitedGit).once('error', exitedGit);
    const untrack = child.pid ? cluster.clusterRuntime()?.trackGitProcess?.(spaceSlug, child.pid) : undefined;
    if (!isLeaseStillValidAfterTrack(spaceSlug, preLease)) {
      child.on('error', () => undefined);
      child.stdin?.on('error', () => undefined);
      killProcessGroup(child.pid, 'SIGKILL');
      untrack?.();
      reject(new SpaceOwnershipLostError(spaceSlug ?? '', `cluster lease lost during git spawn for "${spaceSlug ?? ''}"`));
      return;
    }
    if (opts.input !== undefined && child.stdin) {
      child.stdin.on('error', () => undefined);
      child.stdin.end(opts.input);
    }
    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let stdoutBytes = 0;
    let stderrBytes = 0;
    let settled = false;
    let timedOut = false;
    let aborted = false;
    let bufferExceeded = false;
    let terminating = false;
    let killEscalationTimer: NodeJS.Timeout | undefined;

    const cleanup = () => {
      if (timer) clearTimeout(timer);
      if (killEscalationTimer) clearTimeout(killEscalationTimer);
      if (onAbort && opts.signal) opts.signal.removeEventListener('abort', onAbort);
      untrack?.();
    };

    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    // Send SIGTERM first so Git can remove .git/index.lock; escalate to SIGKILL only after grace expires.
    const terminateGracefully = () => {
      if (terminating || settled) return;
      terminating = true;
      killProcessGroup(child.pid, 'SIGTERM');
      killEscalationTimer = setTimeout(() => {
        killProcessGroup(child.pid, 'SIGKILL');
      }, opts.killGraceMs);
      killEscalationTimer.unref?.();
    };

    const timer = opts.timeoutMs > 0
      ? setTimeout(() => {
          timedOut = true;
          terminateGracefully();
        }, opts.timeoutMs)
      : undefined;
    timer?.unref?.();

    const onAbort = opts.signal
      ? () => {
          aborted = true;
          terminateGracefully();
        }
      : undefined;
    if (onAbort && opts.signal) opts.signal.addEventListener('abort', onAbort, { once: true });

    child.stdout?.on('data', (chunk: Buffer) => {
      stdoutBytes += chunk.length;
      if (stdoutBytes > opts.maxBuffer) {
        bufferExceeded = true;
        terminateGracefully();
        return;
      }
      stdoutChunks.push(chunk);
    });

    child.stderr?.on('data', (chunk: Buffer) => {
      stderrBytes += chunk.length;
      if (stderrBytes > opts.maxBuffer) {
        bufferExceeded = true;
        terminateGracefully();
        return;
      }
      stderrChunks.push(chunk);
      opts.onStderrChunk?.(chunk);
    });

    child.on('error', (err) => {
      fail(
        Object.assign(new Error(`git ${args.join(' ')} failed: ${err.message}`), {
          exitCode: null,
          signal: null,
          stderr: err.message,
          stdout: opts.encoding === 'buffer' ? Buffer.alloc(0) : '',
        }) as GitExecFailure,
      );
    });

    child.on('close', (code, sig) => {
      if (settled) return;
      settled = true;
      cleanup();
      const stdoutBuf = Buffer.concat(stdoutChunks);
      const stderrStr = Buffer.concat(stderrChunks).toString('utf8');
      const stdoutOut: string | Buffer = opts.encoding === 'buffer' ? stdoutBuf : stdoutBuf.toString('utf8');

      if (aborted) {
        reject(
          Object.assign(new Error(`git ${args.join(' ')} aborted`), {
            exitCode: code,
            signal: sig,
            stderr: stderrStr,
            stdout: stdoutOut,
          }) as GitExecFailure,
        );
        return;
      }
      if (timedOut) {
        reject(
          Object.assign(new Error(`git ${args.join(' ')} timed out after ${opts.timeoutMs}ms`), {
            exitCode: code,
            signal: sig,
            stderr: stderrStr || `timed out after ${opts.timeoutMs}ms`,
            stdout: stdoutOut,
          }) as GitExecFailure,
        );
        return;
      }
      if (bufferExceeded) {
        reject(
          Object.assign(new Error(`git ${args.join(' ')} exceeded maxBuffer (${opts.maxBuffer})`), {
            exitCode: code,
            signal: sig,
            stderr: stderrStr,
            stdout: stdoutOut,
          }) as GitExecFailure,
        );
        return;
      }
      if (code === 0 || (opts.allowNonZeroExit && code !== null)) {
        resolve({ stdout: stdoutOut, stderr: stderrStr, exitCode: code ?? 0 });
        return;
      }
      const detail = stderrStr.trim() || (sig ? `killed by ${sig}` : `exit code ${code}`);
      reject(
        Object.assign(new Error(`git ${args.join(' ')} failed: ${detail}`), {
          exitCode: code,
          signal: sig,
          stderr: stderrStr,
          stdout: stdoutOut,
        }) as GitExecFailure,
      );
    });
  });
}

async function resolveOriginUrl(cwd: string, remoteName: string, spaceSlug: string | null, forPush = false): Promise<string | undefined> {
  try {
    const args = ['remote', 'get-url', ...(forPush ? ['--push'] : []), remoteName];
    const res = await runRawGit(cwd, args, cleanGitEnv(), spaceSlug, {
      timeoutMs: 5_000,
      killGraceMs: TERMINATE_GRACE_MS,
      maxBuffer: 64 * 1024,
      encoding: 'utf8',
    });
    const url = (res.stdout as string).trim();
    return url || undefined;
  } catch (err) {
    if (err instanceof SpaceOwnershipLostError) throw err;
    return undefined;
  }
}

/** Reads the repository's configuration only (no network): is it a partial clone? */
async function hasPromisorRemote(cwd: string, spaceSlug: string | null): Promise<boolean> {
  const res = await runRawGit(cwd, ['config', '--type=bool', '--get-regexp', '^remote\\..*\\.promisor$'], cleanGitEnv(), spaceSlug, {
    timeoutMs: 5_000,
    killGraceMs: TERMINATE_GRACE_MS,
    maxBuffer: 64 * 1024,
    encoding: 'utf8',
    allowNonZeroExit: true,
  });
  return /\strue$/m.test(res.stdout as string);
}

export async function spawnGit(opts: SpawnGitBytesOptions): Promise<SpawnGitResult<Buffer>>;
export async function spawnGit(opts: SpawnGitTextOptions): Promise<SpawnGitResult<string>>;
export async function spawnGit(opts: SpawnGitOptions): Promise<SpawnGitResult<string | Buffer>> {
  const spaceSlug = opts.mode === 'no-space' ? null : spaceSlugForPath(opts.cwd);
  if (spaceSlug !== null) {
    // Reject both missing ownership/context AND git spawns inside an open spaceTx.
    assertPathAllowed(opts.cwd);
  }

  const encoding = opts.encoding ?? 'utf8';
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const killGraceMs = opts.killGraceMs ?? TERMINATE_GRACE_MS;
  const maxBuffer = opts.maxBuffer ?? (encoding === 'buffer' ? DEFAULT_MAX_BUFFER_BYTES : DEFAULT_MAX_BUFFER_TEXT);

  const extraEnv: Record<string, string | undefined> = opts.env ? { ...opts.env } : {};
  // Never allow callers to smuggle an arbitrary GIT_SSH_COMMAND in cluster mode.
  if (cluster.isClusterMode()) delete extraEnv.GIT_SSH_COMMAND;

  const { subcommand, subcommandIndex } = parseGitInvocation(opts.args);
  const isExplicitRemote = Boolean(opts.remoteUrl) || (subcommand !== null && REMOTE_SUBCOMMANDS.has(subcommand));
  const isPromisorCapable = subcommand !== null && PROMISOR_SUBCOMMANDS.has(subcommand);

  // Repository hooks (Git LFS pre-push) keep working in single-instance mode.
  let finalArgs = subcommand !== null && cluster.isClusterMode() ? ['-c', 'core.hooksPath=/dev/null', ...opts.args] : opts.args;
  let proxy: GitLoopbackProxy | null = null;

  try {
    if (cluster.isClusterMode()) {
      const cfg = cluster.clusterConfig()!;
      let effectiveRemoteUrl = opts.remoteUrl;
      if (!effectiveRemoteUrl && subcommand !== null) {
        if (subcommand === 'clone') {
          effectiveRemoteUrl = firstPositionalAfter(opts.args, subcommandIndex, CLONE_VALUE_FLAGS) ?? undefined;
        } else if (subcommand === 'ls-remote') {
          effectiveRemoteUrl = firstPositionalAfter(opts.args, subcommandIndex, LS_REMOTE_VALUE_FLAGS) ?? undefined;
        } else if (subcommand === 'fetch' || subcommand === 'push' || subcommand === 'pull') {
          const target = firstPositionalAfter(opts.args, subcommandIndex, FETCH_PUSH_VALUE_FLAGS) ?? 'origin';
          effectiveRemoteUrl = looksLikeRemoteUrl(target)
            ? target
            : await resolveOriginUrl(opts.cwd, target, spaceSlug, subcommand === 'push');
        }
      }
      // These commands reach the network only to fetch the blobs a partial clone left out; callers pass their credentials always.
      // GIT_NO_LAZY_FETCH=1 explicitly forbids network promisor fetches (e.g. local blob existence probes in git.ts).
      const noLazyFetch = extraEnv.GIT_NO_LAZY_FETCH === '1';
      const mayUseRemote = noLazyFetch
        ? false
        : isPromisorCapable
          ? await hasPromisorRemote(opts.cwd, spaceSlug)
          : Boolean(opts.env?.GIT_ASKPASS);
      if (!effectiveRemoteUrl && mayUseRemote) {
        effectiveRemoteUrl = await resolveOriginUrl(opts.cwd, 'origin', spaceSlug, false);
      }

      const needsRemoteTransport =
        isExplicitRemote || (mayUseRemote && (!isPromisorCapable || effectiveRemoteUrl !== undefined));

      if (!needsRemoteTransport) {
        // Local non-remote command in cluster mode: block every network/file protocol so stealth promisor fetches cannot fire.
        if (subcommand !== null) {
          finalArgs = ['-c', 'protocol.allow=never', '-c', 'http.followRedirects=false', ...finalArgs];
        }
      } else {
        if (effectiveRemoteUrl && /^file:\/\//i.test(effectiveRemoteUrl.trim())) {
          throw new SsrfGuardError('scheme', 'file:// Git remotes are not allowed in cluster mode');
        }
        if (effectiveRemoteUrl && /^git:\/\//i.test(effectiveRemoteUrl.trim())) {
          throw new SsrfGuardError('scheme', 'git:// remotes are not allowed in cluster mode');
        }

        const sshTarget = effectiveRemoteUrl ? parseGitSshTarget(effectiveRemoteUrl) : null;
        if (sshTarget && effectiveRemoteUrl) {
          const sshCmd = await validateAndBuildGitSshCommand(effectiveRemoteUrl, {
            clusterMode: true,
            allowGitSsh: cfg.allowGitSsh,
            allowlistEntries: cfg.internalAllowlist,
            clusterInternalPort: cfg.internalPort,
          });
          if (sshCmd) extraEnv.GIT_SSH_COMMAND = sshCmd;
          finalArgs = [
            '-c',
            'protocol.allow=never',
            '-c',
            'protocol.ssh.allow=always',
            '-c',
            'http.followRedirects=false',
            ...finalArgs,
          ];
        } else {
          proxy = await startGitLoopbackProxy({
            allowlistEntries: cfg.internalAllowlist,
            clusterInternalPort: cfg.internalPort,
            trustOperatorProxyDns: cfg.trustOperatorProxyDns,
          });
          finalArgs = [
            '-c',
            'protocol.allow=never',
            '-c',
            'protocol.http.allow=always',
            '-c',
            'protocol.https.allow=always',
            '-c',
            'http.followRedirects=false',
            '-c',
            `http.proxy=${proxy.proxyUrl}`,
            ...finalArgs,
          ];
        }
      }
    }

    const env = cleanGitEnv(extraEnv);
    return await runRawGit(opts.cwd, finalArgs, env, spaceSlug, {
      timeoutMs,
      killGraceMs,
      maxBuffer,
      encoding,
      input: opts.input,
      signal: opts.signal,
      onStderrChunk: opts.onStderrChunk,
      allowNonZeroExit: opts.allowNonZeroExit,
    });
  } finally {
    if (proxy) await proxy.close().catch(() => undefined);
  }
}

export async function runGit(dir: string, args: string[], signal?: AbortSignal): Promise<string> {
  const res = await spawnGit({
    cwd: dir,
    args,
    signal,
    timeoutMs: DEFAULT_TIMEOUT_MS,
    maxBuffer: DEFAULT_MAX_BUFFER_TEXT,
    encoding: 'utf8',
  });
  return res.stdout;
}

export async function runGitBytes(dir: string, args: string[]): Promise<Buffer> {
  const res = await spawnGit({
    cwd: dir,
    args,
    timeoutMs: DEFAULT_TIMEOUT_MS,
    maxBuffer: DEFAULT_MAX_BUFFER_BYTES,
    encoding: 'buffer',
  });
  return res.stdout;
}

export async function gitOk(dir: string, args: string[], signal?: AbortSignal): Promise<boolean> {
  try {
    await runGit(dir, args, signal);
    return true;
  } catch (err) {
    if (err instanceof SpaceOwnershipLostError) throw err;
    return false;
  }
}
