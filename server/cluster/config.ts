/**
 * Cluster settings (issue #39, stage 2 hot-standby & stage 3 active-active).
 * Parsed once at boot and validated fail-fast.
 * FOLIO_CLUSTER_MODE=off (the default) keeps single-instance behaviour unchanged and checks nothing else.
 */
import { createPrivateKey, createPublicKey, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { isIPv4, isIPv6 } from 'node:net';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { SERVER_PORT } from '../../shared/contracts.js';
import { deriveSecretKey, SECRET_KEY_LABELS } from '../secretCrypto.js';

export type ClusterMode = 'off' | 'hot-standby' | 'active-active';
export type MountCheckMode = 'enforce' | 'warn' | 'off';

export interface ClusterMtlsConfig {
  caPath: string;
  certPath: string;
  keyPath: string;
}

export interface ClusterConfig {
  mode: ClusterMode;
  leaseTtlMs: number;
  renewIntervalMs: number;
  leaseMarginMs: number;
  handoverTimeoutMs: number;
  mountCheck: MountCheckMode;
  codeVersion: string;
  /** HKDF fingerprint of FOLIO_SECRET; null in `off` mode. */
  secretFingerprint: string | null;
  internalPort: number;
  internalBind: string;
  advertiseAddr: string | null;
  mtls: ClusterMtlsConfig | null;
  publicUrl: string | null;
  trustProxyCidrs: string[];
  internalAllowlist: string[];
  allowGitSsh: boolean;
  trustOperatorProxyDns: boolean;
  pdfMaxConcurrent: number;
}

export const MIN_SECRET_BYTES = 32;

const SERVER_AUTH_EKU_OID = '1.3.6.1.5.5.7.3.1';
const CLIENT_AUTH_EKU_OID = '1.3.6.1.5.5.7.3.2';
const DNS_LABEL_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;
const NUMERIC_OR_HEX_LABEL_RE = /^(?:\d+|0x[0-9a-f]+)$/i;
const TRUTHY_ENV_VALUES = new Set(['1', 'true', 'yes', 'on']);
const FORBIDDEN_TRUST_PROXY_TOKENS = new Set(['false', '0', 'no', 'off', 'true', 'yes', 'on', 'loopback', 'linklocal', 'uniquelocal']);
const PEM_CERT_BLOCK_RE = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g;

function packageVersion(): string {
  const file = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../package.json');
  return (JSON.parse(readFileSync(file, 'utf8')) as { version?: string }).version ?? '0.0.0';
}

function intSetting(env: NodeJS.ProcessEnv, name: string, fallback: number, min: number, max: number): number {
  const raw = env[name]?.trim();
  const value = raw ? Number(raw) : fallback;
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new Error(`${name} must be an integer between ${min} and ${max}, got ${raw ?? fallback}`);
  }
  return value;
}

function expandIpv6(ip: string): number[] | null {
  const lower = ip.toLowerCase();
  const halves = lower.split('::');
  if (halves.length > 2) return null;

  const parsePart = (part: string): number[] | null => {
    if (!part) return [];
    const tokens = part.split(':');
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i]!;
      if (tok.includes('.')) {
        if (i !== tokens.length - 1 || !isIPv4(tok)) return null;
        const octets = tok.split('.').map(Number);
        out.push((octets[0]! << 8) | octets[1]!, (octets[2]! << 8) | octets[3]!);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
        out.push(parseInt(tok, 16));
      }
    }
    return out;
  };

  const left = parsePart(halves[0]!);
  if (!left) return null;
  if (halves.length === 1) return left.length === 8 ? left : null;
  const right = parsePart(halves[1]!);
  if (!right) return null;
  const missing = 8 - left.length - right.length;
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function isUnspecifiedHost(host: string): boolean {
  const lower = host.toLowerCase();
  if (lower === '0.0.0.0') return true;
  if (isIPv6(lower)) {
    const groups = expandIpv6(lower);
    if (!groups) return false;
    if (groups.every((g) => g === 0)) return true;
    // IPv4-mapped ::ffff:0.0.0.0
    if (groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff && groups[6] === 0 && groups[7] === 0) return true;
  }
  return false;
}

function isLoopbackHost(host: string): boolean {
  const lower = host.toLowerCase();
  if (lower === 'localhost' || lower.endsWith('.localhost')) return true;
  if (isIPv4(lower)) return lower.startsWith('127.');
  if (isIPv6(lower)) {
    const groups = expandIpv6(lower);
    if (!groups) return false;
    if (groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1) return true;
    // IPv4-mapped ::ffff:127.0.0.0/104
    if (groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff && (groups[6]! >> 8) === 127) return true;
  }
  return false;
}

/** Strict RFC 1123 hostname check; rejects numeric/hex TLD forms like 127.1, 2130706433, 0177.0.0.1, 0x7f000001. */
function isValidHostname(host: string): boolean {
  if (host.length === 0 || host.length > 253) return false;
  const labels = host.split('.');
  for (const label of labels) {
    if (!DNS_LABEL_RE.test(label)) return false;
  }
  const last = labels[labels.length - 1]!;
  if (NUMERIC_OR_HEX_LABEL_RE.test(last)) return false;
  return true;
}

function parseAdvertiseAddr(env: NodeJS.ProcessEnv): string {
  const raw = env.FOLIO_CLUSTER_ADVERTISE_ADDR?.trim();
  if (!raw) throw new Error('FOLIO_CLUSTER_ADVERTISE_ADDR is required when FOLIO_CLUSTER_MODE=active-active');

  let host: string;
  let portStr: string;
  if (raw.startsWith('[')) {
    const m = /^\[([^\]]+)\]:(\d+)$/.exec(raw);
    if (!m) throw new Error(`FOLIO_CLUSTER_ADVERTISE_ADDR must be host:port or [ipv6]:port, got "${raw}"`);
    host = m[1]!;
    portStr = m[2]!;
    if (!isIPv6(host)) throw new Error(`FOLIO_CLUSTER_ADVERTISE_ADDR bracketed host must be a valid IPv6 address, got "${raw}"`);
  } else {
    const colon = raw.indexOf(':');
    if (colon <= 0 || raw.indexOf(':', colon + 1) !== -1) {
      throw new Error(`FOLIO_CLUSTER_ADVERTISE_ADDR must be host:port or [ipv6]:port, got "${raw}"`);
    }
    host = raw.slice(0, colon);
    portStr = raw.slice(colon + 1);
    if (!/^\d+$/.test(portStr)) throw new Error(`FOLIO_CLUSTER_ADVERTISE_ADDR has an invalid port, got "${raw}"`);
    if (!isIPv4(host) && !isValidHostname(host)) {
      throw new Error(`FOLIO_CLUSTER_ADVERTISE_ADDR has an invalid host, got "${raw}"`);
    }
  }

  const port = Number(portStr);
  if (!Number.isSafeInteger(port) || port < 1 || port > 65_535) {
    throw new Error(`FOLIO_CLUSTER_ADVERTISE_ADDR port must be between 1 and 65535, got "${raw}"`);
  }

  if (isUnspecifiedHost(host)) {
    throw new Error(`FOLIO_CLUSTER_ADVERTISE_ADDR must not use an unspecified address (${raw})`);
  }

  const allowLoopback = env.FOLIO_CLUSTER_ALLOW_LOOPBACK_ADDR?.trim() === '1';
  if (!allowLoopback && isLoopbackHost(host)) {
    throw new Error(`FOLIO_CLUSTER_ADVERTISE_ADDR must not use a loopback address (${raw}) unless FOLIO_CLUSTER_ALLOW_LOOPBACK_ADDR=1`);
  }
  return raw;
}

function parsePublicUrl(env: NodeJS.ProcessEnv): string {
  const raw = env.PUBLIC_URL?.trim();
  if (!raw) throw new Error('PUBLIC_URL is required when FOLIO_CLUSTER_MODE=active-active');
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new Error(`PUBLIC_URL must be a valid http:// or https:// URL, got "${raw}"`);
  }
  if ((u.protocol !== 'http:' && u.protocol !== 'https:') || !u.hostname) {
    throw new Error(`PUBLIC_URL must be a valid http:// or https:// URL with a non-empty host, got "${raw}"`);
  }
  return raw;
}

function isValidIpOrCidr(entry: string): boolean {
  const slash = entry.indexOf('/');
  if (slash === -1) return isIPv4(entry) || isIPv6(entry);
  if (entry.indexOf('/', slash + 1) !== -1) return false;
  const addr = entry.slice(0, slash);
  const prefixStr = entry.slice(slash + 1);
  if (!/^\d+$/.test(prefixStr)) return false;
  const prefix = Number(prefixStr);
  // /0 would trust every remote peer on the internet and let any client spoof X-Forwarded-For.
  if (isIPv4(addr)) return prefix >= 1 && prefix <= 32;
  if (isIPv6(addr)) return prefix >= 1 && prefix <= 128;
  return false;
}

function parseStrictTrustProxyCidrs(env: NodeJS.ProcessEnv): string[] {
  const raw = env.TRUST_PROXY?.trim();
  if (!raw) throw new Error('TRUST_PROXY must be an explicit comma-separated IP/CIDR list when FOLIO_CLUSTER_MODE=active-active');
  const lower = raw.toLowerCase();
  if (FORBIDDEN_TRUST_PROXY_TOKENS.has(lower) || /^\d+$/.test(lower)) {
    throw new Error(`TRUST_PROXY must be an explicit IP/CIDR list in active-active mode (refusing "${raw}")`);
  }
  const parts = raw.split(',').map((p) => p.trim());
  if (parts.length === 0 || parts.some((p) => !p)) {
    throw new Error(`TRUST_PROXY contains an empty entry in "${raw}"`);
  }
  for (const part of parts) {
    const token = part.toLowerCase();
    if (FORBIDDEN_TRUST_PROXY_TOKENS.has(token) || /^\d+$/.test(token) || !isValidIpOrCidr(part)) {
      throw new Error(`TRUST_PROXY entry "${part}" is not a valid IP address or CIDR in active-active mode`);
    }
  }
  return parts;
}

function readPemFile(envName: string, filePath: string): string {
  try {
    return readFileSync(filePath, 'utf8');
  } catch (err) {
    throw new Error(`${envName} could not be read from "${filePath}": ${err instanceof Error ? err.message : String(err)}`);
  }
}

function parsePemCertificates(envName: string, pem: string): X509Certificate[] {
  const blocks = pem.match(PEM_CERT_BLOCK_RE) ?? [];
  if (blocks.length === 0) {
    throw new Error(`${envName} contains no PEM certificates`);
  }
  return blocks.map((block) => {
    try {
      return new X509Certificate(block);
    } catch (err) {
      throw new Error(`${envName} contains an invalid PEM certificate: ${err instanceof Error ? err.message : String(err)}`);
    }
  });
}

function isCertValidAt(cert: X509Certificate, now: number): boolean {
  const validFrom = Date.parse(cert.validFrom);
  const validTo = Date.parse(cert.validTo);
  return !Number.isNaN(validFrom) && !Number.isNaN(validTo) && now >= validFrom && now <= validTo;
}

function isValidIssuerLink(child: X509Certificate, issuer: X509Certificate, now: number): boolean {
  if (!issuer.ca || !isCertValidAt(issuer, now)) return false;
  if (!child.checkIssued(issuer)) return false;
  try {
    return child.verify(issuer.publicKey);
  } catch {
    return false;
  }
}

function verifiesToTrustAnchor(
  leaf: X509Certificate,
  intermediates: readonly X509Certificate[],
  caCerts: readonly X509Certificate[],
  now: number,
): boolean {
  const visited = new Set<string>([leaf.fingerprint256]);
  const maxDepth = intermediates.length + 1;

  const walk = (cur: X509Certificate, depth: number): boolean => {
    if (caCerts.some((ca) => isValidIssuerLink(cur, ca, now))) return true;
    if (depth >= maxDepth) return false;
    for (const inter of intermediates) {
      if (visited.has(inter.fingerprint256)) continue;
      if (!isValidIssuerLink(cur, inter, now)) continue;
      visited.add(inter.fingerprint256);
      if (walk(inter, depth + 1)) return true;
      visited.delete(inter.fingerprint256);
    }
    return false;
  };

  return walk(leaf, 0);
}

function parseAndValidateMtls(env: NodeJS.ProcessEnv): ClusterMtlsConfig {
  const caPath = env.FOLIO_CLUSTER_MTLS_CA?.trim();
  const certPath = env.FOLIO_CLUSTER_MTLS_CERT?.trim();
  const keyPath = env.FOLIO_CLUSTER_MTLS_KEY?.trim();
  if (!caPath) throw new Error('FOLIO_CLUSTER_MTLS_CA is required when FOLIO_CLUSTER_MODE=active-active');
  if (!certPath) throw new Error('FOLIO_CLUSTER_MTLS_CERT is required when FOLIO_CLUSTER_MODE=active-active');
  if (!keyPath) throw new Error('FOLIO_CLUSTER_MTLS_KEY is required when FOLIO_CLUSTER_MODE=active-active');

  const caPem = readPemFile('FOLIO_CLUSTER_MTLS_CA', caPath);
  const certPem = readPemFile('FOLIO_CLUSTER_MTLS_CERT', certPath);
  const keyPem = readPemFile('FOLIO_CLUSTER_MTLS_KEY', keyPath);

  const [leaf, ...intermediates] = parsePemCertificates('FOLIO_CLUSTER_MTLS_CERT', certPem);
  const now = Date.now();
  if (!isCertValidAt(leaf!, now)) {
    throw new Error(`FOLIO_CLUSTER_MTLS_CERT is not valid at the current time (validFrom=${leaf!.validFrom}, validTo=${leaf!.validTo})`);
  }

  const eku = leaf!.keyUsage ?? [];
  if (!eku.includes(SERVER_AUTH_EKU_OID) || !eku.includes(CLIENT_AUTH_EKU_OID)) {
    throw new Error('FOLIO_CLUSTER_MTLS_CERT must include both serverAuth and clientAuth extended key usages');
  }

  let privateKey: ReturnType<typeof createPrivateKey>;
  try {
    privateKey = createPrivateKey(keyPem);
  } catch (err) {
    throw new Error(`FOLIO_CLUSTER_MTLS_KEY is not a valid PEM private key: ${err instanceof Error ? err.message : String(err)}`);
  }
  if (!createPublicKey(privateKey).equals(leaf!.publicKey)) {
    throw new Error('FOLIO_CLUSTER_MTLS_KEY does not match FOLIO_CLUSTER_MTLS_CERT');
  }

  const caCerts = parsePemCertificates('FOLIO_CLUSTER_MTLS_CA', caPem);
  if (!verifiesToTrustAnchor(leaf!, intermediates, caCerts, now)) {
    throw new Error('FOLIO_CLUSTER_MTLS_CERT could not be verified to a valid CA certificate in FOLIO_CLUSTER_MTLS_CA');
  }

  return { caPath, certPath, keyPath };
}

function parseCsvList(raw: string | undefined): string[] {
  if (!raw) return [];
  return raw
    .split(',')
    .map((part) => part.trim())
    .filter(Boolean);
}

/** Key id of the shared secret, never the secret itself and never an unsalted hash of it. */
export function secretFingerprint(secret: string): string {
  return deriveSecretKey(SECRET_KEY_LABELS.clusterKeyId, 32, secret).toString('hex');
}

export function parseClusterConfig(env: NodeJS.ProcessEnv = process.env): ClusterConfig {
  const modeRaw = (env.FOLIO_CLUSTER_MODE ?? '').trim().toLowerCase() || 'off';
  if (modeRaw !== 'off' && modeRaw !== 'hot-standby' && modeRaw !== 'active-active') {
    throw new Error(`FOLIO_CLUSTER_MODE must be "off", "hot-standby" or "active-active", got "${env.FOLIO_CLUSTER_MODE}"`);
  }
  const mode: ClusterMode = modeRaw;
  if (mode === 'off') env = {};

  const leaseTtlMs = intSetting(env, 'FOLIO_CLUSTER_LEASE_TTL_MS', 10_000, 3_000, 120_000);
  const renewIntervalMs = intSetting(env, 'FOLIO_CLUSTER_RENEW_INTERVAL_MS', 3_000, 500, Math.floor(leaseTtlMs / 2));
  const leaseMarginMs = intSetting(env, 'FOLIO_CLUSTER_LEASE_MARGIN_MS', 1_500, 250, leaseTtlMs - renewIntervalMs - 250);
  const handoverTimeoutMs = intSetting(env, 'FOLIO_CLUSTER_HANDOVER_TIMEOUT_MS', 25_000, 2_000, 120_000);
  const mountRaw = (env.FOLIO_CLUSTER_MOUNT_CHECK ?? '').trim().toLowerCase() || 'enforce';
  if (mountRaw !== 'enforce' && mountRaw !== 'warn' && mountRaw !== 'off') {
    throw new Error(`FOLIO_CLUSTER_MOUNT_CHECK must be "enforce", "warn" or "off", got "${env.FOLIO_CLUSTER_MOUNT_CHECK}"`);
  }
  const codeVersion = env.FOLIO_CLUSTER_VERSION?.trim() || packageVersion();
  const internalPort = intSetting(env, 'FOLIO_CLUSTER_INTERNAL_PORT', 4872, 1, 65_535);
  const internalBind = env.FOLIO_CLUSTER_INTERNAL_BIND?.trim() || '0.0.0.0';
  const internalAllowlist = parseCsvList(env.FOLIO_CLUSTER_INTERNAL_ALLOWLIST);
  const allowGitSsh = (env.FOLIO_CLUSTER_ALLOW_GIT_SSH ?? '').trim() === '1';
  const trustOperatorProxyDns = (env.FOLIO_CLUSTER_TRUST_OPERATOR_PROXY_DNS ?? '').trim() === '1';
  const pdfMaxConcurrent = intSetting(env, 'FOLIO_CLUSTER_PDF_MAX_CONCURRENT', 2, 1, 32);

  let fingerprint: string | null = null;
  let advertiseAddr: string | null = null;
  let mtls: ClusterMtlsConfig | null = null;
  let publicUrl: string | null = null;
  let trustProxyCidrs: string[] = [];

  if (mode === 'hot-standby' || mode === 'active-active') {
    const secret = env.FOLIO_SECRET ?? '';
    if (Buffer.byteLength(secret, 'utf8') < MIN_SECRET_BYTES) {
      throw new Error(`FOLIO_SECRET must be at least ${MIN_SECRET_BYTES} bytes when FOLIO_CLUSTER_MODE=${mode}`);
    }
    fingerprint = secretFingerprint(secret);

    const allowRemoteAssets = (env.EXPORT_ALLOW_REMOTE_ASSETS ?? '').trim().toLowerCase();
    if (TRUTHY_ENV_VALUES.has(allowRemoteAssets)) {
      throw new Error(`EXPORT_ALLOW_REMOTE_ASSETS cannot be enabled when FOLIO_CLUSTER_MODE=${mode}`);
    }
  }

  if (mode === 'active-active') {
    const publicPortRaw = env.PORT?.trim();
    const publicPort = publicPortRaw ? Number(publicPortRaw) : SERVER_PORT;
    if (Number.isSafeInteger(publicPort) && internalPort === publicPort) {
      throw new Error(`FOLIO_CLUSTER_INTERNAL_PORT (${internalPort}) must differ from public PORT (${publicPort})`);
    }
    advertiseAddr = parseAdvertiseAddr(env);
    mtls = parseAndValidateMtls(env);
    publicUrl = parsePublicUrl(env);
    trustProxyCidrs = parseStrictTrustProxyCidrs(env);
  }

  return {
    mode,
    leaseTtlMs,
    renewIntervalMs,
    leaseMarginMs,
    handoverTimeoutMs,
    mountCheck: mountRaw,
    codeVersion,
    secretFingerprint: fingerprint,
    internalPort,
    internalBind,
    advertiseAddr,
    mtls,
    publicUrl,
    trustProxyCidrs,
    internalAllowlist,
    allowGitSsh,
    trustOperatorProxyDns,
    pdfMaxConcurrent,
  };
}
