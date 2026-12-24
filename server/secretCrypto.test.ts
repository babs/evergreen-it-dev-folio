import { createCipheriv, createHash, randomBytes } from 'node:crypto';
import { afterEach, describe, expect, it } from 'vitest';
import { signArtifactToken, verifyArtifactToken } from './artifact/token.js';
import { signPayload, verifyPayload } from './auth/sso.js';
import { secretFingerprint } from './cluster/config.js';
import { signTicket, verifyTicket } from './integrations/chat/ticket.js';
import { decryptSecret, deriveSecretKey, encryptSecret, SECRET_KEY_LABELS } from './secretCrypto.js';

const savedSecret = process.env.FOLIO_SECRET;

afterEach(() => {
  if (savedSecret === undefined) delete process.env.FOLIO_SECRET;
  else process.env.FOLIO_SECRET = savedSecret;
});

describe('secretCrypto HKDF key derivation (010-AC3, 010-AC11)', () => {
  it('010-AC3: derives distinct 32-byte HKDF keys for every label, all distinct from raw sha256', () => {
    const secret = 'a-very-strong-cluster-secret-value-at-least-32-bytes';
    const rawHash = createHash('sha256').update(secret, 'utf8').digest('hex');
    const keys = new Map<string, string>();
    for (const label of Object.values(SECRET_KEY_LABELS)) {
      const k = deriveSecretKey(label, 32, secret);
      expect(k.length).toBe(32);
      const hex = k.toString('hex');
      expect(hex).not.toBe(rawHash);
      expect(keys.has(hex)).toBe(false);
      keys.set(hex, label);
    }
    expect(keys.size).toBe(7);
    expect(secretFingerprint(secret)).toBe(deriveSecretKey(SECRET_KEY_LABELS.clusterKeyId, 32, secret).toString('hex'));
  });

  it('010-AC3: returns fresh buffers so caller mutations cannot poison the cache', () => {
    const secret = 'buffer-immutability-secret-at-least-32-bytes!';
    const first = deriveSecretKey(SECRET_KEY_LABELS.clusterRpc, 32, secret);
    const snapshot = first.toString('hex');
    first.fill(0);
    const second = deriveSecretKey(SECRET_KEY_LABELS.clusterRpc, 32, secret);
    expect(second.toString('hex')).toBe(snapshot);
  });

  it('010-AC3: fails fast when FOLIO_SECRET is missing or key length is out of bounds', () => {
    delete process.env.FOLIO_SECRET;
    expect(() => deriveSecretKey(SECRET_KEY_LABELS.clusterRpc, 32, '')).toThrow(/FOLIO_SECRET/);
    expect(() => deriveSecretKey('', 32, 'x'.repeat(32))).toThrow(/label/i);
    expect(() => deriveSecretKey(SECRET_KEY_LABELS.clusterRpc, 0, 'x'.repeat(32))).toThrow(/length/i);
    expect(() => deriveSecretKey(SECRET_KEY_LABELS.clusterRpc, 8161, 'x'.repeat(32))).toThrow(/length/i);
  });

  it('010-AC11: encryptSecret and decryptSecret remain 100% compatible with legacy AES-256-GCM ciphertexts', () => {
    const secret = 'legacy-compat-secret-value-for-aes-256-gcm';
    process.env.FOLIO_SECRET = secret;
    // Simulate a legacy ciphertext encrypted before HKDF existed (raw sha256 key).
    const legacyKey = createHash('sha256').update(secret, 'utf8').digest();
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', legacyKey, iv);
    const ct = Buffer.concat([cipher.update('pat_example_token_123', 'utf8'), cipher.final()]);
    const legacyStored = Buffer.concat([iv, cipher.getAuthTag(), ct]);

    expect(decryptSecret(legacyStored)).toBe('pat_example_token_123');
    expect(decryptSecret(encryptSecret('roundtrip-secret-value'))).toBe('roundtrip-secret-value');
  });

  it('010-AC3: HKDF callers round-trip and never cross-verify across domains', () => {
    process.env.FOLIO_SECRET = 'domain-separation-test-secret-32-bytes!';
    const now = Date.now();
    const exp = Math.floor(now / 1000) + 600;

    const artToken = signArtifactToken('page-1', 'user-1', now, 600);
    expect(verifyArtifactToken(artToken, now)).toEqual({ pageId: 'page-1', userId: 'user-1', exp: Math.floor(now / 1000) + 600 });

    const ticket = signTicket({ tenantId: 'tenant-1', platformUserId: 'oid-1', platformUserName: 'Alice' }, now);
    expect(verifyTicket(ticket, now)).toMatchObject({ tenantId: 'tenant-1', platformUserId: 'oid-1', platformUserName: 'Alice' });

    const oidcFlow = signPayload('oidc-flow', { exp });
    expect(verifyPayload<{ exp: number }>('oidc-flow', oidcFlow)).toEqual({ exp });
    expect(verifyPayload<{ exp: number }>('saml-flow', oidcFlow)).toBeNull();

    // Tokens signed under one HKDF domain never verify under another.
    expect(verifyTicket(artToken, now)).toBeNull();
    expect(verifyArtifactToken(ticket, now)).toBeNull();
    expect(verifyPayload('oidc-flow', artToken)).toBeNull();
  });

  it('010-AC11: sso signPayload keeps per-process random fallback when FOLIO_SECRET is unset', () => {
    delete process.env.FOLIO_SECRET;
    const exp = Math.floor(Date.now() / 1000) + 300;
    const signed = signPayload('oidc-fallback', { exp });
    expect(verifyPayload<{ exp: number }>('oidc-fallback', signed)).toEqual({ exp });
    expect(verifyPayload<{ exp: number }>('other-fallback', signed)).toBeNull();
  });
});
