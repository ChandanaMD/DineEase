import crypto from 'node:crypto';
import type { UserRole } from '../src/types/dineease.ts';

const RUNTIME_FALLBACK_SECRET = crypto.randomBytes(32).toString('hex');

function getSigningSecret(): string {
  return process.env.SESSION_SECRET && process.env.SESSION_SECRET.trim().length >= 16
    ? process.env.SESSION_SECRET.trim()
    : RUNTIME_FALLBACK_SECRET;
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, keyHex] = parts;
  const derived = crypto.scryptSync(password, salt, 64);
  const keyBuf = Buffer.from(keyHex, 'hex');
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

export interface AuthTokenPayload {
  sub: string;
  email: string;
  role: UserRole;
  fullName: string;
  iat: number;
  exp: number;
}

export function signAuthToken(payload: Omit<AuthTokenPayload, 'iat' | 'exp'>, ttlSeconds = 60 * 60 * 24): string {
  const now = Math.floor(Date.now() / 1000);
  const fullPayload: AuthTokenPayload = {
    ...payload,
    iat: now,
    exp: now + ttlSeconds,
  };
  const encoded = Buffer.from(JSON.stringify(fullPayload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', getSigningSecret()).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

export function verifyAuthToken(token: string): AuthTokenPayload | null {
  try {
    const parts = token.split('.');
    if (parts.length !== 2) return null;
    const [encoded, sig] = parts;
    const expectedSig = crypto.createHmac('sha256', getSigningSecret()).update(encoded).digest('base64url');
    const sigBuf = Buffer.from(sig);
    const expBuf = Buffer.from(expectedSig);
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
      return null;
    }
    const decoded = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as AuthTokenPayload;
    if (!decoded.sub || !decoded.exp || decoded.exp < Math.floor(Date.now() / 1000)) {
      return null;
    }
    return decoded;
  } catch {
    return null;
  }
}

export function generateQrCredentials(restaurantId: string, tableId: string, tableNumber: string) {
  const nonce = crypto.randomBytes(16).toString('hex').toUpperCase();
  const token = `DE-${tableNumber}-${nonce}`;
  const signature = signQrToken(restaurantId, tableId, token);
  return { token, signature };
}

export function signQrToken(restaurantId: string, tableId: string, token: string): string {
  return crypto
    .createHmac('sha256', getSigningSecret())
    .update(`${restaurantId}:${tableId}:${token}`)
    .digest('hex');
}

export function verifyQrSignature(restaurantId: string, tableId: string, token: string, storedSignature: string): boolean {
  const expected = signQrToken(restaurantId, tableId, token);
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(storedSignature, 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export function generateOtpCode(): string {
  return String(crypto.randomInt(100000, 1000000));
}

export function hashOtp(otp: string): string {
  return hashPassword(otp.trim());
}

export function verifyOtpHash(otp: string, storedHash: string): boolean {
  return verifyPassword(otp.trim(), storedHash);
}

export function generateScopedToken(): string {
  return `gst_${crypto.randomBytes(24).toString('base64url')}`;
}

export function generateInviteCode(tableNumber: string): string {
  const rand = crypto.randomBytes(3).toString('hex').toUpperCase();
  return `${tableNumber}-${rand}`;
}

// Sliding window rate limiter
const rateBuckets = new Map<string, number[]>();

export function checkRateLimit(key: string, maxRequests: number, windowMs: number): { allowed: boolean; remaining: number } {
  const now = Date.now();
  const timestamps = (rateBuckets.get(key) || []).filter((ts) => now - ts < windowMs);
  if (timestamps.length >= maxRequests) {
    rateBuckets.set(key, timestamps);
    return { allowed: false, remaining: 0 };
  }
  timestamps.push(now);
  rateBuckets.set(key, timestamps);
  return { allowed: true, remaining: maxRequests - timestamps.length };
}

// Duplicate request guard (short-window idempotency)
const recentRequestKeys = new Map<string, number>();

export function isDuplicateRequest(requestKey: string, ttlMs = 1500): boolean {
  const now = Date.now();
  // Prune stale entries
  for (const [k, ts] of recentRequestKeys.entries()) {
    if (now - ts > 10000) recentRequestKeys.delete(k);
  }
  const prev = recentRequestKeys.get(requestKey);
  if (prev && now - prev < ttlMs) {
    return true;
  }
  recentRequestKeys.set(requestKey, now);
  return false;
}
