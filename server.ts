import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import QRCode from 'qrcode';
import { createServer as createViteServer } from 'vite';
import { WebSocket, WebSocketServer } from 'ws';
import {
  addSecurityLog,
  computeDiscount,
  createNotification,
  getDb,
  getInitials,
  hydrateCart,
  hydrateMenu,
  hydrateOrder,
  hydrateSession,
  hydrateStaffList,
  hydrateWaiterRequest,
  pickAvatarColor,
  sanitizeProfile,
  saveDb,
} from './server/db.ts';
import {
  createRazorpayTestOrder,
  getRazorpayPublicKey,
  isRazorpayConfigured,
  verifyRazorpaySignature,
  verifyRazorpayWebhookSignature,
} from './server/razorpay.ts';
import {
  checkRateLimit,
  generateInviteCode,
  generateOtpCode,
  generateQrCredentials,
  generateScopedToken,
  hashOtp,
  hashPassword,
  isDuplicateRequest,
  signAuthToken,
  verifyAuthToken,
  verifyOtpHash,
  verifyPassword,
  verifyQrSignature,
  type AuthTokenPayload,
} from './server/security.ts';
import type {
  AnalyticsOverview,
  OrderStatus,
  PaymentMethod,
  RestaurantTable,
  UserRole,
  WaiterRequest,
} from './src/types/dineease.ts';

interface AuthedRequest extends Request {
  auth?: AuthTokenPayload;
}

const PORT = Number(process.env.PORT || 3000);
const VALID_STATUS_TRANSITIONS: OrderStatus[] = [
  'Order Placed',
  'Received by Waiter',
  'Sent to Kitchen',
  'Preparing',
  'Ready',
  'Out for Delivery',
  'Delivered',
  'Cancelled',
];

const isTestOtpMode = () => !(process.env.TWILIO_ACCOUNT_SID && process.env.TWILIO_AUTH_TOKEN);

// Real-time WebSocket rooms
interface SocketMeta {
  ws: WebSocket;
  rooms: Set<string>;
}
const clients = new Set<SocketMeta>();

function broadcastToRoom(room: string, event: string, payload: unknown) {
  const message = JSON.stringify({ event, room, payload, ts: Date.now() });
  for (const client of clients) {
    if (client.rooms.has(room) && client.ws.readyState === WebSocket.OPEN) {
      client.ws.send(message);
    }
  }
}

function getClientIp(req: Request): string {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.length > 0) return fwd.split(',')[0].trim();
  return req.socket.remoteAddress || '127.0.0.1';
}

function optionalAuth(req: AuthedRequest, _res: Response, next: NextFunction) {
  const header = req.headers.authorization;
  if (header && header.startsWith('Bearer ')) {
    const decoded = verifyAuthToken(header.slice(7).trim());
    if (decoded) req.auth = decoded;
  }
  next();
}

function requireAuth(req: AuthedRequest, res: Response, next: NextFunction) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Authentication required. Please sign in.' });
  }
  const decoded = verifyAuthToken(header.slice(7).trim());
  if (!decoded) {
    return res.status(401).json({ error: 'Session expired or invalid token. Please sign in again.' });
  }
  req.auth = decoded;
  next();
}

function requireRole(roles: UserRole[]) {
  return (req: AuthedRequest, res: Response, next: NextFunction) => {
    if (!req.auth) {
      return res.status(401).json({ error: 'Authentication required' });
    }
    if (!roles.includes(req.auth.role)) {
      addSecurityLog({
        restaurantId: getDb().restaurants[0]?.id || null,
        eventType: 'UNAUTHORIZED_ROLE_ACCESS',
        severity: 'warning',
        ipAddress: getClientIp(req),
        tokenPreview: req.auth.email,
        tableNumber: '-',
        details: `Blocked ${req.auth.role} account from accessing ${req.method} ${req.path}`,
      });
      return res.status(403).json({ error: 'Insufficient role permissions for this action.' });
    }
    next();
  };
}

function verifyTableAccess(req: AuthedRequest, sessionId: string) {
  const db = getDb();
  const session = db.table_sessions.find((s) => s.id === sessionId);
  if (!session) return { ok: false as const, status: 404, error: 'Table session not found' };

  const scopedToken = (req.headers['x-session-token'] as string | undefined)?.trim();
  if (scopedToken) {
    const member = db.session_members.find((m) => m.sessionId === sessionId && m.scopedToken === scopedToken);
    if (member) return { ok: true as const, session, member };
  }

  if (req.auth) {
    if (req.auth.role === 'admin' || req.auth.role === 'waiter' || req.auth.role === 'chef') {
      return { ok: true as const, session, member: null };
    }
    const member = db.session_members.find((m) => m.sessionId === sessionId && m.profileId === req.auth!.sub);
    if (member) return { ok: true as const, session, member };
  }

  addSecurityLog({
    restaurantId: session.restaurantId,
    eventType: 'CROSS_TABLE_ACCESS_BLOCKED',
    severity: 'critical',
    ipAddress: getClientIp(req),
    tokenPreview: scopedToken ? `${scopedToken.slice(0, 10)}...` : 'none',
    tableNumber: db.restaurant_tables.find((t) => t.id === session.tableId)?.tableNumber || '-',
    details: `Unauthorized attempt to access table session ${sessionId}`,
  });

  return { ok: false as const, status: 403, error: 'Access denied: you are not an authorized member of this table session.' };
}

function isSafeImageUrl(url: string | null | undefined): boolean {
  if (!url) return true;
  if (url.startsWith('/images/') || url.startsWith('/src/assets/') || url.startsWith('/uploads/')) return true;
  if (url.startsWith('data:image/jpeg;base64,') || url.startsWith('data:image/png;base64,') || url.startsWith('data:image/webp;base64,')) {
    return url.length < 2_500_000;
  }
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

async function startServer() {
  const app = express();
  const server = http.createServer(app);

  // Raw body support for payment webhooks
  app.use('/api/payments/webhook', express.raw({ type: 'application/json' }));
  app.use(express.json({ limit: '4mb' }));

  // Health & integration status
  app.get('/api/health', (_req, res) => {
    const supabaseConfigured = Boolean(process.env.SUPABASE_URL && process.env.SUPABASE_ANON_KEY);
    res.json({
      status: 'ok',
      supabaseConfigured,
      razorpayConfigured: isRazorpayConfigured(),
      razorpayKeyId: getRazorpayPublicKey(),
      persistenceMode: supabaseConfigured ? 'supabase' : 'local_server_db',
      paymentMode: isRazorpayConfigured() ? 'razorpay_test' : 'demo',
      otpDeliveryMode: isTestOtpMode() ? 'test_waiter_console' : 'live_sms',
    });
  });

  // ==========================================
  // AUTHENTICATION & PROFILE ROUTES
  // ==========================================
  app.post('/api/auth/register', (req, res) => {
    const { email, password, fullName, phone, dietaryPreference } = req.body as {
      email?: string;
      password?: string;
      fullName?: string;
      phone?: string;
      dietaryPreference?: 'all' | 'veg' | 'non-veg';
    };

    if (!email || !password || !fullName) {
      return res.status(400).json({ error: 'Full name, email, and password are required.' });
    }
    const cleanEmail = email.trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      return res.status(400).json({ error: 'Please enter a valid email address.' });
    }
    if (password.length < 6) {
      return res.status(400).json({ error: 'Password must be at least 6 characters.' });
    }

    const db = getDb();
    if (db.profiles.some((p) => p.email.toLowerCase() === cleanEmail)) {
      return res.status(409).json({ error: 'An account with this email already exists.' });
    }

    const verificationToken = crypto.randomBytes(12).toString('hex').toUpperCase();
    const newProfile = {
      id: `prof-${crypto.randomUUID().slice(0, 8)}`,
      email: cleanEmail,
      fullName: fullName.trim(),
      phone: (phone || '').trim(),
      role: 'customer' as const,
      dietaryPreference: dietaryPreference || 'all',
      emailVerified: false,
      avatarColor: pickAvatarColor(cleanEmail),
      favoriteItemIds: [],
      createdAt: new Date().toISOString(),
      passwordHash: hashPassword(password),
      verificationToken,
      resetToken: null,
      resetExpiresAt: null,
    };

    db.profiles.push(newProfile);
    saveDb();

    const token = signAuthToken({
      sub: newProfile.id,
      email: newProfile.email,
      role: newProfile.role,
      fullName: newProfile.fullName,
    });

    res.status(201).json({
      token,
      user: sanitizeProfile(newProfile),
      verificationTokenPreview: verificationToken,
    });
  });

  app.post('/api/auth/login', (req, res) => {
    const ip = getClientIp(req);
    const rl = checkRateLimit(`login:${ip}`, 25, 60_000);
    if (!rl.allowed) {
      return res.status(429).json({ error: 'Too many login attempts. Please wait a minute and try again.' });
    }

    const { email, password } = req.body as { email?: string; password?: string };
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required.' });
    }

    const cleanEmail = email.trim().toLowerCase();
    const db = getDb();
    const user = db.profiles.find((p) => p.email.toLowerCase() === cleanEmail);
    if (!user || !verifyPassword(password, user.passwordHash)) {
      addSecurityLog({
        restaurantId: db.restaurants[0]?.id || null,
        eventType: 'LOGIN_FAILED',
        severity: 'warning',
        ipAddress: ip,
        tokenPreview: cleanEmail,
        tableNumber: '-',
        details: `Invalid login credentials attempted for ${cleanEmail}`,
      });
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    const token = signAuthToken({
      sub: user.id,
      email: user.email,
      role: user.role,
      fullName: user.fullName,
    });

    res.json({ token, user: sanitizeProfile(user) });
  });

  app.post('/api/auth/verify-email', requireAuth, (req: AuthedRequest, res) => {
    const { verificationCode } = req.body as { verificationCode?: string };
    const db = getDb();
    const user = db.profiles.find((p) => p.id === req.auth!.sub);
    if (!user) return res.status(404).json({ error: 'Account not found.' });
    if (user.emailVerified) {
      return res.json({ user: sanitizeProfile(user), message: 'Email is already verified.' });
    }
    if (!verificationCode || verificationCode.trim().toUpperCase() !== user.verificationToken) {
      return res.status(400).json({ error: 'Invalid verification code.' });
    }
    user.emailVerified = true;
    user.verificationToken = null;
    saveDb();
    res.json({ user: sanitizeProfile(user), message: 'Email verified successfully.' });
  });

  app.post('/api/auth/request-reset', (req, res) => {
    const { email } = req.body as { email?: string };
    if (!email) return res.status(400).json({ error: 'Email is required.' });
    const db = getDb();
    const user = db.profiles.find((p) => p.email.toLowerCase() === email.trim().toLowerCase());
    if (!user) {
      return res.json({
        message: 'If an account matches that email, a password reset code has been issued.',
      });
    }
    const resetToken = crypto.randomBytes(4).toString('hex').toUpperCase();
    user.resetToken = resetToken;
    user.resetExpiresAt = new Date(Date.now() + 15 * 60_000).toISOString();
    saveDb();
    res.json({
      message: 'Password reset code generated (valid for 15 minutes).',
      demoResetCode: resetToken,
    });
  });

  app.post('/api/auth/reset-password', (req, res) => {
    const { email, resetCode, newPassword } = req.body as {
      email?: string;
      resetCode?: string;
      newPassword?: string;
    };
    if (!email || !resetCode || !newPassword || newPassword.length < 6) {
      return res.status(400).json({ error: 'Valid email, reset code, and password (6+ chars) are required.' });
    }
    const db = getDb();
    const user = db.profiles.find((p) => p.email.toLowerCase() === email.trim().toLowerCase());
    if (
      !user ||
      !user.resetToken ||
      user.resetToken !== resetCode.trim().toUpperCase() ||
      !user.resetExpiresAt ||
      new Date(user.resetExpiresAt).getTime() < Date.now()
    ) {
      return res.status(400).json({ error: 'Invalid or expired reset code.' });
    }
    user.passwordHash = hashPassword(newPassword);
    user.resetToken = null;
    user.resetExpiresAt = null;
    saveDb();
    res.json({ message: 'Password updated successfully. You can now sign in.' });
  });

  app.get('/api/auth/me', requireAuth, (req: AuthedRequest, res) => {
    const db = getDb();
    const user = db.profiles.find((p) => p.id === req.auth!.sub);
    if (!user) return res.status(404).json({ error: 'Profile not found.' });
    res.json({ user: sanitizeProfile(user) });
  });

  app.patch('/api/auth/profile', requireAuth, (req: AuthedRequest, res) => {
    const { fullName, phone, dietaryPreference } = req.body as {
      fullName?: string;
      phone?: string;
      dietaryPreference?: 'all' | 'veg' | 'non-veg';
    };
    const db = getDb();
    const user = db.profiles.find((p) => p.id === req.auth!.sub);
    if (!user) return res.status(404).json({ error: 'Profile not found.' });
    if (fullName && fullName.trim().length >= 2) user.fullName = fullName.trim();
    if (typeof phone === 'string') user.phone = phone.trim();
    if (dietaryPreference && ['all', 'veg', 'non-veg'].includes(dietaryPreference)) {
      user.dietaryPreference = dietaryPreference;
    }
    saveDb();
    res.json({ user: sanitizeProfile(user) });
  });

  app.post('/api/auth/favorites/:itemId', requireAuth, (req: AuthedRequest, res) => {
    const db = getDb();
    const user = db.profiles.find((p) => p.id === req.auth!.sub);
    if (!user) return res.status(404).json({ error: 'Profile not found.' });
    const itemId = String(req.params.itemId);
    const exists = user.favoriteItemIds.includes(itemId);
    user.favoriteItemIds = exists
      ? user.favoriteItemIds.filter((id) => id !== itemId)
      : [...user.favoriteItemIds, itemId];
    saveDb();
    res.json({ favoriteItemIds: user.favoriteItemIds });
  });

  // ==========================================
  // PUBLIC RESTAURANT & MENU ROUTES
  // ==========================================
  app.get('/api/restaurant', (_req, res) => {
    const db = getDb();
    const restaurant = db.restaurants[0];
    const demoTableCodes = db.restaurant_tables.map((t) => {
      const activeQr = db.qr_tokens.find(
        (q) => q.tableId === t.id && !q.isRevoked && new Date(q.expiresAt).getTime() > Date.now()
      );
      return {
        tableId: t.id,
        tableNumber: t.tableNumber,
        displayName: t.displayName,
        zone: t.zone,
        capacity: t.capacity,
        isActive: t.isActive,
        status: t.status,
        demoToken: activeQr?.token || null,
      };
    });
    const expiredSample = db.qr_tokens.find((q) => q.id === 'qr-expired-demo');
    const revokedSample = db.qr_tokens.find((q) => q.id === 'qr-revoked-demo');
    res.json({
      restaurant,
      tables: demoTableCodes,
      securityTestTokens: {
        expiredToken: expiredSample?.token || 'DE-T01-EXPIRED-DEMO-TOKEN',
        revokedToken: revokedSample?.token || 'DE-T03-REVOKED-DEMO-TOKEN',
      },
    });
  });

  app.get('/api/menu', (_req, res) => {
    const db = getDb();
    const restaurant = db.restaurants[0];
    const { categories, items } = hydrateMenu(restaurant.id);
    res.json({ restaurant, categories, items });
  });

  app.post('/api/contact', (req, res) => {
    const { name, email, topic, message } = req.body as {
      name?: string;
      email?: string;
      topic?: string;
      message?: string;
    };
    if (!name || !email || !message) {
      return res.status(400).json({ error: 'Name, email, and message are required.' });
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
      return res.status(400).json({ error: 'Please provide a valid email address.' });
    }
    const db = getDb();
    const submission = {
      id: `cnt-${crypto.randomUUID().slice(0, 8)}`,
      name: name.trim(),
      email: email.trim(),
      topic: (topic || 'General Inquiry').trim(),
      message: message.trim(),
      createdAt: new Date().toISOString(),
    };
    db.contact_submissions.push(submission);
    saveDb();
    res.status(201).json({ message: 'Thank you. Our hospitality team has received your inquiry.', submission });
  });

  // ==========================================
  // QR VERIFICATION & SHARED TABLE SESSIONS
  // ==========================================
  app.get('/api/qr/demo-image/:token', async (req, res) => {
    const token = String(req.params.token);
    const origin = `${req.protocol}://${req.get('host')}`;
    const qrContent = `${origin}/scan?token=${encodeURIComponent(token)}`;
    const dataUrl = await QRCode.toDataURL(qrContent, {
      width: 320,
      margin: 2,
      color: { dark: '#493729', light: '#FFFDF9' },
    });
    res.json({ dataUrl, qrContent });
  });

  app.post('/api/qr/verify', optionalAuth, (req: AuthedRequest, res) => {
    const ip = getClientIp(req);
    const rl = checkRateLimit(`qr:${ip}`, 35, 60_000);
    if (!rl.allowed) {
      addSecurityLog({
        restaurantId: getDb().restaurants[0]?.id || null,
        eventType: 'QR_RATE_LIMITED',
        severity: 'critical',
        ipAddress: ip,
        tokenPreview: '-',
        tableNumber: '-',
        details: 'Rate limit exceeded on QR verification endpoint',
      });
      return res.status(429).json({ error: 'Too many QR verification attempts. Please wait a moment.' });
    }

    const { qrInput, guestName } = req.body as { qrInput?: string; guestName?: string };
    if (!qrInput || !qrInput.trim()) {
      return res.status(400).json({ error: 'Please scan or provide a QR token.' });
    }

    let rawToken = qrInput.trim();
    try {
      if (rawToken.startsWith('http://') || rawToken.startsWith('https://')) {
        const parsed = new URL(rawToken);
        const paramToken = parsed.searchParams.get('token');
        if (paramToken) rawToken = paramToken.trim();
      }
    } catch {
      // Keep raw string
    }

    const dupKey = `qr:${ip}:${rawToken}:${guestName || req.auth?.sub || 'anon'}`;
    if (isDuplicateRequest(dupKey, 600)) {
      return res.status(429).json({ error: 'Duplicate verification request ignored. Please wait a moment.' });
    }

    const db = getDb();
    const tokenRecord = db.qr_tokens.find((q) => q.token === rawToken);
    if (!tokenRecord) {
      addSecurityLog({
        restaurantId: db.restaurants[0]?.id || null,
        eventType: 'QR_INVALID_TOKEN',
        severity: 'warning',
        ipAddress: ip,
        tokenPreview: rawToken.slice(0, 14),
        tableNumber: '-',
        details: `Invalid QR token submitted: ${rawToken.slice(0, 24)}`,
      });
      return res.status(404).json({
        code: 'INVALID_QR',
        error: 'Unrecognized QR code. This token does not match any verified DineEase table.',
      });
    }

    const sigValid = verifyQrSignature(tokenRecord.restaurantId, tokenRecord.tableId, tokenRecord.token, tokenRecord.signature);
    if (!sigValid) {
      addSecurityLog({
        restaurantId: tokenRecord.restaurantId,
        eventType: 'QR_FORGED_SIGNATURE',
        severity: 'critical',
        ipAddress: ip,
        tokenPreview: rawToken.slice(0, 14),
        tableNumber: tokenRecord.tableNumber,
        details: 'QR cryptographic signature mismatch detected',
      });
      return res.status(403).json({
        code: 'INVALID_SIGNATURE',
        error: 'Security check failed: QR token signature is invalid.',
      });
    }

    if (tokenRecord.isRevoked) {
      addSecurityLog({
        restaurantId: tokenRecord.restaurantId,
        eventType: 'QR_REVOKED_BLOCKED',
        severity: 'warning',
        ipAddress: ip,
        tokenPreview: rawToken.slice(0, 14),
        tableNumber: tokenRecord.tableNumber,
        details: `Revoked QR scanned for ${tokenRecord.tableNumber}. Reason: ${tokenRecord.revokedReason || 'Rotated'}`,
      });
      return res.status(410).json({
        code: 'REVOKED_QR',
        error: `This QR code has been revoked by the restaurant (${tokenRecord.revokedReason || 'rotated'}). Please scan the updated card at your table.`,
      });
    }

    if (new Date(tokenRecord.expiresAt).getTime() < Date.now()) {
      addSecurityLog({
        restaurantId: tokenRecord.restaurantId,
        eventType: 'QR_EXPIRED_BLOCKED',
        severity: 'warning',
        ipAddress: ip,
        tokenPreview: rawToken.slice(0, 14),
        tableNumber: tokenRecord.tableNumber,
        details: `Expired QR token scanned for ${tokenRecord.tableNumber}`,
      });
      return res.status(410).json({
        code: 'EXPIRED_QR',
        error: 'This QR code has expired. Please ask your server for a refreshed table QR.',
      });
    }

    const table = db.restaurant_tables.find((t) => t.id === tokenRecord.tableId);
    if (!table || !table.isActive || table.status === 'inactive') {
      return res.status(403).json({
        code: 'TABLE_INACTIVE',
        error: `${table?.displayName || 'This table'} is currently inactive or unavailable for ordering.`,
      });
    }

    const restaurant = db.restaurants.find((r) => r.id === tokenRecord.restaurantId);
    if (!restaurant || !restaurant.isActive) {
      return res.status(403).json({ error: 'Restaurant is currently closed for digital ordering.' });
    }

    // Reuse active table session or create a new one (new sessions require Waiter Assistance + OTP verification)
    let session = db.table_sessions.find(
      (s) => s.tableId === table.id && s.status === 'active' && new Date(s.expiresAt).getTime() > Date.now()
    );

    const resolvedName = (guestName?.trim() || req.auth?.fullName || 'Table Guest').slice(0, 40);
    const memberId = `mem-${crypto.randomUUID().slice(0, 8)}`;
    const scopedToken = generateScopedToken();

    if (!session) {
      const sessionId = `sess-${crypto.randomUUID().slice(0, 8)}`;
      session = {
        id: sessionId,
        restaurantId: restaurant.id,
        tableId: table.id,
        qrTokenId: tokenRecord.id,
        inviteCode: generateInviteCode(table.tableNumber),
        status: 'active',
        otpVerified: false,
        hostMemberId: memberId,
        createdAt: new Date().toISOString(),
        expiresAt: new Date(Date.now() + 4 * 3600_000).toISOString(),
      };
      db.table_sessions.push(session);
      table.status = 'occupied';

      db.carts.push({
        id: `cart-${crypto.randomUUID().slice(0, 8)}`,
        sessionId,
        couponCode: null,
        updatedAt: new Date().toISOString(),
      });
    }

    const newMember = {
      id: memberId,
      sessionId: session.id,
      profileId: req.auth?.sub || null,
      guestName: resolvedName,
      avatarInitials: getInitials(resolvedName),
      avatarColor: pickAvatarColor(resolvedName + memberId),
      isHost: session.hostMemberId === memberId,
      otpVerified: session.otpVerified,
      scopedToken,
      joinedAt: new Date().toISOString(),
    };
    db.session_members.push(newMember);

    addSecurityLog({
      restaurantId: restaurant.id,
      eventType: 'QR_VERIFIED',
      severity: 'info',
      ipAddress: ip,
      tokenPreview: rawToken.slice(0, 14),
      tableNumber: table.tableNumber,
      details: `${resolvedName} verified ${table.displayName} via cryptographic QR token`,
    });

    saveDb();

    const hydratedSession = hydrateSession(session.id)!;
    const cart = hydrateCart(session.id)!;
    const existingReq = db.waiter_requests
      .filter((r) => r.sessionId === session!.id)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))[0];

    broadcastToRoom(`table:${session.id}`, 'session:members', hydratedSession.members);
    broadcastToRoom(`restaurant:${restaurant.id}`, 'table:updated', table);

    const { scopedToken: st, ...safeMember } = newMember;
    res.json({
      verified: true,
      restaurant,
      session: hydratedSession,
      member: safeMember,
      sessionToken: st,
      cart,
      waiterRequest: existingReq ? hydrateWaiterRequest(existingReq) : null,
    });
  });

  app.post('/api/sessions/join-invite', optionalAuth, (req: AuthedRequest, res) => {
    const { inviteCode, guestName } = req.body as { inviteCode?: string; guestName?: string };
    if (!inviteCode || !inviteCode.trim()) {
      return res.status(400).json({ error: 'Invite code is required.' });
    }
    const db = getDb();
    const cleanCode = inviteCode.trim().toUpperCase();
    const session = db.table_sessions.find(
      (s) => s.inviteCode.toUpperCase() === cleanCode && s.status === 'active'
    );
    if (!session || new Date(session.expiresAt).getTime() < Date.now()) {
      return res.status(404).json({ error: 'This table invite link has expired or is no longer active.' });
    }

    const resolvedName = (guestName?.trim() || req.auth?.fullName || 'Invited Guest').slice(0, 40);
    const memberId = `mem-${crypto.randomUUID().slice(0, 8)}`;
    const scopedToken = generateScopedToken();

    const newMember = {
      id: memberId,
      sessionId: session.id,
      profileId: req.auth?.sub || null,
      guestName: resolvedName,
      avatarInitials: getInitials(resolvedName),
      avatarColor: pickAvatarColor(resolvedName + memberId),
      isHost: false,
      otpVerified: session.otpVerified,
      scopedToken,
      joinedAt: new Date().toISOString(),
    };
    db.session_members.push(newMember);
    saveDb();

    const hydratedSession = hydrateSession(session.id)!;
    const cart = hydrateCart(session.id)!;
    const restaurant = db.restaurants.find((r) => r.id === session.restaurantId)!;
    const existingReq = db.waiter_requests
      .filter((r) => r.sessionId === session.id)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))[0];

    broadcastToRoom(`table:${session.id}`, 'session:members', hydratedSession.members);

    const { scopedToken: st, ...safeMember } = newMember;
    res.json({
      verified: true,
      restaurant,
      session: hydratedSession,
      member: safeMember,
      sessionToken: st,
      cart,
      waiterRequest: existingReq ? hydrateWaiterRequest(existingReq) : null,
    });
  });

  app.get('/api/sessions/:sessionId', optionalAuth, (req: AuthedRequest, res) => {
    const sessionId = String(req.params.sessionId);
    const access = verifyTableAccess(req, sessionId);
    if (!access.ok) return res.status(access.status).json({ error: access.error });

    const session = hydrateSession(sessionId);
    const cart = hydrateCart(sessionId);
    res.json({ session, cart });
  });

  app.get('/api/sessions/:sessionId/invite-qr', optionalAuth, async (req: AuthedRequest, res) => {
    const sessionId = String(req.params.sessionId);
    const access = verifyTableAccess(req, sessionId);
    if (!access.ok) return res.status(access.status).json({ error: access.error });

    const origin = `${req.protocol}://${req.get('host')}`;
    const inviteUrl = `${origin}/join/${encodeURIComponent(access.session.inviteCode)}`;
    const qrDataUrl = await QRCode.toDataURL(inviteUrl, {
      width: 280,
      margin: 2,
      color: { dark: '#493729', light: '#FFFDF9' },
    });
    res.json({ inviteUrl, inviteCode: access.session.inviteCode, qrDataUrl });
  });

  // ==========================================
  // WAITER ASSISTANCE REQUESTS & OTP VERIFICATION
  // ==========================================
  app.post('/api/waiter-requests', optionalAuth, (req: AuthedRequest, res) => {
    const ip = getClientIp(req);
    const { sessionId, guestName, contactInfo, requestType, note } = req.body as {
      sessionId?: string;
      guestName?: string;
      contactInfo?: string;
      requestType?: WaiterRequest['requestType'];
      note?: string;
    };

    if (!sessionId) {
      return res.status(400).json({ error: 'Table session ID is required.' });
    }
    const rl = checkRateLimit(`wreq:${ip}:${sessionId}`, 15, 60_000);
    if (!rl.allowed) {
      return res.status(429).json({ error: 'Too many assistance requests. Please wait a moment.' });
    }

    const access = verifyTableAccess(req, sessionId);
    if (!access.ok) return res.status(access.status).json({ error: access.error });

    const cleanContact = (contactInfo || '').trim();
    if (cleanContact.length < 5) {
      return res.status(400).json({ error: 'Please provide a valid phone number or email for OTP verification.' });
    }

    const db = getDb();
    const resolvedName = (guestName?.trim() || access.member?.guestName || req.auth?.fullName || 'Table Guest').slice(0, 50);
    if (access.member) {
      access.member.contactInfo = cleanContact;
    }

    const validTypes: WaiterRequest['requestType'][] = ['menu_access', 'assistance', 'water_cutlery', 'bill_help'];
    const cleanType = requestType && validTypes.includes(requestType) ? requestType : 'menu_access';
    const nowIso = new Date().toISOString();

    const newReq = {
      id: `wreq-${crypto.randomUUID().slice(0, 8)}`,
      restaurantId: access.session.restaurantId,
      tableId: access.session.tableId,
      sessionId: access.session.id,
      guestName: resolvedName,
      contactInfo: cleanContact,
      requestType: cleanType,
      note: (note || '').trim().slice(0, 200),
      status: 'pending' as const,
      assignedWaiterId: null,
      createdAt: nowIso,
      updatedAt: nowIso,
    };

    db.waiter_requests.unshift(newReq);
    saveDb();

    const hydrated = hydrateWaiterRequest(newReq);
    const notif = createNotification({
      restaurantId: access.session.restaurantId,
      targetRole: 'waiter',
      title: `Waiter Request · ${hydrated.tableDisplayName}`,
      message: `${resolvedName} requested ${cleanType.replace('_', ' ')} (${cleanContact}).`,
      type: 'info',
    });

    broadcastToRoom(`restaurant:${access.session.restaurantId}`, 'waiter:request_created', hydrated);
    broadcastToRoom(`restaurant:${access.session.restaurantId}`, 'notification:created', notif);
    broadcastToRoom(`table:${access.session.id}`, 'waiter:request_updated', hydrated);

    res.status(201).json({ request: hydrated });
  });

  app.get('/api/waiter-requests/session/:sessionId', optionalAuth, (req: AuthedRequest, res) => {
    const sessionId = String(req.params.sessionId);
    const access = verifyTableAccess(req, sessionId);
    if (!access.ok) return res.status(access.status).json({ error: access.error });

    const db = getDb();
    const latest = db.waiter_requests
      .filter((r) => r.sessionId === sessionId)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))[0];

    // NEVER return plaintext OTP or otpHash to customer endpoints
    res.json({
      request: latest ? hydrateWaiterRequest(latest) : null,
      otpVerified: Boolean(access.session.otpVerified),
    });
  });

  app.post('/api/otp/verify', optionalAuth, (req: AuthedRequest, res) => {
    const ip = getClientIp(req);
    const { sessionId, otp } = req.body as { sessionId?: string; otp?: string };
    if (!sessionId || !otp) {
      return res.status(400).json({ error: 'Table session ID and 6-digit OTP are required.' });
    }

    const rl = checkRateLimit(`otpverify:${ip}:${sessionId}`, 20, 60_000);
    if (!rl.allowed) {
      return res.status(429).json({ error: 'Too many OTP verification attempts. Please wait a minute.' });
    }

    const access = verifyTableAccess(req, sessionId);
    if (!access.ok) return res.status(access.status).json({ error: access.error });

    const db = getDb();
    const otpRec = db.otp_verifications
      .filter((o) => o.sessionId === sessionId && !o.isVerified)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))[0];

    if (!otpRec) {
      return res.status(404).json({ error: 'No active OTP found. Please request waiter acceptance first.' });
    }

    if (new Date(otpRec.expiresAt).getTime() < Date.now()) {
      return res.status(410).json({
        code: 'OTP_EXPIRED',
        error: 'This OTP has expired. Tap Resend OTP to request a new code from your waiter.',
      });
    }

    if (otpRec.attempts >= otpRec.maxAttempts) {
      return res.status(429).json({
        code: 'OTP_LOCKED',
        error: 'Maximum OTP attempts reached. Please ask your waiter to issue a new OTP.',
      });
    }

    const cleanOtp = otp.trim();
    if (!/^\d{6}$/.test(cleanOtp) || !verifyOtpHash(cleanOtp, otpRec.otpHash)) {
      otpRec.attempts += 1;
      saveDb();
      const tableNum = db.restaurant_tables.find((t) => t.id === access.session.tableId)?.tableNumber || '-';
      addSecurityLog({
        restaurantId: access.session.restaurantId,
        eventType: 'OTP_VERIFY_FAILED',
        severity: otpRec.attempts >= otpRec.maxAttempts ? 'critical' : 'warning',
        ipAddress: ip,
        tokenPreview: sessionId,
        tableNumber: tableNum,
        details: `Invalid OTP entered (${otpRec.attempts}/${otpRec.maxAttempts} attempts)`,
      });
      const remaining = Math.max(0, otpRec.maxAttempts - otpRec.attempts);
      return res.status(400).json({
        code: remaining === 0 ? 'OTP_LOCKED' : 'OTP_INVALID',
        error:
          remaining === 0
            ? 'Too many incorrect attempts. Ask your waiter to resend a fresh OTP.'
            : `Incorrect 6-digit OTP. ${remaining} attempt${remaining === 1 ? '' : 's'} remaining.`,
      });
    }

    // Success! Unlock table session
    otpRec.isVerified = true;
    access.session.otpVerified = true;
    for (const m of db.session_members) {
      if (m.sessionId === sessionId) m.otpVerified = true;
    }

    const wreq = db.waiter_requests.find((r) => r.id === otpRec.waiterRequestId);
    if (wreq) {
      wreq.status = 'verified';
      wreq.updatedAt = new Date().toISOString();
    }

    const table = db.restaurant_tables.find((t) => t.id === access.session.tableId);
    addSecurityLog({
      restaurantId: access.session.restaurantId,
      eventType: 'OTP_VERIFIED',
      severity: 'info',
      ipAddress: ip,
      tokenPreview: sessionId,
      tableNumber: table?.tableNumber || '-',
      details: `Table OTP verified successfully for ${table?.displayName || sessionId}`,
    });

    saveDb();

    const hydratedSession = hydrateSession(sessionId)!;
    const hydratedReq = wreq ? hydrateWaiterRequest(wreq) : null;

    broadcastToRoom(`table:${sessionId}`, 'session:otp_verified', {
      session: hydratedSession,
      request: hydratedReq,
    });
    broadcastToRoom(`restaurant:${access.session.restaurantId}`, 'session:otp_verified', {
      session: hydratedSession,
      request: hydratedReq,
    });
    if (hydratedReq) {
      broadcastToRoom(`table:${sessionId}`, 'waiter:request_updated', hydratedReq);
      broadcastToRoom(`restaurant:${access.session.restaurantId}`, 'waiter:request_updated', hydratedReq);
    }

    res.json({
      verified: true,
      session: hydratedSession,
      request: hydratedReq,
    });
  });

  app.post('/api/otp/resend-request', optionalAuth, (req: AuthedRequest, res) => {
    const ip = getClientIp(req);
    const { sessionId } = req.body as { sessionId?: string };
    if (!sessionId) return res.status(400).json({ error: 'Table session ID is required.' });

    const rl = checkRateLimit(`otpresend:${ip}:${sessionId}`, 6, 60_000);
    if (!rl.allowed) {
      return res.status(429).json({ error: 'Please wait a few seconds before requesting another OTP.' });
    }

    const access = verifyTableAccess(req, sessionId);
    if (!access.ok) return res.status(access.status).json({ error: access.error });

    const db = getDb();
    const wreq = db.waiter_requests
      .filter((r) => r.sessionId === sessionId)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))[0];

    if (!wreq) {
      return res.status(404).json({ error: 'Submit a waiter assistance request first.' });
    }

    wreq.status = 'pending';
    wreq.updatedAt = new Date().toISOString();
    saveDb();

    const hydrated = hydrateWaiterRequest(wreq);
    const notif = createNotification({
      restaurantId: access.session.restaurantId,
      targetRole: 'waiter',
      title: `OTP Resend Requested · ${hydrated.tableDisplayName}`,
      message: `${hydrated.guestName} requested a fresh verification OTP.`,
      type: 'warning',
    });

    broadcastToRoom(`restaurant:${access.session.restaurantId}`, 'waiter:request_updated', hydrated);
    broadcastToRoom(`restaurant:${access.session.restaurantId}`, 'notification:created', notif);
    broadcastToRoom(`table:${sessionId}`, 'waiter:request_updated', hydrated);

    res.json({ requested: true, request: hydrated });
  });

  // ==========================================
  // SHARED TABLE CART ROUTES (OTP-GATED)
  // ==========================================
  app.post('/api/cart/:sessionId/items', optionalAuth, (req: AuthedRequest, res) => {
    const sessionId = String(req.params.sessionId);
    const access = verifyTableAccess(req, sessionId);
    if (!access.ok) return res.status(access.status).json({ error: access.error });
    if (!access.member) {
      return res.status(403).json({ error: 'Only joined table participants can add items to this table cart.' });
    }
    if (!access.session.otpVerified) {
      return res.status(403).json({
        code: 'OTP_REQUIRED',
        error: 'Please request waiter assistance and verify your 6-digit table OTP before adding dishes.',
      });
    }

    const { menuItemId, quantity, selectedSpice, selectedAddons, specialInstructions } = req.body as {
      menuItemId?: string;
      quantity?: number;
      selectedSpice?: string | null;
      selectedAddons?: Array<{ id: string; name: string; priceInr: number }>;
      specialInstructions?: string;
    };

    const db = getDb();
    const menuItem = db.menu_items.find((m) => m.id === menuItemId);
    if (!menuItem) return res.status(404).json({ error: 'Dish not found.' });
    if (!menuItem.isAvailable) return res.status(400).json({ error: `${menuItem.name} is currently out of stock.` });

    const qty = Math.max(1, Math.min(20, Math.floor(Number(quantity) || 1)));
    let cart = db.carts.find((c) => c.sessionId === sessionId);
    if (!cart) {
      cart = {
        id: `cart-${crypto.randomUUID().slice(0, 8)}`,
        sessionId,
        couponCode: null,
        updatedAt: new Date().toISOString(),
      };
      db.carts.push(cart);
    }

    const validAddons = (selectedAddons || [])
      .map((a) => menuItem.addons.find((ma) => ma.id === a.id))
      .filter((a): a is NonNullable<typeof a> => Boolean(a));

    const cleanInstructions = (specialInstructions || '').trim().slice(0, 180);

    const existing = db.cart_items.find(
      (ci) =>
        ci.cartId === cart!.id &&
        ci.menuItemId === menuItem.id &&
        ci.addedByMemberId === access.member!.id &&
        ci.selectedSpice === (selectedSpice || null) &&
        ci.specialInstructions === cleanInstructions &&
        JSON.stringify(ci.selectedAddons) === JSON.stringify(validAddons)
    );

    if (existing) {
      existing.quantity = Math.min(20, existing.quantity + qty);
    } else {
      db.cart_items.push({
        id: `ci-${crypto.randomUUID().slice(0, 8)}`,
        cartId: cart.id,
        menuItemId: menuItem.id,
        addedByMemberId: access.member.id,
        quantity: qty,
        unitPriceInr: menuItem.priceInr,
        selectedSpice: selectedSpice || null,
        selectedAddons: validAddons,
        specialInstructions: cleanInstructions,
        createdAt: new Date().toISOString(),
      });
    }

    cart.updatedAt = new Date().toISOString();
    saveDb();

    const hydrated = hydrateCart(sessionId)!;
    broadcastToRoom(`table:${sessionId}`, 'cart:updated', hydrated);
    res.status(201).json({ cart: hydrated });
  });

  app.patch('/api/cart/:sessionId/items/:itemId', optionalAuth, (req: AuthedRequest, res) => {
    const sessionId = String(req.params.sessionId);
    const itemId = String(req.params.itemId);
    const access = verifyTableAccess(req, sessionId);
    if (!access.ok) return res.status(access.status).json({ error: access.error });
    if (!access.session.otpVerified) {
      return res.status(403).json({ code: 'OTP_REQUIRED', error: 'Verify your table OTP first.' });
    }

    const db = getDb();
    const cart = db.carts.find((c) => c.sessionId === sessionId);
    if (!cart) return res.status(404).json({ error: 'Cart not found' });
    const item = db.cart_items.find((ci) => ci.id === itemId && ci.cartId === cart.id);
    if (!item) return res.status(404).json({ error: 'Cart item not found' });

    if (access.member && item.addedByMemberId !== access.member.id && !access.member.isHost) {
      return res.status(403).json({ error: 'You can only modify items you added or host permissions are required.' });
    }

    const { quantity, specialInstructions } = req.body as { quantity?: number; specialInstructions?: string };
    if (typeof quantity === 'number') {
      if (quantity <= 0) {
        db.cart_items = db.cart_items.filter((ci) => ci.id !== item.id);
      } else {
        item.quantity = Math.min(20, Math.floor(quantity));
      }
    }
    if (typeof specialInstructions === 'string') {
      item.specialInstructions = specialInstructions.trim().slice(0, 180);
    }

    cart.updatedAt = new Date().toISOString();
    saveDb();
    const hydrated = hydrateCart(sessionId)!;
    broadcastToRoom(`table:${sessionId}`, 'cart:updated', hydrated);
    res.json({ cart: hydrated });
  });

  app.delete('/api/cart/:sessionId/items/:itemId', optionalAuth, (req: AuthedRequest, res) => {
    const sessionId = String(req.params.sessionId);
    const itemId = String(req.params.itemId);
    const access = verifyTableAccess(req, sessionId);
    if (!access.ok) return res.status(access.status).json({ error: access.error });
    if (!access.session.otpVerified) {
      return res.status(403).json({ code: 'OTP_REQUIRED', error: 'Verify your table OTP first.' });
    }

    const db = getDb();
    const cart = db.carts.find((c) => c.sessionId === sessionId);
    if (!cart) return res.status(404).json({ error: 'Cart not found' });
    const item = db.cart_items.find((ci) => ci.id === itemId && ci.cartId === cart.id);
    if (!item) return res.status(404).json({ error: 'Cart item not found' });

    if (access.member && item.addedByMemberId !== access.member.id && !access.member.isHost) {
      return res.status(403).json({ error: 'You can only remove items you added.' });
    }

    db.cart_items = db.cart_items.filter((ci) => ci.id !== item.id);
    cart.updatedAt = new Date().toISOString();
    saveDb();

    const hydrated = hydrateCart(sessionId)!;
    broadcastToRoom(`table:${sessionId}`, 'cart:updated', hydrated);
    res.json({ cart: hydrated });
  });

  app.post('/api/cart/:sessionId/coupon', optionalAuth, (req: AuthedRequest, res) => {
    const sessionId = String(req.params.sessionId);
    const access = verifyTableAccess(req, sessionId);
    if (!access.ok) return res.status(access.status).json({ error: access.error });
    if (!access.session.otpVerified) {
      return res.status(403).json({ code: 'OTP_REQUIRED', error: 'Verify your table OTP first.' });
    }

    const { couponCode } = req.body as { couponCode?: string | null };
    const db = getDb();
    const cart = db.carts.find((c) => c.sessionId === sessionId);
    if (!cart) return res.status(404).json({ error: 'Cart not found' });

    if (!couponCode || !couponCode.trim()) {
      cart.couponCode = null;
      saveDb();
      const hydrated = hydrateCart(sessionId)!;
      broadcastToRoom(`table:${sessionId}`, 'cart:updated', hydrated);
      return res.json({ cart: hydrated, message: 'Coupon removed' });
    }

    const currentCart = hydrateCart(sessionId)!;
    const evalResult = computeDiscount(couponCode, currentCart.subtotalInr);
    if (!evalResult.valid) {
      return res.status(400).json({ error: evalResult.message });
    }

    cart.couponCode = couponCode.trim().toUpperCase();
    saveDb();
    const hydrated = hydrateCart(sessionId)!;
    broadcastToRoom(`table:${sessionId}`, 'cart:updated', hydrated);
    res.json({ cart: hydrated, message: evalResult.message });
  });

  // ==========================================
  // CHECKOUT, PAYMENTS & ORDER TRACKING
  // ==========================================
  app.post('/api/payments/create-intent', optionalAuth, async (req: AuthedRequest, res) => {
    const { sessionId } = req.body as { sessionId?: string };
    if (!sessionId) return res.status(400).json({ error: 'Table session ID is required.' });

    const access = verifyTableAccess(req, sessionId);
    if (!access.ok) return res.status(access.status).json({ error: access.error });
    if (!access.session.otpVerified) {
      return res.status(403).json({
        code: 'OTP_REQUIRED',
        error: 'Please verify your 6-digit table OTP before proceeding to checkout.',
      });
    }

    const cart = hydrateCart(sessionId);
    if (!cart || cart.items.length === 0) {
      return res.status(400).json({ error: 'Your shared table cart is empty.' });
    }

    try {
      const receipt = `DE-${Date.now().toString().slice(-6)}`;
      const intent = await createRazorpayTestOrder(cart.totalInr, receipt);
      res.json({
        ...intent,
        amountInr: cart.totalInr,
        receipt,
      });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Unable to initiate payment.' });
    }
  });

  app.post('/api/payments/verify', optionalAuth, (req: AuthedRequest, res) => {
    const {
      sessionId,
      method,
      gatewayOrderId,
      gatewayPaymentId,
      gatewaySignature,
      cardLast4,
      upiVpa,
      customerPhone,
      simulateFailure,
    } = req.body as {
      sessionId?: string;
      method?: PaymentMethod;
      gatewayOrderId?: string;
      gatewayPaymentId?: string;
      gatewaySignature?: string;
      cardLast4?: string;
      upiVpa?: string;
      customerPhone?: string;
      simulateFailure?: boolean;
    };

    if (!sessionId || !method || !gatewayOrderId) {
      return res.status(400).json({ error: 'Missing required payment verification fields.' });
    }

    const access = verifyTableAccess(req, sessionId);
    if (!access.ok) return res.status(access.status).json({ error: access.error });
    if (!access.session.otpVerified) {
      return res.status(403).json({
        code: 'OTP_REQUIRED',
        error: 'Please verify your 6-digit table OTP before placing an order.',
      });
    }

    if (!req.auth && (!customerPhone || customerPhone.trim().length < 8)) {
      return res.status(400).json({
        error: 'Please sign in or enter a valid 10-digit mobile number to verify your table order.',
      });
    }

    const db = getDb();
    const cart = hydrateCart(sessionId);
    if (!cart || cart.items.length === 0) {
      return res.status(400).json({ error: 'Cart is empty.' });
    }

    if (simulateFailure) {
      addSecurityLog({
        restaurantId: access.session.restaurantId,
        eventType: 'PAYMENT_FAILED',
        severity: 'warning',
        ipAddress: getClientIp(req),
        tokenPreview: gatewayOrderId,
        tableNumber: db.restaurant_tables.find((t) => t.id === access.session.tableId)?.tableNumber || '-',
        details: `Payment failed or declined during ${method} verification (${gatewayOrderId})`,
      });
      return res.status(402).json({
        verified: false,
        status: 'failed',
        error: 'Payment was declined by the issuing bank / UPI app. Your cart items are preserved — please retry or choose another method.',
      });
    }

    const razorpayLive = isRazorpayConfigured();
    if (razorpayLive && method !== 'Cash at Counter') {
      if (!gatewayPaymentId || !gatewaySignature || !verifyRazorpaySignature(gatewayOrderId, gatewayPaymentId, gatewaySignature)) {
        addSecurityLog({
          restaurantId: access.session.restaurantId,
          eventType: 'PAYMENT_SIGNATURE_INVALID',
          severity: 'critical',
          ipAddress: getClientIp(req),
          tokenPreview: gatewayOrderId,
          tableNumber: '-',
          details: 'Razorpay signature mismatch rejected',
        });
        return res.status(400).json({ verified: false, status: 'failed', error: 'Payment signature verification failed.' });
      }
    }

    const orderId = `ord-${crypto.randomUUID().slice(0, 8)}`;
    const orderNumber = `DE-${new Date().getFullYear()}-${Math.floor(1000 + Math.random() * 9000)}`;
    const nowIso = new Date().toISOString();
    const maxPrep = cart.items.reduce((max, ci) => {
      const m = db.menu_items.find((x) => x.id === ci.menuItemId);
      return Math.max(max, m?.prepTimeMins || 15);
    }, 12);

    const customerName = req.auth?.fullName || access.member?.guestName || 'Table Guest';
    const tableDisplay = db.restaurant_tables.find((t) => t.id === access.session.tableId)?.displayName || 'Table';

    const newOrder = {
      id: orderId,
      orderNumber,
      restaurantId: access.session.restaurantId,
      tableId: access.session.tableId,
      sessionId: access.session.id,
      customerProfileId: req.auth?.sub || null,
      customerName,
      status: 'Order Placed' as const,
      subtotalInr: cart.subtotalInr,
      taxInr: cart.taxInr,
      serviceChargeInr: cart.serviceChargeInr,
      discountInr: cart.discountInr,
      totalInr: cart.totalInr,
      couponCode: cart.couponCode,
      estimatedPrepMins: maxPrep + 4,
      createdAt: nowIso,
      updatedAt: nowIso,
    };
    db.orders.unshift(newOrder);

    for (const ci of cart.items) {
      const addonSum = ci.selectedAddons.reduce((a, b) => a + b.priceInr, 0);
      db.order_items.push({
        id: `oi-${crypto.randomUUID().slice(0, 8)}`,
        orderId,
        menuItemId: ci.menuItemId,
        itemName: ci.itemName,
        addedByName: ci.addedByName,
        quantity: ci.quantity,
        unitPriceInr: ci.unitPriceInr + addonSum,
        lineTotalInr: Math.round((ci.unitPriceInr + addonSum) * ci.quantity * 100) / 100,
        selectedSpice: ci.selectedSpice,
        selectedAddons: ci.selectedAddons,
        specialInstructions: ci.specialInstructions,
      });
    }

    db.payments.push({
      id: `pay-${crypto.randomUUID().slice(0, 8)}`,
      orderId,
      method,
      provider: razorpayLive ? 'razorpay_test' : 'demo',
      gatewayOrderId,
      gatewayPaymentId: gatewayPaymentId || `demo_pay_${crypto.randomBytes(5).toString('hex')}`,
      amountInr: cart.totalInr,
      status: method === 'Cash at Counter' ? 'pending' : 'paid',
      cardLast4: cardLast4 ? cardLast4.slice(-4) : undefined,
      upiVpa: upiVpa || undefined,
      verifiedAt: method === 'Cash at Counter' ? undefined : nowIso,
      createdAt: nowIso,
    });

    db.order_status_history.push({
      id: `osh-${crypto.randomUUID().slice(0, 8)}`,
      orderId,
      status: 'Order Placed',
      note: `Order submitted from ${tableDisplay}`,
      updatedByName: customerName,
      createdAt: nowIso,
    });

    const rawCart = db.carts.find((c) => c.sessionId === sessionId);
    if (rawCart) {
      db.cart_items = db.cart_items.filter((ci) => ci.cartId !== rawCart.id);
      rawCart.couponCode = null;
      rawCart.updatedAt = nowIso;
    }

    saveDb();

    const hydratedOrder = hydrateOrder(orderId)!;
    const updatedCart = hydrateCart(sessionId)!;

    const waiterNotif = createNotification({
      restaurantId: access.session.restaurantId,
      targetRole: 'waiter',
      title: `New Order · ${tableDisplay}`,
      message: `${orderNumber} placed by ${customerName} (₹${cart.totalInr.toFixed(0)}).`,
      type: 'info',
      relatedOrderId: orderId,
    });

    broadcastToRoom(`table:${sessionId}`, 'cart:updated', updatedCart);
    broadcastToRoom(`table:${sessionId}`, 'order:created', hydratedOrder);
    broadcastToRoom(`restaurant:${access.session.restaurantId}`, 'order:created', hydratedOrder);
    broadcastToRoom(`restaurant:${access.session.restaurantId}`, 'notification:created', waiterNotif);

    res.status(201).json({
      verified: true,
      order: hydratedOrder,
      cart: updatedCart,
    });
  });

  app.post('/api/payments/webhook', (req, res) => {
    const sig = req.headers['x-razorpay-signature'] as string | undefined;
    const rawBody = Buffer.isBuffer(req.body) ? req.body.toString('utf8') : JSON.stringify(req.body);
    if (!sig || !verifyRazorpayWebhookSignature(rawBody, sig)) {
      return res.status(400).json({ error: 'Invalid webhook signature' });
    }
    res.json({ received: true });
  });

  app.get('/api/orders/my', requireAuth, (req: AuthedRequest, res) => {
    const db = getDb();
    const myOrders = db.orders
      .filter((o) => o.customerProfileId === req.auth!.sub)
      .map((o) => hydrateOrder(o.id)!)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    res.json({ orders: myOrders });
  });

  app.get('/api/orders/session/:sessionId', optionalAuth, (req: AuthedRequest, res) => {
    const sessionId = String(req.params.sessionId);
    const access = verifyTableAccess(req, sessionId);
    if (!access.ok) return res.status(access.status).json({ error: access.error });

    const db = getDb();
    const orders = db.orders
      .filter((o) => o.sessionId === sessionId)
      .map((o) => hydrateOrder(o.id)!)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    res.json({ orders });
  });

  app.get('/api/orders/:orderId', optionalAuth, (req: AuthedRequest, res) => {
    const orderId = String(req.params.orderId);
    const db = getDb();
    const order = db.orders.find((o) => o.id === orderId);
    if (!order) return res.status(404).json({ error: 'Order not found' });

    const access = verifyTableAccess(req, order.sessionId);
    if (!access.ok && (!req.auth || order.customerProfileId !== req.auth.sub)) {
      return res.status(403).json({ error: 'Unauthorized to view this order.' });
    }
    res.json({ order: hydrateOrder(order.id) });
  });

  app.post('/api/orders/:orderId/cancel', optionalAuth, (req: AuthedRequest, res) => {
    const orderId = String(req.params.orderId);
    const { reason } = req.body as { reason?: string };
    const db = getDb();
    const order = db.orders.find((o) => o.id === orderId);
    if (!order) return res.status(404).json({ error: 'Order not found' });

    const access = verifyTableAccess(req, order.sessionId);
    if (!access.ok && (!req.auth || order.customerProfileId !== req.auth.sub)) {
      return res.status(403).json({ error: 'Unauthorized to cancel this order.' });
    }

    if (!['Order Placed', 'Received by Waiter'].includes(order.status)) {
      return res.status(400).json({
        error: `Cannot cancel order once kitchen status is "${order.status}". Please speak with your waiter.`,
      });
    }

    const nowIso = new Date().toISOString();
    order.status = 'Cancelled';
    order.cancellationReason = (reason || 'Cancelled by table guest before kitchen acceptance').trim();
    order.updatedAt = nowIso;

    const payment = db.payments.find((p) => p.orderId === order.id);
    if (payment && payment.status === 'paid') {
      payment.status = 'refunded';
    }

    db.order_status_history.push({
      id: `osh-${crypto.randomUUID().slice(0, 8)}`,
      orderId: order.id,
      status: 'Cancelled',
      note: order.cancellationReason,
      updatedByName: req.auth?.fullName || access.member?.guestName || 'Guest',
      createdAt: nowIso,
    });
    saveDb();

    const hydrated = hydrateOrder(order.id)!;
    broadcastToRoom(`table:${order.sessionId}`, 'order:status_updated', hydrated);
    broadcastToRoom(`restaurant:${order.restaurantId}`, 'order:status_updated', hydrated);
    res.json({ order: hydrated });
  });

  // ==========================================
  // NOTIFICATIONS ROUTES
  // ==========================================
  app.get('/api/notifications', optionalAuth, (req: AuthedRequest, res) => {
    const db = getDb();
    const scopedToken = (req.headers['x-session-token'] as string | undefined)?.trim();

    if (req.auth && ['waiter', 'chef', 'admin'].includes(req.auth.role)) {
      const role = req.auth.role;
      const list = db.notifications
        .filter((n) => n.targetRole === role || n.targetRole === 'all' || role === 'admin')
        .slice(0, 50);
      return res.json({ notifications: list });
    }

    if (scopedToken) {
      const member = db.session_members.find((m) => m.scopedToken === scopedToken);
      if (member) {
        const list = db.notifications.filter((n) => n.targetSessionId === member.sessionId).slice(0, 30);
        return res.json({ notifications: list });
      }
    }

    res.json({ notifications: [] });
  });

  app.post('/api/notifications/:notifId/read', optionalAuth, (req: AuthedRequest, res) => {
    const notifId = String(req.params.notifId);
    const db = getDb();
    const notif = db.notifications.find((n) => n.id === notifId);
    if (!notif) return res.status(404).json({ error: 'Notification not found' });

    const scopedToken = (req.headers['x-session-token'] as string | undefined)?.trim();
    const member = scopedToken ? db.session_members.find((m) => m.scopedToken === scopedToken) : null;
    const isAllowedRole = req.auth && (req.auth.role === 'admin' || req.auth.role === notif.targetRole);
    const isAllowedSession = member && notif.targetSessionId === member.sessionId;
    if (!isAllowedRole && !isAllowedSession) {
      return res.status(403).json({ error: 'Forbidden' });
    }

    notif.isRead = true;
    saveDb();
    res.json({ notification: notif });
  });

  // ==========================================
  // WAITER OPERATIONS ROUTES (Waiter & Admin)
  // ==========================================
  app.get('/api/waiter/dashboard', requireAuth, requireRole(['waiter', 'admin']), (_req, res) => {
    const db = getDb();
    const requests = db.waiter_requests
      .map((r) => hydrateWaiterRequest(r))
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt));

    const tables = db.restaurant_tables.map((t) => {
      const activeSession = db.table_sessions.find((s) => s.tableId === t.id && s.status === 'active');
      return {
        ...t,
        activeSessionId: activeSession?.id || null,
        otpVerified: activeSession?.otpVerified || false,
        activeMembersCount: activeSession
          ? db.session_members.filter((m) => m.sessionId === activeSession.id).length
          : 0,
      };
    });

    const orders = db.orders
      .map((o) => hydrateOrder(o.id)!)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt));

    const notifications = db.notifications
      .filter((n) => n.targetRole === 'waiter' || n.targetRole === 'all')
      .slice(0, 40);

    res.json({
      requests,
      tables,
      orders,
      notifications,
      testOtpMode: isTestOtpMode(),
    });
  });

  app.post('/api/waiter/requests/:reqId/accept', requireAuth, requireRole(['waiter', 'admin']), (req: AuthedRequest, res) => {
    const reqId = String(req.params.reqId);
    const db = getDb();
    const wreq = db.waiter_requests.find((r) => r.id === reqId);
    if (!wreq) return res.status(404).json({ error: 'Waiter request not found.' });

    const nowIso = new Date().toISOString();
    wreq.status = 'accepted';
    wreq.assignedWaiterId = req.auth!.sub;
    wreq.updatedAt = nowIso;

    // Issue fresh 6-digit OTP (stored as scrypt hash; 5-minute TTL)
    const otpCode = generateOtpCode();
    const expiresAt = new Date(Date.now() + 5 * 60_000).toISOString();
    db.otp_verifications.push({
      id: `otp-${crypto.randomUUID().slice(0, 8)}`,
      waiterRequestId: wreq.id,
      sessionId: wreq.sessionId,
      contactInfo: wreq.contactInfo,
      otpHash: hashOtp(otpCode),
      attempts: 0,
      maxAttempts: 5,
      isVerified: false,
      expiresAt,
      createdAt: nowIso,
    });

    const table = db.restaurant_tables.find((t) => t.id === wreq.tableId);
    addSecurityLog({
      restaurantId: wreq.restaurantId,
      eventType: 'WAITER_OTP_ISSUED',
      severity: 'info',
      ipAddress: getClientIp(req),
      tokenPreview: wreq.sessionId,
      tableNumber: table?.tableNumber || '-',
      details: `Waiter ${req.auth!.fullName} accepted ${table?.displayName || 'table'} request and generated 6-digit OTP`,
    });

    saveDb();

    const hydrated = hydrateWaiterRequest(wreq);
    const customerNotif = createNotification({
      restaurantId: wreq.restaurantId,
      targetRole: 'customer',
      targetSessionId: wreq.sessionId,
      title: 'Waiter Accepted Your Request',
      message: `${req.auth!.fullName} accepted your request for ${hydrated.tableDisplayName}. Enter your 6-digit OTP to unlock the menu.`,
      type: 'success',
    });

    // NEVER include OTP in WebSocket payload
    broadcastToRoom(`table:${wreq.sessionId}`, 'waiter:request_updated', hydrated);
    broadcastToRoom(`table:${wreq.sessionId}`, 'notification:created', customerNotif);
    broadcastToRoom(`restaurant:${wreq.restaurantId}`, 'waiter:request_updated', hydrated);

    res.json({
      request: hydrated,
      expiresAt,
      testOtpMode: isTestOtpMode(),
      // Only returned in authenticated Waiter response when live SMS/email is not configured
      testOtpCode: isTestOtpMode() ? otpCode : undefined,
    });
  });

  app.post('/api/waiter/requests/:reqId/resend-otp', requireAuth, requireRole(['waiter', 'admin']), (req: AuthedRequest, res) => {
    const reqId = String(req.params.reqId);
    const db = getDb();
    const wreq = db.waiter_requests.find((r) => r.id === reqId);
    if (!wreq) return res.status(404).json({ error: 'Waiter request not found.' });

    const nowIso = new Date().toISOString();
    wreq.status = 'accepted';
    wreq.assignedWaiterId = req.auth!.sub;
    wreq.updatedAt = nowIso;

    // Expire previous unverified OTPs for this session
    for (const prev of db.otp_verifications) {
      if (prev.sessionId === wreq.sessionId && !prev.isVerified) {
        prev.expiresAt = new Date(Date.now() - 1000).toISOString();
      }
    }

    const otpCode = generateOtpCode();
    const expiresAt = new Date(Date.now() + 5 * 60_000).toISOString();
    db.otp_verifications.push({
      id: `otp-${crypto.randomUUID().slice(0, 8)}`,
      waiterRequestId: wreq.id,
      sessionId: wreq.sessionId,
      contactInfo: wreq.contactInfo,
      otpHash: hashOtp(otpCode),
      attempts: 0,
      maxAttempts: 5,
      isVerified: false,
      expiresAt,
      createdAt: nowIso,
    });
    saveDb();

    const hydrated = hydrateWaiterRequest(wreq);
    broadcastToRoom(`table:${wreq.sessionId}`, 'waiter:request_updated', hydrated);
    broadcastToRoom(`restaurant:${wreq.restaurantId}`, 'waiter:request_updated', hydrated);

    res.json({
      request: hydrated,
      expiresAt,
      testOtpMode: isTestOtpMode(),
      testOtpCode: isTestOtpMode() ? otpCode : undefined,
    });
  });

  app.post('/api/waiter/requests/:reqId/reject', requireAuth, requireRole(['waiter', 'admin']), (req: AuthedRequest, res) => {
    const reqId = String(req.params.reqId);
    const db = getDb();
    const wreq = db.waiter_requests.find((r) => r.id === reqId);
    if (!wreq) return res.status(404).json({ error: 'Waiter request not found.' });

    wreq.status = 'rejected';
    wreq.assignedWaiterId = req.auth!.sub;
    wreq.updatedAt = new Date().toISOString();
    saveDb();

    const hydrated = hydrateWaiterRequest(wreq);
    broadcastToRoom(`table:${wreq.sessionId}`, 'waiter:request_updated', hydrated);
    broadcastToRoom(`restaurant:${wreq.restaurantId}`, 'waiter:request_updated', hydrated);

    res.json({ request: hydrated });
  });

  app.patch('/api/waiter/orders/:orderId/status', requireAuth, requireRole(['waiter', 'admin']), (req: AuthedRequest, res) => {
    const orderId = String(req.params.orderId);
    const { status, note } = req.body as { status?: OrderStatus; note?: string };
    const allowedWaiterTargets: OrderStatus[] = ['Received by Waiter', 'Sent to Kitchen', 'Out for Delivery', 'Delivered', 'Cancelled'];
    if (!status || !allowedWaiterTargets.includes(status)) {
      return res.status(400).json({ error: 'Waiter role cannot set this order status.' });
    }

    const db = getDb();
    const order = db.orders.find((o) => o.id === orderId);
    if (!order) return res.status(404).json({ error: 'Order not found.' });

    // Validate logical progression for waiters
    if (status === 'Received by Waiter' && order.status !== 'Order Placed') {
      return res.status(400).json({ error: 'Only newly placed orders can be marked Received by Waiter.' });
    }
    if (status === 'Sent to Kitchen' && !['Order Placed', 'Received by Waiter'].includes(order.status)) {
      return res.status(400).json({ error: 'Order must be Order Placed or Received by Waiter before sending to kitchen.' });
    }
    if (status === 'Out for Delivery' && order.status !== 'Ready') {
      return res.status(400).json({ error: 'Order must be marked Ready by the Chef before Out for Delivery.' });
    }
    if (status === 'Delivered' && !['Ready', 'Out for Delivery'].includes(order.status)) {
      return res.status(400).json({ error: 'Order must be Ready or Out for Delivery before marking Delivered.' });
    }

    const nowIso = new Date().toISOString();
    order.status = status;
    order.updatedAt = nowIso;

    if (status === 'Cancelled') {
      order.cancellationReason = note || 'Cancelled by waiter before kitchen preparation';
      const payment = db.payments.find((p) => p.orderId === order.id);
      if (payment && payment.status === 'paid') payment.status = 'refunded';
    }

    if (status === 'Delivered') {
      const payment = db.payments.find((p) => p.orderId === order.id);
      if (payment && payment.method === 'Cash at Counter' && payment.status === 'pending') {
        payment.status = 'paid';
        payment.verifiedAt = nowIso;
      }
    }

    db.order_status_history.push({
      id: `osh-${crypto.randomUUID().slice(0, 8)}`,
      orderId: order.id,
      status,
      note: (note || `Updated to ${status} by ${req.auth!.fullName}`).trim(),
      updatedByName: req.auth!.fullName,
      createdAt: nowIso,
    });
    saveDb();

    const hydrated = hydrateOrder(order.id)!;
    const tableDisplay = db.restaurant_tables.find((t) => t.id === order.tableId)?.displayName || 'Table';

    if (status === 'Sent to Kitchen') {
      const chefNotif = createNotification({
        restaurantId: order.restaurantId,
        targetRole: 'chef',
        title: `Kitchen Ticket · ${tableDisplay}`,
        message: `${order.orderNumber} sent to kitchen by ${req.auth!.fullName}.`,
        type: 'info',
        relatedOrderId: order.id,
      });
      broadcastToRoom(`restaurant:${order.restaurantId}`, 'notification:created', chefNotif);
    }

    if (status === 'Out for Delivery' || status === 'Delivered') {
      const custNotif = createNotification({
        restaurantId: order.restaurantId,
        targetRole: 'customer',
        targetSessionId: order.sessionId,
        title: status === 'Delivered' ? `Order Delivered · ${order.orderNumber}` : `Food On The Way · ${order.orderNumber}`,
        message:
          status === 'Delivered'
            ? `Your order has been served to ${tableDisplay}. Enjoy your meal!`
            : `${req.auth!.fullName} is bringing your dishes to ${tableDisplay}.`,
        type: 'success',
        relatedOrderId: order.id,
      });
      broadcastToRoom(`table:${order.sessionId}`, 'notification:created', custNotif);
    }

    broadcastToRoom(`table:${order.sessionId}`, 'order:status_updated', hydrated);
    broadcastToRoom(`restaurant:${order.restaurantId}`, 'order:status_updated', hydrated);
    res.json({ order: hydrated });
  });

  // ==========================================
  // CHEF / KITCHEN OPERATIONS ROUTES (Chef & Admin)
  // ==========================================
  app.get('/api/chef/orders', requireAuth, requireRole(['chef', 'admin']), (_req, res) => {
    const db = getDb();
    const kitchenStatuses: OrderStatus[] = ['Sent to Kitchen', 'Preparing', 'Ready', 'Out for Delivery', 'Delivered'];
    const orders = db.orders
      .filter((o) => kitchenStatuses.includes(o.status))
      .map((o) => hydrateOrder(o.id)!)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt));

    const notifications = db.notifications
      .filter((n) => n.targetRole === 'chef' || n.targetRole === 'all')
      .slice(0, 40);

    res.json({ orders, notifications });
  });

  app.patch('/api/chef/orders/:orderId/status', requireAuth, requireRole(['chef', 'admin']), (req: AuthedRequest, res) => {
    const orderId = String(req.params.orderId);
    const { status, note } = req.body as { status?: OrderStatus; note?: string };
    const allowedChefTargets: OrderStatus[] = ['Preparing', 'Ready'];
    if (!status || !allowedChefTargets.includes(status)) {
      return res.status(400).json({ error: 'Chef role can move kitchen orders to Preparing or Ready.' });
    }

    const db = getDb();
    const order = db.orders.find((o) => o.id === orderId);
    if (!order) return res.status(404).json({ error: 'Order not found.' });

    if (status === 'Preparing' && order.status !== 'Sent to Kitchen') {
      return res.status(400).json({ error: 'Only orders Sent to Kitchen can be started in kitchen.' });
    }
    if (status === 'Ready' && !['Sent to Kitchen', 'Preparing'].includes(order.status)) {
      return res.status(400).json({ error: 'Order must be Sent to Kitchen or Preparing before marking Ready.' });
    }

    const nowIso = new Date().toISOString();
    order.status = status;
    order.updatedAt = nowIso;

    db.order_status_history.push({
      id: `osh-${crypto.randomUUID().slice(0, 8)}`,
      orderId: order.id,
      status,
      note: (note || (status === 'Ready' ? 'Plated and ready at kitchen pass' : 'Kitchen preparation started')).trim(),
      updatedByName: req.auth!.fullName,
      createdAt: nowIso,
    });
    saveDb();

    const hydrated = hydrateOrder(order.id)!;
    const tableDisplay = db.restaurant_tables.find((t) => t.id === order.tableId)?.displayName || 'Table';

    if (status === 'Ready') {
      const waiterNotif = createNotification({
        restaurantId: order.restaurantId,
        targetRole: 'waiter',
        title: `Food Ready · ${tableDisplay}`,
        message: `${order.orderNumber} is plated and ready at the kitchen pass for ${tableDisplay}!`,
        type: 'success',
        relatedOrderId: order.id,
      });
      broadcastToRoom(`restaurant:${order.restaurantId}`, 'order:ready_for_waiter', hydrated);
      broadcastToRoom(`restaurant:${order.restaurantId}`, 'notification:created', waiterNotif);
    }

    broadcastToRoom(`table:${order.sessionId}`, 'order:status_updated', hydrated);
    broadcastToRoom(`restaurant:${order.restaurantId}`, 'order:status_updated', hydrated);
    res.json({ order: hydrated });
  });

  // ==========================================
  // SHARED STAFF & ADMIN TABLE/ORDER ROUTES
  // ==========================================
  app.get('/api/staff/orders', requireAuth, requireRole(['waiter', 'chef', 'admin']), (req: AuthedRequest, res) => {
    const db = getDb();
    const statusFilter = req.query.status as string | undefined;
    let orders = db.orders.map((o) => hydrateOrder(o.id)!);
    if (statusFilter && statusFilter !== 'All') {
      orders = orders.filter((o) => o.status === statusFilter);
    }
    orders.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    res.json({ orders });
  });

  app.patch('/api/staff/orders/:orderId/status', requireAuth, requireRole(['admin']), (req: AuthedRequest, res) => {
    const orderId = String(req.params.orderId);
    const { status, note } = req.body as { status?: OrderStatus; note?: string };
    if (!status || !VALID_STATUS_TRANSITIONS.includes(status)) {
      return res.status(400).json({ error: 'Invalid order status.' });
    }

    const db = getDb();
    const order = db.orders.find((o) => o.id === orderId);
    if (!order) return res.status(404).json({ error: 'Order not found.' });

    const nowIso = new Date().toISOString();
    order.status = status;
    order.updatedAt = nowIso;
    if (status === 'Cancelled') {
      order.cancellationReason = note || 'Cancelled by restaurant administrator';
      const payment = db.payments.find((p) => p.orderId === order.id);
      if (payment && payment.status === 'paid') payment.status = 'refunded';
    }

    if (status === 'Delivered') {
      const payment = db.payments.find((p) => p.orderId === order.id);
      if (payment && payment.method === 'Cash at Counter' && payment.status === 'pending') {
        payment.status = 'paid';
        payment.verifiedAt = nowIso;
      }
    }

    db.order_status_history.push({
      id: `osh-${crypto.randomUUID().slice(0, 8)}`,
      orderId: order.id,
      status,
      note: (note || `Status updated to ${status}`).trim(),
      updatedByName: req.auth!.fullName,
      createdAt: nowIso,
    });
    saveDb();

    const hydrated = hydrateOrder(order.id)!;
    broadcastToRoom(`table:${order.sessionId}`, 'order:status_updated', hydrated);
    broadcastToRoom(`restaurant:${order.restaurantId}`, 'order:status_updated', hydrated);
    res.json({ order: hydrated });
  });

  app.get('/api/staff/tables', requireAuth, requireRole(['waiter', 'chef', 'admin']), (_req, res) => {
    const db = getDb();
    const tables = db.restaurant_tables.map((t) => {
      const activeSession = db.table_sessions.find((s) => s.tableId === t.id && s.status === 'active');
      const activeToken = db.qr_tokens.find((q) => q.tableId === t.id && !q.isRevoked && new Date(q.expiresAt).getTime() > Date.now());
      return {
        ...t,
        activeSessionId: activeSession?.id || null,
        otpVerified: activeSession?.otpVerified || false,
        activeMembersCount: activeSession
          ? db.session_members.filter((m) => m.sessionId === activeSession.id).length
          : 0,
        activeTokenId: activeToken?.id || null,
        activeQrToken: activeToken?.token || null,
        qrExpiresAt: activeToken?.expiresAt || null,
      };
    });
    res.json({ tables });
  });

  // ==========================================
  // RESTAURANT ADMIN DASHBOARD ROUTES
  // ==========================================
  app.get('/api/admin/overview', requireAuth, requireRole(['admin']), (_req, res) => {
    const db = getDb();
    const validOrders = db.orders.filter((o) => o.status !== 'Cancelled');
    const totalRevenue = Math.round(validOrders.reduce((sum, o) => sum + o.totalInr, 0) * 100) / 100;
    const totalOrders = db.orders.length;
    const activeOrders = db.orders.filter((o) => !['Delivered', 'Cancelled'].includes(o.status)).length;
    const completedOrders = db.orders.filter((o) => o.status === 'Delivered').length;
    const cancelledOrders = db.orders.filter((o) => o.status === 'Cancelled').length;
    const averageOrderValue = validOrders.length > 0 ? Math.round((totalRevenue / validOrders.length) * 100) / 100 : 0;
    const activeTables = db.restaurant_tables.filter((t) => t.status === 'occupied').length;
    const totalTables = db.restaurant_tables.length;

    const validOrderIds = new Set(validOrders.map((o) => o.id));
    const dishMap = new Map<string, { name: string; count: number; revenue: number }>();
    const catMap = new Map<string, { category: string; revenue: number; count: number }>();
    const menuCatNameMap = new Map(db.menu_categories.map((c) => [c.id, c.name]));

    for (const oi of db.order_items) {
      if (!validOrderIds.has(oi.orderId)) continue;
      const existing = dishMap.get(oi.menuItemId) || { name: oi.itemName, count: 0, revenue: 0 };
      existing.count += oi.quantity;
      existing.revenue = Math.round((existing.revenue + oi.lineTotalInr) * 100) / 100;
      dishMap.set(oi.menuItemId, existing);

      const menu = db.menu_items.find((m) => m.id === oi.menuItemId);
      const catName = (menu && menuCatNameMap.get(menu.categoryId)) || 'Specials';
      const catEntry = catMap.get(catName) || { category: catName, revenue: 0, count: 0 };
      catEntry.revenue = Math.round((catEntry.revenue + oi.lineTotalInr) * 100) / 100;
      catEntry.count += oi.quantity;
      catMap.set(catName, catEntry);
    }

    const popularDishes = Array.from(dishMap.values()).sort((a, b) => b.count - a.count).slice(0, 6);
    const categoryBreakdown = Array.from(catMap.values()).sort((a, b) => b.revenue - a.revenue);

    const dailyRevenue: Array<{ label: string; revenue: number; orders: number }> = [];
    for (let i = 6; i >= 0; i--) {
      const dayDate = new Date(Date.now() - i * 86400000);
      const key = dayDate.toISOString().slice(0, 10);
      const label = dayDate.toLocaleDateString('en-IN', { weekday: 'short', day: 'numeric' });
      const dayOrders = validOrders.filter((o) => o.createdAt.slice(0, 10) === key);
      dailyRevenue.push({
        label,
        revenue: Math.round(dayOrders.reduce((s, o) => s + o.totalInr, 0) * 100) / 100,
        orders: dayOrders.length,
      });
    }

    const weeklyRevenue: Array<{ label: string; revenue: number; orders: number }> = [3, 2, 1, 0].map((w) => {
      const end = Date.now() - w * 7 * 86400000;
      const start = end - 7 * 86400000;
      const bucket = validOrders.filter((o) => {
        const ts = new Date(o.createdAt).getTime();
        return ts >= start && ts <= end;
      });
      return {
        label: w === 0 ? 'This Week' : `${w}w Ago`,
        revenue: Math.round(bucket.reduce((s, o) => s + o.totalInr, 0) * 100) / 100,
        orders: bucket.length,
      };
    });

    const monthlyRevenue: Array<{ label: string; revenue: number; orders: number }> = [];
    for (let m = 3; m >= 0; m--) {
      const d = new Date();
      d.setMonth(d.getMonth() - m);
      const ym = d.toISOString().slice(0, 7);
      const label = d.toLocaleDateString('en-IN', { month: 'short' });
      const bucket = validOrders.filter((o) => o.createdAt.slice(0, 7) === ym);
      monthlyRevenue.push({
        label,
        revenue: Math.round(bucket.reduce((s, o) => s + o.totalInr, 0) * 100) / 100,
        orders: bucket.length,
      });
    }

    const overview: AnalyticsOverview = {
      totalRevenue,
      totalOrders,
      activeOrders,
      completedOrders,
      cancelledOrders,
      averageOrderValue,
      activeTables,
      totalTables,
      popularDishes,
      dailyRevenue,
      weeklyRevenue,
      monthlyRevenue,
      categoryBreakdown,
    };

    res.json({ overview });
  });

  app.post('/api/admin/categories', requireAuth, requireRole(['admin']), (req, res) => {
    const { name, description } = req.body as { name?: string; description?: string };
    if (!name || !name.trim()) {
      return res.status(400).json({ error: 'Category name is required.' });
    }
    const db = getDb();
    const cleanName = name.trim();
    if (db.menu_categories.some((c) => c.name.toLowerCase() === cleanName.toLowerCase())) {
      return res.status(409).json({ error: 'Category already exists.' });
    }
    const newCat = {
      id: `cat-${crypto.randomUUID().slice(0, 6)}`,
      restaurantId: db.restaurants[0].id,
      name: cleanName,
      description: (description || '').trim(),
      sortOrder: db.menu_categories.length + 1,
      isActive: true,
    };
    db.menu_categories.push(newCat);
    saveDb();
    res.status(201).json({ category: newCat });
  });

  app.delete('/api/admin/categories/:catId', requireAuth, requireRole(['admin']), (req, res) => {
    const catId = String(req.params.catId);
    const db = getDb();
    if (['cat-veg', 'cat-nonveg'].includes(catId)) {
      return res.status(400).json({ error: 'Core dietary categories cannot be deleted.' });
    }
    const before = db.menu_categories.length;
    db.menu_categories = db.menu_categories.filter((c) => c.id !== catId);
    if (db.menu_categories.length === before) return res.status(404).json({ error: 'Category not found.' });
    saveDb();
    res.json({ deleted: true });
  });

  app.post('/api/admin/menu', requireAuth, requireRole(['admin']), (req, res) => {
    const { name, categoryId, description, priceInr, isVeg, isAvailable, isPopular, isChefRecommended, isBestseller, prepTimeMins, imageUrl } =
      req.body as {
        name?: string;
        categoryId?: string;
        description?: string;
        priceInr?: number;
        isVeg?: boolean;
        isAvailable?: boolean;
        isPopular?: boolean;
        isChefRecommended?: boolean;
        isBestseller?: boolean;
        prepTimeMins?: number;
        imageUrl?: string | null;
      };

    if (!name || !categoryId || typeof priceInr !== 'number' || priceInr <= 0) {
      return res.status(400).json({ error: 'Dish name, category, and positive INR price are required.' });
    }
    if (!isSafeImageUrl(imageUrl)) {
      return res.status(400).json({ error: 'Invalid or unsafe image format.' });
    }

    const db = getDb();
    const newItem = {
      id: `item-${crypto.randomUUID().slice(0, 8)}`,
      restaurantId: db.restaurants[0].id,
      categoryId,
      name: name.trim(),
      description: (description || '').trim(),
      priceInr: Math.round(priceInr * 100) / 100,
      imageUrl: imageUrl || null,
      isVeg: isVeg ?? true,
      isAvailable: isAvailable ?? true,
      isPopular: Boolean(isPopular),
      isChefRecommended: Boolean(isChefRecommended),
      isBestseller: Boolean(isBestseller),
      prepTimeMins: Math.max(5, Number(prepTimeMins) || 15),
      rating: 4.7,
      spiceLevels: ['Mild', 'Medium', 'Fiery'],
      addons: [],
    };
    db.menu_items.push(newItem);
    saveDb();
    res.status(201).json({ item: newItem });
  });

  app.patch('/api/admin/menu/:itemId', requireAuth, requireRole(['admin']), (req, res) => {
    const itemId = String(req.params.itemId);
    const db = getDb();
    const item = db.menu_items.find((i) => i.id === itemId);
    if (!item) return res.status(404).json({ error: 'Menu item not found.' });

    const body = req.body as Partial<typeof item>;
    if (body.imageUrl !== undefined && !isSafeImageUrl(body.imageUrl)) {
      return res.status(400).json({ error: 'Invalid or unsafe image format.' });
    }
    if (body.name) item.name = body.name.trim();
    if (body.description !== undefined) item.description = body.description.trim();
    if (body.categoryId) item.categoryId = body.categoryId;
    if (typeof body.priceInr === 'number' && body.priceInr > 0) item.priceInr = Math.round(body.priceInr * 100) / 100;
    if (typeof body.isVeg === 'boolean') item.isVeg = body.isVeg;
    if (typeof body.isAvailable === 'boolean') item.isAvailable = body.isAvailable;
    if (typeof body.isPopular === 'boolean') item.isPopular = body.isPopular;
    if (typeof body.isChefRecommended === 'boolean') item.isChefRecommended = body.isChefRecommended;
    if (typeof body.isBestseller === 'boolean') item.isBestseller = body.isBestseller;
    if (typeof body.prepTimeMins === 'number') item.prepTimeMins = Math.max(3, body.prepTimeMins);
    if (body.imageUrl !== undefined) item.imageUrl = body.imageUrl;

    saveDb();
    res.json({ item });
  });

  app.delete('/api/admin/menu/:itemId', requireAuth, requireRole(['admin']), (req, res) => {
    const itemId = String(req.params.itemId);
    const db = getDb();
    const before = db.menu_items.length;
    db.menu_items = db.menu_items.filter((i) => i.id !== itemId);
    if (db.menu_items.length === before) return res.status(404).json({ error: 'Menu item not found.' });
    saveDb();
    res.json({ deleted: true });
  });

  app.post('/api/admin/tables', requireAuth, requireRole(['admin']), (req, res) => {
    const { tableNumber, displayName, zone, capacity } = req.body as {
      tableNumber?: string;
      displayName?: string;
      zone?: string;
      capacity?: number;
    };
    if (!tableNumber || !displayName) {
      return res.status(400).json({ error: 'Table number and display name are required.' });
    }
    const db = getDb();
    const cleanNum = tableNumber.trim().toUpperCase();
    if (db.restaurant_tables.some((t) => t.tableNumber === cleanNum)) {
      return res.status(409).json({ error: `Table ${cleanNum} already exists.` });
    }
    const restaurantId = db.restaurants[0].id;
    const newTable: RestaurantTable = {
      id: `tbl-${crypto.randomUUID().slice(0, 6)}`,
      restaurantId,
      tableNumber: cleanNum,
      displayName: displayName.trim(),
      zone: (zone || 'Main Dining').trim(),
      capacity: Math.max(1, Number(capacity) || 4),
      isActive: true,
      status: 'available',
    };
    db.restaurant_tables.push(newTable);

    const { token, signature } = generateQrCredentials(restaurantId, newTable.id, newTable.tableNumber);
    const newQr = {
      id: `qr-${crypto.randomUUID().slice(0, 8)}`,
      restaurantId,
      tableId: newTable.id,
      tableNumber: newTable.tableNumber,
      token,
      signature,
      expiresAt: new Date(Date.now() + 30 * 86400000).toISOString(),
      isRevoked: false,
      createdAt: new Date().toISOString(),
    };
    db.qr_tokens.push(newQr);
    saveDb();
    res.status(201).json({ table: newTable, qrToken: newQr });
  });

  app.patch('/api/admin/tables/:tableId', requireAuth, requireRole(['admin']), (req, res) => {
    const tableId = String(req.params.tableId);
    const db = getDb();
    const table = db.restaurant_tables.find((t) => t.id === tableId);
    if (!table) return res.status(404).json({ error: 'Table not found.' });

    const { displayName, zone, capacity, isActive, status } = req.body as Partial<RestaurantTable>;
    if (displayName) table.displayName = displayName.trim();
    if (zone) table.zone = zone.trim();
    if (typeof capacity === 'number') table.capacity = Math.max(1, capacity);
    if (typeof isActive === 'boolean') {
      table.isActive = isActive;
      if (!isActive) table.status = 'inactive';
      else if (table.status === 'inactive') table.status = 'available';
    }
    if (status && ['available', 'occupied', 'reserved', 'inactive'].includes(status)) {
      table.status = status;
    }
    saveDb();
    broadcastToRoom(`restaurant:${table.restaurantId}`, 'table:updated', table);
    res.json({ table });
  });

  app.post('/api/admin/tables/:tableId/rotate-qr', requireAuth, requireRole(['admin']), (req, res) => {
    const tableId = String(req.params.tableId);
    const db = getDb();
    const table = db.restaurant_tables.find((t) => t.id === tableId);
    if (!table) return res.status(404).json({ error: 'Table not found.' });

    for (const q of db.qr_tokens) {
      if (q.tableId === table.id && !q.isRevoked) {
        q.isRevoked = true;
        q.revokedReason = 'Rotated by restaurant administrator';
      }
    }

    const { token, signature } = generateQrCredentials(table.restaurantId, table.id, table.tableNumber);
    const newQr = {
      id: `qr-${crypto.randomUUID().slice(0, 8)}`,
      restaurantId: table.restaurantId,
      tableId: table.id,
      tableNumber: table.tableNumber,
      token,
      signature,
      expiresAt: new Date(Date.now() + 30 * 86400000).toISOString(),
      isRevoked: false,
      createdAt: new Date().toISOString(),
    };
    db.qr_tokens.push(newQr);

    addSecurityLog({
      restaurantId: table.restaurantId,
      eventType: 'QR_TOKEN_ROTATED',
      severity: 'info',
      ipAddress: getClientIp(req),
      tokenPreview: token.slice(0, 14),
      tableNumber: table.tableNumber,
      details: `Generated fresh signed QR token for ${table.displayName}`,
    });

    saveDb();
    res.json({ qrToken: newQr });
  });

  app.get('/api/admin/tables/:tableId/qr-image', requireAuth, requireRole(['admin', 'waiter']), async (req, res) => {
    const tableId = String(req.params.tableId);
    const db = getDb();
    const table = db.restaurant_tables.find((t) => t.id === tableId);
    if (!table) return res.status(404).json({ error: 'Table not found.' });
    const activeQr = db.qr_tokens.find(
      (q) => q.tableId === table.id && !q.isRevoked && new Date(q.expiresAt).getTime() > Date.now()
    );
    if (!activeQr) return res.status(404).json({ error: 'No active QR token found. Generate a new QR code.' });

    const origin = `${req.protocol}://${req.get('host')}`;
    const qrPayload = `${origin}/scan?token=${encodeURIComponent(activeQr.token)}`;
    const dataUrl = await QRCode.toDataURL(qrPayload, {
      width: 420,
      margin: 2,
      color: { dark: '#493729', light: '#FFFDF9' },
    });
    res.json({ dataUrl, qrPayload, token: activeQr.token, expiresAt: activeQr.expiresAt });
  });

  app.post('/api/admin/sessions/:sessionId/close', requireAuth, requireRole(['admin', 'waiter']), (req, res) => {
    const sessionId = String(req.params.sessionId);
    const db = getDb();
    const session = db.table_sessions.find((s) => s.id === sessionId);
    if (!session) return res.status(404).json({ error: 'Session not found.' });
    session.status = 'closed';
    const table = db.restaurant_tables.find((t) => t.id === session.tableId);
    if (table && table.isActive) table.status = 'available';
    saveDb();
    if (table) broadcastToRoom(`restaurant:${session.restaurantId}`, 'table:updated', table);
    res.json({ closed: true });
  });

  app.get('/api/admin/security-logs', requireAuth, requireRole(['admin']), (_req, res) => {
    const db = getDb();
    res.json({ logs: db.security_logs });
  });

  app.get('/api/admin/staff', requireAuth, requireRole(['admin']), (_req, res) => {
    const db = getDb();
    res.json({ staff: hydrateStaffList(db.restaurants[0].id) });
  });

  app.post('/api/admin/staff', requireAuth, requireRole(['admin']), (req, res) => {
    const { fullName, email, password, staffRole } = req.body as {
      fullName?: string;
      email?: string;
      password?: string;
      staffRole?: 'admin' | 'waiter' | 'chef' | 'manager';
    };
    if (!fullName || !email || !password || password.length < 6) {
      return res.status(400).json({ error: 'Full name, email, and password (6+ chars) are required.' });
    }
    const db = getDb();
    const cleanEmail = email.trim().toLowerCase();
    if (db.profiles.some((p) => p.email.toLowerCase() === cleanEmail)) {
      return res.status(409).json({ error: 'A user with this email already exists.' });
    }
    const resolvedStaffRole = staffRole || 'waiter';
    const role: UserRole =
      resolvedStaffRole === 'admin' || resolvedStaffRole === 'manager'
        ? 'admin'
        : resolvedStaffRole === 'chef'
        ? 'chef'
        : 'waiter';
    const profileId = `prof-${crypto.randomUUID().slice(0, 8)}`;
    db.profiles.push({
      id: profileId,
      email: cleanEmail,
      fullName: fullName.trim(),
      phone: '',
      role,
      dietaryPreference: 'all',
      emailVerified: true,
      avatarColor: pickAvatarColor(cleanEmail),
      favoriteItemIds: [],
      createdAt: new Date().toISOString(),
      passwordHash: hashPassword(password),
    });
    db.restaurant_staff.push({
      id: `rstaff-${crypto.randomUUID().slice(0, 8)}`,
      restaurantId: db.restaurants[0].id,
      profileId,
      staffRole: resolvedStaffRole,
      isActive: true,
      createdAt: new Date().toISOString(),
    });
    saveDb();
    res.status(201).json({ staff: hydrateStaffList(db.restaurants[0].id) });
  });

  app.patch('/api/admin/restaurant', requireAuth, requireRole(['admin']), (req, res) => {
    const db = getDb();
    const rest = db.restaurants[0];
    const { name, tagline, address, phone, openingHours, taxRate, serviceChargeRate } = req.body as Partial<typeof rest>;
    if (name) rest.name = name.trim();
    if (tagline) rest.tagline = tagline.trim();
    if (address) rest.address = address.trim();
    if (phone) rest.phone = phone.trim();
    if (openingHours) rest.openingHours = openingHours.trim();
    if (typeof taxRate === 'number' && taxRate >= 0 && taxRate <= 28) rest.taxRate = taxRate;
    if (typeof serviceChargeRate === 'number' && serviceChargeRate >= 0 && serviceChargeRate <= 20) {
      rest.serviceChargeRate = serviceChargeRate;
    }
    saveDb();
    res.json({ restaurant: rest });
  });

  // ==========================================
  // WEBSOCKET SERVER FOR REAL-TIME SYNC
  // ==========================================
  const wss = new WebSocketServer({ noServer: true });

  server.on('upgrade', (request, socket, head) => {
    const pathname = request.url ? request.url.split('?')[0] : '';
    if (pathname === '/ws') {
      wss.handleUpgrade(request, socket, head, (ws) => {
        wss.emit('connection', ws, request);
      });
    }
  });

  wss.on('connection', (ws) => {
    const meta: SocketMeta = { ws, rooms: new Set() };
    clients.add(meta);

    ws.on('message', (raw) => {
      try {
        const msg = JSON.parse(raw.toString()) as {
          type?: string;
          room?: string;
          sessionToken?: string;
          authToken?: string;
        };

        if (msg.type === 'subscribe' && msg.room) {
          const db = getDb();
          if (msg.room.startsWith('table:')) {
            const sessionId = msg.room.slice(6);
            const member = msg.sessionToken
              ? db.session_members.find((m) => m.sessionId === sessionId && m.scopedToken === msg.sessionToken)
              : null;
            const auth = msg.authToken ? verifyAuthToken(msg.authToken) : null;
            const isStaff = auth && ['admin', 'waiter', 'chef'].includes(auth.role);
            const isUserMember = auth && db.session_members.some((m) => m.sessionId === sessionId && m.profileId === auth.sub);
            if (member || isStaff || isUserMember) {
              meta.rooms.add(msg.room);
              ws.send(JSON.stringify({ event: 'subscribed', room: msg.room }));
            } else {
              ws.send(JSON.stringify({ event: 'error', message: 'Unauthorized table room subscription' }));
            }
          } else if (msg.room.startsWith('restaurant:')) {
            const auth = msg.authToken ? verifyAuthToken(msg.authToken) : null;
            if (auth && ['admin', 'waiter', 'chef'].includes(auth.role)) {
              meta.rooms.add(msg.room);
              ws.send(JSON.stringify({ event: 'subscribed', room: msg.room }));
            }
          }
        } else if (msg.type === 'unsubscribe' && msg.room) {
          meta.rooms.delete(msg.room);
        }
      } catch {
        // Ignore malformed messages
      }
    });

    ws.on('close', () => {
      clients.delete(meta);
    });
  });

  // ==========================================
  // VITE DEV MIDDLEWARE OR PRODUCTION STATIC
  // ==========================================
  const isProd = process.env.NODE_ENV === 'production' && fs.existsSync(path.resolve(process.cwd(), 'dist'));
  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true, hmr: false },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  server.listen(PORT, '0.0.0.0', () => {
    console.log(`DineEase server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start DineEase server:', err);
  process.exit(1);
});
