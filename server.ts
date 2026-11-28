import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express, { type NextFunction, type Request, type Response } from 'express';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const IS_PRODUCTION = process.env.NODE_ENV === 'production';
const MIN_PASSWORD_LENGTH = 8;
const TOKEN_TTL_MS = 12 * 60 * 60 * 1000;

// Ephemeral fallback ensures tokens are verifiable across this server process
// without storing secrets in files or .env.example.
const SESSION_SECRET =
  process.env.SESSION_SECRET && process.env.SESSION_SECRET.trim().length > 0
    ? process.env.SESSION_SECRET.trim()
    : crypto.randomBytes(32).toString('hex');

interface ClaimedAdminRecord {
  username: string;
  salt: string;
  hash: string;
}

interface SessionPayload {
  sub: string;
  role: string;
  jti: string;
  iat: number;
  exp: number;
}

interface AuthenticatedRequest extends Request {
  authUser?: {
    username: string;
    role: string;
    token: string;
    jti: string;
  };
}

let claimedAdmin: ClaimedAdminRecord | null = null;
const revokedTokenIds = new Set<string>();
const attemptBuckets = new Map<string, { count: number; resetAt: number }>();

function getEnvCredentials(): { username: string; password: string } | null {
  const envPassword = process.env.ADMIN_PASSWORD?.trim();
  if (!envPassword) {
    return null;
  }
  const envUsername = process.env.ADMIN_USERNAME?.trim() || 'admin';
  return { username: envUsername, password: envPassword };
}

function hashPasswordWithSalt(password: string, salt: string): string {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}

function constantTimeEquals(a: string, b: string): boolean {
  const hashA = crypto.createHash('sha256').update(a).digest();
  const hashB = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

function verifyScryptPassword(password: string, record: ClaimedAdminRecord): boolean {
  const derived = crypto.scryptSync(password, record.salt, 64);
  const expected = Buffer.from(record.hash, 'hex');
  if (derived.length !== expected.length) {
    return false;
  }
  return crypto.timingSafeEqual(derived, expected);
}

function signSessionToken(username: string, role: string): string {
  const now = Date.now();
  const payload: SessionPayload = {
    sub: username,
    role,
    jti: crypto.randomBytes(16).toString('hex'),
    iat: now,
    exp: now + TOKEN_TTL_MS,
  };
  const encodedPayload = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const signature = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(encodedPayload)
    .digest('base64url');
  return `${encodedPayload}.${signature}`;
}

function verifySessionToken(token: string): SessionPayload | null {
  const parts = token.split('.');
  if (parts.length !== 2) {
    return null;
  }
  const [encodedPayload, signature] = parts;
  if (!encodedPayload || !signature) {
    return null;
  }
  const expectedSig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(encodedPayload)
    .digest('base64url');

  const sigBuf = Buffer.from(signature);
  const expectedBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
    return null;
  }

  try {
    const parsed = JSON.parse(
      Buffer.from(encodedPayload, 'base64url').toString('utf8')
    ) as SessionPayload;
    if (
      typeof parsed.sub !== 'string' ||
      typeof parsed.role !== 'string' ||
      typeof parsed.jti !== 'string' ||
      typeof parsed.exp !== 'number'
    ) {
      return null;
    }
    if (Date.now() > parsed.exp || revokedTokenIds.has(parsed.jti)) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function checkRateLimit(req: Request, res: Response): boolean {
  const ip = req.ip || req.socket.remoteAddress || 'unknown';
  const now = Date.now();
  const windowMs = 15 * 60 * 1000;
  const maxAttempts = 20;

  const bucket = attemptBuckets.get(ip);
  if (!bucket || now > bucket.resetAt) {
    attemptBuckets.set(ip, { count: 1, resetAt: now + windowMs });
    return true;
  }

  if (bucket.count >= maxAttempts) {
    res.status(429).json({
      error: 'Too many authentication attempts. Please wait a few minutes and try again.',
    });
    return false;
  }

  bucket.count += 1;
  return true;
}

function validateUsername(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (trimmed.length < 3 || trimmed.length > 64) return null;
  if (!/^[a-zA-Z0-9._@-]+$/.test(trimmed)) return null;
  return trimmed;
}

function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  const token = authHeader.slice('Bearer '.length).trim();
  const payload = verifySessionToken(token);
  if (!payload) {
    res.status(401).json({ error: 'Session is invalid or has expired.' });
    return;
  }
  req.authUser = {
    username: payload.sub,
    role: payload.role,
    token,
    jti: payload.jti,
  };
  next();
}

async function startServer() {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '16kb' }));

  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  app.get('/api/auth/status', (_req, res) => {
    const envCreds = getEnvCredentials();
    const envConfigured = Boolean(envCreds);
    const configured = envConfigured || claimedAdmin !== null;
    res.json({
      configured,
      envConfigured,
      minPasswordLength: MIN_PASSWORD_LENGTH,
    });
  });

  app.post('/api/auth/setup', (req, res) => {
    if (!checkRateLimit(req, res)) return;

    const envCreds = getEnvCredentials();
    if (envCreds || claimedAdmin !== null) {
      res.status(409).json({
        error: 'Workspace administrator account is already configured. Please sign in.',
      });
      return;
    }

    const username = validateUsername(req.body?.username);
    const password = typeof req.body?.password === 'string' ? req.body.password : '';

    if (!username) {
      res.status(400).json({
        error:
          'Username must be 3 to 64 characters using letters, numbers, or . _ @ - characters.',
      });
      return;
    }

    if (password.length < MIN_PASSWORD_LENGTH || password.length > 128) {
      res.status(400).json({
        error: `Password must be between ${MIN_PASSWORD_LENGTH} and 128 characters.`,
      });
      return;
    }

    const salt = crypto.randomBytes(16).toString('hex');
    const hash = hashPasswordWithSalt(password, salt);
    claimedAdmin = { username, salt, hash };

    const token = signSessionToken(username, 'Security Lead');
    res.status(201).json({
      token,
      user: {
        username,
        role: 'Security Lead',
      },
    });
  });

  app.post('/api/auth/login', (req, res) => {
    if (!checkRateLimit(req, res)) return;

    const envCreds = getEnvCredentials();
    if (!envCreds && !claimedAdmin) {
      res.status(409).json({
        error: 'No administrator account has been configured yet. Complete initial setup first.',
      });
      return;
    }

    const username = typeof req.body?.username === 'string' ? req.body.username.trim() : '';
    const password = typeof req.body?.password === 'string' ? req.body.password : '';

    if (!username || !password) {
      res.status(400).json({ error: 'Username and password are required.' });
      return;
    }

    let valid = false;
    let verifiedUsername = username;

    if (envCreds) {
      const userMatches = constantTimeEquals(username, envCreds.username);
      const passMatches = constantTimeEquals(password, envCreds.password);
      valid = userMatches && passMatches;
      verifiedUsername = envCreds.username;
    } else if (claimedAdmin) {
      const userMatches = constantTimeEquals(username, claimedAdmin.username);
      const passMatches = verifyScryptPassword(password, claimedAdmin);
      valid = userMatches && passMatches;
      verifiedUsername = claimedAdmin.username;
    }

    if (!valid) {
      res.status(401).json({ error: 'Invalid username or password.' });
      return;
    }

    const token = signSessionToken(verifiedUsername, 'Security Lead');
    res.json({
      token,
      user: {
        username: verifiedUsername,
        role: 'Security Lead',
      },
    });
  });

  app.get('/api/auth/session', requireAuth, (req: AuthenticatedRequest, res) => {
    res.json({
      user: {
        username: req.authUser!.username,
        role: req.authUser!.role,
      },
    });
  });

  app.post('/api/auth/logout', requireAuth, (req: AuthenticatedRequest, res) => {
    if (req.authUser?.jti) {
      revokedTokenIds.add(req.authUser.jti);
    }
    res.json({ ok: true });
  });

  if (!IS_PRODUCTION) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      const indexFile = path.join(distDir, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Build output not found.');
      }
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`PoisonGuard server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start PoisonGuard server:', err);
  process.exit(1);
});
