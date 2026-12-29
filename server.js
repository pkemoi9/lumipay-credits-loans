import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createServer } from 'node:http';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const port = Number(process.env.PORT || 3000);
const host = process.env.HOST || '0.0.0.0';
const requestTimeoutMs = Number(process.env.REQUEST_TIMEOUT_MS || 30_000);
const maxBodyBytes = Number(process.env.MAX_BODY_BYTES || 2 * 1024 * 1024); // 2 MB
const rateLimitWindowMs = Number(process.env.RATE_LIMIT_WINDOW_MS || 60_000);
const rateLimitMaxRequests = Number(process.env.RATE_LIMIT_MAX || 240);
const allowedOrigins = (process.env.ALLOWED_ORIGINS || '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.woff': 'font/woff',
  '.txt': 'text/plain; charset=utf-8',
  '.xml': 'application/xml; charset=utf-8',
};

const staticDirCandidates = [
  path.join(__dirname, '.output/public'),
  path.join(__dirname, 'dist/client'),
  path.join(__dirname, 'public'),
];

const staticRoots = staticDirCandidates.filter((dir) => fs.existsSync(dir));

const nitroEntryCandidates = [
  path.join(__dirname, '.output/server/index.mjs'),
  path.join(__dirname, 'dist/server/index.js'),
];

const entryPath = nitroEntryCandidates.find((candidate) => fs.existsSync(candidate));

if (!entryPath) {
  console.error(
    '[lumipay-server] Missing Nitro server bundle. Expected .output/server/index.mjs or dist/server/index.js. Run `npm run build` first.'
  );
  process.exit(1);
}

const nitroModule = await import(new URL(`file://${entryPath}`).href);
const fetchHandler =
  nitroModule?.default?.fetch ||
  nitroModule?.nitroApp?.fetch ||
  nitroModule?.handler;

if (typeof fetchHandler !== 'function') {
  console.error('[lumipay-server] Nitro bundle did not export a valid fetch handler.');
  process.exit(1);
}

// In-memory sliding-window rate limiter per client IP
const rateBuckets = new Map();

function getClientIp(req) {
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.length > 0) {
    return forwarded.split(',')[0].trim();
  }
  return req.socket?.remoteAddress || 'unknown';
}

function isRateLimited(ip) {
  const now = Date.now();
  const bucket = rateBuckets.get(ip);
  if (!bucket || now - bucket.windowStart >= rateLimitWindowMs) {
    rateBuckets.set(ip, { windowStart: now, count: 1 });
    return false;
  }
  bucket.count += 1;
  return bucket.count > rateLimitMaxRequests;
}

const rateCleanupTimer = setInterval(() => {
  const now = Date.now();
  for (const [ip, bucket] of rateBuckets.entries()) {
    if (now - bucket.windowStart >= rateLimitWindowMs * 2) {
      rateBuckets.delete(ip);
    }
  }
}, rateLimitWindowMs);
rateCleanupTimer.unref();

function setSecurityHeaders(res, pathname) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('X-XSS-Protection', '0');
  res.setHeader(
    'Permissions-Policy',
    'camera=(), microphone=(), geolocation=(), payment=()'
  );
  if (pathname.startsWith('/admin') || pathname.startsWith('/api/')) {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
  }
}

function applyCors(req, res) {
  const origin = req.headers.origin;
  if (!origin) return;
  if (allowedOrigins.length === 0 || allowedOrigins.includes(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,PATCH,DELETE,OPTIONS');
    res.setHeader(
      'Access-Control-Allow-Headers',
      'Content-Type, Authorization, X-Telegram-Bot-Api-Secret-Token, X-Requested-With'
    );
    res.setHeader('Access-Control-Max-Age', '86400');
  }
}

async function resolveStaticFile(requestPathname) {
  const decoded = decodeURIComponent(requestPathname);
  const normalized = path.posix.normalize(decoded);
  if (normalized.includes('..') || normalized.startsWith('/api/')) {
    return null;
  }
  const relativePath = normalized.replace(/^\/+/, '');
  if (!relativePath) return null;

  for (const root of staticRoots) {
    const fullPath = path.resolve(root, relativePath);
    if (!fullPath.startsWith(path.resolve(root) + path.sep)) continue;
    try {
      const stats = await fsp.stat(fullPath);
      if (stats.isFile()) {
        return { filePath: fullPath, stats, relativePath };
      }
    } catch {
      // Continue checking next candidate root
    }
  }
  return null;
}

function readRequestBodyWithLimit(req, limitBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let totalBytes = 0;

    req.on('data', (chunk) => {
      totalBytes += chunk.length;
      if (totalBytes > limitBytes) {
        reject(new Error('PAYLOAD_TOO_LARGE'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      resolve(Buffer.concat(chunks));
    });

    req.on('error', (err) => reject(err));
  });
}

const server = createServer(async (req, res) => {
  const startTime = Date.now();
  req.setTimeout(requestTimeoutMs);
  res.setTimeout(requestTimeoutMs);

  try {
    const ip = getClientIp(req);
    const protocol = req.headers['x-forwarded-proto'] === 'https' ? 'https' : 'http';
    const hostHeader = req.headers.host || `${host}:${port}`;
    const url = new URL(req.url || '/', `${protocol}://${hostHeader}`);
    const pathname = url.pathname;

    applyCors(req, res);
    setSecurityHeaders(res, pathname);

    if (req.method === 'OPTIONS') {
      res.statusCode = 204;
      res.end();
      return;
    }

    if (pathname === '/health' || pathname === '/api/health') {
      res.statusCode = 200;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(
        JSON.stringify({
          status: 'ok',
          service: 'lumipay-loans-credit',
          country: 'Burundi',
          currency: 'BIF',
          uptimeSeconds: Math.floor(process.uptime()),
          timestamp: new Date().toISOString(),
        })
      );
      return;
    }

    if (isRateLimited(ip)) {
      res.statusCode = 429;
      res.setHeader('Retry-After', String(Math.ceil(rateLimitWindowMs / 1000)));
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.end(JSON.stringify({ error: 'Too many requests. Please slow down.' }));
      return;
    }

    if (req.method === 'GET' || req.method === 'HEAD') {
      const staticMatch = await resolveStaticFile(pathname);
      if (staticMatch) {
        const ext = path.extname(staticMatch.filePath).toLowerCase();
        const contentType = MIME_TYPES[ext] || 'application/octet-stream';
        const isHashedAsset =
          staticMatch.relativePath.startsWith('assets/') ||
          staticMatch.relativePath.includes('.chunk.');

        res.statusCode = 200;
        res.setHeader('Content-Type', contentType);
        res.setHeader('Content-Length', String(staticMatch.stats.size));
        res.setHeader(
          'Cache-Control',
          isHashedAsset
            ? 'public, max-age=31536000, immutable'
            : 'public, max-age=300, stale-while-revalidate=600'
        );

        if (req.method === 'HEAD') {
          res.end();
          return;
        }

        const stream = fs.createReadStream(staticMatch.filePath);
        stream.on('error', (streamErr) => {
          console.error('[lumipay-server] Static stream error:', streamErr);
          if (!res.headersSent) {
            res.statusCode = 500;
            res.end('Internal Server Error');
          } else {
            res.destroy();
          }
        });
        stream.pipe(res);
        return;
      }
    }

    const headers = new Headers();
    for (const [key, value] of Object.entries(req.headers)) {
      if (value === undefined) continue;
      if (Array.isArray(value)) {
        for (const item of value) headers.append(key, item);
      } else {
        headers.set(key, value);
      }
    }
    headers.set('x-forwarded-for', ip);

    const method = req.method || 'GET';
    const hasBody = method !== 'GET' && method !== 'HEAD';
    let bodyBuffer;

    if (hasBody) {
      const contentLength = Number(req.headers['content-length'] || 0);
      if (contentLength > maxBodyBytes) {
        res.statusCode = 413;
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.end(JSON.stringify({ error: 'Payload too large.' }));
        return;
      }
      bodyBuffer = await readRequestBodyWithLimit(req, maxBodyBytes);
    }

    const request = new Request(url, {
      method,
      headers,
      body: hasBody ? bodyBuffer : undefined,
    });

    const response = await fetchHandler(request);

    res.statusCode = response.status;
    response.headers.forEach((value, key) => {
      const lower = key.toLowerCase();
      if (lower === 'transfer-encoding' || lower === 'connection') return;
      res.setHeader(key, value);
    });

    if (method === 'HEAD' || !response.body) {
      res.end();
      return;
    }

    const reader = response.body.getReader();
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!res.write(Buffer.from(value))) {
        await new Promise((resolve) => res.once('drain', resolve));
      }
    }
    res.end();

    const durationMs = Date.now() - startTime;
    if (pathname.startsWith('/api/')) {
      console.log(`[lumipay-server] ${method} ${pathname} -> ${res.statusCode} (${durationMs}ms)`);
    }
  } catch (err) {
    if (err instanceof Error && err.message === 'PAYLOAD_TOO_LARGE') {
      if (!res.headersSent) {
        res.statusCode = 413;
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
      }
      res.end(JSON.stringify({ error: 'Request body exceeds maximum allowed size.' }));
      return;
    }

    console.error('[lumipay-server] Unhandled request error:', err);
    if (!res.headersSent) {
      res.statusCode = 500;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
    }
    res.end(JSON.stringify({ error: 'Internal Server Error' }));
  }
});

let shuttingDown = false;
function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`[lumipay-server] Received ${signal}. Closing HTTP server gracefully...`);
  clearInterval(rateCleanupTimer);

  server.close((err) => {
    if (err) {
      console.error('[lumipay-server] Error during shutdown:', err);
      process.exit(1);
    }
    console.log('[lumipay-server] Shutdown complete.');
    process.exit(0);
  });

  setTimeout(() => {
    console.error('[lumipay-server] Forced shutdown after timeout.');
    process.exit(1);
  }, 10_000).unref();
}

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));

server.listen(port, host, () => {
  console.log(
    `[lumipay-server] LUMIPAY LOANS CREDIT listening on http://${host}:${port} (static roots: ${
      staticRoots.length > 0 ? staticRoots.join(', ') : 'none'
    })`
  );
});
