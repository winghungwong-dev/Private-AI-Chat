import http from 'node:http';
import fs from 'node:fs/promises';
import path from 'node:path';
import net from 'node:net';
import dns from 'node:dns/promises';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '127.0.0.1';
const INDEX_PATH = path.join(__dirname, 'index.html');

const MAX_BODY_BYTES = 12 * 1024 * 1024; // 12 MB ceiling to prevent memory exhaustion DoS
const UPSTREAM_TIMEOUT_MS = 120_000;

// Local loopback ports explicitly allowed for local LLM engines (Ollama, LM Studio, vLLM, llama.cpp)
const DEFAULT_LOCAL_LLM_PORTS = [11434, 1234, 8000, 8080, 5000, 11435];
const ALLOWED_LOCAL_PORTS = new Set(
  (process.env.ALLOWED_LOCAL_PORTS
    ? process.env.ALLOWED_LOCAL_PORTS.split(',').map(p => Number(p.trim())).filter(n => Number.isInteger(n) && n > 0 && n <= 65535)
    : DEFAULT_LOCAL_LLM_PORTS
  ).filter(p => p !== PORT) // Never allow proxy self-loop
);

const BLOCKED_HOSTNAMES = new Set([
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  'instance-data',
  '169.254.169.254'
]);

const FORBIDDEN_REQ_HEADERS = new Set([
  'host',
  'content-length',
  'connection',
  'keep-alive',
  'transfer-encoding',
  'upgrade',
  'te',
  'trailer',
  'cookie',
  'origin',
  'referer',
  'forwarded'
]);

const VALID_HEADER_NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

const BASE_SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(self), microphone=(self), geolocation=(), payment=()'
};

const HTML_CSP = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline' https://www.gstatic.com/antigravity/web/dev/tailwindcss.min.js",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: https:",
  "connect-src 'self' https: http://localhost:* http://127.0.0.1:*",
  "object-src 'none'",
  "base-uri 'none'",
  "frame-ancestors 'none'"
].join('; ');

function sendJson(res, status, data) {
  const payload = JSON.stringify(data);
  res.writeHead(status, {
    ...BASE_SECURITY_HEADERS,
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(payload),
    'Cache-Control': 'no-store'
  });
  res.end(payload);
}

async function readBody(req, maxBytes = MAX_BODY_BYTES) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > maxBytes) {
      const err = new Error('Request payload exceeds 12 MB limit');
      err.statusCode = 413;
      throw err;
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function isAllowedHostHeader(hostHeader) {
  if (!hostHeader || typeof hostHeader !== 'string') return false;
  const normalized = hostHeader.trim().toLowerCase();
  const allowedHosts = new Set([
    `127.0.0.1:${PORT}`,
    `localhost:${PORT}`,
    `[::1]:${PORT}`,
    `${HOST.toLowerCase()}:${PORT}`
  ]);
  if (PORT === 80) {
    allowedHosts.add('127.0.0.1');
    allowedHosts.add('localhost');
    allowedHosts.add('[::1]');
    allowedHosts.add(HOST.toLowerCase());
  }
  return allowedHosts.has(normalized);
}

function isAllowedOrigin(originHeader) {
  if (!originHeader) return true;
  try {
    const parsed = new URL(originHeader);
    if (parsed.protocol !== 'http:') return false;
    return isAllowedHostHeader(parsed.host);
  } catch {
    return false;
  }
}

function ipv4ToInt(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return (((parts[0] << 24) >>> 0) + ((parts[1] << 16) >>> 0) + ((parts[2] << 8) >>> 0) + parts[3]) >>> 0;
}

function inCidr4(ipInt, baseStr, prefixLen) {
  const baseInt = ipv4ToInt(baseStr);
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipInt & mask) === (baseInt & mask);
}

function classifyIp(rawIp) {
  const ip = String(rawIp || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  const version = net.isIP(ip);
  if (version === 4) {
    const n = ipv4ToInt(ip);
    if (n === null) return 'blocked';
    if (inCidr4(n, '127.0.0.0', 8)) return 'loopback';
    if (
      inCidr4(n, '0.0.0.0', 8) ||
      inCidr4(n, '10.0.0.0', 8) ||
      inCidr4(n, '100.64.0.0', 10) ||
      inCidr4(n, '169.254.0.0', 16) ||
      inCidr4(n, '172.16.0.0', 12) ||
      inCidr4(n, '192.0.0.0', 24) ||
      inCidr4(n, '192.0.2.0', 24) ||
      inCidr4(n, '192.168.0.0', 16) ||
      inCidr4(n, '198.18.0.0', 15) ||
      inCidr4(n, '224.0.0.0', 4) ||
      inCidr4(n, '240.0.0.0', 4)
    ) {
      return 'blocked';
    }
    return 'public';
  }
  if (version === 6) {
    if (ip === '::1') return 'loopback';
    if (ip === '::' || ip === '0:0:0:0:0:0:0:0') return 'blocked';
    // IPv4-mapped IPv6 addresses (e.g. ::ffff:169.254.169.254 or ::ffff:127.0.0.1)
    const v4Mapped = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (v4Mapped) return classifyIp(v4Mapped[1]);
    // Hex-encoded IPv4-mapped IPv6 (e.g. ::ffff:7f00:1)
    const v4HexMapped = ip.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (v4HexMapped) {
      const hi = parseInt(v4HexMapped[1], 16);
      const lo = parseInt(v4HexMapped[2], 16);
      return classifyIp(`${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`);
    }
    // Unique local (fc00::/7), link-local (fe80::/10), multicast (ff00::/8)
    if (/^(fc|fd|fe[89ab]|ff)/.test(ip)) return 'blocked';
    return 'public';
  }
  return 'blocked';
}

export async function validateTargetUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('Invalid target URL format');
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error('Only http:// and https:// protocols are permitted');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Embedded credentials in target URL are not permitted');
  }

  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!hostname || BLOCKED_HOSTNAMES.has(hostname) || hostname.endsWith('.internal')) {
    throw new Error(`Target host "${hostname}" is blocked by SSRF policy`);
  }

  const port = parsed.port ? Number(parsed.port) : (parsed.protocol === 'https:' ? 443 : 80);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('Invalid target port');
  }

  // Resolve literal IP or DNS entries to prevent private network / metadata SSRF
  let addresses = [];
  if (net.isIP(hostname)) {
    addresses = [hostname];
  } else {
    try {
      const records = await dns.lookup(hostname, { all: true, verbatim: true });
      addresses = records.map(r => r.address);
    } catch {
      throw new Error(`Could not resolve host "${hostname}"`);
    }
  }

  if (!addresses.length) {
    throw new Error(`No IP addresses resolved for "${hostname}"`);
  }

  for (const addr of addresses) {
    const kind = classifyIp(addr);
    if (kind === 'blocked') {
      throw new Error(`Target IP "${addr}" is in a private, link-local, or reserved range`);
    }
    if (kind === 'loopback') {
      if (!ALLOWED_LOCAL_PORTS.has(port)) {
        throw new Error(
          `Loopback port ${port} is blocked. Allowed local LLM ports: ${[...ALLOWED_LOCAL_PORTS].join(', ')}`
        );
      }
    }
  }

  return parsed.toString();
}

function sanitizeUpstreamHeaders(rawHeaders) {
  const clean = {};
  if (!rawHeaders || typeof rawHeaders !== 'object' || Array.isArray(rawHeaders)) return clean;
  for (const [k, v] of Object.entries(rawHeaders)) {
    if (!VALID_HEADER_NAME.test(k)) continue;
    const lower = k.toLowerCase();
    if (
      FORBIDDEN_REQ_HEADERS.has(lower) ||
      lower.startsWith('x-forwarded-') ||
      lower.startsWith('proxy-') ||
      lower.startsWith('sec-')
    ) {
      continue;
    }
    const val = String(v);
    if (/[\r\n]/.test(val)) continue;
    clean[k] = val;
  }
  return clean;
}

function sanitizeResponseContentType(rawType) {
  const base = String(rawType || '').split(';')[0].trim().toLowerCase();
  if (base === 'application/json') return 'application/json; charset=utf-8';
  if (base === 'text/event-stream') return 'text/event-stream; charset=utf-8';
  return 'text/plain; charset=utf-8';
}

export function createAppServer() {
  return http.createServer(async (req, res) => {
    try {
      // Block DNS rebinding attacks via Host header validation
      if (!isAllowedHostHeader(req.headers.host)) {
        return sendJson(res, 403, { error: 'Forbidden Host header' });
      }

      const reqUrl = new URL(req.url || '/', `http://${req.headers.host}`);

      // Health check
      if (req.method === 'GET' && reqUrl.pathname === '/api/health') {
        return sendJson(res, 200, { ok: true, proxy: '/api/proxy' });
      }

      // Serve the single-page app with strict security headers
      if (req.method === 'GET' && (reqUrl.pathname === '/' || reqUrl.pathname === '/index.html')) {
        const html = await fs.readFile(INDEX_PATH, 'utf8');
        res.writeHead(200, {
          ...BASE_SECURITY_HEADERS,
          'Content-Security-Policy': HTML_CSP,
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-cache'
        });
        return res.end(html);
      }

      // Explicitly reject cross-origin preflight requests to /api/proxy
      if (req.method === 'OPTIONS' && reqUrl.pathname === '/api/proxy') {
        return sendJson(res, 403, { error: 'Cross-origin proxy access is forbidden' });
      }

      // Streaming CORS-bypass proxy for LLM APIs (hardened against SSRF & CSRF)
      if (req.method === 'POST' && reqUrl.pathname === '/api/proxy') {
        // CSRF protection: enforce same-origin & custom non-simple header
        if (!isAllowedOrigin(req.headers.origin)) {
          return sendJson(res, 403, { error: 'Forbidden cross-origin request' });
        }
        const fetchSite = String(req.headers['sec-fetch-site'] || '').toLowerCase();
        if (fetchSite && fetchSite !== 'same-origin' && fetchSite !== 'none') {
          return sendJson(res, 403, { error: 'Forbidden cross-site request' });
        }
        if (req.headers['x-private-ai-proxy'] !== '1') {
          return sendJson(res, 403, { error: 'Missing required X-Private-AI-Proxy header' });
        }
        const reqContentType = String(req.headers['content-type'] || '').toLowerCase();
        if (!reqContentType.includes('application/json')) {
          return sendJson(res, 415, { error: 'Content-Type must be application/json' });
        }

        const raw = await readBody(req);
        let spec;
        try {
          spec = JSON.parse(raw);
        } catch {
          return sendJson(res, 400, { error: 'Invalid JSON request body' });
        }

        const method = String(spec?.method || 'POST').toUpperCase();
        if (method !== 'GET' && method !== 'POST') {
          return sendJson(res, 405, { error: 'Only GET and POST upstream methods are allowed' });
        }

        let safeTargetUrl;
        try {
          safeTargetUrl = await validateTargetUrl(spec?.url);
        } catch (ssrfErr) {
          return sendJson(res, 403, { error: ssrfErr.message });
        }

        const upstreamHeaders = sanitizeUpstreamHeaders(spec.headers);

        const controller = new AbortController();
        const timeoutTimer = setTimeout(() => controller.abort(), UPSTREAM_TIMEOUT_MS);
        req.on('close', () => controller.abort());

        let upstream;
        try {
          upstream = await fetch(safeTargetUrl, {
            method,
            headers: upstreamHeaders,
            body: method === 'GET' ? undefined : (typeof spec.body === 'string' ? spec.body : undefined),
            redirect: 'error', // Block SSRF via 30x redirects to internal hosts
            signal: controller.signal
          });
        } finally {
          clearTimeout(timeoutTimer);
        }

        const safeContentType = sanitizeResponseContentType(upstream.headers.get('content-type'));
        res.writeHead(upstream.status, {
          ...BASE_SECURITY_HEADERS,
          'Content-Type': safeContentType,
          'Cache-Control': 'no-store',
          'X-Accel-Buffering': 'no'
        });

        if (!upstream.body) {
          return res.end();
        }

        const reader = upstream.body.getReader();
        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            res.write(Buffer.from(value));
          }
        } catch (streamErr) {
          if (streamErr?.name !== 'AbortError') {
            console.error('Proxy stream error:', streamErr);
          }
        } finally {
          res.end();
        }
        return;
      }

      res.writeHead(404, { ...BASE_SECURITY_HEADERS, 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not Found');
    } catch (err) {
      const status = err?.statusCode === 413 ? 413 : 502;
      if (status !== 413) console.error('Server error:', err);
      if (!res.headersSent) {
        sendJson(res, status, { error: status === 413 ? err.message : 'Upstream proxy request failed' });
      } else {
        res.end();
      }
    }
  });
}

// Start server when run directly
const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const server = createAppServer();
  server.listen(PORT, HOST, () => {
    console.log(`Private AI running at http://${HOST}:${PORT}`);
    console.log(`Hardened CORS Proxy available at http://${HOST}:${PORT}/api/proxy`);
  });
}
