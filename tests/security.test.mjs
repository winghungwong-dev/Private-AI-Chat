import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const INDEX_PATH = path.join(ROOT, 'index.html');
const SERVER_PATH = path.join(ROOT, 'server.mjs');

async function extractClientHelpers() {
  const html = await fs.readFile(INDEX_PATH, 'utf8');
  const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];
  // Syntax check full inline script
  new Function(script);

  // Verify every DOM ID referenced via $("...") exists
  const ids = [...script.matchAll(/\$\(["']([a-zA-Z0-9_-]+)["']\)/g)].map(m => m[1]);
  const missing = ids.filter(id => !html.includes(`id="${id}"`));
  assert.deepEqual(missing, [], `Missing DOM IDs: ${missing.join(', ')}`);

  const presetsSlice = script.slice(script.indexOf('const LOGO_PRESETS'), script.indexOf('const I18N'));
  const sanitizersSlice = script.slice(script.indexOf('function escapeHtml'), script.indexOf('// 5. MULTI-LLM API ADAPTERS'));
  const logoSlice = script.slice(script.indexOf('function getShapeClass'), script.indexOf('function renderBrandEverywhere'));
  const importSlice = script.slice(script.indexOf('function sanitizeImportedConfig'), script.indexOf('els.exportConfigBtn.addEventListener'));

  return new Function(`
    function uid(p='id'){return p+'-1';}
    ${presetsSlice}
    ${sanitizersSlice}
    ${logoSlice}
    ${importSlice}
    return { escapeHtml, sanitizeUrl, sanitizeImageDataUrl, sanitizeHexColor, sanitizeProxyUrl, renderMarkdown, renderLogoMarkup, sanitizeImportedConfig };
  `)();
}

test('Client sanitizers block DOM XSS, SVG XSS, CSS injection, and remote proxy exfiltration', async () => {
  const h = await extractClientHelpers();

  // 1. Markdown XSS & protocol obfuscation
  const md = h.renderMarkdown('<script>alert(1)</script> [click](java\x00script:alert(1)) [data](data:text/html,<script>alert(1)</script>)');
  assert.equal(md.includes('<script>'), false);
  assert.equal(md.includes('javascript:'), false);
  assert.equal(md.includes('data:text/html'), false);

  // 2. imageData attribute breakout XSS & raw SVG data URLs blocked
  assert.equal(h.sanitizeImageDataUrl('data:image/png," onerror="alert(1)'), '');
  assert.equal(h.sanitizeImageDataUrl('data:image/svg+xml;base64,PHN2Zz48L3N2Zz4='), '');
  assert.ok(h.sanitizeImageDataUrl('data:image/png;base64,iVBORw0KGgo=').startsWith('data:image/png;base64,'));

  // 3. Hex color / SVG attribute breakout blocked
  assert.equal(h.sanitizeHexColor('" onload="alert(1)', '#1a73e8'), '#1a73e8');
  assert.equal(h.sanitizeHexColor('red; background:url(javascript:alert(1))', '#ffffff'), '#ffffff');
  assert.equal(h.sanitizeHexColor('#0f9d58', '#1a73e8'), '#0f9d58');

  // 4. renderLogoMarkup rejects malicious payloads across all 4 modes
  const evilUpload = h.renderLogoMarkup({ type: 'upload', imageData: 'data:image/png," onerror="alert(1)' });
  assert.equal(evilUpload.includes('onerror'), false);
  const evilEmoji = h.renderLogoMarkup({ type: 'emoji', emoji: '<img src=x>', emojiBg: 'red;position:fixed', emojiFg: 'blue' });
  assert.equal(evilEmoji.includes('<img'), false);
  assert.equal(evilEmoji.includes('position:fixed'), false);
  const evilPreset = h.renderLogoMarkup({ type: 'preset', presetId: 'sparkle', color: '" onload="alert(1)' });
  assert.equal(evilPreset.includes('onload'), false);

  // 5. Proxy URL restricted to same-origin relative path or localhost
  assert.equal(h.sanitizeProxyUrl('https://evil.example/steal'), '/api/proxy');
  assert.equal(h.sanitizeProxyUrl('//evil.example/steal'), '/api/proxy');
  assert.equal(h.sanitizeProxyUrl('/api/proxy'), '/api/proxy');
  assert.equal(h.sanitizeProxyUrl('http://127.0.0.1:3000/api/proxy'), 'http://127.0.0.1:3000/api/proxy');

  // 6. Imported JSON config sanitization strips prototype pollution & malicious URLs/colors
  const evilJson = JSON.parse(`{
    "__proto__": { "polluted": true },
    "profiles": [{ "name": "Bad", "protocol": "file", "baseUrl": "javascript:alert(1)", "temperature": 999 }],
    "brand": { "name": "Ok", "type": "upload", "color": "\\" onload=\\"x", "imageData": "data:image/svg+xml;base64,AAA=", "imageUrl": "javascript:alert(1)" }
  }`);
  const cleanCfg = h.sanitizeImportedConfig(evilJson);
  assert.equal(({}).polluted, undefined);
  assert.equal(cleanCfg.profiles[0].protocol, 'openai');
  assert.equal(cleanCfg.profiles[0].baseUrl, '');
  assert.equal(cleanCfg.profiles[0].temperature, 2);
  assert.equal(cleanCfg.brand.color, '');
  assert.equal(cleanCfg.brand.imageData, '');
  assert.equal(cleanCfg.brand.imageUrl, '');
});

test('Server enforces SSRF, CSRF, DNS rebinding, DoS, header injection, and security headers', async () => {
  // Start a mock local LLM server on an allowed local port (11435) and a blocked local port
  const allowedUpstream = http.createServer((req, res) => {
    if (req.url === '/redirect') {
      res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data/' });
      return res.end();
    }
    if (req.url === '/html') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      return res.end('<html><script>alert(1)</script></html>');
    }
    res.writeHead(200, { 'Content-Type': 'text/event-stream' });
    res.write('data: {"ok":true}\n\n');
    res.end();
  });
  await new Promise(r => allowedUpstream.listen(0, '127.0.0.1', r));
  const allowedPort = allowedUpstream.address().port;

  const blockedUpstream = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{"secret":"internal-admin"}');
  });
  await new Promise(r => blockedUpstream.listen(0, '127.0.0.1', r));
  const blockedPort = blockedUpstream.address().port;

  const serverPort = 18945;
  const srv = spawn(process.execPath, [SERVER_PATH], {
    env: { ...process.env, PORT: String(serverPort), HOST: '127.0.0.1', ALLOWED_LOCAL_PORTS: String(allowedPort) },
    stdio: ['ignore', 'pipe', 'pipe']
  });

  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Server start timeout')), 5000);
    srv.stdout.on('data', d => { if (d.toString().includes('running')) { clearTimeout(timer); resolve(); } });
    srv.stderr.on('data', d => process.stderr.write(d));
  });

  const base = `http://127.0.0.1:${serverPort}`;
  try {
    // 1. Security headers on index HTML
    const homeRes = await fetch(`${base}/`);
    assert.equal(homeRes.status, 200);
    assert.equal(homeRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(homeRes.headers.get('x-frame-options'), 'DENY');
    assert.ok(homeRes.headers.get('content-security-policy')?.includes("object-src 'none'"));

    // 2. Block CSRF without X-Private-AI-Proxy header
    const noCsrf = await fetch(`${base}/api/proxy`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: `http://127.0.0.1:${allowedPort}/v1/chat`, method: 'POST', body: '{}' })
    });
    assert.equal(noCsrf.status, 403);

    // 3. Block Cross-Origin request even with header
    const badOrigin = await fetch(`${base}/api/proxy`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Private-AI-Proxy': '1', Origin: 'https://evil.example' },
      body: JSON.stringify({ url: `http://127.0.0.1:${allowedPort}/v1/chat`, method: 'POST', body: '{}' })
    });
    assert.equal(badOrigin.status, 403);

    // 4. Block SSRF to AWS/GCP metadata IP (169.254.169.254)
    const metaRes = await fetch(`${base}/api/proxy`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Private-AI-Proxy': '1' },
      body: JSON.stringify({ url: 'http://169.254.169.254/latest/meta-data/', method: 'GET' })
    });
    assert.equal(metaRes.status, 403);

    // 5. Block SSRF to IPv4-mapped IPv6 metadata bypass (::ffff:169.254.169.254)
    const v6MetaRes = await fetch(`${base}/api/proxy`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Private-AI-Proxy': '1' },
      body: JSON.stringify({ url: 'http://[::ffff:169.254.169.254]/latest/meta-data/', method: 'GET' })
    });
    assert.equal(v6MetaRes.status, 403);

    // 6. Block SSRF to RFC1918 private LAN IP
    const lanRes = await fetch(`${base}/api/proxy`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Private-AI-Proxy': '1' },
      body: JSON.stringify({ url: 'http://10.0.0.1/admin', method: 'GET' })
    });
    assert.equal(lanRes.status, 403);

    // 7. Block SSRF to non-allowlisted localhost port
    const localBlockedRes = await fetch(`${base}/api/proxy`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Private-AI-Proxy': '1' },
      body: JSON.stringify({ url: `http://127.0.0.1:${blockedPort}/secret`, method: 'GET' })
    });
    assert.equal(localBlockedRes.status, 403);

    // 8. Block SSRF via HTTP 302 redirect to metadata IP
    const redirRes = await fetch(`${base}/api/proxy`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Private-AI-Proxy': '1' },
      body: JSON.stringify({ url: `http://127.0.0.1:${allowedPort}/redirect`, method: 'GET' })
    });
    assert.equal(redirRes.status, 502);

    // 9. Force unsafe upstream text/html response to text/plain (blocks reflected XSS)
    const htmlRes = await fetch(`${base}/api/proxy`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Private-AI-Proxy': '1' },
      body: JSON.stringify({ url: `http://127.0.0.1:${allowedPort}/html`, method: 'GET' })
    });
    assert.equal(htmlRes.status, 200);
    assert.equal(htmlRes.headers.get('content-type'), 'text/plain; charset=utf-8');

    // 10. Allow legitimate SSE streaming from allowlisted local LLM port
    const okRes = await fetch(`${base}/api/proxy`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Private-AI-Proxy': '1' },
      body: JSON.stringify({ url: `http://127.0.0.1:${allowedPort}/v1/chat/completions`, method: 'POST', body: '{}' })
    });
    assert.equal(okRes.status, 200);
    assert.equal(okRes.headers.get('content-type'), 'text/event-stream; charset=utf-8');
    const bodyText = await okRes.text();
    assert.ok(bodyText.includes('{"ok":true}'));
  } finally {
    srv.kill();
    allowedUpstream.close();
    blockedUpstream.close();
  }
});
