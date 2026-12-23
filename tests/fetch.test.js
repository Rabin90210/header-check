'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { fetchHeaders, isPublic, normaliseUrl } = require('../src/fetch-headers.js');
const app = require('../server.js');

const listen = (server) => new Promise((resolve) => { server.listen(0, '127.0.0.1', () => resolve(server.address().port)); });
const get = (port, path, headers) => new Promise((resolve, reject) => {
  http.get({ port, path, host: '127.0.0.1', headers }, (res) => {
    let body = '';
    res.on('data', (d) => { body += d; }).on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
  }).on('error', reject);
});

test('knows public addresses from private ones', () => {
  for (const ip of ['8.8.8.8', '2606:4700::1111']) assert.equal(isPublic(ip), true, ip);
  for (const ip of ['127.0.0.1', '10.1.2.3', '172.20.0.1', '192.168.1.1', '169.254.169.254', '0.0.0.0', '::1', 'fe80::1', 'fd00::1', '::ffff:127.0.0.1', '2002:7f00:1::']) assert.equal(isPublic(ip), false, ip);
});
test('refuses private targets, including unusual spellings', async () => {
  for (const url of ['http://127.0.0.1', 'http://2130706433', 'http://0x7f.1', 'http://[::1]', 'http://localhost', 'http://169.254.169.254/latest']) {
    await assert.rejects(fetchHeaders(url), /private network/, url);
  }
});
test('refuses other schemes, ports and embedded passwords', async () => {
  assert.throws(() => normaliseUrl('file:///etc/passwd'));
  assert.throws(() => normaliseUrl('https://user:pw@example.com'));
  await assert.rejects(fetchHeaders('http://example.com:22'), /standard web ports/);
});
test('follows redirects and keeps repeated headers', async () => {
  const site = http.createServer((req, res) => {
    if (req.url === '/') { res.writeHead(302, { Location: '/home' }); res.end(); return; }
    if (req.url === '/loop') { res.writeHead(302, { Location: '/loop' }); res.end(); return; }
    res.writeHead(200, { 'Set-Cookie': ['a=1', 'b=2'] });
    res.end('hi');
  });
  const port = await listen(site);
  const r = await fetchHeaders(`http://127.0.0.1:${port}/`, { allowPrivate: true });
  assert.match(r.url, /\/home$/);
  assert.equal(r.headers.filter(([n]) => n === 'set-cookie').length, 2);
  await assert.rejects(fetchHeaders(`http://127.0.0.1:${port}/loop`, { allowPrivate: true }), /too many times/);
  site.close();
});
test('the local server serves only its own page to its own page', async () => {
  const port = await listen(app);
  const page = await get(port, '/');
  assert.equal(page.status, 200);
  assert.match(page.headers['content-security-policy'], /default-src 'none'/);
  assert.equal((await get(port, '/server.js')).status, 404);
  assert.equal((await get(port, '/', { Host: 'evil.example' })).status, 403);
  assert.equal((await get(port, '/api/check?url=example.com', { 'Sec-Fetch-Site': 'cross-site' })).status, 403);
  assert.match((await get(port, '/api/check?url=http://127.0.0.1')).body, /private network/);
  app.close();
});
