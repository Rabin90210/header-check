'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { parseHeaders, grade } = require('../src/grade.js');

const GOOD = `HTTP/2 200
strict-transport-security: max-age=31536000; includeSubDomains
content-security-policy: default-src 'self'; frame-ancestors 'none'
x-content-type-options: nosniff
referrer-policy: no-referrer
permissions-policy: camera=()
set-cookie: id=1; Secure; HttpOnly; SameSite=Lax
server: nginx`;
const share = (text, name, options) => grade(parseHeaders(text), options).checks.find((c) => c.name === name).share;

test('a well configured site gets an A and full marks', () => {
  const r = grade(parseHeaders(GOOD), { url: 'https://example.com' });
  assert.deepEqual([r.letter, r.score], ['A', 100]);
});
test('a site with no security headers gets an F', () => {
  assert.equal(grade(parseHeaders('HTTP/1.1 200 OK\nserver: nginx/1.18.0')).letter, 'F');
});
test('plain HTTP is always an F', () => {
  assert.equal(grade(parseHeaders(GOOD), { url: 'http://example.com' }).letter, 'F');
});
test('only the last response in a redirect chain counts', () => {
  assert.deepEqual(parseHeaders('HTTP/1.1 301 Moved\nserver: a\n\nHTTP/2 200\nserver: b'), [['server', 'b']]);
});
test('unsafe-inline loses marks unless a nonce cancels it', () => {
  assert.equal(share("content-security-policy: script-src 'self' 'unsafe-inline'", 'Content-Security-Policy'), 0.4);
  assert.equal(share("content-security-policy: script-src 'nonce-abc' 'unsafe-inline'", 'Content-Security-Policy'), 1);
});
test('a report-only policy earns nothing', () => {
  assert.equal(share("content-security-policy-report-only: default-src 'self'", 'Content-Security-Policy'), 0);
});
test('frame-ancestors overrides X-Frame-Options, as in browsers', () => {
  assert.equal(share('x-frame-options: DENY', 'Clickjacking protection'), 1);
  assert.equal(share('x-frame-options: DENY\ncontent-security-policy: frame-ancestors *', 'Clickjacking protection'), 0);
});
test('short or zero HSTS is not a full pass', () => {
  assert.equal(share('strict-transport-security: max-age=300', 'Strict-Transport-Security'), 0.5);
  assert.equal(share('strict-transport-security: max-age=0', 'Strict-Transport-Security'), 0);
});
test('names the flags each cookie lacks', () => {
  const c = grade(parseHeaders('set-cookie: a=1; Secure\nset-cookie: b=2; Secure; HttpOnly; SameSite=Strict')).checks.find((x) => x.name === 'Cookie flags');
  assert.equal(c.share, 0.5);
  assert.match(c.finding, /a lacks HttpOnly, SameSite/);
});
