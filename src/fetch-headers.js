/*
 * Fetches the headers of a public website.
 *
 * A tool that visits any address it is given can be abused to reach machines
 * inside your own network (server-side request forgery, SSRF). So every
 * address is checked after DNS lookup, the connection is made to the address
 * that was checked, and each redirect goes through the same checks again.
 */
'use strict';
const dns = require('node:dns');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');

const MAX_REDIRECTS = 5;
const TIMEOUT = 8000;

const blocked = new net.BlockList();
for (const [range, bits] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12],
  ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24],
  ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
]) blocked.addSubnet(range, bits, 'ipv4');
// Inside 2000::/3: documentation, and tunnels that can wrap a private IPv4 address.
for (const [range, bits] of [['2001:db8::', 32], ['2001::', 32], ['2002::', 16]]) blocked.addSubnet(range, bits, 'ipv6');
const globalV6 = new net.BlockList();
globalV6.addSubnet('2000::', 3, 'ipv6');

function isPublic(ip) {
  if (net.isIPv4(ip)) return !blocked.check(ip, 'ipv4');
  if (net.isIPv6(ip)) return globalV6.check(ip, 'ipv6') && !blocked.check(ip, 'ipv6');
  return false;
}

function normaliseUrl(input) {
  const text = String(input).trim();
  const url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(text) ? text : `https://${text}`);
  if (!['http:', 'https:'].includes(url.protocol)) throw new Error('Only http and https addresses can be checked.');
  if (url.username || url.password) throw new Error('Remove the username and password from the address.');
  return url;
}

function guardedLookup(hostname, options, callback) {
  dns.lookup(hostname, { ...options, all: true }, (error, addresses) => {
    if (error) return callback(error);
    if (!addresses.length || addresses.some((a) => !isPublic(a.address))) return callback(new Error('That address is on a private network, so it was not visited.'));
    return options.all ? callback(null, addresses) : callback(null, addresses[0].address, addresses[0].family);
  });
}

function requestOnce(url, allowPrivate) {
  return new Promise((resolve, reject) => {
    const host = url.hostname.replace(/^\[|\]$/g, '');
    if (!allowPrivate) {
      if (url.port) return reject(new Error('Only the standard web ports can be checked.'));
      // A literal IP address never goes through the DNS lookup, so check it here.
      if (net.isIP(host) && !isPublic(host)) return reject(new Error('That address is on a private network, so it was not visited.'));
    }
    const client = url.protocol === 'https:' ? https : http;
    const req = client.request(url, {
      method: 'GET',
      agent: false,
      headers: { 'User-Agent': 'header-check', Accept: 'text/html,*/*' },
      ...(allowPrivate ? {} : { lookup: guardedLookup }),
    }, (res) => {
      clearTimeout(timer);
      const headers = [];
      for (let i = 0; i < res.rawHeaders.length; i += 2) headers.push([res.rawHeaders[i].toLowerCase(), res.rawHeaders[i + 1]]);
      resolve({ status: res.statusCode, location: res.headers.location, headers });
      res.destroy(); // the body is never needed
    });
    const timer = setTimeout(() => req.destroy(new Error('The site took too long to answer.')), TIMEOUT);
    req.on('error', (error) => { clearTimeout(timer); reject(error); });
    req.end();
    return undefined;
  });
}

async function fetchHeaders(input, options) {
  const allowPrivate = Boolean(options && options.allowPrivate); // used by the tests only
  let url = normaliseUrl(input);
  for (let i = 0; i <= MAX_REDIRECTS; i += 1) {
    const res = await requestOnce(url, allowPrivate);
    if (res.status >= 300 && res.status < 400 && res.location) {
      url = normaliseUrl(new URL(res.location, url).href);
      continue;
    }
    return { url: url.href, status: res.status, headers: res.headers };
  }
  throw new Error('The site redirected too many times.');
}

module.exports = { fetchHeaders, isPublic, normaliseUrl };
