/* The page. The URL box needs the local server; pasting headers works anywhere. */
(function () {
  'use strict';

  const { parseHeaders, grade } = window.HeaderCheck;
  const $ = (id) => document.getElementById(id);
  const SVG = 'http://www.w3.org/2000/svg';
  // Different shapes as well as colors, so color is never the only signal.
  const ICONS = { good: 'M3 9l4 4 8-9', warn: 'M9 2v8M9 14v1', bad: 'M4 4l10 10M14 4L4 14' };

  // Untrusted text is only ever added as text, never as HTML.
  function el(tag, props, ...children) {
    const node = document.createElement(tag);
    Object.assign(node, props);
    node.append(...children);
    return node;
  }

  function icon(kind, label) {
    const svg = document.createElementNS(SVG, 'svg');
    const path = document.createElementNS(SVG, 'path');
    for (const [k, v] of Object.entries({ viewBox: '0 0 18 18', class: `icon ${kind}`, role: 'img', 'aria-label': label })) svg.setAttribute(k, v);
    for (const [k, v] of Object.entries({ d: ICONS[kind], fill: 'none', stroke: 'currentColor', 'stroke-width': '2.5', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' })) path.setAttribute(k, v);
    svg.append(path);
    return svg;
  }

  const SAMPLES = {
    weak: `HTTP/1.1 200 OK
Server: nginx/1.18.0
X-Powered-By: PHP/7.4.3
Set-Cookie: session=abc123; Path=/
Strict-Transport-Security: max-age=86400
Content-Security-Policy: default-src * 'unsafe-inline'`,
    strong: `HTTP/2 200
server: nginx
strict-transport-security: max-age=31536000; includeSubDomains
content-security-policy: default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'
x-content-type-options: nosniff
referrer-policy: strict-origin-when-cross-origin
permissions-policy: camera=(), microphone=(), geolocation=()
set-cookie: session=abc123; Path=/; Secure; HttpOnly; SameSite=Lax`,
  };
  const SUMMARY = { A: 'Strong protection.', B: 'Good, with a few gaps.', C: 'Some protection, with clear gaps.', D: 'Weak protection.', E: 'Very little protection.', F: 'Almost no protection.' };

  function showError(text) {
    $('error').textContent = text;
    $('error').hidden = !text;
    if (text) $('result').hidden = true;
  }

  function show(headers, url) {
    showError('');
    const result = grade(headers, { url });
    const tone = 'AB'.includes(result.letter) ? 'good' : 'CD'.includes(result.letter) ? 'warn' : 'bad';
    const order = [...result.checks].sort((a, b) => a.share - b.share || b.weight - a.weight);
    $('result').replaceChildren(
      el('div', { className: 'result' },
        el('div', { className: `grade ${tone === 'warn' ? '' : tone}`, textContent: result.letter }),
        el('div', {}, el('h2', { textContent: SUMMARY[result.letter] }), el('p', { className: 'muted', textContent: `${result.score} out of 100${url ? ` for ${url}` : ''}` }))),
      el('ul', { className: 'list' }, ...order.map((c) => {
        const [kind, label] = c.share === 1 ? ['good', 'Passed'] : c.share > 0 ? ['warn', 'Partly right'] : ['bad', 'Failed'];
        const text = el('div', {}, el('strong', { textContent: c.name }), el('p', { textContent: c.finding }));
        if (c.fix) text.append(el('p', { className: 'muted', textContent: c.why }), el('code', { textContent: c.fix }));
        return el('li', {}, icon(kind, label), text);
      })));
    $('result').hidden = false;
  }

  $('paste-form').addEventListener('submit', (e) => {
    e.preventDefault();
    const headers = parseHeaders($('headers').value);
    if (!headers.length) showError('No headers found. Each line should look like "name: value".');
    else show(headers, '');
  });
  for (const button of document.querySelectorAll('[data-sample]')) {
    button.addEventListener('click', () => {
      $('headers').value = SAMPLES[button.dataset.sample];
      show(parseHeaders($('headers').value), '');
    });
  }

  $('url-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    $('go').disabled = true;
    $('go').textContent = 'Checking…';
    try {
      const response = await fetch(`api/check?url=${encodeURIComponent($('url').value)}`);
      const data = await response.json();
      if (response.ok) show(data.headers, data.url);
      else showError(data.error);
    } catch (error) {
      showError('The local server did not answer. Is it still running?');
    }
    $('go').disabled = false;
    $('go').textContent = 'Check site';
  });

  // Browsers do not let a page read another site's headers, so the URL box
  // only appears when the page is served by server.js on this computer.
  if (location.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(location.hostname)) {
    $('url-form').hidden = false;
  } else {
    $('paste').open = true;
    $('headers').value = SAMPLES.weak;
    show(parseHeaders(SAMPLES.weak), '');
  }
}());
