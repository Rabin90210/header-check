/*
 * Grades the security headers of a web response.
 * Works in the browser (window.HeaderCheck) and in Node (require).
 */
(function (root) {
  'use strict';

  const SIX_MONTHS = 15552000; // seconds
  const GRADES = [[90, 'A'], [80, 'B'], [65, 'C'], [50, 'D'], [35, 'E'], [0, 'F']];

  /*
   * Reads headers pasted from `curl -I` or browser developer tools.
   * With `curl -IL` there is one block per redirect; only the last one counts.
   */
  function parseHeaders(text) {
    let headers = [];
    for (const raw of text.split(/\r?\n/)) {
      const line = raw.trim();
      if (/^HTTP\/\d/i.test(line)) {
        headers = [];
        continue;
      }
      const m = /^([A-Za-z0-9!#$%&'*+.^_`|~-]+):\s*(.*)$/.exec(line);
      if (m) headers.push([m[1].toLowerCase(), m[2].trim()]);
    }
    return headers;
  }

  // One policy per header line or comma. The browser enforces all of them.
  function parsePolicies(values) {
    return values.flatMap((v) => v.split(',')).map((policy) => {
      const directives = new Map();
      for (const part of policy.split(';')) {
        const [name, ...sources] = part.trim().split(/\s+/);
        // Browsers keep the first copy of a repeated directive.
        if (name && !directives.has(name.toLowerCase())) directives.set(name.toLowerCase(), sources);
      }
      return directives;
    }).filter((d) => d.size);
  }

  function scoreScripts(policy) {
    const sources = (policy.get('script-src') || policy.get('default-src') || null);
    if (!sources) return [0.3, 'The policy does not limit scripts: it has no script-src or default-src.'];
    const list = sources.map((s) => s.toLowerCase());
    const pinned = list.some((s) => /^'(nonce-|sha(256|384|512)-)/.test(s));
    // Browsers ignore 'unsafe-inline' when a nonce or hash is present.
    if (list.includes("'unsafe-inline'") && !pinned) return [0.4, "'unsafe-inline' lets injected scripts run, which is what the policy should prevent."];
    // 'strict-dynamic' makes browsers ignore host sources such as https:
    const open = list.find((s) => ['*', 'http:', 'https:', 'data:'].includes(s));
    if (open && !(pinned && list.includes("'strict-dynamic'"))) return [0.4, `Scripts are allowed from almost anywhere (${open}).`];
    if (list.includes("'unsafe-eval'")) return [0.8, "Good, but 'unsafe-eval' still lets text be run as code."];
    return [1, 'Scripts are limited to sources the site has chosen.'];
  }

  function grade(headers, options) {
    const url = (options && options.url) || '';
    const isHttp = /^http:/i.test(url);
    const all = (name) => headers.filter(([n]) => n === name).map(([, v]) => v);
    const first = (name) => all(name)[0] || '';
    const checks = [];
    // share: 1 is a full pass, 0 a fail, anything between is partly right
    const add = (name, weight, share, finding, why, fix) => checks.push({ name, weight, share, finding, why, fix: share < 1 ? fix : '' });

    if (url) {
      add('HTTPS', 20, isHttp ? 0 : 1, isHttp ? 'The page loads over plain HTTP.' : 'The page loads over HTTPS.',
        'Without HTTPS, anyone on the same network can read or change the page.',
        'Get a free certificate (for example from Let\'s Encrypt) and redirect all HTTP traffic to HTTPS.');
    }

    if (!isHttp) {
      const value = first('strict-transport-security');
      const age = /(?:^|;)\s*max-age\s*=\s*"?(\d+)/i.exec(value);
      const seconds = age ? Number(age[1]) : 0;
      const days = Math.round(seconds / 86400);
      add('Strict-Transport-Security', 20, seconds >= SIX_MONTHS ? 1 : seconds > 0 ? 0.5 : 0,
        !value ? 'Missing.' : seconds ? `Browsers will insist on HTTPS for ${days.toLocaleString('en')} day${days === 1 ? '' : 's'}.` : 'Present, but max-age is zero or missing, so it does nothing.',
        'Tells browsers to always use HTTPS, so an attacker cannot downgrade the first request.',
        'Strict-Transport-Security: max-age=31536000; includeSubDomains');
    }

    const policies = parsePolicies(all('content-security-policy'));
    if (policies.length) {
      const [share, text] = policies.map(scoreScripts).sort((a, b) => b[0] - a[0])[0];
      add('Content-Security-Policy', 25, share, text, 'Limits which scripts can run, which blunts cross-site scripting.', "Start from: Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'none'");
    } else {
      const trial = all('content-security-policy-report-only').length > 0;
      add('Content-Security-Policy', 25, 0, trial ? 'Report-only: problems are logged but nothing is blocked.' : 'Missing.', 'Limits which scripts can run, which blunts cross-site scripting.', "Start from: Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'none'");
    }

    const ancestors = policies.map((p) => p.get('frame-ancestors')).filter(Boolean);
    const frameOption = first('x-frame-options').toUpperCase();
    const safeAncestors = ancestors.some((s) => !s.some((x) => ['*', 'http:', 'https:'].includes(x.toLowerCase())));
    // When frame-ancestors is present, browsers ignore X-Frame-Options.
    const framed = ancestors.length ? safeAncestors : ['DENY', 'SAMEORIGIN'].includes(frameOption);
    add('Clickjacking protection', 15, framed ? 1 : 0,
      framed ? `Set with ${ancestors.length ? 'frame-ancestors' : 'X-Frame-Options'}.` : ancestors.length ? 'frame-ancestors allows any site.' : frameOption ? `X-Frame-Options has a value browsers ignore: ${frameOption}.` : 'Missing.',
      'Stops other sites from loading this one in a hidden frame and tricking people into clicking it.',
      "Content-Security-Policy: frame-ancestors 'self'  (add it to your existing policy)");

    const sniff = first('x-content-type-options').toLowerCase() === 'nosniff';
    add('X-Content-Type-Options', 15, sniff ? 1 : 0, sniff ? 'Set to nosniff.' : 'Missing or not set to nosniff.',
      'Stops browsers from guessing that an uploaded file is a script.', 'X-Content-Type-Options: nosniff');

    const referrer = first('referrer-policy').toLowerCase().split(',').pop().trim();
    const leaky = referrer === 'unsafe-url' ? 0 : ['', 'no-referrer-when-downgrade'].includes(referrer) ? 0.5 : 1;
    add('Referrer-Policy', 10, leaky,
      !referrer ? 'Missing. Modern browsers use a safe default, older ones may not.' : `Set to ${referrer}.`,
      'Controls how much of the page address is sent to other sites. Addresses can contain private details.',
      'Referrer-Policy: strict-origin-when-cross-origin');

    const permissions = first('permissions-policy');
    add('Permissions-Policy', 5, permissions ? 1 : 0, permissions ? 'Present.' : 'Missing.',
      'Turns off features the site does not need, such as the camera and location.', 'Permissions-Policy: camera=(), microphone=(), geolocation=()');

    const cookies = all('set-cookie');
    if (cookies.length) {
      const weak = cookies.map((c) => {
        const flags = c.split(';').slice(1).map((f) => f.trim().toLowerCase());
        const missing = [];
        if (!flags.includes('secure')) missing.push('Secure');
        if (!flags.includes('httponly')) missing.push('HttpOnly');
        if (!flags.some((f) => f.startsWith('samesite='))) missing.push('SameSite');
        return { name: c.split('=')[0].trim(), missing };
      }).filter((c) => c.missing.length);
      add('Cookie flags', 10, 1 - weak.length / cookies.length,
        weak.length ? weak.map((c) => `${c.name} lacks ${c.missing.join(', ')}`).join('; ') + '.' : 'Every cookie has Secure, HttpOnly and SameSite.',
        'Keeps login cookies away from scripts, plain HTTP and requests made by other sites.',
        'Set-Cookie: name=value; Secure; HttpOnly; SameSite=Lax  (leave out HttpOnly only if a script must read the cookie)');
    }

    const banner = [first('server'), first('x-powered-by'), first('x-aspnet-version')].filter((v) => /\d/.test(v));
    add('Software versions hidden', 5, banner.length ? 0 : 1, banner.length ? `The response reveals: ${banner.join(', ')}.` : 'No version numbers in the headers.',
      'A version number tells an attacker which known flaws to try first.', 'Turn off version banners, for example server_tokens off; in Nginx.');

    const total = checks.reduce((sum, c) => sum + c.weight, 0);
    const score = Math.round((checks.reduce((sum, c) => sum + c.weight * c.share, 0) / total) * 100);
    // Other headers cannot make up for a page anyone on the network can alter.
    const letter = isHttp ? 'F' : GRADES.find(([min]) => score >= min)[1];
    return { score, letter, checks };
  }

  const api = { parseHeaders, grade };
  root.HeaderCheck = Object.assign(root.HeaderCheck || {}, api);
  if (typeof module !== 'undefined') module.exports = api;
})(typeof window !== 'undefined' ? window : globalThis);
