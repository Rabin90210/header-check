/* Local web server: the page plus one API route. Listens on this computer only. */
'use strict';
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { fetchHeaders } = require('./src/fetch-headers.js');

const PORT = Number(process.env.PORT) || 8080;
// Only these files are served, so a crafted path cannot reach anything else.
const FILES = {
  '/': ['index.html', 'text/html'],
  '/styles.css': ['styles.css', 'text/css'],
  '/src/grade.js': ['src/grade.js', 'text/javascript'],
  '/src/app.js': ['src/app.js', 'text/javascript'],
};
const HEADERS = {
  'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self'; img-src data:; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
};

const server = http.createServer(async (req, res) => {
  const send = (status, type, body) => {
    res.writeHead(status, { ...HEADERS, 'Content-Type': `${type}; charset=utf-8`, 'Cache-Control': 'no-store' });
    res.end(body);
  };
  const json = (status, data) => send(status, 'application/json', JSON.stringify(data));

  // Refuse other host names and other sites, so a web page cannot drive this tool.
  const port = server.address().port;
  if (![`localhost:${port}`, `127.0.0.1:${port}`].includes(req.headers.host)) return json(403, { error: 'Wrong host.' });
  const site = req.headers['sec-fetch-site'];
  if (site && !['same-origin', 'none'].includes(site)) return json(403, { error: 'Requests from other sites are refused.' });
  if (req.method !== 'GET') return json(405, { error: 'Only GET is supported.' });

  const { pathname, searchParams } = new URL(req.url, 'http://localhost');
  if (pathname === '/api/check') {
    try {
      return json(200, await fetchHeaders(searchParams.get('url') || ''));
    } catch (error) {
      const text = { ENOTFOUND: 'That site could not be found. Check the spelling.', ECONNREFUSED: 'The site refused the connection.', ERR_INVALID_URL: 'That is not a valid web address.' }[error.code] || error.message;
      return json(400, { error: text });
    }
  }
  if (!Object.hasOwn(FILES, pathname)) return json(404, { error: 'Not found.' });
  const [file, type] = FILES[pathname];
  return send(200, type, fs.readFileSync(path.join(__dirname, file)));
});

if (require.main === module) {
  server.listen(PORT, '127.0.0.1', () => console.log(`Header Check is running at http://localhost:${PORT}`));
}
module.exports = server;
