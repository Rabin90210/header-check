#!/usr/bin/env node
'use strict';
const { fetchHeaders } = require('./src/fetch-headers.js');
const { grade } = require('./src/grade.js');

(async () => {
  const target = process.argv[2];
  if (!target) {
    console.error('Usage: npm run check -- example.com');
    process.exit(2);
  }
  try {
    const { url, headers } = await fetchHeaders(target);
    const result = grade(headers, { url });
    console.log(`${url}\nGrade ${result.letter} (${result.score}/100)\n`);
    for (const c of result.checks) {
      console.log(`${c.share === 1 ? 'PASS' : c.share > 0 ? 'PART' : 'FAIL'}  ${c.name}: ${c.finding}`);
      if (c.fix) console.log(`      Fix: ${c.fix}`);
    }
  } catch (error) {
    console.error(error.message);
    process.exit(1);
  }
})();
