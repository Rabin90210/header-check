# Header Check

Grades a website's security headers from A to F and shows how to fix each problem.

![A failing grade with a list of missing headers and fixes](docs/screenshot.png)

## Try it

**[Open the live demo](https://rabin90210.github.io/header-check/)** and paste headers from `curl -sIL https://example.com`.

To check a site by its address, run it on your own computer. It needs Node.js 20 or later and has nothing to install.

```bash
npm start                      # then open http://localhost:8080
npm run check -- example.com   # or use it in the terminal
```

The demo cannot fetch sites itself, because browsers do not let one site read another site's headers.

## What it checks

| Check | Points |
|---|---|
| Content-Security-Policy limits scripts | 25 |
| HTTPS (when the address is known) | 20 |
| Strict-Transport-Security lasts at least 180 days | 20 |
| Clickjacking protection | 15 |
| X-Content-Type-Options | 15 |
| Referrer-Policy | 10 |
| Cookie flags (when cookies are set) | 10 |
| Permissions-Policy | 5 |
| Software versions hidden | 5 |

The score is the share of available points. A is 90 or more, B 80, C 65, D 50, E 35. A page on plain HTTP always gets an F. The weights are a judgement about which headers matter most, not an official standard.

## Security decisions

A tool that visits any address it is given can be used to reach private machines. This is called server-side request forgery (SSRF).

- Private, local and reserved addresses are refused, including cloud metadata at `169.254.169.254`.
- The check runs on the result of the DNS lookup, and the connection uses that same result, so a name cannot change its address between the check and the visit.
- Every redirect is checked again.
- The server listens only on this computer, serves a fixed list of files, and refuses requests from other websites.

## Limitations

- It looks at one page. Other pages on the same site may send different headers.
- Policies set in HTML `<meta>` tags are not seen.
- Good headers do not prove that a site is secure.

## Tests

```bash
npm test
```

## License

MIT
