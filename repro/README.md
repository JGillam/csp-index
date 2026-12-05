# Repro: `'strict-dynamic'` without a nonce, and `style-src` nonces

This is the evidence behind the 0.3.1 changes to rule 7 and the style rubric (`PROPOSAL.md`, Section 13). It serves one page per policy and reads what the browser did from the server's request log, so it needs no browser driver and works the same way in any engine.

- `server.py` serves `http://localhost:8000/page/<case>` with that case's policy in an enforced `Content-Security-Policy` header. The same handler listens on `:8001` (an allowed cross-origin host, `H`) and `:8002` (a host no policy lists, `U`), both reached as `127.0.0.1`.
- A line `FETCH <case>/<name>` means the browser requested that script or stylesheet. CSP blocks a disallowed request before it is sent, so a missing line means blocked.
- A line `HIT <case>/<name>` means the code ran, or the CSS applied, and fired its beacon (an image request; no case restricts `img-src`).

```bash
./run.sh chromium
```

```bash
PYTHON=python3.12 ./run.sh webkit
```

## Cases

| Case | Policy |
|---|---|
| S1 | `script-src 'self' H` (control: a plain allowlist) |
| S2 | `script-src 'strict-dynamic' 'self' H` |
| S3 | `script-src 'strict-dynamic' 'unsafe-inline' http: https:` (the backward-compatible recipe, nonce missing) |
| S4 | `script-src 'nonce-N' 'strict-dynamic' 'self' H` (control: the recipe working) |
| S5 | `script-src 'nonce-abc123' 'strict-dynamic' 'unsafe-inline' 'self' H` (a nonce that fails rule 8) |
| S6 | `default-src 'strict-dynamic' 'self' H; img-src *` |
| S7 | `script-src 'none'; script-src-attr 'strict-dynamic' 'unsafe-inline'` (where the engines differ) |
| S8 | `script-src 'nonce-' 'strict-dynamic' 'unsafe-inline' http: https:` (an empty, malformed nonce) |
| Y1 | `style-src 'self'` |
| Y2 | `style-src 'self' 'nonce-N'` |
| Y3 | `style-src 'nonce-N'` |

Script pages probe a same-origin file, a file from `H`, an inline script with no nonce, an inline event handler, and an inline script carrying the page's nonce (`abc123` in S5) that then inserts a script from `U` with `createElement`. Style pages probe a same-origin sheet, a sheet from `U`, a sheet from `U` carrying the nonce, a `<style>` without and with the nonce, and a `style=` attribute.

## Results

Chromium 158.0.8127.88 and WebKitGTK 2.52.6, December 2026. The two engines gave identical results on every case except S7, where WebKit runs the event handler: it does not recognise `'strict-dynamic'` in `script-src-attr`, so the `'unsafe-inline'` there stays live. Firefox was not run (see `PROPOSAL.md`, Section 13, for the Gecko source).

```
S1  FETCH self, allowlisted-host        HIT self-ran, allowlisted-host-ran
S2  (nothing)
S3  (nothing)
S4  FETCH dynamic-unlisted              HIT inline-with-nonce, dynamic-unlisted-ran
S5  FETCH dynamic-unlisted              HIT inline-with-nonce, dynamic-unlisted-ran
S6  (nothing)
S7  Chromium: (nothing)    WebKit: HIT event-handler
S8  (nothing)
Y1  FETCH self.css                      HIT self-applied
Y2  FETCH self.css, nonced-unlisted-host.css
    HIT self-applied, nonced-unlisted-host-applied, inline-style-with-nonce
Y3  FETCH nonced-unlisted-host.css      HIT nonced-unlisted-host-applied, inline-style-with-nonce
```
