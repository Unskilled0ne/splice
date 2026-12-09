> **Moved.** This guard is now `splice` in [appsec-gates](https://github.com/Unskilled0ne/appsec-gates), alongside the other application-security guards and an AST scanner. This repository is archived.

# splice

**CR/LF rejected in HTTP header values — response splitting / header injection proven blocked both ways in CI.**

Reflect a user value into a response header — a redirect `Location`, a
`Set-Cookie`, a language echoed into a custom header — and if the value can carry
CR/LF, an attacker takes over the response. `en\r\nSet-Cookie: session=attacker`
smuggles a whole extra header; `en\r\n\r\n<html>…` ends the headers early and
writes an attacker-controlled body (HTTP response splitting). `splice` shows both
happening with a naive setter, then shows control-character rejection closing
them — on every push.

```
set_header_unsafe("Content-Language", "en\r\nSet-Cookie: session=attacker")
    ─► attacker Set-Cookie appears on the wire        → HEADER INJECTION (the risk)
set_header_unsafe("Content-Language", "en\r\n\r\n<html>phishing</html>")
    ─► injected body in the response                  → RESPONSE SPLITTING (the risk)
set_header_safe(  …either payload…)                    ─► ValueError, header left unset  → BLOCKED
set_header_safe(  "Content-Language", "en-US")         ─► one clean header line           → OK
```

## How it works

[`splice.py`](splice.py):

- **`set_header_safe(headers, name, value)`** — raises `ValueError` if the value
  contains CR, LF, NUL or any other control character (`ord < 0x20`), so nothing
  is stored; otherwise sets the header.
- **`render(headers)`** — serializes headers as a server writes them
  (`name: value\r\n`), used by the test to show the injected bytes on the wire.
- **`set_header_unsafe`** — stores the value verbatim, included only to
  demonstrate the injection.

## Run it

Requires Docker.

```bash
bash tests/run_split.sh
```

Expected tail:

```
 splice response splitting: 9 passed, 0 failed
```

## Layout

```
splice.py            set_header_safe (control-char rejection) + render + set_header_unsafe (the demo)
tests/test_splice.py the two-way proof (CRLF injects a header / splits the body, then rejected; benign accepted)
tests/run_split.sh   runs it in a pinned Python image
.github/workflows/   CI: the response-splitting proof + shellcheck
```

## Limits (what this does and does not prove)

- **Modern servers block this at the framework level — don't rely on that alone.**
  Python's `http.client`/WSGI and most servers now reject CR/LF in headers, which
  is exactly this control; `splice` models it so your own code enforces it where
  you build headers (reverse proxies, custom gateways, older stacks).
- **Validate, don't silently strip.** Removing the CR/LF can still leave a
  surprising value; rejecting makes the bad input visible and fail closed. If you
  must accept newlines in data, put it in the body, never a header.
- **Encode where the value belongs.** A value destined for a URL (redirect
  `Location`) also needs URL-encoding and an allowlist host check (see the
  companion `tether` open-redirect and `berth` redirect_uri repos); header-safety
  is one layer.
- **`set_header_unsafe` is a teaching device** that must never ship.

## License

MIT — see [LICENSE](LICENSE).
