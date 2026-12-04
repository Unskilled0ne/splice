#!/usr/bin/env python3
"""splice - reject CR/LF in HTTP header values (stop response splitting).

Reflecting a user value into a response header - a redirect Location, a
Set-Cookie, a language echoed into a custom header - is dangerous if the value
can contain CR/LF. "en\\r\\nSet-Cookie: admin=true" injects a whole extra header;
"en\\r\\n\\r\\n<html>..." ends the headers early and writes an attacker-controlled
body (HTTP response splitting). The fix: a header value may not contain CR, LF or
other control characters.

  * set_header_safe(headers, name, value)   - set the header only if the value is
        free of control characters; raise ValueError otherwise. Use this.
  * set_header_unsafe(headers, name, value) - concatenates verbatim; included
        ONLY to demonstrate the injection in the tests.
"""
from __future__ import annotations

_FORBIDDEN = {"\r", "\n", "\x00"}


def _has_control(value: str) -> bool:
    return any(ch in _FORBIDDEN or ord(ch) < 0x20 for ch in value)


def render(headers: dict) -> str:
    """Serialize headers the way a server writes them onto the wire."""
    return "".join(f"{name}: {value}\r\n" for name, value in headers.items())


def set_header_unsafe(headers: dict, name: str, value: str) -> None:
    """DO NOT USE. Stores the value verbatim - CR/LF split the response."""
    headers[name] = value


def set_header_safe(headers: dict, name: str, value: str) -> None:
    """Set the header only if the value has no CR/LF/control characters."""
    if _has_control(value):
        raise ValueError("illegal control character in header value")
    headers[name] = value


if __name__ == "__main__":
    h: dict = {}
    try:
        set_header_safe(h, "Content-Language", "en\r\nSet-Cookie: admin=true")
    except ValueError as exc:
        print("rejected:", exc)
