#!/usr/bin/env python3
"""Two-way proof for splice: a CRLF-bearing header value injects an extra header
and splits the response under the naive setter, and is rejected by the safe one;
a benign value is accepted."""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("splice", os.path.join(HERE, "..", "splice.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

INJECT_HEADER = "en\r\nSet-Cookie: session=attacker"       # smuggle a second header
SPLIT_BODY = "en\r\n\r\n<html>phishing</html>"             # end headers, write a body

passed = failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        print(f"  PASS: {name}"); passed += 1
    else:
        print(f"  FAIL: {name} {detail}"); failed += 1


def main():
    # 1) The attack is real: the naive setter injects a Set-Cookie header.
    h = {}
    m.set_header_unsafe(h, "Content-Language", INJECT_HEADER)
    wire = m.render(h)
    check("the attack is real: naive setter smuggles an attacker Set-Cookie onto the wire",
          "Set-Cookie: session=attacker" in wire)

    # 2) The attack is real: it can split the response and inject a body.
    h2 = {}
    m.set_header_unsafe(h2, "Content-Language", SPLIT_BODY)
    check("the attack is real: naive setter splits the response with an injected body",
          "<html>phishing</html>" in m.render(h2))

    # 3) The safe setter rejects both.
    for label, payload in [("header-injection", INJECT_HEADER), ("response-split", SPLIT_BODY)]:
        hh = {}
        try:
            m.set_header_safe(hh, "Content-Language", payload)
            check(f"safe setter rejects the {label} payload", False, "no exception raised")
        except ValueError:
            check(f"safe setter rejects the {label} payload", True)
        check(f"safe setter left no header after the {label} attempt", hh == {})

    # 4) A benign value is accepted and serialized normally.
    good = {}
    m.set_header_safe(good, "Content-Language", "en-US")
    check("safe setter accepts a benign value", good.get("Content-Language") == "en-US")
    check("benign value serializes to exactly one header line",
          m.render(good) == "Content-Language: en-US\r\n")

    # 5) A bare newline (no CR) is also rejected.
    hn = {}
    try:
        m.set_header_safe(hn, "X-Test", "a\nb")
        check("safe setter rejects a bare LF", False)
    except ValueError:
        check("safe setter rejects a bare LF", True)

    print()
    print("=" * 46)
    print(f" splice response splitting: {passed} passed, {failed} failed")
    print("=" * 46)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
