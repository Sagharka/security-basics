"""Show every protection on a running server.

Start the server first, then run this in a second terminal: python3 demo.py
"""

import json
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

URL = "http://127.0.0.1:8000/items"
count = 0


def call(params=None, body=None, origin=None):
    """GET when there is no body, POST when there is one."""
    global count
    count += 1
    headers = {"Content-Type": "application/json"}
    if origin:
        headers["Origin"] = origin
    url = URL + ("?" + urlencode(params) if params else "")
    data = None if body is None else json.dumps(body).encode()
    try:
        with urlopen(Request(url, data=data, headers=headers)) as response:
            return response.status, json.load(response), response.headers
    except HTTPError as error:
        return error.code, json.load(error), error.headers


def expect_not_limited(status):
    if status == 429:
        raise SystemExit("Rate limit already used: wait one minute and try again")


def main():
    print("1) Sanitization")
    name = "  <script>alert('XSS')</script>Phone  "
    status, item, _ = call(body={"name": name, "description": "<b>New</b> phone"})
    expect_not_limited(status)
    print(f"   Sent:   {name!r}")
    print(f"   Stored: {item['name']!r}, {item['description']!r}")

    print("2) SQL injection")
    attack = "' OR '1'='1"
    status, found, _ = call(params={"search": attack})
    expect_not_limited(status)
    print(f"   search={attack!r} -> {len(found)} items leaked")

    print("3) CORS")
    for origin in ("http://localhost:3000", "http://evil.example"):
        status, _, headers = call(origin=origin)
        expect_not_limited(status)
        allowed = headers.get("Access-Control-Allow-Origin") == origin
        print(f"   {origin} -> {'allowed' if allowed else 'blocked'}")

    print("4) Rate limit")
    while count < 11:
        status, body, _ = call()
        print(f"   Request {count:2} -> {status}")
    print(f"   {body}")


if __name__ == "__main__":
    main()
