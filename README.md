# JWT Decoder / Encoder Tool

A command-line tool for decoding, encoding, and testing JWT (JSON Web Tokens) — built entirely with Python built-ins, no dependencies required.

> **Copyright © @mutraders — All Rights Reserved**

---

## What Is This Tool?

JWT (JSON Web Token) is used by web applications to handle authentication. This tool lets you:

- **Decode** any JWT token and read its contents in a clean, colored output
- **Encode** a new token or modify an existing one and re-sign it
- **Verify** signatures using your own secret key
- **Test** your own applications for JWT vulnerabilities

Built for cybersecurity students, developers, and penetration testers working on their **own** applications and authorized lab environments.

---

## Features

- Decode any JWT — header, payload, signature shown separately
- Human-readable timestamps for `iat`, `exp`, `nbf` claims
- Expiry status — tells you if token is valid, expiring soon, or already expired
- Optional signature verification (HS256 / HS384 / HS512)
- Encode from scratch or modify an existing token
- Add, remove, or edit payload fields interactively
- Paste raw JSON payload directly
- Set token expiry in minutes
- Color-coded terminal output (blue header · green payload · red signature)
- Browser guide — how to find your own tokens in DevTools
- Zero external dependencies — pure Python built-ins only
- Works on Windows, Linux, and macOS

---

## Requirements

- Python 3.6 or higher
- No pip installs needed

---

## Installation

```bash
# Clone the repository
git clone https://github.com/mutraders/jwt-tool.git

# Enter the directory
cd jwt-tool
```

---

## Usage

**Linux / macOS:**
```bash
python3 jwt_tool.py
```

**Windows:**
```powershell
python jwt_tool.py
```

---

## Menu Options

```
[1] Decode a JWT token       — paste a token and inspect its contents
[2] Encode / modify a token  — build a new token or tamper an existing one
[3] How to find your tokens  — step-by-step browser DevTools guide
[4] Exit
```

---

## Demo

### Decode Mode
```
Paste your JWT token:
  Token ▶ eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1aWQiOjEsInJvbGUiOiJ1c2VyIn0.abc

────────────────────── HEADER ──────────────────────
{
  "alg": "HS256",
  "typ": "JWT"
}
  Algorithm: HS256

───────────────────── PAYLOAD ─────────────────────
{
  "uid": 1,
  "role": "user"
}
  Expires At: 2025-05-20 21:00:00 UTC
  ✓ Valid for 59 more minute(s)

──────────────────── SIGNATURE ────────────────────
  Raw: abc
  ℹ Signature verification requires the secret key.
```

### Encode Mode
```
Start from: [1] Scratch  [2] Existing token ▶ 1

  [1] Add / modify a field
  [2] Remove a field
  [3] Paste full JSON payload
  [4] Keep as is and proceed

  Action ▶ 1
    Field name  ▶ role
    Value       ▶ admin
    ✓ Set role = admin

  Set expiry? (y/n) ▶ y
  Expire in how many minutes? ▶ 60
  ✓ Expires in 60 minute(s)

  Enter secret key to sign the token ▶ mysecret

  ✓ Token successfully created:
  eyJhbGci....eyJyb2xl....SflKxwRJ...

  Raw (copy this):
  eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoiYWRtaW4ifQ.SflKxwRJ...
```

---

## Supported Algorithms

| Algorithm | Supported |
|-----------|-----------|
| HS256     | ✅ Sign & Verify |
| HS384     | ✅ Sign & Verify |
| HS512     | ✅ Sign & Verify |
| RS256     | ❌ Requires public key (decode only) |
| none      | ⚠ Detects and warns |

---

## How JWT Works (Quick Reference)

```
LOGIN  →  Server creates token  →  Client stores token
                                          ↓
API CALL  →  Client sends token in header  →  Server verifies signature
                                                        ↓
                                          ✓ Valid → return data
                                          ✗ Invalid → 401 Unauthorized
```

A JWT has 3 parts separated by dots:
```
eyJhbGci...   .   eyJzdWIi...   .   SflKxwRJ...
  HEADER            PAYLOAD          SIGNATURE
  (Base64)          (Base64)         (HMAC hash)
```

---

## Ethical Use & Legal Disclaimer

This tool is intended **strictly** for:

- Testing JWT implementations in your **own** applications
- Authorized penetration testing engagements
- Cybersecurity education and lab environments

**Do NOT use this tool against any system you do not own or have explicit written permission to test. Unauthorized use is illegal under computer fraud laws in most countries (CFAA, Computer Misuse Act, PECA 2016 in Pakistan, etc.)**

The author holds no responsibility for misuse of this tool.

---

## Author

**@MU_Traders**

> Built as part of a hands-on cybersecurity learning curriculum covering ethical hacking, web application security, and JWT attack/defense techniques.

---

## License

This project is for **educational purposes**. All rights reserved by **@mutraders**.
Redistribution or modification without permission is not allowed.
