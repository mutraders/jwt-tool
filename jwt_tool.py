
#!/usr/bin/env python3
"""
JWT Decoder / Encoder Tool
For inspecting and testing your own JWT tokens.
"""

import base64
import json
import hmac
import hashlib
import sys
import os
from datetime import datetime

class C:
    RESET  = "\033[0m"
    BOLD   = "\033[1m"
    RED    = "\033[91m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    CYAN   = "\033[96m"
    BLUE   = "\033[94m"
    MAGENTA= "\033[95m"
    WHITE  = "\033[97m"
    DIM    = "\033[2m"

def clr(text, *colors):
    return "".join(colors) + str(text) + C.RESET

def banner():
    print()
    print(clr("╔══════════════════════════════════════════════════╗", C.CYAN, C.BOLD))
    print(clr("║            JWT Decoder / Encoder Tool            ║", C.CYAN, C.BOLD))
    print(clr("║         Copyrights Belong To @MU_Traders         ║", C.DIM))
    print(clr("╚══════════════════════════════════════════════════╝", C.CYAN, C.BOLD))
    print()

def divider(title=""):
    width = 52
    if title:
        pad = (width - len(title) - 2) // 2
        print(clr(f"{'─' * pad} {title} {'─' * pad}", C.DIM))
    else:
        print(clr("─" * width, C.DIM))


def b64url_decode(data: str) -> bytes:
    """Decode Base64URL (adds padding if missing)."""
    data += "=" * (-len(data) % 4)        # add padding
    data = data.replace("-", "+").replace("_", "/")
    return base64.b64decode(data)

def b64url_encode(data: bytes) -> str:
    """Encode to Base64URL (strips padding)."""
    return base64.b64encode(data).decode()\
        .replace("+", "-").replace("/", "_").replace("=", "")


def split_token(token: str):
    """Split token and validate it has 3 parts."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError(
            f"Invalid JWT structure — expected 3 parts, got {len(parts)}\n"
            "A valid JWT looks like: xxxxx.yyyyy.zzzzz"
        )
    return parts

def decode_part(encoded: str) -> dict:
    """Decode a Base64URL part into a Python dict."""
    raw = b64url_decode(encoded)
    return json.loads(raw.decode("utf-8"))

def format_timestamp(ts):
    """Convert Unix timestamp to human-readable."""
    try:
        return datetime.utcfromtimestamp(int(ts)).strftime("%Y-%m-%d %H:%M:%S UTC")
    except:
        return str(ts)

def check_expiry(payload: dict):
    """Return expiry status string."""
    exp = payload.get("exp")
    if not exp:
        return clr("  No expiry set (exp claim missing)", C.YELLOW)

    now = datetime.utcnow().timestamp()
    diff = int(exp) - now

    if diff < 0:
        return clr(f"  ✗ EXPIRED {abs(int(diff))} seconds ago", C.RED, C.BOLD)
    elif diff < 300:
        return clr(f"  ⚠ Expires in {int(diff)} seconds (very soon!)", C.YELLOW)
    else:
        mins = int(diff // 60)
        return clr(f"  ✓ Valid for {mins} more minute(s)", C.GREEN)

def pretty_json(obj: dict) -> str:
    """Pretty print a dict with syntax coloring."""
    lines = json.dumps(obj, indent=2).splitlines()
    result = []
    for line in lines:
        if ":" in line:
            key, _, val = line.partition(":")
            result.append(clr(key, C.CYAN) + ":" + clr(val, C.WHITE))
        else:
            result.append(clr(line, C.WHITE))
    return "\n".join(result)

def decode_mode():
    print(clr("\n[ DECODE MODE ]", C.GREEN, C.BOLD))
    divider()
    print(clr("Paste your JWT token below:", C.WHITE))
    print(clr("(It starts with eyJ...)", C.DIM))
    print()
    token = input(clr("  Token ▶ ", C.YELLOW)).strip()

    if not token:
        print(clr("\n✗ No token provided.", C.RED))
        return

    print()

    try:
        h_enc, p_enc, sig_enc = split_token(token)

        divider("HEADER")
        try:
            header = decode_part(h_enc)
            print(pretty_json(header))
            alg = header.get("alg", "unknown")
            print()
            if alg.lower() == "none":
                print(clr("  ⚠ WARNING: alg is 'none' — no signature verification!", C.RED, C.BOLD))
            else:
                print(clr(f"  Algorithm: {alg}", C.MAGENTA))
        except Exception as e:
            print(clr(f"  ✗ Could not decode header: {e}", C.RED))

        print()

        
        divider("PAYLOAD")
        try:
            payload = decode_part(p_enc)
            print(pretty_json(payload))
            print()

        
            for claim in ["iat", "exp", "nbf"]:
                if claim in payload:
                    labels = {"iat": "Issued At", "exp": "Expires At", "nbf": "Not Before"}
                    print(clr(f"  {labels[claim]}: ", C.DIM) + clr(format_timestamp(payload[claim]), C.CYAN))

            print()
            print(check_expiry(payload))

        except Exception as e:
            print(clr(f"  ✗ Could not decode payload: {e}", C.RED))

        print()

        # Signature 
        divider("SIGNATURE")
        print(clr(f"  Raw: {sig_enc}", C.DIM))
        print()
        print(clr("  ℹ Signature verification requires the secret key.", C.YELLOW))

        verify = input(clr("\n  Do you want to verify the signature? (y/n): ", C.WHITE)).strip().lower()
        if verify == "y":
            secret = input(clr("  Enter secret key: ", C.YELLOW)).strip()
            signing_input = f"{h_enc}.{p_enc}".encode()
            alg = header.get("alg", "HS256")

            if alg == "HS256":
                expected = b64url_encode(
                    hmac.new(secret.encode(), signing_input, hashlib.sha256).digest()
                )
            elif alg == "HS384":
                expected = b64url_encode(
                    hmac.new(secret.encode(), signing_input, hashlib.sha384).digest()
                )
            elif alg == "HS512":
                expected = b64url_encode(
                    hmac.new(secret.encode(), signing_input, hashlib.sha512).digest()
                )
            else:
                print(clr(f"\n  ✗ Verification for {alg} not supported in this tool (requires public key).", C.YELLOW))
                return

            if hmac.compare_digest(expected, sig_enc):
                print(clr("\n  ✓ Signature VALID — token is authentic and untampered.", C.GREEN, C.BOLD))
            else:
                print(clr("\n  ✗ Signature INVALID — token has been tampered or wrong secret.", C.RED, C.BOLD))

        divider()

    except ValueError as e:
        print(clr(f"\n✗ Error: {e}", C.RED))
    except Exception as e:
        print(clr(f"\n✗ Unexpected error: {e}", C.RED))


# ENCODE MODE
def encode_mode():
    print(clr("\n[ ENCODE MODE ]", C.BLUE, C.BOLD))
    divider()
    print(clr("  Build a new JWT from scratch or modify an existing one.\n", C.WHITE))

    choice = input(clr("  Start from: [1] Scratch  [2] Existing token  ▶ ", C.YELLOW)).strip()

    header  = {"alg": "HS256", "typ": "JWT"}
    payload = {}

    # start from existing token
    if choice == "2":
        print()
        token = input(clr("  Paste your existing token ▶ ", C.YELLOW)).strip()
        try:
            h_enc, p_enc, _ = split_token(token)
            header  = decode_part(h_enc)
            payload = decode_part(p_enc)
            print(clr("\n  ✓ Token decoded. Current payload:", C.GREEN))
            print(pretty_json(payload))
        except Exception as e:
            print(clr(f"\n  ✗ Could not decode token: {e}", C.RED))
            return

    # Build / Edit Payload
    print()
    divider("EDIT PAYLOAD")
    print(clr("  Current payload:", C.WHITE))
    print(pretty_json(payload) if payload else clr("  (empty)", C.DIM))
    print()
    print(clr("  Options:", C.WHITE))
    print(clr("  [1] Add / modify a field", C.CYAN))
    print(clr("  [2] Remove a field", C.CYAN))
    print(clr("  [3] Paste full JSON payload", C.CYAN))
    print(clr("  [4] Keep as is and proceed", C.CYAN))
    print()

    while True:
        action = input(clr("  Action ▶ ", C.YELLOW)).strip()

        if action == "1":
            key = input(clr("    Field name  ▶ ", C.CYAN)).strip()
            val = input(clr("    Value       ▶ ", C.CYAN)).strip()
            # Try to parse as JSON value (number, bool, etc.)
            try:
                val = json.loads(val)
            except:
                pass  # keep as string
            payload[key] = val
            print(clr(f"    ✓ Set {key} = {val}", C.GREEN))

        elif action == "2":
            key = input(clr("    Field to remove ▶ ", C.CYAN)).strip()
            if key in payload:
                del payload[key]
                print(clr(f"    ✓ Removed '{key}'", C.GREEN))
            else:
                print(clr(f"    ✗ Field '{key}' not found", C.RED))

        elif action == "3":
            print(clr("    Paste your JSON payload (single line):", C.WHITE))
            raw = input(clr("    ▶ ", C.CYAN)).strip()
            try:
                payload = json.loads(raw)
                print(clr("    ✓ Payload updated.", C.GREEN))
            except Exception as e:
                print(clr(f"    ✗ Invalid JSON: {e}", C.RED))

        elif action == "4":
            break
        else:
            print(clr("    Invalid option.", C.RED))

        print()
        print(clr("  Current payload:", C.WHITE))
        print(pretty_json(payload))
        print()
        cont = input(clr("  Make more changes? (y/n) ▶ ", C.YELLOW)).strip().lower()
        if cont != "y":
            break

    # Expiry
    print()
    divider("EXPIRY")
    set_exp = input(clr("  Set expiry? (y/n) ▶ ", C.YELLOW)).strip().lower()
    if set_exp == "y":
        print(clr("  Expire in how many minutes? ▶ ", C.WHITE), end="")
        try:
            mins = int(input().strip())
            import time
            payload["iat"] = int(time.time())
            payload["exp"] = int(time.time()) + (mins * 60)
            print(clr(f"  ✓ Expires in {mins} minute(s)", C.GREEN))
        except:
            print(clr("  ✗ Invalid number, skipping expiry.", C.RED))

    # Secret Key
    print()
    divider("SIGN")
    alg = header.get("alg", "HS256")
    print(clr(f"  Algorithm: {alg}", C.MAGENTA))

    if alg.lower() == "none":
        print(clr("  ⚠ alg is 'none' — token will have no signature.", C.RED))
        secret = ""
    else:
        secret = input(clr("  Enter secret key to sign the token ▶ ", C.YELLOW)).strip()
        if not secret:
            print(clr("  ✗ No secret provided. Cannot sign.", C.RED))
            return

    # Build Token
    try:
        h_enc = b64url_encode(json.dumps(header, separators=(",", ":")).encode())
        p_enc = b64url_encode(json.dumps(payload, separators=(",", ":")).encode())

        signing_input = f"{h_enc}.{p_enc}".encode()

        if alg == "HS256":
            sig = b64url_encode(hmac.new(secret.encode(), signing_input, hashlib.sha256).digest())
        elif alg == "HS384":
            sig = b64url_encode(hmac.new(secret.encode(), signing_input, hashlib.sha384).digest())
        elif alg == "HS512":
            sig = b64url_encode(hmac.new(secret.encode(), signing_input, hashlib.sha512).digest())
        elif alg.lower() == "none":
            sig = ""
        else:
            print(clr(f"  ✗ Algorithm '{alg}' not supported for signing in this tool.", C.RED))
            return

        token = f"{h_enc}.{p_enc}.{sig}"

        print()
        divider("RESULT")
        print(clr("\n  ✓ Token successfully created:\n", C.GREEN, C.BOLD))
        # Print in 3 colored parts
        parts = token.split(".")
        colored = (
            clr(parts[0], C.BLUE) + "." +
            clr(parts[1], C.GREEN) + "." +
            clr(parts[2], C.RED)
        )
        print(f"  {colored}")
        print()
        print(clr("  Raw (copy this):", C.DIM))
        print(f"  {token}")
        divider()

    except Exception as e:
        print(clr(f"\n  ✗ Error building token: {e}", C.RED))


# INSPECT MODE 
def inspect_storage_mode():
    """Guide user to find tokens in their browser."""
    print(clr("\n[ HOW TO FIND YOUR OWN TOKENS IN BROWSER ]", C.MAGENTA, C.BOLD))
    divider()
    steps = [
        ("1", "Open DevTools", "Press F12 or right-click → Inspect"),
        ("2", "Network Tab",   "Reload the page → click any API request"),
        ("3", "Headers",       "Look for: Authorization: Bearer eyJ..."),
        ("4", "Application",   "Storage → Local/Session Storage → look for 'token', 'jwt', 'access_token'"),
        ("5", "Cookies",       "Application → Cookies → look for values starting with eyJ"),
        ("6", "Console",       "Paste: JSON.parse(atob(localStorage.token.split('.')[1]))"),
    ]
    for num, title, desc in steps:
        print(f"  {clr(num + '.', C.CYAN, C.BOLD)} {clr(title, C.WHITE, C.BOLD)}")
        print(f"     {clr(desc, C.DIM)}")
        print()
    divider()


# MAIN MENU 
def main():
    banner()

    while True:
        print(clr("  What do you want to do?\n", C.WHITE))
        print(f"  {clr('[1]', C.GREEN, C.BOLD)} Decode a JWT token       {clr('(see whats inside)', C.DIM)}")
        print(f"  {clr('[2]', C.BLUE,  C.BOLD)} Encode / modify a token   {clr('(create or tamper for testing)', C.DIM)}")
        print(f"  {clr('[3]', C.MAGENTA,C.BOLD)} How to find your tokens   {clr('(browser guide)', C.DIM)}")
        print(f"  {clr('[4]', C.RED,   C.BOLD)} Exit")
        print()

        choice = input(clr("  Choice ▶ ", C.YELLOW)).strip()

        if choice == "1":
            decode_mode()
        elif choice == "2":
            encode_mode()
        elif choice == "3":
            inspect_storage_mode()
        elif choice == "4":
            print(clr("\n  Bye!\n", C.DIM))
            sys.exit(0)
        else:
            print(clr("\n  Invalid choice. Enter 1, 2, 3, or 4.\n", C.RED))

        print()
        again = input(clr("  Back to menu? (y/n) ▶ ", C.YELLOW)).strip().lower()
        if again != "y":
            print(clr("\n  Bye!\n", C.DIM))
            break
        print()


if __name__ == "__main__":
    main()
