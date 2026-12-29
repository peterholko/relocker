#!/usr/bin/env python3
"""Stands in for the iPhone in scripts/check-service.sh, using OpenSSL and nothing from Relocker.

  fake-phone.py key <folder>             make a key, print its `relocker phone add` line
  fake-phone.py approve <folder> <line>  print what the request says, then the approval line

The iPhone's key is ML-DSA-87, which needs OpenSSL 3.5 or later. macOS comes with LibreSSL, which
has none. So this looks for one that does: $OPENSSL, then `openssl` on the PATH, then Homebrew's.
"""
import base64, hashlib, json, os, subprocess, sys

PUBLIC_KEY_BYTES, SIGNATURE_BYTES = 2592, 4627

def b64u(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

def unb64u(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))

def find_openssl():
    names = [os.environ.get("OPENSSL"), "openssl", "/opt/homebrew/opt/openssl@3/bin/openssl", "/opt/homebrew/bin/openssl",
             "/usr/local/opt/openssl@3/bin/openssl", "/usr/local/bin/openssl"]
    for name in filter(None, names):
        try:
            listed = subprocess.run([name, "list", "-signature-algorithms"], capture_output=True, text=True).stdout
        except OSError:
            continue
        if "ML-DSA-87" in listed:
            return name
    sys.exit("fake-phone.py needs OpenSSL 3.5 or later, for ML-DSA-87. Install one (`brew install openssl`) or put its path in $OPENSSL.")

openssl = find_openssl()
folder = sys.argv[2]
if sys.argv[1] == "key":
    subprocess.run([openssl, "genpkey", "-algorithm", "ML-DSA-87", "-out", folder + "/phone.pem"], check=True, capture_output=True)
    der = subprocess.run([openssl, "pkey", "-in", folder + "/phone.pem", "-pubout", "-outform", "DER"], check=True, capture_output=True).stdout
    # The key itself is the last field of what OpenSSL writes.
    assert len(der) > PUBLIC_KEY_BYTES
    print("relocker-phone-key:" + b64u(der[-PUBLIC_KEY_BYTES:]))
else:
    prefix = "relocker-lease-request:"
    line = sys.argv[3].strip()
    assert line.startswith(prefix)
    request = unb64u(line[len(prefix):])
    fields = json.loads(request)
    print("request:", json.dumps({key: fields[key] for key in ("mac", "repositories", "hosts")}), file=sys.stderr)
    with open(folder + "/message.bin", "wb") as file:
        file.write(b"relocker-lease-approval-v3\x00" + hashlib.sha512(request).digest())
    signature = subprocess.run([openssl, "pkeyutl", "-sign", "-inkey", folder + "/phone.pem", "-in", folder + "/message.bin"], check=True, capture_output=True).stdout
    assert len(signature) == SIGNATURE_BYTES
    print("relocker-lease-approval:" + b64u(unb64u(fields["nonce"]) + signature))
