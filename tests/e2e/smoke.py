"""End-to-end check: login with a lab key (signed by openssl), list shipments, replay the nonce.

Usage: smoke.py DIR_CONTAINING_keys/ https://host:8443 [ca.crt]    (run from a tester machine)
"""

import base64, json, os, ssl, subprocess, sys, tempfile, time, urllib.request, urllib.error

repo, base = sys.argv[1], sys.argv[2]
ca = sys.argv[3] if len(sys.argv) > 3 else None  # omit for a public certificate (Render)
ctx = ssl.create_default_context(cafile=ca)

def pem_from_jwk(j):
    u = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    d, pt = u(j["d"]), b"\x04" + u(j["x"]) + u(j["y"])
    der = bytes.fromhex("30770201010420") + d + bytes.fromhex("a00a06082a8648ce3d030107a144034200") + pt
    return "-----BEGIN EC PRIVATE KEY-----\n" + base64.encodebytes(der).decode() + "-----END EC PRIVATE KEY-----\n"

def raw_sig(key_path, msg):
    der = subprocess.run(["openssl", "dgst", "-sha256", "-sign", key_path], input=msg, capture_output=True, check=True).stdout
    i = 2 + (1 if der[1] & 0x80 else 0)
    out = b""
    for _ in range(2):
        n = der[i + 1]
        out += der[i + 2:i + 2 + n].lstrip(b"\0").rjust(32, b"\0")
        i += 2 + n
    return out.hex()

def call(method, path, headers=None, body=None):
    req = urllib.request.Request(base + path, method=method, headers=headers or {},
                                 data=None if body is None else json.dumps(body).encode())
    try:
        with urllib.request.urlopen(req, context=ctx) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())

posture = dict(managedDevice=True, diskEncrypted=True, osPatched=True, network="corp", mfa=True, hourOverride=None)
with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
    f.write(pem_from_jwk(json.load(open(f"{repo}/keys/u-disp.jwk.json"))))
nonce, ts, fp = os.urandom(12).hex(), int(time.time() * 1000), "c" * 64
st, login = call("POST", "/auth/login", body=dict(userId="u-disp", nonce=nonce, ts=ts, fp=fp,
                 signature=raw_sig(f.name, f"u-disp|{nonce}|{ts}|{fp}".encode()), posture=posture))
os.unlink(f.name)
login_status = st
print("login", st, [(s["id"], s["ok"]) for s in login.get("steps", [])], login.get("code", ""))
h = {"Authorization": "Bearer " + login["session"]["token"], "X-Nonce": os.urandom(12).hex(),
     "X-Timestamp": str(int(time.time() * 1000)), "X-Device-Fingerprint": fp,
     "X-Device-Posture": base64.b64encode(json.dumps(posture).encode()).decode(), "Content-Type": "application/json"}
st, body = call("GET", "/api/shipment", h)
list_status = st
print("list", st, "rows", len(body.get("data", [])), "hidden", body.get("hidden"), "masked", body["data"][0].get("_masked"))
st, body = call("GET", "/api/shipment", h)
print("replay", st, body.get("code"))
if login_status != 200 or list_status != 200 or body.get("code") != "REPLAY_DETECTED":
    sys.exit("SMOKE FAILED")
print("SMOKE OK")
