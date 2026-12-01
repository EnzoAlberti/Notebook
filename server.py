#!/usr/bin/env python3
import hmac
import io
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import webbrowser
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

HOST = "127.0.0.1"
PORT = 8080
ORIGIN = f"http://{HOST}:{PORT}"

BASE_DIR = Path(__file__).resolve().parent
VAULT_FILE = BASE_DIR / "vault.enc"
KEY_FILE = BASE_DIR / "vault.key.enc"
INDEX_FILE = BASE_DIR / "index.html"
LEGACY_DIR = BASE_DIR / "notebooks"

SESSION_TOKEN = secrets.token_urlsafe(32)
CSRF_TOKEN = secrets.token_urlsafe(32)

PUBLIC_KEY: str = ""
NOTES: dict[str, str] = {}
LOCK = threading.Lock()
HTTPD: HTTPServer | None = None

DEFAULT_NOTE = (
    "# Welcome\n\n"
    "Your notes live **100% in RAM** while editing and are saved encrypted to `vault.enc`.\n\n"
    "## Security\n"
    "- Encrypted with `age` (`scrypt` + `X25519` + `ChaCha20-Poly1305` AEAD).\n"
    "- No plaintext `.txt` files are written to disk.\n"
    "- Local server protected by session token, `SameSite=Strict` cookie, CSRF token, and CSP nonce.\n\n"
    "## Shortcuts\n"
    "- [ ] Try Preview mode (`Ctrl+P`)\n"
    "- [ ] Search across all notebooks (`Ctrl+K`)\n"
    "- [ ] Click **lock** when done to wipe RAM and stop the server\n"
)


def require_age():
    if not shutil.which("age") or not shutil.which("age-keygen"):
        print("Error: 'age' and 'age-keygen' are required.", file=sys.stderr)
        print("Install via: pacman -S age | xbps-install age | apt install age | brew install age", file=sys.stderr)
        sys.exit(1)


def safe_name(name: str) -> str:
    name = name.strip().removesuffix(".txt")
    return re.sub(r"[^\w\- ]+", "", name, flags=re.UNICODE).strip()


def extract_pubkey(identity_text: str) -> str:
    m = re.search(r"age1[0-9a-z]+", identity_text)
    if not m:
        raise ValueError("Could not find public key inside identity.")
    return m.group(0)


def age_decrypt_with_ram_key(secret_key_bytes: bytes, target_file: Path) -> bytes:
    """Decrypts vault.enc using an identity key held only in RAM."""
    if Path("/dev/fd").exists():
        r_fd, w_fd = os.pipe()
        try:
            os.write(w_fd, secret_key_bytes)
        finally:
            os.close(w_fd)
        try:
            res = subprocess.run(
                ["age", "-d", "-i", f"/dev/fd/{r_fd}", str(target_file)],
                stdout=subprocess.PIPE,
                pass_fds=(r_fd,),
                check=True,
            )
            return res.stdout
        finally:
            os.close(r_fd)

    # Fallback for OSes without /dev/fd (e.g., native Windows)
    fd, tmp_path = tempfile.mkstemp(prefix="nb_key_")
    try:
        os.chmod(tmp_path, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(secret_key_bytes)
        res = subprocess.run(
            ["age", "-d", "-i", tmp_path, str(target_file)],
            stdout=subprocess.PIPE,
            check=True,
        )
        return res.stdout
    finally:
        try:
            with open(tmp_path, "r+b") as f:
                f.write(b"\x00" * len(secret_key_bytes))
                f.flush()
        except OSError:
            pass
        Path(tmp_path).unlink(missing_ok=True)


def save_vault_locked():
    """Packs NOTES from RAM into an in-memory tar.gz and encrypts atomically with age."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, content in sorted(NOTES.items()):
            raw = content.encode("utf-8")
            info = tarfile.TarInfo(name=f"{name}.txt")
            info.size = len(raw)
            tar.addfile(info, io.BytesIO(raw))

    tmp = VAULT_FILE.with_suffix(".enc.tmp")
    try:
        subprocess.run(
            ["age", "-r", PUBLIC_KEY, "-o", str(tmp)],
            input=buf.getvalue(),
            check=True,
        )
        os.chmod(tmp, 0o600)
        os.replace(tmp, VAULT_FILE)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def init_or_unlock_vault():
    global PUBLIC_KEY, NOTES
    os.umask(0o077)
    require_age()

    if not KEY_FILE.exists():
        print("First run: creating an encrypted age vault key (vault.key.enc).")
        print("Use a strong passphrase (4+ random words or 16+ random characters).\n")
        gen = subprocess.run(["age-keygen"], capture_output=True, check=True)
        key_bytes = gen.stdout
        key_text = key_bytes.decode("utf-8")
        PUBLIC_KEY = extract_pubkey(key_text)

        tmp_key = KEY_FILE.with_suffix(".enc.tmp")
        try:
            subprocess.run(["age", "-p", "-o", str(tmp_key)], input=key_bytes, check=True)
            os.chmod(tmp_key, 0o600)
            os.replace(tmp_key, KEY_FILE)
        except subprocess.CalledProcessError:
            tmp_key.unlink(missing_ok=True)
            print("Key creation aborted.", file=sys.stderr)
            sys.exit(1)

        if LEGACY_DIR.is_dir() and any(LEGACY_DIR.glob("*.txt")):
            ans = input("Found plaintext files in notebooks/. Import them into the encrypted vault? [Y/n] ").strip().lower()
            if ans in ("", "y", "yes"):
                for p in sorted(LEGACY_DIR.glob("*.txt")):
                    clean = safe_name(p.stem)
                    if clean:
                        NOTES[clean] = p.read_text(encoding="utf-8")
                print(f"Imported {len(NOTES)} notebook(s). You can now delete the plaintext 'notebooks/' folder.")

        if not NOTES:
            NOTES["welcome"] = DEFAULT_NOTE

        save_vault_locked()
        print("Vault initialized and encrypted.\n")
        return

    print("Unlocking vault.key.enc ...")
    try:
        dec_key = subprocess.run(["age", "-d", str(KEY_FILE)], stdout=subprocess.PIPE, check=True)
    except subprocess.CalledProcessError:
        print("Failed to unlock vault key (wrong passphrase or aborted).", file=sys.stderr)
        sys.exit(1)

    secret_bytes = dec_key.stdout
    PUBLIC_KEY = extract_pubkey(secret_bytes.decode("utf-8"))

    if VAULT_FILE.exists():
        try:
            tar_bytes = age_decrypt_with_ram_key(secret_bytes, VAULT_FILE)
        except subprocess.CalledProcessError:
            print("Failed to decrypt vault.enc (corrupted or tampered file).", file=sys.stderr)
            sys.exit(1)
        finally:
            secret_bytes = b""

        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tar:
            for member in tar.getmembers():
                if member.isfile() and member.name.endswith(".txt"):
                    clean = safe_name(Path(member.name).stem)
                    f = tar.extractfile(member)
                    if clean and f:
                        NOTES[clean] = f.read().decode("utf-8")
    else:
        secret_bytes = b""
        NOTES["welcome"] = DEFAULT_NOTE
        save_vault_locked()

    print(f"Vault unlocked in RAM ({len(NOTES)} notebook(s)).\n")


def wipe_memory():
    global PUBLIC_KEY
    for k in list(NOTES.keys()):
        NOTES[k] = ""
    NOTES.clear()
    PUBLIC_KEY = ""


class Handler(BaseHTTPRequestHandler):
    def _security_headers(self, nonce: str | None = None):
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
        self.send_header("Pragma", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        if nonce:
            csp = (
                f"default-src 'none'; "
                f"script-src 'nonce-{nonce}'; "
                f"style-src 'unsafe-inline'; "
                f"connect-src 'self'; "
                f"frame-ancestors 'none'; "
                f"base-uri 'none'"
            )
            self.send_header("Content-Security-Policy", csp)

    def _send(self, code: int, body: bytes, content_type: str, nonce: str | None = None, extra_headers: dict | None = None):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self._security_headers(nonce=nonce)
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, data):
        payload = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self._send(code, payload, "application/json; charset=utf-8")

    def _valid_host(self) -> bool:
        return self.headers.get("Host", "") == f"{HOST}:{PORT}"

    def _has_valid_session(self) -> bool:
        raw_cookie = self.headers.get("Cookie", "")
        if not raw_cookie:
            return False
        cookie = SimpleCookie()
        try:
            cookie.load(raw_cookie)
        except Exception:
            return False
        morsel = cookie.get("nb_session")
        return bool(morsel and hmac.compare_digest(morsel.value, SESSION_TOKEN))

    def _authorize_api(self) -> bool:
        if not self._valid_host():
            self._json(403, {"error": "Invalid Host header"})
            return False
        sfs = self.headers.get("Sec-Fetch-Site")
        if sfs and sfs != "same-origin":
            self._json(403, {"error": "Cross-site request blocked"})
            return False
        origin = self.headers.get("Origin")
        if origin and origin != ORIGIN:
            self._json(403, {"error": "Invalid Origin"})
            return False
        if not self._has_valid_session():
            self._json(401, {"error": "Unauthorized"})
            return False
        csrf = self.headers.get("X-CSRF-Token", "")
        if not hmac.compare_digest(csrf, CSRF_TOKEN):
            self._json(403, {"error": "Invalid CSRF token"})
            return False
        return True

    def _read_json(self):
        length = int(self.headers.get("Content-Length", 0))
        if length <= 0 or length > 20 * 1024 * 1024:
            return {}
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def log_message(self, format, *args):
        pass

    def do_GET(self):
        if not self._valid_host():
            return self._send(403, b"Forbidden: invalid Host", "text/plain")

        parsed = urlparse(self.path)

        if parsed.path == "/":
            qs = parse_qs(parsed.query)
            if "token" in qs:
                if hmac.compare_digest(qs["token"][0], SESSION_TOKEN):
                    return self._send(
                        302,
                        b"",
                        "text/plain",
                        extra_headers={
                            "Location": "/",
                            "Set-Cookie": f"nb_session={SESSION_TOKEN}; HttpOnly; SameSite=Strict; Path=/",
                        },
                    )
                return self._send(403, b"Invalid session token.", "text/plain")

            if not self._has_valid_session():
                return self._send(
                    403,
                    b"Unauthorized. Open the tokenized URL printed in your terminal.",
                    "text/plain",
                )

            nonce = secrets.token_urlsafe(16)
            html = (
                INDEX_FILE.read_text(encoding="utf-8")
                .replace("__CSRF_TOKEN__", CSRF_TOKEN)
                .replace("__CSP_NONCE__", nonce)
            )
            return self._send(200, html.encode("utf-8"), "text/html; charset=utf-8", nonce=nonce)

        if not self._authorize_api():
            return

        if parsed.path == "/api/notebooks":
            with LOCK:
                return self._json(200, sorted(NOTES.keys()))

        if parsed.path == "/api/notebook":
            qs = parse_qs(parsed.query)
            name = safe_name(qs.get("name", [""])[0])
            with LOCK:
                if not name or name not in NOTES:
                    return self._json(404, {"error": "Notebook not found"})
                return self._json(200, {"name": name, "content": NOTES[name]})

        if parsed.path == "/api/search":
            qs = parse_qs(parsed.query)
            query = qs.get("q", [""])[0].strip().lower()
            if not query:
                return self._json(200, [])

            results = []
            with LOCK:
                for name in sorted(NOTES.keys()):
                    content = NOTES[name]
                    title_match = query in name.lower()
                    snippet = ""
                    line_num = 1
                    for idx, line in enumerate(content.splitlines(), start=1):
                        if query in line.lower():
                            snippet = line.strip()[:90]
                            line_num = idx
                            break
                    if title_match or snippet:
                        results.append({
                            "name": name,
                            "line": line_num,
                            "snippet": snippet or "(title match)",
                        })
            return self._json(200, results)

        self._send(404, b"Not Found", "text/plain")

    def do_POST(self):
        if not self._authorize_api():
            return

        if self.path == "/api/lock":
            with LOCK:
                save_vault_locked()
                wipe_memory()
            self._json(200, {"ok": True})
            if HTTPD:
                threading.Thread(target=HTTPD.shutdown, daemon=True).start()
            return

        if self.path != "/api/notebook":
            return self._send(404, b"Not Found", "text/plain")

        try:
            data = self._read_json()
        except json.JSONDecodeError:
            return self._json(400, {"error": "Invalid JSON"})

        name = safe_name(data.get("name", ""))
        if not name:
            return self._json(400, {"error": "Invalid notebook name"})

        with LOCK:
            NOTES[name] = data.get("content", "")
            save_vault_locked()
        return self._json(200, {"ok": True, "name": name})

    def do_PUT(self):
        if not self._authorize_api():
            return
        if self.path != "/api/notebook":
            return self._send(404, b"Not Found", "text/plain")

        try:
            data = self._read_json()
        except json.JSONDecodeError:
            return self._json(400, {"error": "Invalid JSON"})

        old_name = safe_name(data.get("old_name", ""))
        new_name = safe_name(data.get("new_name", ""))

        with LOCK:
            if not old_name or old_name not in NOTES:
                return self._json(404, {"error": "Original notebook not found"})
            if not new_name:
                return self._json(400, {"error": "Invalid new name"})
            if new_name in NOTES and new_name != old_name:
                return self._json(409, {"error": "A notebook with that name already exists"})

            NOTES[new_name] = NOTES.pop(old_name)
            save_vault_locked()
        return self._json(200, {"ok": True, "name": new_name})

    def do_DELETE(self):
        if not self._authorize_api():
            return
        parsed = urlparse(self.path)
        if parsed.path != "/api/notebook":
            return self._send(404, b"Not Found", "text/plain")

        qs = parse_qs(parsed.query)
        name = safe_name(qs.get("name", [""])[0])
        with LOCK:
            if name and name in NOTES:
                del NOTES[name]
                save_vault_locked()
                return self._json(200, {"ok": True})
        return self._json(404, {"error": "Notebook not found"})


def handle_sigterm(signum, frame):
    if HTTPD:
        threading.Thread(target=HTTPD.shutdown, daemon=True).start()

def open_browser(url: str):
    if shutil.which("xdg-open"):
        subprocess.Popen(
            ["xdg-open", url],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    else:
        webbrowser.open(url)

if __name__ == "__main__":
    init_or_unlock_vault()
    signal.signal(signal.SIGTERM, handle_sigterm)

    HTTPD = HTTPServer((HOST, PORT), Handler)
    url = f"{ORIGIN}/?token={SESSION_TOKEN}"
    print(f"Authenticated URL: {url}")
    if "--no-open" not in sys.argv:
        threading.Timer(0.3, open_browser, args=(url,)).start()
    print("Press Ctrl+C or click 'lock' in the UI to wipe RAM and stop.")
    try:
        HTTPD.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        with LOCK:
            wipe_memory()
        HTTPD.server_close()
        print("\nRAM wiped. Vault locked.")
