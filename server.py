#!/usr/bin/env python3
import argparse
import errno
import hashlib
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
import time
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
PREV_VAULT_FILE = BASE_DIR / "vault.enc.prev"
KEY_FILE = BASE_DIR / "vault.key.enc"
INDEX_FILE = BASE_DIR / "index.html"
LEGACY_DIR = BASE_DIR / "notebooks"
LAST_SYNC_FILE = BASE_DIR / ".last_sync"
SYNC_CONF_FILE = BASE_DIR / "sync.conf"

ENTRY_TOKEN: str | None = secrets.token_urlsafe(32)
SESSION_TOKEN = secrets.token_urlsafe(32)
CSRF_TOKEN = secrets.token_urlsafe(32)

PUBLIC_KEY: str = ""
NOTES: dict[str, str] = {}
LAST_SAVED_DIGEST: bytes = b""
VAULT_UNLOCKED: bool = False
LAST_ACTIVITY: float = time.monotonic()
STOP_EVENT = threading.Event()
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


def disable_core_dumps():
    """Disables core dumps on Unix systems to prevent RAM from leaking on crash."""
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ImportError, ValueError, OSError):
        pass


def warn_if_swap_active(swaps_path: Path = Path("/proc/swaps")) -> bool:
    """Checks /proc/swaps on Linux and warns discreetly if disk-backed swap is active."""
    try:
        if not swaps_path.is_file():
            return False
        lines = swaps_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return False

    disk_swaps = []
    for line in lines[1:]:
        parts = line.split()
        if parts and not parts[0].startswith("/dev/zram"):
            disk_swaps.append(parts[0])

    if disk_swaps:
        print(
            "Note: Active disk swap detected (/proc/swaps). "
            "Ensure OS swap is encrypted so RAM pages are not paged in plaintext.",
            file=sys.stderr,
        )
        return True
    return False


def wipe_bytearray(buf: bytearray):
    """Overwrites every byte of a mutable buffer in place with 0x00."""
    for i in range(len(buf)):
        buf[i] = 0


def _read_cmd_into_bytearray(cmd: list[str], quiet_stderr: bool = False) -> bytearray:
    """Reads command stdout directly into a mutable bytearray without immutable bytes copies."""
    stderr_target = subprocess.DEVNULL if quiet_stderr else None
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=stderr_target, bufsize=0)
    out = bytearray()
    chunk = bytearray(4096)
    try:
        assert proc.stdout is not None
        while True:
            n = proc.stdout.readinto(chunk)
            if not n:
                break
            out.extend(memoryview(chunk)[:n])
    finally:
        wipe_bytearray(chunk)
        if proc.stdout is not None:
            proc.stdout.close()

    rc = proc.wait()
    if rc != 0:
        wipe_bytearray(out)
        raise subprocess.CalledProcessError(rc, cmd)
    return out


def require_age():
    if not shutil.which("age") or not shutil.which("age-keygen"):
        print("Error: 'age' and 'age-keygen' are required.", file=sys.stderr)
        print("Install via: pacman -S age | xbps-install age | apt install age | brew install age", file=sys.stderr)
        sys.exit(1)


def safe_name(name: str) -> str:
    name = name.strip().removesuffix(".txt")
    return re.sub(r"[^\w\- ]+", "", name, flags=re.UNICODE).strip()


def extract_pubkey(identity: bytes | bytearray | str) -> str:
    if isinstance(identity, str):
        m = re.search(r"age1[0-9a-z]+", identity)
        if not m:
            raise ValueError("Could not find public key inside identity.")
        return m.group(0)
    m = re.search(rb"age1[0-9a-z]+", identity)
    if not m:
        raise ValueError("Could not find public key inside identity.")
    return m.group(0).decode("ascii")


def age_decrypt_with_ram_key(secret_key_bytes: bytes | bytearray, target_file: Path) -> bytes:
    """Decrypts vault.enc using an identity key held only in RAM."""
    if Path("/dev/fd").exists():
        r_fd, w_fd = os.pipe()
        try:
            mv = memoryview(secret_key_bytes)
            written = 0
            while written < len(mv):
                written += os.write(w_fd, mv[written:])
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


def _notes_digest() -> bytes:
    h = hashlib.sha256()
    for name, content in sorted(NOTES.items()):
        name_b = name.encode("utf-8")
        content_b = content.encode("utf-8")
        h.update(len(name_b).to_bytes(8, "big"))
        h.update(name_b)
        h.update(len(content_b).to_bytes(8, "big"))
        h.update(content_b)
    return h.digest()


def save_vault_locked():
    """Packs NOTES from RAM into an in-memory tar.gz and encrypts atomically with age."""
    global LAST_SAVED_DIGEST
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, content in sorted(NOTES.items()):
            raw = content.encode("utf-8")
            info = tarfile.TarInfo(name=f"{name}.txt")
            info.size = len(raw)
            tar.addfile(info, io.BytesIO(raw))

    tmp = VAULT_FILE.with_suffix(".enc.tmp")
    prev_tmp = BASE_DIR / "vault.enc.prev.tmp"
    try:
        subprocess.run(
            ["age", "-r", PUBLIC_KEY, "-o", str(tmp)],
            input=buf.getvalue(),
            check=True,
        )
        os.chmod(tmp, 0o600)
        if VAULT_FILE.exists():
            shutil.copyfile(VAULT_FILE, prev_tmp)
            os.chmod(prev_tmp, 0o600)
            os.replace(prev_tmp, PREV_VAULT_FILE)
        os.replace(tmp, VAULT_FILE)
        LAST_SAVED_DIGEST = _notes_digest()
    except Exception:
        tmp.unlink(missing_ok=True)
        prev_tmp.unlink(missing_ok=True)
        raise


def save_if_dirty_locked():
    if not PUBLIC_KEY:
        return
    if not VAULT_FILE.exists() or _notes_digest() != LAST_SAVED_DIGEST:
        save_vault_locked()


def init_or_unlock_vault():
    global PUBLIC_KEY, NOTES, LAST_SAVED_DIGEST, VAULT_UNLOCKED
    os.umask(0o077)
    require_age()

    if not KEY_FILE.exists():
        print("First run: creating an encrypted age vault key (vault.key.enc).")
        print("Use a strong passphrase (4+ random words or 16+ random characters).\n")
        key_buf = _read_cmd_into_bytearray(["age-keygen"], quiet_stderr=True)
        tmp_key = KEY_FILE.with_suffix(".enc.tmp")
        try:
            PUBLIC_KEY = extract_pubkey(key_buf)
            subprocess.run(["age", "-p", "-o", str(tmp_key)], input=key_buf, check=True)
            os.chmod(tmp_key, 0o600)
            os.replace(tmp_key, KEY_FILE)
        except subprocess.CalledProcessError:
            tmp_key.unlink(missing_ok=True)
            print("Key creation aborted.", file=sys.stderr)
            sys.exit(1)
        finally:
            wipe_bytearray(key_buf)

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
        VAULT_UNLOCKED = True
        print("Vault initialized and encrypted.\n")
        return

    print("Unlocking vault.key.enc ...")
    try:
        secret_buf = _read_cmd_into_bytearray(["age", "-d", str(KEY_FILE)])
    except subprocess.CalledProcessError:
        print("Failed to unlock vault key (wrong passphrase or aborted).", file=sys.stderr)
        sys.exit(1)

    tar_bytes: bytes | None = None
    try:
        PUBLIC_KEY = extract_pubkey(secret_buf)
        if VAULT_FILE.exists():
            try:
                tar_bytes = age_decrypt_with_ram_key(secret_buf, VAULT_FILE)
            except subprocess.CalledProcessError:
                print("Failed to decrypt vault.enc (corrupted or tampered file).", file=sys.stderr)
                sys.exit(1)
    finally:
        wipe_bytearray(secret_buf)

    if tar_bytes is not None:
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tar:
            for member in tar.getmembers():
                if member.isfile() and member.name.endswith(".txt"):
                    clean = safe_name(Path(member.name).stem)
                    f = tar.extractfile(member)
                    if clean and f:
                        NOTES[clean] = f.read().decode("utf-8")
        LAST_SAVED_DIGEST = _notes_digest()
    else:
        NOTES["welcome"] = DEFAULT_NOTE
        save_vault_locked()

    VAULT_UNLOCKED = True
    print(f"Vault unlocked in RAM ({len(NOTES)} notebook(s)).\n")


def wipe_memory():
    global PUBLIC_KEY, LAST_SAVED_DIGEST
    for k in list(NOTES.keys()):
        NOTES[k] = ""
    NOTES.clear()
    PUBLIC_KEY = ""
    LAST_SAVED_DIGEST = b""


def lock_and_wipe_locked():
    global VAULT_UNLOCKED, ENTRY_TOKEN
    if VAULT_UNLOCKED:
        save_if_dirty_locked()
        VAULT_UNLOCKED = False
    wipe_memory()
    ENTRY_TOKEN = None


def touch_activity():
    global LAST_ACTIVITY
    LAST_ACTIVITY = time.monotonic()


def read_last_sync_vault_hash(last_sync_path: Path = LAST_SYNC_FILE) -> str | None:
    """Reads the baseline SHA-256 hash for vault.enc recorded by sync.sh."""
    try:
        if not last_sync_path.is_file():
            return None
        for line in last_sync_path.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[1].lstrip("*") == "vault.enc":
                return parts[0].lower()
    except OSError:
        return None
    return None


def warn_if_unsynced_changes(
    vault_path: Path = VAULT_FILE,
    last_sync_path: Path = LAST_SYNC_FILE,
    sync_conf_path: Path = SYNC_CONF_FILE,
) -> bool:
    """Compares vault.enc against .last_sync on shutdown and warns if local changes need push."""
    if not vault_path.is_file():
        return False

    if last_sync_path.is_file():
        baseline_hash = read_last_sync_vault_hash(last_sync_path)
        current_hash = hashlib.sha256(vault_path.read_bytes()).hexdigest().lower()
        if baseline_hash != current_hash:
            print("Note: Local vault has unpushed changes since last sync. Run './sync.sh push' to sync.")
            return True
        return False

    if sync_conf_path.is_file():
        print("Note: Sync is configured, but no .last_sync baseline exists yet. Run './sync.sh push' to sync.")
        return True

    return False


def _inactivity_watchdog(timeout_seconds: float):
    while not STOP_EVENT.is_set():
        remaining = timeout_seconds - (time.monotonic() - LAST_ACTIVITY)
        if remaining <= 0:
            should_shutdown = False
            with LOCK:
                if VAULT_UNLOCKED:
                    lock_and_wipe_locked()
                    should_shutdown = True
            if should_shutdown and HTTPD is not None:
                print("\nAuto-lock: inactivity timeout reached. Vault saved and locking...", flush=True)
                HTTPD.shutdown()
            return
        STOP_EVENT.wait(timeout=min(remaining, 1.0))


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
        if origin and origin != f"http://{HOST}:{PORT}":
            self._json(403, {"error": "Invalid Origin"})
            return False
        if not self._has_valid_session():
            self._json(401, {"error": "Unauthorized"})
            return False
        csrf = self.headers.get("X-CSRF-Token", "")
        if not hmac.compare_digest(csrf, CSRF_TOKEN):
            self._json(403, {"error": "Invalid CSRF token"})
            return False
        touch_activity()
        return True

    def _read_json(self):
        length = int(self.headers.get("Content-Length", 0))
        if length <= 0 or length > 20 * 1024 * 1024:
            return {}
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def log_message(self, format, *args):
        pass

    def do_GET(self):
        global ENTRY_TOKEN
        if not self._valid_host():
            return self._send(403, b"Forbidden: invalid Host", "text/plain")

        parsed = urlparse(self.path)

        if parsed.path == "/":
            qs = parse_qs(parsed.query)
            if "token" in qs:
                provided = qs["token"][0]
                with LOCK:
                    valid = ENTRY_TOKEN is not None and hmac.compare_digest(provided, ENTRY_TOKEN)
                    if valid:
                        ENTRY_TOKEN = None
                if valid:
                    touch_activity()
                    return self._send(
                        302,
                        b"",
                        "text/plain",
                        extra_headers={
                            "Location": "/",
                            "Set-Cookie": f"nb_session={SESSION_TOKEN}; HttpOnly; SameSite=Strict; Path=/",
                        },
                    )
                return self._send(403, b"Invalid or expired entry token.", "text/plain")

            if not self._has_valid_session():
                return self._send(
                    403,
                    b"Unauthorized. Open the tokenized URL printed in your terminal.",
                    "text/plain",
                )

            touch_activity()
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
                lock_and_wipe_locked()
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


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Notebook — Local-first encrypted digital notebook")
    parser.add_argument(
        "--port",
        type=int,
        default=8080,
        metavar="PORT",
        help="Local TCP port on 127.0.0.1 (default: 8080)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=None,
        metavar="MINUTES",
        help="Auto-lock and stop the server after MINUTES of inactivity",
    )
    parser.add_argument(
        "--no-open",
        action="store_true",
        help="Do not open the authenticated URL automatically in a browser",
    )
    args = parser.parse_args(argv)
    if not (1 <= args.port <= 65535):
        parser.error("--port must be between 1 and 65535")
    if args.timeout is not None and args.timeout <= 0:
        parser.error("--timeout must be greater than 0")
    return args


def bind_server(host: str, port: int) -> HTTPServer:
    try:
        return HTTPServer((host, port), Handler)
    except OSError as e:
        if e.errno == errno.EADDRINUSE:
            print(
                f"Error: Port {port} on {host} is already in use. "
                f"Stop the other instance or run with '--port <PORT>'.",
                file=sys.stderr,
            )
        else:
            print(f"Error: Could not bind to {host}:{port} ({e.strerror or e}).", file=sys.stderr)
        sys.exit(1)


def main():
    global PORT, ORIGIN, HTTPD
    args = parse_args()
    disable_core_dumps()
    warn_if_swap_active()

    PORT = args.port
    ORIGIN = f"http://{HOST}:{PORT}"

    require_age()
    HTTPD = bind_server(HOST, PORT)
    try:
        init_or_unlock_vault()
    except BaseException:
        HTTPD.server_close()
        HTTPD = None
        raise

    signal.signal(signal.SIGTERM, handle_sigterm)
    STOP_EVENT.clear()
    touch_activity()

    if args.timeout is not None:
        mins = int(args.timeout) if args.timeout.is_integer() else args.timeout
        print(f"Auto-lock enabled: {mins} minute(s) of inactivity.")
        threading.Thread(
            target=_inactivity_watchdog,
            args=(args.timeout * 60.0,),
            daemon=True,
        ).start()

    url = f"{ORIGIN}/?token={ENTRY_TOKEN}"
    print(f"Authenticated URL: {url}")
    if not args.no_open:
        threading.Timer(0.3, open_browser, args=(url,)).start()
    print("Press Ctrl+C or click 'lock' in the UI to wipe RAM and stop.")
    try:
        HTTPD.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        STOP_EVENT.set()
        with LOCK:
            lock_and_wipe_locked()
        HTTPD.server_close()
        print("\nRAM wiped. Vault locked.")
        warn_if_unsynced_changes()


if __name__ == "__main__":
    main()
