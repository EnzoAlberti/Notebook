# Notebook

A minimal, local-first digital notebook built for privacy and zero bloat.

Notes are decrypted into RAM while editing and automatically encrypted on every save using [`age`](https://github.com/FiloSottile/age). No plaintext `.txt` files are ever written to disk.

By default, **everything stays strictly local**. When you want to carry or sync your encrypted vault across devices, you can sync with **Google Drive**, use a **verified private GitHub repository**, or export directly to a **USB drive**.

## Highlights

- **In-memory editing & key hardening:**
  - Notes are decrypted into memory on startup and cleared on lock or exit (`Ctrl+C`, the `lock` button, or `--timeout`).
  - The decrypted `age` private key is read directly into a mutable `bytearray` and overwritten with `0x00` bytes immediately after unlocking `vault.enc`.
  - Disables Unix core dumps (`RLIMIT_CORE = 0`) on startup (inherited by `age` subprocesses) and warns if disk-backed swap is active in `/proc/swaps` (ignoring `/dev/zram*`).
- **Modern authenticated encryption:** Two-layer `age` vault:
  - `vault.key.enc` — your `X25519` key protected by a passphrase using memory-hard `scrypt`.
  - `vault.enc` — compressed archive of all notebooks encrypted with `ChaCha20-Poly1305` (AEAD) and written atomically on every save, keeping the immediately preceding save in `vault.enc.prev` (`0600`).
- **Hardened local server:** Bound strictly to `127.0.0.1`, featuring a disposable one-time URL entry token exchanged for an `HttpOnly; SameSite=Strict` session cookie, `X-CSRF-Token`, strict `Host`/`Origin`/`Sec-Fetch-Site` validation, CSP with per-request nonces, `Cache-Control: no-store`, and optional authenticated inactivity auto-lock.
- **Zero Python/JS dependencies:** Pure Python 3 standard library + single-file vanilla HTML/CSS/JS.
- **Conflict-safe, privacy-enforced sync (off by default):**
  - Tracks SHA-256 sync baselines (`.last_sync`), blocks conflicting `push`/`pull` operations unless `--force` is passed, and keeps the last 3 automatic local backups in `.vault_backups/` (`0700`/`0600`).
  - **Google Drive** via `rclone` (with SHA-256 verification).
  - **Private GitHub only:** Verifies repository privacy directly via unauthenticated `curl` checks before every push and refuses to upload if the repository is public or unverifiable. Stores the encrypted vault in an orphan `vault` branch so `main` stays clean.
  - **USB / Offline transfer:** Portable `export` and `import` commands with SHA-256 integrity verification.

## Requirements

- Python 3.10+
- [`age`](https://github.com/FiloSottile/age) (`age` and `age-keygen` in `$PATH`)
- Optional for Google Drive sync: [`rclone`](https://rclone.org/)
- Optional for private GitHub sync: `git` and `curl`

## Quick Start

```bash
chmod +x server.py sync.sh
./sync.sh install-hooks   # prevents committing vault, backup, or plaintext files to main
./server.py
```

On the first run, `server.py` creates `vault.key.enc` (prompting for a strong passphrase) and prints a one-time authenticated URL (`http://127.0.0.1:8080/?token=...`) to open in your browser. The URL token is invalidated immediately on first use.

### Server Options

| Flag | Description |
| --- | --- |
| `--port <PORT>` | Listen on a custom localhost port (default: `8080`) |
| `--timeout <MINUTES>` | Auto-save and lock the server after inactivity (renewed only by authenticated requests) |
| `--no-open` | Print the one-time URL without launching the default browser |

When exiting, `server.py` compares `vault.enc` against `.last_sync` (if sync is configured) and warns if you have unpushed local changes.

## Sync & Portable Backup

Vault blobs (`vault.enc`, `vault.enc.prev`, `vault.key.enc`, `vault.sha256`), sync metadata (`sync.conf`, `.last_sync`), and local backups (`.vault_backups/`, `*.bak`) are gitignored and blocked by the `pre-commit` hook so they are never committed to the code branch.

### Option 1 — USB Drive / Offline Transfer (Works Out of the Box)

Export your encrypted vault (zero plaintext) to a flash drive or directory:

```bash
./sync.sh export /path/to/usb/NotebookVault
```

Import it on another machine (verifies SHA-256 checksums and saves a local backup automatically):

```bash
./sync.sh import /path/to/usb/NotebookVault
```

### Option 2 — Google Drive Sync (via `rclone`)

1. Link Google Drive once with `rclone`:
   ```bash
   rclone config
   # New remote -> name: gdrive -> storage: drive -> follow browser OAuth prompt
   ```
2. Enable Google Drive sync in Notebook:
   ```bash
   ./sync.sh init    # choose option 1 (gdrive:NotebookVault)
   ./sync.sh push    # upload encrypted vault + checksum
   ./sync.sh pull    # download and verify on another machine
   ```

### Option 3 — Private GitHub Repository (Strictly Private Only)

```bash
./sync.sh init    # choose option 2 and enter your private GitHub repo URL
./sync.sh push    # verifies repo is private via curl, then pushes vault to 'vault' branch
./sync.sh pull    # downloads and verifies from 'vault' branch
```

> If the repository is public (or privacy cannot be verified), `sync.sh` aborts immediately and keeps the vault local.

### Status, Conflicts & Automatic Backups

```bash
./sync.sh status           # show sync mode, local state (clean/MODIFIED), and backup count
./sync.sh status --remote  # compare local vault against remote without modifying local files
```

- Every successful `push` or `pull` records the vault's SHA-256 baseline in `.last_sync` (`0600`).
- If the remote changed since your last sync, `push` aborts to prevent overwriting remote edits. If your local vault has unpushed changes that diverge from the remote, `pull` aborts as well.
- To override a conflict intentionally, pass `--force` (`./sync.sh push --force` or `./sync.sh pull --force`).
- Before any `pull` or `import` overwrites local files, `sync.sh` stores a timestamped copy in `.vault_backups/` (`0700`/`0600`) and automatically retains the 3 most recent backups.

### Change Passphrase

```bash
./sync.sh rekey
```

## Keyboard Shortcuts

| Shortcut | Action |
| --- | --- |
| `Ctrl+S` | Force encrypt & save |
| `Ctrl+P` | Toggle Markdown preview |
| `Ctrl+K` | Global search across notebooks |
| `Ctrl+B` | Bold |
| `Ctrl+I` | Italic |
| `Ctrl+Shift+X` | Strikethrough |
| `Ctrl+E` | Inline / block code |
| `Tab` | Insert 2 spaces |

## Threat Model & Limitations

### What Notebook protects against
- **Plaintext exposure at rest:** Notes are only persisted as authenticated `age` ciphertexts (`vault.enc`); no unencrypted note files are written to disk.
- **Accidental data leaks to Git:** `.gitignore`, the `pre-commit` hook, and unauthenticated `curl` privacy checks prevent vault files from being pushed to code branches or public repositories.
- **Silent sync overwrites & corruption:** SHA-256 baseline tracking, conflict checks, rotating backups, `vault.enc.prev`, and `age` AEAD validation guard against accidental overwrites and tampered vault files.
- **Unauthorized local web access:** Binding to `127.0.0.1`, one-time URL bootstrapping, `HttpOnly; SameSite=Strict` cookies, CSRF tokens, and strict `Host`/`Origin` checks block cross-site requests from other browser tabs.

### Known limitations
- **Python memory & garbage collection:** While the `age` private key is wiped in a mutable `bytearray` and core dumps are disabled, note contents exist as immutable Python strings/objects in process memory and inside the browser DOM while unlocked. Complete zeroing of note plaintext in RAM cannot be guaranteed until both the server and browser tab terminate.
- **OS swap & hibernation:** `server.py` warns when disk-backed swap is active, but protecting RAM contents from paging or hibernation requires encrypted swap (or zram-only) and full-disk encryption at the OS level.
- **Browser & host compromise:** Notebook assumes a trusted local machine and browser profile. Malicious browser extensions, keyloggers, or malware running under your user account (or root) can read unlocked notes directly.
- **Not a password manager:** Notebook is designed for personal notes and study material. Use a dedicated, audited password manager (such as KeePassXC or Bitwarden) for credentials and recovery keys.
- **No passphrase recovery:** Because encryption is strictly local and zero-knowledge, losing your passphrase or `vault.key.enc` makes `vault.enc` permanently unrecoverable.
