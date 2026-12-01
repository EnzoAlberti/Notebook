# Notebook

A minimal, local-first digital notebook built for privacy and zero bloat.

Notes live **100% in RAM** while editing and are automatically encrypted on every save using [`age`](https://github.com/FiloSottile/age). No plaintext `.txt` files are ever written to disk.

By default, **everything stays strictly local**. When you want to carry or sync your encrypted vault across devices, you can sync with **Google Drive**, use a **verified private GitHub repository**, or export directly to a **USB drive**.

## Highlights

- **RAM-only plaintext:** Notes are decrypted directly into memory on startup and wiped on exit (`Ctrl+C` or the `lock` button).
- **Modern authenticated encryption:** Two-layer `age` vault:
  - `vault.key.enc` — your `X25519` key protected by a passphrase using memory-hard `scrypt`.
  - `vault.enc` — compressed archive of all notebooks encrypted with `ChaCha20-Poly1305` (AEAD) and written atomically on every auto-save.
- **Hardened local server:** One-time 256-bit session token, `HttpOnly; SameSite=Strict` cookie, `X-CSRF-Token`, strict `Host`/`Origin`/`Sec-Fetch-Site` checks, CSP with per-request nonce, and `Cache-Control: no-store`.
- **Zero Python/JS dependencies:** Pure Python 3 standard library + single-file vanilla HTML/CSS/JS.
- **Privacy-enforced sync (off by default):**
  - **Google Drive** via `rclone` (with SHA-256 verification).
  - **Private GitHub only:** Automatically checks repository visibility before every push and refuses to upload if the repository is public. Stores the encrypted vault in a separate orphan `vault` branch so `main` stays clean.
  - **USB / Offline transfer:** Portable `export` and `import` commands with SHA-256 integrity checks.

## Requirements

- Python 3.10+
- [`age`](https://github.com/FiloSottile/age) (`age` and `age-keygen` in `$PATH`)
- Optional for Google Drive sync: [`rclone`](https://rclone.org/)
- Optional for private GitHub sync: `git` and `curl`

## Quick Start

```bash
chmod +x server.py sync.sh
./sync.sh install-hooks   # prevents committing vault/plaintext files to main
./server.py
```

On the first run, `server.py` creates `vault.key.enc` (prompting for a strong passphrase) and prints a one-time authenticated URL (`http://127.0.0.1:8080/?token=...`) to open in your browser.

## Sync & Portable Backup

Vault files (`vault.enc`, `vault.key.enc`, `vault.sha256`) and `sync.conf` are gitignored and never committed to the main code branch.

### Option 1 — USB Drive / Offline Transfer (Works Out of the Box)

Export your encrypted vault (zero plaintext) to a flash drive or folder:

```bash
./sync.sh export /path/to/usb/NotebookVault
```

Import it on another machine (verifies SHA-256 checksums automatically):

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
./sync.sh push    # verifies repo is private, then pushes encrypted vault to 'vault' branch
./sync.sh pull    # downloads and verifies from 'vault' branch
```

> If the repository is public (or privacy cannot be verified), `sync.sh` aborts immediately and keeps the vault local.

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
