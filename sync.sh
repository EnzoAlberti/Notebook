#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$(readlink -f "$0")")"

CMD="${1:-}"
ARG="${2:-}"
CONF="sync.conf"
VAULT_DIR=".vault-repo"
VAULT_BRANCH="vault"
FILES=("vault.enc" "vault.key.enc")

require_vault_files() {
  for f in "${FILES[@]}"; do
    if [ ! -f "$f" ]; then
      echo "Missing '$f'. Run ./server.py first to initialize your vault."
      exit 1
    fi
  done
}

load_conf() {
  if [ ! -f "$CONF" ]; then
    echo "Sync is disabled (local-only mode)."
    echo "Use './sync.sh init' to configure Google Drive or a private GitHub repo,"
    echo "or './sync.sh export /path/to/usb' to back up to a USB drive."
    exit 1
  fi
  # shellcheck disable=SC1090
  source "$CONF"
}

check_github_private() {
  local url="$1"
  local clean_url="${url%.git}"
  local owner_repo=""

  if ! command -v curl >/dev/null 2>&1; then
    echo "BLOCKED: 'curl' is required to verify GitHub repository privacy."
    return 1
  fi

  if [[ "$clean_url" =~ github\.com[:/]([^/]+/[^/]+)$ ]]; then
    owner_repo="${BASH_REMATCH[1]}"
  else
    echo "BLOCKED: Only GitHub repositories can be verified as private."
    echo "Vault remains local. Use Google Drive (rclone) or USB export instead."
    return 1
  fi

  # Unauthenticated GitHub API returns 200 for public repos and 404 for private repos
  local status
  status=$(curl -sS -o /dev/null -w "%{http_code}" --max-time 8 "https://api.github.com/repos/${owner_repo}" || echo "000")

  if [ "$status" = "200" ]; then
    echo "BLOCKED: GitHub repository '${owner_repo}' is PUBLIC."
    echo "Refusing to upload vault. Keeping everything strictly local."
    return 1
  elif [ "$status" != "404" ]; then
    echo "BLOCKED: Could not verify privacy of '${owner_repo}' (HTTP ${status})."
    echo "Refusing to push as a precaution."
    return 1
  fi

  # Secondary check: unauthenticated HTTPS read must fail on private repos
  if GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 \
     git -C "${TMPDIR:-/tmp}" -c credential.helper= ls-remote "https://github.com/${owner_repo}.git" HEAD >/dev/null 2>&1; then
    echo "BLOCKED: Repository '${owner_repo}' is publicly readable without authentication."
    return 1
  fi

  echo "Verified: GitHub repository '${owner_repo}' is private."
  return 0
}

install_hooks() {
  if [ ! -d ".git/hooks" ]; then
    echo "Not a Git repository."
    exit 1
  fi
  cat > .git/hooks/pre-commit <<'EOF'
#!/usr/bin/env bash
BLOCKED=$(git diff --cached --name-only | grep -E '(^notebooks/|^\.vault-repo/|\.enc$|\.txt$|^vault\.sha256$|^sync\.conf$)' || true)
if [ -n "$BLOCKED" ]; then
  echo "BLOCKED: Refusing to commit sensitive or vault files to the code branch:"
  echo "$BLOCKED"
  exit 1
fi
EOF
  chmod +x .git/hooks/pre-commit
  echo "Installed .git/hooks/pre-commit guard."
}

init_sync() {
  echo "Configure optional sync for your encrypted vault:"
  echo "  1) Google Drive via rclone (recommended cloud option)"
  echo "  2) GitHub repository (ONLY allowed if verified as private)"
  echo "  3) Local-only (disable cloud sync; use export/import for USB drives)"
  read -r -p "Option [1-3]: " choice

  case "$choice" in
    1)
      if ! command -v rclone >/dev/null 2>&1; then
        echo "Warning: 'rclone' is not installed yet. Install it and run 'rclone config' to link Google Drive."
      fi
      read -r -p "rclone remote path [gdrive:NotebookVault]: " remote
      remote="${remote:-gdrive:NotebookVault}"
      printf 'SYNC_MODE="gdrive"\nRCLONE_REMOTE="%s"\n' "$remote" > "$CONF"
      chmod 600 "$CONF"
      echo "Configured Google Drive sync -> ${remote} (saved in gitignored $CONF)."
      ;;
    2)
      read -r -p "Private GitHub repo URL (SSH or HTTPS): " remote
      if ! check_github_private "$remote"; then
        echo "GitHub sync was NOT enabled. Staying in local-only mode."
        exit 1
      fi
      printf 'SYNC_MODE="github"\nGIT_REMOTE="%s"\n' "$remote" > "$CONF"
      chmod 600 "$CONF"
      echo "Configured private GitHub sync (branch '${VAULT_BRANCH}') in $CONF."
      ;;
    3)
      rm -f "$CONF"
      echo "Sync disabled. Mode set to local-only (use './sync.sh export' for USB drives)."
      ;;
    *)
      echo "Invalid option."
      exit 1
      ;;
  esac
}

rekey_vault() {
  if [ ! -f "vault.key.enc" ]; then
    echo "vault.key.enc not found."
    exit 1
  fi
  echo "1) Enter CURRENT passphrase to unlock vault.key.enc:"
  KEY_DATA=$(age -d vault.key.enc)
  echo "2) Enter NEW passphrase:"
  printf '%s\n' "$KEY_DATA" | age -p -o vault.key.enc.tmp
  unset KEY_DATA
  chmod 600 vault.key.enc.tmp
  mv vault.key.enc.tmp vault.key.enc
  echo "Passphrase updated. Sync or export your vault again to update backups."
}

do_export() {
  local dest="$1"
  if [ -z "$dest" ]; then
    echo "Usage: ./sync.sh export /path/to/usb/NotebookVault"
    exit 1
  fi
  require_vault_files
  mkdir -p "$dest"
  cp -f "${FILES[@]}" "$dest/"
  (cd "$dest" && sha256sum "${FILES[@]}" > vault.sha256)
  chmod 600 "$dest/vault.enc" "$dest/vault.key.enc" 2>/dev/null || true
  sync
  echo "Encrypted vault exported and verified at: $dest"
  echo "Files written: vault.enc, vault.key.enc, vault.sha256 (zero plaintext)."
}

do_import() {
  local src="$1"
  if [ -z "$src" ]; then
    echo "Usage: ./sync.sh import /path/to/usb/NotebookVault"
    exit 1
  fi
  for f in "${FILES[@]}"; do
    if [ ! -f "$src/$f" ]; then
      echo "Missing '$src/$f'."
      exit 1
    fi
  done

  if [ -f "$src/vault.sha256" ]; then
    echo "Verifying SHA-256 checksums..."
    (cd "$src" && sha256sum -c vault.sha256)
  fi

  for f in "${FILES[@]}"; do
    cp -f "$src/$f" "./$f"
    chmod 600 "./$f"
  done
  echo "Encrypted vault imported from: $src"
}

do_push() {
  load_conf
  require_vault_files

  case "$SYNC_MODE" in
    gdrive)
      if ! command -v rclone >/dev/null 2>&1; then
        echo "Error: 'rclone' is not installed."
        exit 1
      fi
      TMP_DIR=$(mktemp -d)
      trap 'rm -rf "$TMP_DIR"' EXIT
      cp -f "${FILES[@]}" "$TMP_DIR/"
      (cd "$TMP_DIR" && sha256sum "${FILES[@]}" > vault.sha256)

      echo "Uploading encrypted vault to ${RCLONE_REMOTE} ..."
      for f in "${FILES[@]}" "vault.sha256"; do
        rclone copyto "$TMP_DIR/$f" "${RCLONE_REMOTE}/${f}"
      done
      echo "Encrypted vault synced to Google Drive."
      ;;

    github)
      check_github_private "$GIT_REMOTE"

      if [ ! -d "$VAULT_DIR/.git" ]; then
        mkdir -p "$VAULT_DIR"
        git -C "$VAULT_DIR" init -q
        git -C "$VAULT_DIR" remote add origin "$GIT_REMOTE"
      fi
      git -C "$VAULT_DIR" remote set-url origin "$GIT_REMOTE"

      if git -C "$VAULT_DIR" ls-remote --exit-code --heads origin "$VAULT_BRANCH" >/dev/null 2>&1; then
        git -C "$VAULT_DIR" fetch -q origin "$VAULT_BRANCH"
        git -C "$VAULT_DIR" checkout -q -B "$VAULT_BRANCH" "origin/$VAULT_BRANCH"
      else
        git -C "$VAULT_DIR" checkout -q --orphan "$VAULT_BRANCH"
        git -C "$VAULT_DIR" rm -rfq --ignore-unmatch . >/dev/null 2>&1 || true
      fi

      cp -f "${FILES[@]}" "$VAULT_DIR/"
      (cd "$VAULT_DIR" && sha256sum "${FILES[@]}" > vault.sha256)
      git -C "$VAULT_DIR" add "${FILES[@]}" vault.sha256
      git -C "$VAULT_DIR" commit -m "vault sync: $(date '+%Y-%m-%d %H:%M')" || echo "No vault changes to commit."
      git -C "$VAULT_DIR" push -u origin "$VAULT_BRANCH"
      echo "Encrypted vault pushed to private GitHub repo (branch '${VAULT_BRANCH}')."
      ;;

    *)
      echo "Unknown SYNC_MODE: $SYNC_MODE"
      exit 1
      ;;
  esac
}

do_pull() {
  load_conf

  case "$SYNC_MODE" in
    gdrive)
      if ! command -v rclone >/dev/null 2>&1; then
        echo "Error: 'rclone' is not installed."
        exit 1
      fi
      TMP_DIR=$(mktemp -d)
      trap 'rm -rf "$TMP_DIR"' EXIT

      echo "Downloading encrypted vault from ${RCLONE_REMOTE} ..."
      for f in "${FILES[@]}"; do
        rclone copyto "${RCLONE_REMOTE}/${f}" "$TMP_DIR/$f"
      done
      rclone copyto "${RCLONE_REMOTE}/vault.sha256" "$TMP_DIR/vault.sha256" 2>/dev/null || true

      if [ -f "$TMP_DIR/vault.sha256" ]; then
        echo "Verifying SHA-256 checksums..."
        (cd "$TMP_DIR" && sha256sum -c vault.sha256)
      fi

      for f in "${FILES[@]}"; do
        mv -f "$TMP_DIR/$f" "./$f"
        chmod 600 "./$f"
      done
      echo "Encrypted vault pulled from Google Drive."
      ;;

    github)
      check_github_private "$GIT_REMOTE"

      if [ ! -d "$VAULT_DIR/.git" ]; then
        mkdir -p "$VAULT_DIR"
        git -C "$VAULT_DIR" init -q
        git -C "$VAULT_DIR" remote add origin "$GIT_REMOTE"
      fi
      git -C "$VAULT_DIR" remote set-url origin "$GIT_REMOTE"
      git -C "$VAULT_DIR" fetch -q origin "$VAULT_BRANCH"
      git -C "$VAULT_DIR" checkout -q -B "$VAULT_BRANCH" "origin/$VAULT_BRANCH"

      if [ -f "$VAULT_DIR/vault.sha256" ]; then
        echo "Verifying SHA-256 checksums..."
        (cd "$VAULT_DIR" && sha256sum -c vault.sha256)
      fi

      for f in "${FILES[@]}"; do
        cp -f "$VAULT_DIR/$f" "./$f"
        chmod 600 "./$f"
      done
      echo "Encrypted vault pulled from private GitHub repo."
      ;;

    *)
      echo "Unknown SYNC_MODE: $SYNC_MODE"
      exit 1
      ;;
  esac
}

case "$CMD" in
  init)          init_sync ;;
  push)          do_push ;;
  pull)          do_pull ;;
  export)        do_export "$ARG" ;;
  import)        do_import "$ARG" ;;
  rekey)         rekey_vault ;;
  install-hooks) install_hooks ;;
  *)
    echo "Usage: ./sync.sh [init|push|pull|export <dir>|import <dir>|rekey|install-hooks]"
    exit 1
    ;;
esac
