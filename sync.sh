#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$(readlink -f "$0")")"

CMD="${1:-}"
ARG="${2:-}"
CONF="sync.conf"
LAST_SYNC=".last_sync"
BACKUP_DIR=".vault_backups"
MAX_BACKUPS=3
VAULT_DIR=".vault-repo"
VAULT_BRANCH="vault"
FILES=("vault.enc" "vault.key.enc")
TMP_DIR=""

cleanup_tmp() {
  if [ -n "${TMP_DIR:-}" ] && [ -d "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR"
  fi
}
trap cleanup_tmp EXIT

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

fingerprint_from_dir() {
  local dir="$1"
  for f in "${FILES[@]}"; do
    [ -f "$dir/$f" ] || return 1
  done
  local h1 h2
  h1=$(sha256sum "$dir/vault.enc" | awk '{print $1}')
  h2=$(sha256sum "$dir/vault.key.enc" | awk '{print $1}')
  printf '%s:%s\n' "$h1" "$h2"
}

fingerprint_from_shafile() {
  local shafile="$1"
  [ -f "$shafile" ] || return 1
  local h1 h2
  h1=$(awk '{f=$2; sub(/^\*/, "", f); if (f == "vault.enc") {print $1; exit}}' "$shafile")
  h2=$(awk '{f=$2; sub(/^\*/, "", f); if (f == "vault.key.enc") {print $1; exit}}' "$shafile")
  if [ -z "$h1" ] || [ -z "$h2" ]; then
    return 1
  fi
  printf '%s:%s\n' "$h1" "$h2"
}

save_last_sync() {
  (umask 077 && sha256sum "${FILES[@]}" > "${LAST_SYNC}.tmp")
  chmod 600 "${LAST_SYNC}.tmp"
  mv -f "${LAST_SYNC}.tmp" "$LAST_SYNC"
}

backup_local_vault() {
  local has_any=0
  for f in "${FILES[@]}"; do
    [ -f "$f" ] && has_any=1
  done
  [ "$has_any" -eq 0 ] && return 0

  (umask 077 && mkdir -p "$BACKUP_DIR")
  chmod 700 "$BACKUP_DIR"

  local ts slot max_seq=0 seq_str existing=()
  ts=$(date '+%Y%m%d-%H%M%S')
  shopt -s nullglob
  existing=("${BACKUP_DIR}/backup-${ts}-"*)
  shopt -u nullglob
  for p in "${existing[@]}"; do
    seq_str="${p##*-}"
    if [[ "$seq_str" =~ ^[0-9]+$ ]] && [ "$((10#$seq_str))" -gt "$max_seq" ]; then
      max_seq=$((10#$seq_str))
    fi
  done
  printf -v slot '%s/backup-%s-%03d' "$BACKUP_DIR" "$ts" "$((max_seq + 1))"

  (umask 077 && mkdir -p "$slot")
  chmod 700 "$slot"
  for f in "${FILES[@]}"; do
    if [ -f "$f" ]; then
      (umask 077 && cp -f "$f" "$slot/$f")
      chmod 600 "$slot/$f"
    fi
  done
  echo "Local backup saved: $slot"

  local backups=()
  local old_lc="${LC_ALL:-}"
  LC_ALL=C
  shopt -s nullglob
  backups=("$BACKUP_DIR"/backup-*)
  shopt -u nullglob
  if [ -n "$old_lc" ]; then
    LC_ALL="$old_lc"
  else
    unset LC_ALL
  fi

  local count="${#backups[@]}"
  if [ "$count" -gt "$MAX_BACKUPS" ]; then
    local remove_count=$((count - MAX_BACKUPS))
    local i
    for ((i = 0; i < remove_count; i++)); do
      rm -rf "${backups[$i]}"
    done
  fi
}

# Returns 0 to proceed, 2 if already up to date, 1 on conflict
check_push_conflict() {
  local local_fp="$1"
  local remote_fp="$2"
  local force="$3"
  local base_fp=""
  base_fp=$(fingerprint_from_shafile "$LAST_SYNC" 2>/dev/null || true)

  if [ -z "$remote_fp" ]; then
    return 0
  fi

  if [ "$local_fp" = "$remote_fp" ]; then
    save_last_sync || return 1
    echo "Remote vault is already up to date."
    return 2
  fi

  if [ -n "$base_fp" ] && [ "$remote_fp" = "$base_fp" ]; then
    return 0
  fi

  if [ "$force" -eq 1 ]; then
    echo "Warning: --force enabled. Overwriting remote vault."
    return 0
  fi

  echo "CONFLICT: Push blocked to prevent overwriting newer remote changes."
  if [ -z "$base_fp" ]; then
    echo "Reason: A remote vault already exists and no local sync baseline ($LAST_SYNC) was found."
  else
    echo "Reason: Remote vault changed since your last sync (likely pushed from another device)."
  fi
  echo "Options:"
  echo "  - Run './sync.sh pull' to inspect the remote version (local backup is saved automatically)."
  echo "  - Run './sync.sh push --force' ONLY if your local vault should replace the remote one."
  return 1
}

# Returns 0 to proceed, 2 if already up to date, 1 on conflict
check_pull_conflict() {
  local remote_fp="$1"
  local force="$2"
  local local_fp=""
  local base_fp=""
  local_fp=$(fingerprint_from_dir "." 2>/dev/null || true)
  base_fp=$(fingerprint_from_shafile "$LAST_SYNC" 2>/dev/null || true)

  if [ -z "$local_fp" ]; then
    return 0
  fi

  if [ "$local_fp" = "$remote_fp" ]; then
    save_last_sync || return 1
    echo "Local vault is already up to date."
    return 2
  fi

  if [ -n "$base_fp" ] && [ "$local_fp" = "$base_fp" ]; then
    return 0
  fi

  if [ "$force" -eq 1 ]; then
    echo "Warning: --force enabled. Overwriting local vault (a backup will be saved first)."
    return 0
  fi

  echo "CONFLICT: Pull blocked to prevent overwriting local changes."
  if [ -z "$base_fp" ]; then
    echo "Reason: Local vault exists and differs from remote (no $LAST_SYNC baseline found)."
  elif [ "$remote_fp" = "$base_fp" ]; then
    echo "Reason: Local vault has unpushed changes, while remote has NOT changed."
    echo "Tip: You probably want './sync.sh push' instead of 'pull'."
  else
    echo "Reason: Both local and remote vaults changed since your last sync."
  fi
  echo "Options:"
  echo "  - Run './sync.sh export /path/to/backup' to keep a separate copy of your local vault."
  echo "  - Run './sync.sh pull --force' to replace local with remote (automatic backup goes to $BACKUP_DIR/)."
  return 1
}

check_github_private() {
  local url="$1"
  local clean_url="${url%/}"
  clean_url="${clean_url%.git}"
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

  # Primary check: unauthenticated GitHub API returns 200 for public repos and 404 for private repos
  local status
  status=$(curl -q -s -o /dev/null -w "%{http_code}" --max-time 8 "https://api.github.com/repos/${owner_repo}" || true)
  status="${status:-000}"

  if [ "$status" = "200" ]; then
    echo "BLOCKED: GitHub repository '${owner_repo}' is PUBLIC."
    echo "Refusing to upload vault. Keeping everything strictly local."
    return 1
  elif [ "$status" != "404" ]; then
    echo "BLOCKED: Could not verify privacy of '${owner_repo}' (HTTP ${status})."
    echo "Refusing to push as a precaution."
    return 1
  fi

  # Secondary check: unauthenticated Git HTTP endpoint must not return 200
  local git_status
  git_status=$(curl -q -sL -o /dev/null -w "%{http_code}" --max-time 8 "https://github.com/${owner_repo}.git/info/refs?service=git-upload-pack" || true)
  git_status="${git_status:-000}"
  if [ "$git_status" = "200" ]; then
    echo "BLOCKED: Repository '${owner_repo}' is publicly readable without authentication."
    return 1
  elif [ "$git_status" != "401" ] && [ "$git_status" != "403" ] && [ "$git_status" != "404" ]; then
    echo "BLOCKED: Could not verify Git endpoint privacy for '${owner_repo}' (HTTP ${git_status})."
    return 1
  fi

  echo "Verified: GitHub repository '${owner_repo}' is private."
  return 0
}

ensure_vault_repo() {
  if [ ! -d "$VAULT_DIR/.git" ]; then
    (umask 077 && mkdir -p "$VAULT_DIR")
    git -C "$VAULT_DIR" init -q
    git -C "$VAULT_DIR" remote add origin "$GIT_REMOTE"
  fi
  chmod 700 "$VAULT_DIR"
  git -C "$VAULT_DIR" remote set-url origin "$GIT_REMOTE"
  if ! git -C "$VAULT_DIR" config user.name >/dev/null 2>&1; then
    git -C "$VAULT_DIR" config user.name "Notebook Vault"
  fi
  if ! git -C "$VAULT_DIR" config user.email >/dev/null 2>&1; then
    git -C "$VAULT_DIR" config user.email "vault@localhost"
  fi
}

# Returns 0 if remote branch exists, 2 if missing, 1 on connection/auth failure
git_remote_branch_state() {
  local repo="${1:-$VAULT_DIR}" rc=0
  git -C "$repo" ls-remote --exit-code --heads origin "$VAULT_BRANCH" >/dev/null 2>&1 || rc=$?
  if [ "$rc" -eq 0 ] || [ "$rc" -eq 2 ]; then
    return "$rc"
  fi
  echo "Error: Could not reach Git remote '${GIT_REMOTE}' (check network or credentials)." >&2
  return 1
}

# Returns fingerprint from origin/vault without modifying working tree files
git_remote_fingerprint() {
  local repo="$1" tmp="$2"
  if git -C "$repo" show "origin/${VAULT_BRANCH}:vault.sha256" > "$tmp/remote.sha256" 2>/dev/null; then
    if fingerprint_from_shafile "$tmp/remote.sha256" 2>/dev/null; then
      return 0
    fi
  fi
  local h1="" h2=""
  if git -C "$repo" show "origin/${VAULT_BRANCH}:vault.enc" > "$tmp/vault.enc" 2>/dev/null && \
     git -C "$repo" show "origin/${VAULT_BRANCH}:vault.key.enc" > "$tmp/vault.key.enc" 2>/dev/null; then
    h1=$(sha256sum "$tmp/vault.enc" | awk '{print $1}')
    h2=$(sha256sum "$tmp/vault.key.enc" | awk '{print $1}')
    rm -f "$tmp/vault.enc" "$tmp/vault.key.enc"
    printf '%s:%s\n' "$h1" "$h2"
    return 0
  fi
  rm -f "$tmp/vault.enc" "$tmp/vault.key.enc"
  printf 'unknown-remote\n'
}

# Queries rclone remote fingerprint; echoes empty string if remote dir/files don't exist yet, exits 1 on error
rclone_remote_fingerprint() {
  local tmp="$1"
  local listing="" rc=0
  listing=$(rclone lsf "${RCLONE_REMOTE}" --files-only 2>/dev/null) || rc=$?
  if [ "$rc" -eq 3 ]; then
    return 0
  elif [ "$rc" -ne 0 ]; then
    echo "Error: Could not reach rclone remote '${RCLONE_REMOTE}' (check network or rclone config)." >&2
    exit 1
  fi

  if printf '%s\n' "$listing" | grep -qx "vault.sha256"; then
    if rclone copyto "${RCLONE_REMOTE}/vault.sha256" "$tmp/remote.sha256" 2>/dev/null; then
      fingerprint_from_shafile "$tmp/remote.sha256" 2>/dev/null || printf 'unknown-remote\n'
      return 0
    fi
    printf 'unknown-remote\n'
    return 0
  fi

  if printf '%s\n' "$listing" | grep -qE '^vault\.(enc|key\.enc)$'; then
    printf 'unknown-remote\n'
  fi
}

install_hooks() {
  if [ ! -d ".git/hooks" ]; then
    echo "Not a Git repository."
    exit 1
  fi
  cat > .git/hooks/pre-commit <<'EOF'
#!/usr/bin/env bash
BLOCKED=$(git diff --cached --name-only | grep -E '(^notebooks/|^\.vault-repo/|^\.vault_backups/|^\.last_sync(\.tmp)?$|\.enc(\.|$)|\.txt$|\.bak$|^vault\.sha256$|^sync\.conf$)' || true)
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
  (umask 077 && printf '%s\n' "$KEY_DATA" | age -p -o vault.key.enc.tmp)
  unset KEY_DATA
  chmod 600 vault.key.enc.tmp
  mv -f vault.key.enc.tmp vault.key.enc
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

  backup_local_vault

  for f in "${FILES[@]}"; do
    (umask 077 && cp -f "$src/$f" "./$f")
    chmod 600 "./$f"
  done
  echo "Encrypted vault imported from: $src"
}

do_push() {
  local force=0
  if [ "${ARG:-}" = "--force" ]; then
    force=1
  elif [ -n "${ARG:-}" ]; then
    echo "Unknown flag for push: $ARG (use --force to override conflicts)"
    exit 1
  fi

  load_conf
  require_vault_files

  local local_fp remote_fp="" rc=0 branch_rc=0
  local_fp=$(fingerprint_from_dir ".")

  case "$SYNC_MODE" in
    gdrive)
      if ! command -v rclone >/dev/null 2>&1; then
        echo "Error: 'rclone' is not installed."
        exit 1
      fi
      TMP_DIR=$(mktemp -d)
      remote_fp=$(rclone_remote_fingerprint "$TMP_DIR")

      rc=0
      check_push_conflict "$local_fp" "$remote_fp" "$force" || rc=$?
      if [ "$rc" -eq 2 ]; then
        return 0
      elif [ "$rc" -ne 0 ]; then
        exit "$rc"
      fi

      cp -f "${FILES[@]}" "$TMP_DIR/"
      (cd "$TMP_DIR" && sha256sum "${FILES[@]}" > vault.sha256)

      echo "Uploading encrypted vault to ${RCLONE_REMOTE} ..."
      for f in "${FILES[@]}" "vault.sha256"; do
        rclone copyto "$TMP_DIR/$f" "${RCLONE_REMOTE}/${f}"
      done
      save_last_sync
      echo "Encrypted vault synced to Google Drive."
      ;;

    github)
      check_github_private "$GIT_REMOTE"
      ensure_vault_repo

      branch_rc=0
      git_remote_branch_state || branch_rc=$?
      if [ "$branch_rc" -eq 0 ]; then
        git -C "$VAULT_DIR" fetch -q origin "$VAULT_BRANCH"
        git -C "$VAULT_DIR" checkout -q -B "$VAULT_BRANCH" "origin/$VAULT_BRANCH"
        remote_fp=$(fingerprint_from_dir "$VAULT_DIR" 2>/dev/null || fingerprint_from_shafile "$VAULT_DIR/vault.sha256" 2>/dev/null || echo "unknown-remote")
      elif [ "$branch_rc" -eq 2 ]; then
        git -C "$VAULT_DIR" checkout -q --orphan "$VAULT_BRANCH"
        git -C "$VAULT_DIR" rm -rfq --ignore-unmatch . >/dev/null 2>&1 || true
      else
        exit "$branch_rc"
      fi

      rc=0
      check_push_conflict "$local_fp" "$remote_fp" "$force" || rc=$?
      if [ "$rc" -eq 2 ]; then
        return 0
      elif [ "$rc" -ne 0 ]; then
        exit "$rc"
      fi

      cp -f "${FILES[@]}" "$VAULT_DIR/"
      (cd "$VAULT_DIR" && sha256sum "${FILES[@]}" > vault.sha256)
      git -C "$VAULT_DIR" add "${FILES[@]}" vault.sha256
      if ! git -C "$VAULT_DIR" diff --cached --quiet; then
        git -C "$VAULT_DIR" commit -q -m "vault sync: $(date '+%Y-%m-%d %H:%M')"
      fi
      git -C "$VAULT_DIR" push -u origin "$VAULT_BRANCH"
      save_last_sync
      echo "Encrypted vault pushed to private GitHub repo (branch '${VAULT_BRANCH}')."
      ;;

    *)
      echo "Unknown SYNC_MODE: $SYNC_MODE"
      exit 1
      ;;
  esac
}

do_pull() {
  local force=0
  if [ "${ARG:-}" = "--force" ]; then
    force=1
  elif [ -n "${ARG:-}" ]; then
    echo "Unknown flag for pull: $ARG (use --force to override conflicts)"
    exit 1
  fi

  load_conf

  local remote_fp="" rc=0 branch_rc=0

  case "$SYNC_MODE" in
    gdrive)
      if ! command -v rclone >/dev/null 2>&1; then
        echo "Error: 'rclone' is not installed."
        exit 1
      fi
      TMP_DIR=$(mktemp -d)

      echo "Downloading encrypted vault from ${RCLONE_REMOTE} ..."
      for f in "${FILES[@]}"; do
        rclone copyto "${RCLONE_REMOTE}/${f}" "$TMP_DIR/$f"
      done
      rclone copyto "${RCLONE_REMOTE}/vault.sha256" "$TMP_DIR/vault.sha256" 2>/dev/null || true

      if [ -f "$TMP_DIR/vault.sha256" ]; then
        echo "Verifying SHA-256 checksums..."
        (cd "$TMP_DIR" && sha256sum -c vault.sha256)
      fi

      remote_fp=$(fingerprint_from_dir "$TMP_DIR")
      rc=0
      check_pull_conflict "$remote_fp" "$force" || rc=$?
      if [ "$rc" -eq 2 ]; then
        return 0
      elif [ "$rc" -ne 0 ]; then
        exit "$rc"
      fi

      backup_local_vault

      for f in "${FILES[@]}"; do
        (umask 077 && mv -f "$TMP_DIR/$f" "./$f")
        chmod 600 "./$f"
      done
      save_last_sync
      echo "Encrypted vault pulled from Google Drive."
      ;;

    github)
      check_github_private "$GIT_REMOTE"
      ensure_vault_repo

      branch_rc=0
      git_remote_branch_state || branch_rc=$?
      if [ "$branch_rc" -eq 2 ]; then
        echo "Remote branch '${VAULT_BRANCH}' does not exist yet. Run './sync.sh push' first."
        exit 1
      elif [ "$branch_rc" -ne 0 ]; then
        exit "$branch_rc"
      fi

      git -C "$VAULT_DIR" fetch -q origin "$VAULT_BRANCH"
      git -C "$VAULT_DIR" checkout -q -B "$VAULT_BRANCH" "origin/$VAULT_BRANCH"

      if [ -f "$VAULT_DIR/vault.sha256" ]; then
        echo "Verifying SHA-256 checksums..."
        (cd "$VAULT_DIR" && sha256sum -c vault.sha256)
      fi

      remote_fp=$(fingerprint_from_dir "$VAULT_DIR")
      rc=0
      check_pull_conflict "$remote_fp" "$force" || rc=$?
      if [ "$rc" -eq 2 ]; then
        return 0
      elif [ "$rc" -ne 0 ]; then
        exit "$rc"
      fi

      backup_local_vault

      for f in "${FILES[@]}"; do
        (umask 077 && cp -f "$VAULT_DIR/$f" "./$f")
        chmod 600 "./$f"
      done
      save_last_sync
      echo "Encrypted vault pulled from private GitHub repo."
      ;;

    *)
      echo "Unknown SYNC_MODE: $SYNC_MODE"
      exit 1
      ;;
  esac
}

do_status() {
  local check_remote=0
  if [ "${ARG:-}" = "--remote" ]; then
    check_remote=1
  elif [ -n "${ARG:-}" ]; then
    echo "Unknown flag for status: $ARG (use --remote to compare with remote)"
    exit 1
  fi

  local mode="local-only" target=""
  if [ -f "$CONF" ]; then
    # shellcheck disable=SC1090
    source "$CONF"
    mode="${SYNC_MODE:-unknown}"
    if [ "$mode" = "github" ]; then
      target="${GIT_REMOTE:-}"
    elif [ "$mode" = "gdrive" ]; then
      target="${RCLONE_REMOTE:-}"
    fi
  fi

  echo "Sync mode:     ${mode}${target:+ ($target)}"

  local local_fp="" base_fp=""
  local_fp=$(fingerprint_from_dir "." 2>/dev/null || true)
  base_fp=$(fingerprint_from_shafile "$LAST_SYNC" 2>/dev/null || true)

  if [ -z "$local_fp" ]; then
    echo "Local vault:   missing"
    echo "Local state:   none (no local vault)"
  else
    echo "Local vault:   present (sha256:${local_fp:0:12}...)"
    if [ -z "$base_fp" ]; then
      echo "Local state:   MODIFIED (no sync baseline yet; run push or pull)"
    elif [ "$local_fp" = "$base_fp" ]; then
      echo "Local state:   clean (matches last sync)"
    else
      echo "Local state:   MODIFIED (unpushed local changes)"
    fi
  fi

  local backups=()
  shopt -s nullglob
  backups=("$BACKUP_DIR"/backup-*)
  shopt -u nullglob
  echo "Local backups: ${#backups[@]}/${MAX_BACKUPS} in ${BACKUP_DIR}/"

  if [ "$check_remote" -eq 1 ] && [ "$mode" != "local-only" ]; then
    local remote_fp="" branch_rc=0
    TMP_DIR=$(mktemp -d)
    if [ "$mode" = "github" ]; then
      local probe_repo="$VAULT_DIR"
      if [ ! -d "$VAULT_DIR/.git" ]; then
        probe_repo="$TMP_DIR/probe-repo"
        mkdir -p "$probe_repo"
        git -C "$probe_repo" init -q
        git -C "$probe_repo" remote add origin "$GIT_REMOTE"
      else
        git -C "$VAULT_DIR" remote set-url origin "$GIT_REMOTE"
      fi
      git_remote_branch_state "$probe_repo" || branch_rc=$?
      if [ "$branch_rc" -eq 0 ]; then
        git -C "$probe_repo" fetch -q origin "$VAULT_BRANCH"
        remote_fp=$(git_remote_fingerprint "$probe_repo" "$TMP_DIR")
      elif [ "$branch_rc" -ne 2 ]; then
        exit "$branch_rc"
      fi
    elif [ "$mode" = "gdrive" ]; then
      if ! command -v rclone >/dev/null 2>&1; then
        echo "Error: 'rclone' is not installed."
        exit 1
      fi
      remote_fp=$(rclone_remote_fingerprint "$TMP_DIR")
    fi

    if [ -z "$remote_fp" ]; then
      echo "Remote state:  empty (no remote vault yet)"
    elif [ -n "$local_fp" ] && [ "$local_fp" = "$remote_fp" ]; then
      echo "Remote state:  in sync"
    elif [ -n "$base_fp" ] && [ "$remote_fp" = "$base_fp" ]; then
      echo "Remote state:  local is ahead -> run './sync.sh push'"
    elif [ -n "$base_fp" ] && [ "$local_fp" = "$base_fp" ]; then
      echo "Remote state:  remote is ahead -> run './sync.sh pull'"
    else
      echo "Remote state:  DIVERGED (local and remote differ; inspect before pushing/pulling)"
    fi
  fi
}

case "$CMD" in
  init)          init_sync ;;
  push)          do_push ;;
  pull)          do_pull ;;
  status)        do_status ;;
  export)        do_export "$ARG" ;;
  import)        do_import "$ARG" ;;
  rekey)         rekey_vault ;;
  install-hooks) install_hooks ;;
  *)
    echo "Usage: ./sync.sh [init|push [--force]|pull [--force]|status [--remote]|export <dir>|import <dir>|rekey|install-hooks]"
    exit 1
    ;;
esac
