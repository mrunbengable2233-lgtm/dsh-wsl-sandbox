#!/usr/bin/env bash
# dsh-wsl-sandbox — Laptop-Friendly, Zero-Docker, Zero-Kernel-Build WSL 2 Provisioner
#
# Installs Codex-aligned prebuilt binary toolchains into any modern WSL 2 Linux distro
# (Ubuntu 26.04/24.04/22.04, Debian, Kali, Fedora, Arch, openSUSE, Alpine) in small,
# idempotent, resumable steps.
#
# Hard invariants:
# - ZERO Docker builds, ZERO kernel compilation, ZERO Python source compilation (uses Astral `uv`).
# - NEVER edits /etc/wsl.conf or /etc/fstab during normal provisioning (WSL Settings & WSL Manager
#   share those exact paths).
# - NEVER recommends `wsl.exe --shutdown` (which kills all other WSL terminals/distros); always
#   targets ONLY the current distro via `wsl.exe --terminate <Distro>`.
# - Locks private config directories to 0700 and backup snapshots to read-only 0400.
#
# Usage:
#   bash provision-wsl.sh --profile core|standard|universal [--mirror global|cn] \
#     [--proxy http://127.0.0.1:7890] [--step all|base|cli|node|python|go|rust|go-rust|extra] [--dry-run]

set -euo pipefail

PROFILE="standard"
MIRROR="global"
PROXY=""
STEP="all"
DRY_RUN="false"
OFFLINE_MODE="false"
ACTION="provision"
CUSTOM_BACKUP_DIR=""
OPEN_BACKUP_EXPLORER="false"
UPGRADE_NODE="false"
PURGE_TOOLCHAINS="false"
SKIP_RESTORE_ON_UNINSTALL="false"
UNINSTALL_WORKSPACE_ROOT=""
CREATED_DEFAULT_WORKSPACE="false"

usage() {
  cat <<'EOF'
Usage: provision-wsl.sh [options]
  --profile core|standard|universal   Toolchain profile (default: standard)
                                        core      (~350MB): sandbox base + Codex CLI + C/C++ base + system python3
                                                            + shared Node (>=22) or verified prebuilt Node 24 LTS
                                        standard  (~1.2GB): core + ccache/proto + mise + uv + pytest/ruff/mypy/pyright/black
                                                            + pnpm/yarn/bun/ts/eslint/prettier + Go + golangci-lint + Rust minimal
                                        universal (~3.5GB): standard + clang/bazelisk + mise Node 22 & 24 LTS + poetry/isort
                                                            + OpenJDK 21 + maven + gradle + ruby + php-cli + composer
  --mirror  global|cn                 Use global upstream or China mirrors (default: global)
  --proxy   <url>                     Optional HTTP/SOCKS5 upstream proxy (e.g. http://127.0.0.1:7890)
  --step    all|base|cli|node|python|go|rust|go-rust|extra
                                      Run one idempotent step or all steps (default: all)
  --offline                           Offline mode: skip remote index refreshes and network downloads; use already-installed tools or local cache
  --upgrade-node                      Upgrade existing Node 22.x in WSL to Node 24 Active LTS (default reuses >=22)
  --backup-configs                    Snapshot original /etc/wsl.conf, /etc/fstab & mounts (read-only 0400, SHA-256 deduped)
  --backup-dir <path>                 Custom backup directory (Linux path or Windows path like D:\Backups\WSL)
  --open-backup-dir                   Open the backup directory in native Windows Explorer
  --disable-automount                 Back up /etc/wsl.conf and set [automount] enabled = false
                                      (Note: shared with WSL Settings & WSL Manager; apply via `wsl.exe --terminate <Distro>`)
  --restore-configs                   Restore original /etc/wsl.conf & package mirror sources from backup
  --uninstall                         Restore configs, strip shell hooks, and remove all WSL plugin state/runner/caches/temp dirs
  --purge-toolchains                  With --uninstall: also remove packages & toolchains recorded as newly installed in provision-manifest.json
  --skip-restore                      With --uninstall: skip restoring /etc/wsl.conf & APT mirror sources
  --dry-run                           Print planned actions without modifying the system
  -h, --help                          Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile) PROFILE="${2:?Missing value for --profile}"; shift 2 ;;
    --mirror)  MIRROR="${2:?Missing value for --mirror}"; shift 2 ;;
    --proxy)   PROXY="${2:?Missing value for --proxy}"; shift 2 ;;
    --step)    STEP="${2:?Missing value for --step}"; shift 2 ;;
    --offline)           OFFLINE_MODE="true"; shift ;;
    --upgrade-node)      UPGRADE_NODE="true"; shift ;;
    --backup-configs)    ACTION="backup"; shift ;;
    --backup-dir)        CUSTOM_BACKUP_DIR="${2:?Missing value for --backup-dir}"; shift 2 ;;
    --open-backup-dir)   OPEN_BACKUP_EXPLORER="true"; shift ;;
    --disable-automount) ACTION="disable-automount"; shift ;;
    --restore-configs)   ACTION="restore"; shift ;;
    --uninstall)                 ACTION="uninstall"; shift ;;
    --purge-toolchains)          PURGE_TOOLCHAINS="true"; shift ;;
    --skip-restore)              SKIP_RESTORE_ON_UNINSTALL="true"; shift ;;
    --workspace-root)            UNINSTALL_WORKSPACE_ROOT="${2:?Missing value for --workspace-root}"; shift 2 ;;
    --created-default-workspace) CREATED_DEFAULT_WORKSPACE="true"; shift ;;
    --dry-run)                   DRY_RUN="true"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[ERROR] Unknown argument: $1" >&2; usage; exit 2 ;;
  esac
done

case "$PROFILE" in
  core|standard|universal) ;;
  *) echo "[ERROR] Invalid --profile '$PROFILE' (expected core|standard|universal)" >&2; exit 2 ;;
esac

case "$MIRROR" in
  global|cn) ;;
  *) echo "[ERROR] Invalid --mirror '$MIRROR' (expected global|cn)" >&2; exit 2 ;;
esac

case "$STEP" in
  all|base|cli|node|python|go|rust|go-rust|extra) ;;
  *) echo "[ERROR] Invalid --step '$STEP' (expected all|base|cli|node|python|go|rust|go-rust|extra)" >&2; exit 2 ;;
esac

if [[ "$(id -u)" -eq 0 ]]; then
  echo "[ERROR] Do not run provision-wsl.sh as root (UID 0). Run as your non-root WSL user (sudo is invoked only for package installs)." >&2
  exit 1
fi

CURRENT_USER="$(id -un 2>/dev/null || true)"
case "${HOME:-}" in
  ""|[!/]*|/mnt/*)
    PW_HOME="$(awk -F: -v u="$CURRENT_USER" '$1 == u { print $6; exit }' /etc/passwd 2>/dev/null || true)"
    if [[ -z "$PW_HOME" ]] && command -v getent >/dev/null 2>&1 && [[ -n "$CURRENT_USER" ]]; then
      PW_HOME="$(getent passwd "$CURRENT_USER" 2>/dev/null | awk -F: '{ print $6; exit }' || true)"
    fi
    if [[ "$PW_HOME" == /* && "$PW_HOME" != /mnt/* ]]; then
      export HOME="$PW_HOME"
    fi
    ;;
esac

# Detect Linux distribution, libc, init system & NixOS immutability
DISTRO_ID="linux"
DISTRO_LIKE=""
DISTRO_PRETTY="Linux"
if [[ -r /etc/os-release ]]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  DISTRO_ID="${ID:-linux}"
  DISTRO_LIKE="${ID_LIKE:-}"
  DISTRO_PRETTY="${PRETTY_NAME:-$DISTRO_ID}"
fi

IS_NIXOS="false"
if [[ "$DISTRO_ID" == "nixos" || -d /etc/nixos || -d /run/current-system ]]; then
  IS_NIXOS="true"
fi

IS_MUSL="false"
if { ldd --version 2>&1 || true; } | grep -qi musl || ls /lib/ld-musl-* >/dev/null 2>&1; then
  IS_MUSL="true"
fi

INIT_SYSTEM="wsl-init"
if [[ -d /run/systemd/system ]]; then
  INIT_SYSTEM="systemd"
elif [[ -d /run/openrc ]]; then
  INIT_SYSTEM="openrc"
elif [[ -d /run/runit ]]; then
  INIT_SYSTEM="runit"
fi

PKG_MGR="unknown"
if command -v apt-get >/dev/null 2>&1; then
  PKG_MGR="apt"
elif command -v dnf >/dev/null 2>&1; then
  PKG_MGR="dnf"
elif command -v pacman >/dev/null 2>&1; then
  PKG_MGR="pacman"
elif command -v zypper >/dev/null 2>&1; then
  PKG_MGR="zypper"
elif command -v apk >/dev/null 2>&1; then
  PKG_MGR="apk"
elif [[ "$IS_NIXOS" == "true" ]]; then
  PKG_MGR="nix"
fi

has_glibc_dynamic_loader() {
  [[ -n "${NIX_LD:-}" && -e "${NIX_LD}" ]] && return 0
  local ld
  for ld in /lib64/ld-linux*.so* /lib/ld-linux*.so* /lib/*-linux-gnu*/ld-linux*.so*; do
    if [[ -e "$ld" ]]; then
      return 0
    fi
  done
  return 1
}

print_nixos_guidance() {
  cat >&2 <<'EOF'
[NixOS / Immutable Linux] Detected declarative/immutable NixOS environment without classic FHS package manager:
  1. Add required sandbox & CLI packages to /etc/nixos/configuration.nix (then run `sudo nixos-rebuild switch`):
       environment.systemPackages = with pkgs; [
         bubblewrap util-linux socat bash curl gnutar unzip xz
         nodejs_24 git ripgrep fd jq python3 gcc cmake gnumake pkg-config
         # For profile=standard add: go rustc cargo uv mise
       ];
       # Optional (only needed if running generic prebuilt Linux tarballs such as bun/golangci-lint):
       programs.nix-ld.enable = true;
  2. Or install quickly into user profile (with Nix flakes enabled):
       nix profile install nixpkgs#bubblewrap nixpkgs#util-linux nixpkgs#socat nixpkgs#nodejs_24 nixpkgs#git nixpkgs#ripgrep nixpkgs#fd nixpkgs#jq nixpkgs#python3
EOF
}

SUDO_CMD=""
if command -v sudo >/dev/null 2>&1; then
  SUDO_CMD="sudo"
elif command -v doas >/dev/null 2>&1; then
  SUDO_CMD="doas"
fi

run_cmd() {
  if [[ "$DRY_RUN" == "true" ]]; then
    echo "[dry-run] $*"
  else
    "$@"
  fi
}

run_priv() {
  if [[ "$DRY_RUN" == "true" ]]; then
    echo "[dry-run] ${SUDO_CMD:-sudo} $*"
    return 0
  fi
  if [[ "$(id -u)" -eq 0 ]]; then
    "$@"
    return $?
  fi
  if [[ -z "$SUDO_CMD" ]]; then
    echo "[ERROR] Neither sudo nor doas is installed to execute privileged command: $*" >&2
    exit 1
  fi
  "$SUDO_CMD" "$@"
}

detect_path_fstype() {
  local p="$1"
  local fs_type=""
  if command -v stat >/dev/null 2>&1; then
    fs_type="$(stat -f -c '%T' "$p" 2>/dev/null || true)"
    case "$fs_type" in
      ext*|btrfs|xfs|zfs|f2fs|overlay|tmpfs|9p|v9fs|drvfs|cifs|smb*) printf '%s\n' "$fs_type"; return 0 ;;
    esac
  fi
  if command -v findmnt >/dev/null 2>&1; then
    fs_type="$(findmnt -n -o FSTYPE --target "$p" 2>/dev/null | sed -n '1p' || true)"
    if [[ -n "$fs_type" ]]; then printf '%s\n' "$fs_type"; return 0; fi
  fi
  if command -v df >/dev/null 2>&1; then
    fs_type="$(df -PT "$p" 2>/dev/null | awk 'NR==2 { print $2 }' || true)"
    if [[ -n "$fs_type" ]]; then printf '%s\n' "$fs_type"; return 0; fi
  fi
  if [[ -r /proc/mounts ]]; then
    local abs_p
    abs_p="$(readlink -f "$p" 2>/dev/null || printf '%s' "$p")"
    fs_type="$(awk -v tgt="$abs_p" 'BEGIN { best_len=0; best_fs="" } { mp=$2; fs=$3; if (tgt == mp || index(tgt, (mp == "/" ? "/" : mp "/")) == 1) { if (length(mp) > best_len) { best_len=length(mp); best_fs=fs } } } END { print best_fs }' /proc/mounts 2>/dev/null || true)"
  fi
  printf '%s\n' "$fs_type"
}

CURRENT_WSL_DISTRO="${WSL_DISTRO_NAME:-<YourDistro>}"

CONFIG_ROOT="$HOME/.config/dsh-wsl-sandbox"
MANIFEST_FILE="$CONFIG_ROOT/provision-manifest.json"
BACKUP_DIR="$CONFIG_ROOT/backups"
if [[ -n "$CUSTOM_BACKUP_DIR" ]]; then
  if [[ "$CUSTOM_BACKUP_DIR" =~ ^([A-Za-z]):[\\/](.*)$ ]]; then
    DRV="$(echo "${BASH_REMATCH[1]}" | tr '[:upper:]' '[:lower:]')"
    REST="$(echo "${BASH_REMATCH[2]}" | tr '\\' '/')"
    BACKUP_DIR="/mnt/${DRV}/${REST%/}"
  else
    BACKUP_DIR="${CUSTOM_BACKUP_DIR%/}"
  fi
fi

validate_backup_dir() {
  local target="$1"
  local norm="${target%/}"
  case "$norm" in
    ""|"/"|"/etc"|"/root"|"$HOME"|"$HOME/.dsh"|"$HOME/.ssh"|"$HOME/.gnupg"|"$HOME/.aws"|"$HOME/.kube"|"$CONFIG_ROOT")
      echo "[ERROR] Refusing to use sensitive/live configuration directory as backup dir: '$target'" >&2
      exit 2
      ;;
  esac
  if [[ "$norm" == */.dsh || "$norm" == */.ssh || "$norm" == */.gnupg || "$norm" == */AppData/Local/Packages* || "$norm" == */AppData/Local/wsl* ]]; then
    echo "[ERROR] Refusing to write backups into a live credential or WSL VHDX storage directory: '$target'" >&2
    exit 2
  fi
}
validate_backup_dir "$BACKUP_DIR"

save_readonly_file() {
  local src="$1"
  local dest="$2"
  if [[ -f "$dest" ]]; then
    chmod u+w "$dest" 2>/dev/null || true
  fi
  cp "$src" "$dest"
  chmod 400 "$dest"
}

write_readonly_text() {
  local dest="$1"
  local text="$2"
  if [[ -f "$dest" ]]; then
    chmod u+w "$dest" 2>/dev/null || true
  fi
  printf '%s\n' "$text" > "$dest"
  chmod 400 "$dest"
}

file_sha256() {
  local f="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$f" 2>/dev/null | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$f" 2>/dev/null | awk '{print $1}'
  else
    wc -c < "$f" 2>/dev/null | tr -d ' '
  fi
}

# Writes `.orig` once (0400), skips creating duplicate `.bak` if SHA-256 matches latest snapshot,
# and rotates rolling `.bak` snapshots to at most 5 (unlocking 0400 before deleting old `.bak`).
save_deduped_backup_series_to() {
  local dest_dir="$1"
  local src_file="$2"
  local orig_name="$3"
  local prefix="$4"
  local ext="$5"
  local ts="$6"
  local orig_path="$dest_dir/$orig_name"

  if [[ ! -f "$orig_path" ]]; then
    save_readonly_file "$src_file" "$orig_path"
    echo "[backup] Saved pristine read-only $orig_name -> $orig_path"
  fi

  local latest_rolling=""
  latest_rolling="$(ls -1 "$dest_dir/${prefix}."*".""$ext" 2>/dev/null | grep -v -F "/$orig_name" | sort | tail -n 1 || true)"
  local compare_file="${latest_rolling:-$orig_path}"

  if [[ -f "$compare_file" ]]; then
    local cur_hash prev_hash
    cur_hash="$(file_sha256 "$src_file")"
    prev_hash="$(file_sha256 "$compare_file")"
    if [[ -n "$cur_hash" && "$cur_hash" == "$prev_hash" ]]; then
      return 0
    fi
  fi

  save_readonly_file "$src_file" "$dest_dir/${prefix}.${ts}.${ext}"

  # Keep at most 5 rolling snapshots (never touch .orig)
  local old_file
  while IFS= read -r old_file; do
    [[ -z "$old_file" ]] && continue
    chmod u+w "$old_file" 2>/dev/null || true
    rm -f "$old_file" 2>/dev/null || true
  done < <(ls -1 "$dest_dir/${prefix}."*".""$ext" 2>/dev/null | grep -v -F "/$orig_name" | sort -r | tail -n +6 || true)
}

save_deduped_backup_series() {
  save_deduped_backup_series_to "$BACKUP_DIR" "$1" "$2" "$3" "$4" "$5"
}

backup_original_wsl_configs() {
  local ts
  ts="$(date +%Y%m%d-%H%M%S)"
  local internal_bk="$CONFIG_ROOT/backups"
  if [[ "$DRY_RUN" == "true" ]]; then
    echo "[dry-run] mkdir -p -m 700 $BACKUP_DIR && snapshot /etc/wsl.conf, /etc/fstab, /proc/mounts (read-only 0400, SHA-256 deduplicated)"
    return 0
  fi
  mkdir -p "$CONFIG_ROOT"
  chmod 700 "$CONFIG_ROOT"
  mkdir -p "$BACKUP_DIR"
  chmod 700 "$BACKUP_DIR"
  if [[ "$BACKUP_DIR" != "$internal_bk" ]]; then
    mkdir -p "$internal_bk"
    chmod 700 "$internal_bk"
  fi

  local bk_targets=("$BACKUP_DIR")
  [[ "$BACKUP_DIR" != "$internal_bk" ]] && bk_targets+=("$internal_bk")

  local dest_dir
  for dest_dir in "${bk_targets[@]}"; do
    if [[ -f /etc/wsl.conf ]]; then
      save_deduped_backup_series_to "$dest_dir" /etc/wsl.conf "wsl.conf.orig" "wsl.conf" "bak" "$ts"
    else
      if [[ ! -f "$dest_dir/wsl.conf.orig" && ! -f "$dest_dir/wsl.conf.orig.absent" ]]; then
        write_readonly_text "$dest_dir/wsl.conf.orig.absent" "# /etc/wsl.conf did not exist prior to dsh-wsl-sandbox setup (${ts})"
        echo "[backup] Recorded pristine state (no /etc/wsl.conf) -> $dest_dir/wsl.conf.orig.absent"
      fi
    fi

    if [[ -f /etc/fstab ]]; then
      save_deduped_backup_series_to "$dest_dir" /etc/fstab "fstab.orig" "fstab" "bak" "$ts"
    fi

    if [[ -r /proc/mounts ]]; then
      local mount_tmp
      mount_tmp="$(mktemp)"
      grep -E 'drvfs|9p|/mnt/' /proc/mounts > "$mount_tmp" 2>/dev/null || true
      save_deduped_backup_series_to "$dest_dir" "$mount_tmp" "drvfs-mounts.orig.txt" "drvfs-mounts" "txt" "$ts"
      rm -f "$mount_tmp"
    fi
  done
}

disable_wsl_automount() {
  backup_original_wsl_configs
  echo "=== [wsl.conf] Disabling OS-level Windows full-drive automount ([automount] enabled = false) ==="
  echo "[note] /etc/wsl.conf is shared with Windows WSL Settings and WSL Manager. Original backed up read-only under $BACKUP_DIR."
  if [[ "$DRY_RUN" == "true" ]]; then
    echo "[dry-run] Write [automount] enabled = false to /etc/wsl.conf"
    echo "[dry-run] Next: run 'wsl.exe --terminate ${CURRENT_WSL_DISTRO}' in PowerShell 7 (pwsh) (do NOT use --shutdown)"
    return 0
  fi
  local tmp_conf
  tmp_conf="$(mktemp)"
  if [[ -f /etc/wsl.conf ]]; then
    awk '
      BEGIN { in_auto=0; wrote_auto=0 }
      /^\[automount\]/ {
        print "[automount]"
        print "enabled = false"
        print "mountFsTab = false"
        in_auto=1; wrote_auto=1; next
      }
      /^\[/ { in_auto=0 }
      in_auto && /^[[:space:]]*(enabled|mountFsTab)[[:space:]]*=/ { next }
      { print }
      END {
        if (!wrote_auto) {
          print ""
          print "[automount]"
          print "enabled = false"
          print "mountFsTab = false"
        }
      }
    ' /etc/wsl.conf > "$tmp_conf"
  else
    cat > "$tmp_conf" <<'EOF'
[automount]
enabled = false
mountFsTab = false
EOF
  fi
  run_priv cp "$tmp_conf" /etc/wsl.conf
  run_priv chmod 644 /etc/wsl.conf
  rm -f "$tmp_conf"
  echo "[ok] Updated /etc/wsl.conf ([automount] enabled = false). Original backed up under $BACKUP_DIR."
  echo "[next] Run ONLY 'wsl.exe --terminate ${CURRENT_WSL_DISTRO}' in PowerShell 7 (pwsh) to apply to this distro without killing other WSL distros."
}

restore_original_wsl_configs() {
  local remove_apt_bak="${1:-false}"
  local restore_dir="$BACKUP_DIR"
  if [[ ! -f "$restore_dir/wsl.conf.orig" && ! -f "$restore_dir/wsl.conf.orig.absent" ]]; then
    if [[ -f "$CONFIG_ROOT/backups/wsl.conf.orig" || -f "$CONFIG_ROOT/backups/wsl.conf.orig.absent" ]]; then
      restore_dir="$CONFIG_ROOT/backups"
    fi
  fi
  echo "=== [restore] Restoring original WSL configuration from $restore_dir ==="
  if [[ "$DRY_RUN" == "true" ]]; then
    echo "[dry-run] Restore /etc/wsl.conf and /etc/apt sources from $CONFIG_ROOT/backups/apt (and legacy .bak if present)"
    return 0
  fi
  if [[ -f "$restore_dir/wsl.conf.orig" ]]; then
    if ! cmp -s "$restore_dir/wsl.conf.orig" /etc/wsl.conf 2>/dev/null; then
      run_priv cp "$restore_dir/wsl.conf.orig" /etc/wsl.conf
      run_priv chmod 644 /etc/wsl.conf
      echo "[ok] Restored /etc/wsl.conf from $restore_dir/wsl.conf.orig"
    else
      echo "[ok] /etc/wsl.conf already matches pristine $restore_dir/wsl.conf.orig"
    fi
  elif [[ -f "$restore_dir/wsl.conf.orig.absent" ]]; then
    if [[ -f /etc/wsl.conf ]]; then
      run_priv rm -f /etc/wsl.conf
      echo "[ok] Removed /etc/wsl.conf (system originally had no /etc/wsl.conf)"
    fi
  else
    echo "[info] No /etc/wsl.conf backup marker found in $restore_dir; left untouched."
  fi

  local apt_bk_root="$CONFIG_ROOT/backups/apt"
  [[ ! -d "$apt_bk_root" && -d "$restore_dir/apt" ]] && apt_bk_root="$restore_dir/apt"
  local restored_any="false"
  if [[ -d "$apt_bk_root" ]]; then
    local bk_file rel_apt dest_apt
    while IFS= read -r bk_file; do
      [[ -z "$bk_file" ]] && continue
      rel_apt="${bk_file#$apt_bk_root/}"
      dest_apt="/etc/apt/${rel_apt}"
      run_priv mkdir -p "$(dirname "$dest_apt")"
      run_priv cp "$bk_file" "$dest_apt"
      run_priv chmod 644 "$dest_apt"
      echo "[ok] Restored $dest_apt from $bk_file"
      restored_any="true"
    done < <(find "$apt_bk_root" -type f 2>/dev/null | sort || true)
  fi

  local legacy_bak orig_target
  for legacy_bak in /etc/apt/sources.list.bak /etc/apt/sources.list.d/*.bak; do
    [[ -f "$legacy_bak" ]] || continue
    orig_target="${legacy_bak%.bak}"
    if [[ "$restored_any" != "true" ]]; then
      run_priv cp "$legacy_bak" "$orig_target"
      run_priv chmod 644 "$orig_target"
      echo "[ok] Restored $orig_target from legacy $legacy_bak"
    fi
    run_priv rm -f "$legacy_bak"
  done
  if [[ "$remove_apt_bak" == "true" ]]; then
    rm -f /etc/apt/sources.list.d/*.bak 2>/dev/null || true
  fi
  echo "[next] Run 'wsl.exe --terminate ${CURRENT_WSL_DISTRO}' in PowerShell 7 (pwsh) if /etc/wsl.conf was changed (avoids killing other distros)."
}

uninstall_wsl_sandbox() {
  echo "=== [uninstall] Removing dsh-wsl-sandbox WSL artifacts (purgeToolchains=${PURGE_TOOLCHAINS}, dryRun=${DRY_RUN}) ==="

  case "${HOME:-}" in
    ""|[!/]*|/mnt/*)
      echo "[SECURITY] Refusing uninstall cleanup when HOME resolves to empty, relative, or /mnt/*: ${HOME:-}" >&2
      return 1
      ;;
  esac
  local home_fs=""
  home_fs="$(detect_path_fstype "$HOME")"
  case "$home_fs" in
    9p|v9fs|drvfs|cifs|smb*)
      echo "[SECURITY] Refusing uninstall cleanup on Windows DrvFS/9p filesystem ($home_fs): $HOME" >&2
      return 1
      ;;
  esac

  if [[ "$SKIP_RESTORE_ON_UNINSTALL" != "true" ]]; then
    restore_original_wsl_configs "true"
  fi

  # 1. Strip shell RC hooks & remove ~/.dsh-wsl-env.sh
  local rc
  for rc in "$HOME/.bashrc" "$HOME/.profile" "$HOME/.bash_profile" "$HOME/.zshrc"; do
    if [[ -f "$rc" && ! -L "$rc" && -w "$rc" ]] && grep -Fq '.dsh-wsl-env.sh' "$rc"; then
      if [[ "$DRY_RUN" == "true" ]]; then
        echo "[dry-run] Strip .dsh-wsl-env.sh source line from $rc"
      else
        local tmp_rc
        tmp_rc="$(mktemp)"
        if [[ -n "$tmp_rc" && -f "$tmp_rc" ]]; then
          grep -Fv '.dsh-wsl-env.sh' "$rc" > "$tmp_rc" || true
          cat "$tmp_rc" > "$rc"
          rm -f "$tmp_rc"
          echo "[ok] Cleaned shell hook from $rc"
        fi
      fi
    fi
  done

  if [[ -f "$HOME/.dsh-wsl-env.sh" ]]; then
    if [[ "$DRY_RUN" == "true" ]]; then
      echo "[dry-run] Remove $HOME/.dsh-wsl-env.sh"
    else
      chmod u+w "$HOME/.dsh-wsl-env.sh" 2>/dev/null || true
      rm -f "$HOME/.dsh-wsl-env.sh"
      echo "[ok] Removed $HOME/.dsh-wsl-env.sh"
    fi
  fi

  # 2. Optional toolchain delta rollback (from $MANIFEST_FILE)
  if [[ "$PURGE_TOOLCHAINS" == "true" ]]; then
    export PATH="$HOME/.dsh/runtime/bin:$HOME/.local/share/dsh/node/bin:$HOME/.local/share/dsh-wsl-sandbox/toolchains/node/bin:$HOME/.local/share/dsh-wsl-sandbox/toolchains/go/bin:$HOME/.local/share/mise/shims:$HOME/.local/bin:$HOME/.nvm/current/bin:$HOME/.volta/bin:$HOME/.cargo/bin:$HOME/.bun/bin:$PATH"
    if [[ -f "$MANIFEST_FILE" ]]; then
      echo "[uninstall] Rolling back newly installed toolchains & packages recorded in $MANIFEST_FILE ..."
      local uv_tools=() npm_globals=() created_paths=() installed_pkgs=()
      while IFS= read -r line; do [[ -n "$line" ]] && uv_tools+=("$line"); done < <(grep -o '"uv:[^"]*"' "$MANIFEST_FILE" 2>/dev/null | sed 's/"uv://;s/"$//' || true)
      while IFS= read -r line; do [[ -n "$line" ]] && npm_globals+=("$line"); done < <(grep -o '"npm:[^"]*"' "$MANIFEST_FILE" 2>/dev/null | sed 's/"npm://;s/"$//' || true)
      while IFS= read -r line; do [[ -n "$line" ]] && created_paths+=("$line"); done < <(grep -o '"path:[^"]*"' "$MANIFEST_FILE" 2>/dev/null | sed 's/"path://;s/"$//' || true)
      while IFS= read -r line; do [[ -n "$line" ]] && installed_pkgs+=("$line"); done < <(grep -o '"pkg:[^"]*"' "$MANIFEST_FILE" 2>/dev/null | sed 's/"pkg://;s/"$//' || true)

      if [[ ${#uv_tools[@]} -gt 0 ]] && command -v uv >/dev/null 2>&1; then
        for t in "${uv_tools[@]}"; do
          if [[ "$DRY_RUN" == "true" ]]; then echo "[dry-run] uv tool uninstall $t"; else uv tool uninstall "$t" 2>/dev/null || true; fi
        done
      fi
      if [[ ${#npm_globals[@]} -gt 0 ]] && command -v npm >/dev/null 2>&1; then
        if [[ "$DRY_RUN" == "true" ]]; then
          echo "[dry-run] npm uninstall -g --prefix $HOME/.local ${npm_globals[*]}"
        else
          npm uninstall -g --prefix "$HOME/.local" "${npm_globals[@]}" 2>/dev/null || true
        fi
      fi
      if [[ ${#created_paths[@]} -gt 0 ]]; then
        for p in "${created_paths[@]}"; do
          [[ -n "$p" ]] || continue
          case "$p" in /mnt/*|"/"|"$HOME"|"/usr"|"/usr/local"|"/etc") continue ;; esac
          if [[ -e "$p" || -L "$p" ]]; then
            if [[ "$DRY_RUN" == "true" ]]; then
              echo "[dry-run] Remove newly installed toolchain path: $p"
            elif [[ "$p" == /usr/local/* || "$p" == /etc/* ]]; then
              run_priv rm -rf "$p"
              echo "[ok] Removed $p"
            else
              chmod -R u+rwX "$p" 2>/dev/null || true
              rm -rf "$p"
              echo "[ok] Removed $p"
            fi
          fi
        done
      fi
      if [[ ${#installed_pkgs[@]} -gt 0 ]]; then
        if [[ "$DRY_RUN" == "true" ]]; then
          echo "[dry-run] Uninstall ${#installed_pkgs[@]} delta OS packages (${PKG_MGR}): ${installed_pkgs[*]}"
        else
          case "$PKG_MGR" in
            apt)    run_priv env DEBIAN_FRONTEND=noninteractive apt-get purge -y --auto-remove "${installed_pkgs[@]}" || true ;;
            dnf)    run_priv dnf remove -y "${installed_pkgs[@]}" || true ;;
            pacman) run_priv pacman -Rns --noconfirm "${installed_pkgs[@]}" || true ;;
            zypper) run_priv zypper --non-interactive remove "${installed_pkgs[@]}" || true ;;
            apk)    run_priv apk del "${installed_pkgs[@]}" || true ;;
          esac
        fi
      fi
    else
      echo "[info] $MANIFEST_FILE not found (was provision-wsl.sh run on v0.1.0 or skipped?); skipping automatic OS package purge."
    fi

    # Also clean legacy v0.1.0 NodeSource APT repo/keyring if present
    for legacy_ns in /etc/apt/sources.list.d/nodesource.list /etc/apt/keyrings/nodesource.gpg /usr/share/keyrings/nodesource.gpg; do
      if [[ -f "$legacy_ns" ]]; then
        if [[ "$DRY_RUN" == "true" ]]; then
          echo "[dry-run] Remove legacy NodeSource file: $legacy_ns"
        else
          run_priv rm -f "$legacy_ns"
          echo "[ok] Removed legacy NodeSource file: $legacy_ns"
        fi
      fi
    done
  fi

  # 3. Sweep runtime temp dirs across /run/user/<uid>, /dev/shm, and /tmp (unlocking 0444 empty-mask first)
  local tmp_base d
  for tmp_base in "/run/user/$(id -u)" "/dev/shm" "/tmp"; do
    [[ -d "$tmp_base" ]] || continue
    for d in "$tmp_base"/dsh-wsl-runner-* "$tmp_base"/dsh-wsl-proxy-*; do
      [[ -e "$d" || -L "$d" ]] || continue
      if [[ "$DRY_RUN" == "true" ]]; then
        echo "[dry-run] Remove runtime temp dir: $d"
      else
        chmod -R u+rwX "$d" 2>/dev/null || true
        rm -rf "$d" 2>/dev/null || true
      fi
    done
  done

  # 4. Remove workspace caches (~/.cache/dsh-wsl-sandbox) & staged runner/toolchains (~/.local/share/dsh-wsl-sandbox) & ~/.config/dsh-wsl-sandbox
  local plugin_dir
  for plugin_dir in "$HOME/.cache/dsh-wsl-sandbox" "$HOME/.local/share/dsh-wsl-sandbox" "$CONFIG_ROOT"; do
    case "$plugin_dir" in
      ""|"/"|/mnt/*)
        echo "[SECURITY] Refusing to remove Windows /mnt or root path: $plugin_dir" >&2
        continue
        ;;
    esac
    if [[ -e "$plugin_dir" || -L "$plugin_dir" ]]; then
      local dir_fs=""
      dir_fs="$(detect_path_fstype "$plugin_dir")"
      case "$dir_fs" in
        9p|v9fs|drvfs|cifs|smb*)
          echo "[SECURITY] Refusing to remove non-native Windows filesystem ($dir_fs): $plugin_dir" >&2
          continue
          ;;
      esac
      if [[ "$DRY_RUN" == "true" ]]; then
        echo "[dry-run] Unlock read-only files & remove directory: $plugin_dir"
      else
        chmod -R u+rwX "$plugin_dir" 2>/dev/null || true
        rm -rf "$plugin_dir"
        echo "[ok] Removed $plugin_dir"
      fi
    fi
  done

  # Clean isolated Node symlinks in ~/.dsh/runtime/bin if broken after removing ~/.local/share/dsh-wsl-sandbox
  if [[ -d "$HOME/.dsh/runtime/bin" ]]; then
    local link
    for link in "$HOME/.dsh/runtime/bin"/*; do
      if [[ -L "$link" && ! -e "$link" ]]; then
        [[ "$DRY_RUN" == "true" ]] && echo "[dry-run] Remove broken symlink $link" || rm -f "$link"
      fi
    done
    [[ "$DRY_RUN" != "true" ]] && rmdir "$HOME/.dsh/runtime/bin" "$HOME/.dsh/runtime" 2>/dev/null || true
  fi

  # 5. Remove plugin-created workspace ONLY if completely empty (never delete user files!)
  local target_ws="${UNINSTALL_WORKSPACE_ROOT:-$HOME/workspace}"
  case "$target_ws" in
    /mnt/*)
      echo "[SECURITY] Refusing to rmdir Windows /mnt path: $target_ws" >&2
      target_ws=""
      ;;
  esac
  if [[ -n "$target_ws" && ( "$CREATED_DEFAULT_WORKSPACE" == "true" || "$target_ws" == "$HOME/workspace" ) ]]; then
    if [[ -d "$target_ws" ]]; then
      local ws_fs=""
      ws_fs="$(detect_path_fstype "$target_ws")"
      case "$ws_fs" in
        9p|v9fs|drvfs|cifs|smb*)
          echo "[SECURITY] Refusing to touch Windows DrvFS workspace ($ws_fs): $target_ws" >&2
          ;;
        *)
          if [[ -z "$(ls -A "$target_ws" 2>/dev/null)" ]]; then
            if [[ "$DRY_RUN" == "true" ]]; then
              echo "[dry-run] Remove empty default workspace directory: $target_ws"
            else
              rmdir "$target_ws" 2>/dev/null || true
              echo "[ok] Removed empty $target_ws"
            fi
          else
            echo "[keep] Preserved non-empty $target_ws (contains user files)."
          fi
          ;;
      esac
    fi
  fi

  echo "[ok] WSL-side dsh-wsl-sandbox uninstall complete."
}

if [[ "$ACTION" == "backup" ]]; then
  backup_original_wsl_configs
  echo "[ok] Original WSL configuration snapshot saved (read-only 0400) under: $BACKUP_DIR"
  ls -la "$BACKUP_DIR" || true
  if [[ "$OPEN_BACKUP_EXPLORER" == "true" ]] && command -v wslpath >/dev/null 2>&1 && command -v explorer.exe >/dev/null 2>&1; then
    explorer.exe "$(wslpath -w "$BACKUP_DIR")" || true
  fi
  exit 0
elif [[ "$ACTION" == "disable-automount" ]]; then
  disable_wsl_automount
  exit 0
elif [[ "$ACTION" == "restore" ]]; then
  restore_original_wsl_configs
  exit 0
elif [[ "$ACTION" == "uninstall" ]]; then
  uninstall_wsl_sandbox
  exit 0
fi

# Always snapshot original WSL configs non-destructively before provisioning
backup_original_wsl_configs

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64)  GO_ARCH="amd64" ;;
  aarch64) GO_ARCH="arm64" ;;
  *) echo "[ERROR] Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

if [[ -n "$PROXY" ]]; then
  export HTTP_PROXY="$PROXY"
  export HTTPS_PROXY="$PROXY"
  export http_proxy="$PROXY"
  export https_proxy="$PROXY"
  export ALL_PROXY="$PROXY"
  echo "[info] Using upstream proxy: $PROXY"
fi

has_all_bins() {
  local b
  for b in "$@"; do
    command -v "$b" >/dev/null 2>&1 || return 1
  done
  return 0
}

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\n'/\\n}"
  printf '%s' "$s"
}

PKG_UPDATED="false"

pkg_update() {
  if [[ "$DRY_RUN" != "true" && "$PKG_UPDATED" == "true" ]]; then
    return 0
  fi
  if [[ "$OFFLINE_MODE" == "true" ]]; then
    if [[ "$DRY_RUN" == "true" ]]; then
      echo "[dry-run][offline] Skip remote package index refresh; use already-installed packages or local cache."
    else
      echo "[offline] Skipping remote package index refresh; checking already-installed packages / local cache..."
    fi
    PKG_UPDATED="true"
    return 0
  fi
  local proxy_env=()
  [[ -n "${HTTP_PROXY:-}" ]] && proxy_env+=("http_proxy=$HTTP_PROXY" "HTTP_PROXY=$HTTP_PROXY")
  [[ -n "${HTTPS_PROXY:-}" ]] && proxy_env+=("https_proxy=$HTTPS_PROXY" "HTTPS_PROXY=$HTTPS_PROXY")
  [[ -n "${ALL_PROXY:-}" ]] && proxy_env+=("all_proxy=$ALL_PROXY" "ALL_PROXY=$ALL_PROXY")
  local upd_rc=0
  case "$PKG_MGR" in
    apt)
      run_priv env DEBIAN_FRONTEND=noninteractive ${proxy_env[@]+"${proxy_env[@]}"} apt-get update -y || upd_rc=$?
      ;;
    dnf)
      run_priv env ${proxy_env[@]+"${proxy_env[@]}"} dnf makecache -y || upd_rc=$?
      ;;
    pacman)
      echo "[info] Arch pacman: skipping standalone 'pacman -Sy' (partial-upgrade hazard); using 'pacman -Syu --needed' during install."
      ;;
    zypper)
      run_priv env ${proxy_env[@]+"${proxy_env[@]}"} zypper --non-interactive refresh || upd_rc=$?
      ;;
    apk)
      run_priv env ${proxy_env[@]+"${proxy_env[@]}"} apk update || upd_rc=$?
      ;;
    *)
      echo "[warn] Unsupported Linux package manager on '${DISTRO_PRETTY}'. Will verify whether required binaries are already present."
      ;;
  esac
  PKG_UPDATED="true"
  if [[ $upd_rc -ne 0 ]]; then
    echo "[warn] Package repository refresh failed (offline or mirror unreachable, exit=$upd_rc); attempting local package cache..." >&2
  fi
  return 0
}

pkg_update_once() {
  pkg_update
}

is_os_pkg_installed() {
  local pkg="$1"
  case "$PKG_MGR" in
    apt)    dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -q "install ok installed" ;;
    dnf)    rpm -q "$pkg" >/dev/null 2>&1 ;;
    pacman) pacman -Qi "$pkg" >/dev/null 2>&1 ;;
    zypper) rpm -q "$pkg" >/dev/null 2>&1 ;;
    apk)    apk info -e "$pkg" >/dev/null 2>&1 ;;
    *)      return 1 ;;
  esac
}

record_manifest_entries() {
  if [[ "$DRY_RUN" == "true" || $# -eq 0 ]]; then
    return 0
  fi
  mkdir -p "$CONFIG_ROOT"
  chmod 700 "$CONFIG_ROOT"
  local existing=()
  if [[ -f "$MANIFEST_FILE" ]]; then
    while IFS= read -r item; do
      [[ -n "$item" ]] && existing+=("$item")
    done < <(grep -oE '"(pkg|uv|npm|path):[^"]*"' "$MANIFEST_FILE" 2>/dev/null | tr -d '"' || true)
  fi
  local item seen
  for item in "$@"; do
    seen="false"
    local ex
    for ex in "${existing[@]:-}"; do
      if [[ "$ex" == "$item" ]]; then seen="true"; break; fi
    done
    [[ "$seen" == "false" ]] && existing+=("$item")
  done

  local now_iso
  now_iso="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  {
    printf '{\n'
    printf '  "updatedAt": "%s",\n' "$now_iso"
    printf '  "profile": "%s",\n' "$PROFILE"
    printf '  "pkgManager": "%s",\n' "$PKG_MGR"
    printf '  "deltaEntries": [\n'
    local idx=0 total=${#existing[@]}
    for item in "${existing[@]:-}"; do
      idx=$((idx + 1))
      if [[ $idx -lt $total ]]; then
        printf '    "%s",\n' "$item"
      else
        printf '    "%s"\n' "$item"
      fi
    done
    printf '  ]\n'
    printf '}\n'
  } > "$MANIFEST_FILE"
  chmod 600 "$MANIFEST_FILE"
}

pkg_install() {
  if [[ $# -eq 0 ]]; then return 0; fi
  local missing_pkgs=()
  local newly_requested=()
  if [[ "$DRY_RUN" != "true" ]]; then
    local p
    for p in "$@"; do
      if ! is_os_pkg_installed "$p"; then
        missing_pkgs+=("$p")
        newly_requested+=("pkg:$p")
      fi
    done
    if [[ ${#missing_pkgs[@]} -eq 0 ]]; then
      echo "[ok] Required OS packages already installed; skipping package manager."
      return 0
    fi
  fi

  pkg_update

  local inst_targets=("$@")
  if [[ "$DRY_RUN" != "true" && ( "$PKG_MGR" == "apt" || "$PKG_MGR" == "dnf" ) ]]; then
    inst_targets=("${missing_pkgs[@]}")
  fi

  local inst_rc=0
  local proxy_env=()
  [[ -n "${HTTP_PROXY:-}" ]] && proxy_env+=("http_proxy=$HTTP_PROXY" "HTTP_PROXY=$HTTP_PROXY")
  [[ -n "${HTTPS_PROXY:-}" ]] && proxy_env+=("https_proxy=$HTTPS_PROXY" "HTTPS_PROXY=$HTTPS_PROXY")
  [[ -n "${ALL_PROXY:-}" ]] && proxy_env+=("all_proxy=$ALL_PROXY" "ALL_PROXY=$ALL_PROXY")
  case "$PKG_MGR" in
    apt)
      if [[ "$OFFLINE_MODE" == "true" ]]; then
        run_priv env DEBIAN_FRONTEND=noninteractive \
          apt-get install -y --no-download --no-install-recommends "${inst_targets[@]}" || inst_rc=$?
      else
        run_priv env DEBIAN_FRONTEND=noninteractive ${proxy_env[@]+"${proxy_env[@]}"} \
          apt-get install -y --no-install-recommends "${inst_targets[@]}" || inst_rc=$?
      fi
      ;;
    dnf)
      if [[ "$OFFLINE_MODE" == "true" ]]; then
        run_priv dnf install -y --cacheonly --skip-unavailable "${inst_targets[@]}" || inst_rc=$?
      else
        run_priv env ${proxy_env[@]+"${proxy_env[@]}"} \
          dnf install -y --skip-unavailable "${inst_targets[@]}" || inst_rc=$?
      fi
      ;;
    pacman)
      run_priv env ${proxy_env[@]+"${proxy_env[@]}"} \
        pacman -Syu --needed --noconfirm "${inst_targets[@]}" || inst_rc=$?
      ;;
    zypper)
      run_priv env ${proxy_env[@]+"${proxy_env[@]}"} \
        zypper --non-interactive install --no-recommends "${inst_targets[@]}" || inst_rc=$?
      ;;
    apk)
      run_priv env ${proxy_env[@]+"${proxy_env[@]}"} \
        apk add --no-cache "${inst_targets[@]}" || inst_rc=$?
      ;;
    *)
      echo "[ERROR] Unsupported Linux package manager on '${DISTRO_PRETTY}'." >&2
      return 1
      ;;
  esac

  if [[ $inst_rc -ne 0 ]]; then
    if [[ "$OFFLINE_MODE" == "true" ]]; then
      echo "[OFFLINE] Missing OS packages (${missing_pkgs[*]}) could not be installed without internet/local cache." >&2
    fi
    return $inst_rc
  fi

  if [[ ${#newly_requested[@]} -gt 0 ]]; then
    record_manifest_entries "${newly_requested[@]}"
  fi
  return 0
}

persist_profile_and_env() {
  local env_file="$HOME/.dsh-wsl-env.sh"
  local profile_json="$CONFIG_ROOT/profile.json"
  local now_iso
  now_iso="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

  if [[ "$DRY_RUN" == "true" ]]; then
    echo "[dry-run] Persist profile=${PROFILE} mirror=${MIRROR} to ${env_file} (0600) and ${profile_json} (0600)"
    return 0
  fi

  mkdir -p "$CONFIG_ROOT"
  chmod 700 "$CONFIG_ROOT"

  cat > "$profile_json" <<EOF
{
  "profile": "$(json_escape "$PROFILE")",
  "mirror": "$(json_escape "$MIRROR")",
  "distroId": "$(json_escape "$DISTRO_ID")",
  "distroPrettyName": "$(json_escape "$DISTRO_PRETTY")",
  "updatedAt": "$(json_escape "$now_iso")"
}
EOF
  chmod 600 "$profile_json"

  cat > "$env_file" <<EOF
# Managed by dsh-wsl-sandbox provision-wsl.sh (profile=${PROFILE}, mirror=${MIRROR})
export DSH_WSL_PROFILE="${PROFILE}"
export DSH_WSL_MIRROR="${MIRROR}"
for _dsh_dir in \
  "/usr/local/go/bin" \
  "/nix/var/nix/profiles/default/bin" \
  "/run/current-system/sw/bin" \
  "/etc/profiles/per-user/\${USER:-}/bin" \
  "\$HOME/.nix-profile/bin" \
  "\$HOME/.bun/bin" \
  "\$HOME/.cargo/bin" \
  "\$HOME/.volta/bin" \
  "\$HOME/.nvm/current/bin" \
  "\$HOME/.local/bin" \
  "\$HOME/.local/share/mise/shims" \
  "\$HOME/.local/share/dsh-wsl-sandbox/toolchains/go/bin" \
  "\$HOME/.local/share/dsh-wsl-sandbox/toolchains/node/bin" \
  "\$HOME/.local/share/dsh/node/bin" \
  "\$HOME/.dsh/runtime/bin"; do
  case ":\$PATH:" in
    *":\$_dsh_dir:"*) ;;
    *) export PATH="\$_dsh_dir:\$PATH" ;;
  esac
done
unset _dsh_dir
EOF

  if [[ "$MIRROR" == "cn" ]]; then
    cat >> "$env_file" <<'EOF'
export UV_INDEX_URL="https://pypi.tuna.tsinghua.edu.cn/simple"
export UV_PYTHON_INSTALL_MIRROR="https://mirror.nju.edu.cn/github-release/astral-sh/python-build-standalone"
export PIP_INDEX_URL="https://pypi.tuna.tsinghua.edu.cn/simple"
export NPM_CONFIG_REGISTRY="https://registry.npmmirror.com"
export GOPROXY="https://goproxy.cn,direct"
export RUSTUP_DIST_SERVER="https://rsproxy.cn"
export RUSTUP_UPDATE_ROOT="https://rsproxy.cn/rustup"
EOF
  fi
  chmod 600 "$env_file"

  local rc
  for rc in "$HOME/.bashrc" "$HOME/.profile"; do
    if [[ ! -L "$rc" && ( ! -e "$rc" || -w "$rc" ) ]]; then
      touch "$rc"
      if ! grep -Fq '.dsh-wsl-env.sh' "$rc"; then
        printf '\n[ -f "$HOME/.dsh-wsl-env.sh" ] && . "$HOME/.dsh-wsl-env.sh"\n' >> "$rc"
      fi
    else
      echo "[warn] Skipping read-only or symlinked shell RC file: $rc"
    fi
  done
  # If ~/.bash_profile already exists, bash -lc reads it instead of ~/.profile — hook it WITHOUT creating it if absent!
  if [[ -f "$HOME/.bash_profile" && ! -L "$HOME/.bash_profile" && -w "$HOME/.bash_profile" ]] && ! grep -Fq '.dsh-wsl-env.sh' "$HOME/.bash_profile"; then
    printf '\n[ -f "$HOME/.dsh-wsl-env.sh" ] && . "$HOME/.dsh-wsl-env.sh"\n' >> "$HOME/.bash_profile"
  fi

  # shellcheck disable=SC1090
  . "$env_file"
}

rewrite_apt_file_to_tuna() {
  local src_file="$1"
  local scheme="$2"
  local out_file="$3"
  sed -E \
    -e "s|https?://(deb\\.debian\\.org|cdn-fastly\\.deb\\.debian\\.org|ftp\\.[a-z0-9.-]+\\.debian\\.org)/debian-security|${scheme}://mirrors.tuna.tsinghua.edu.cn/debian-security|g" \
    -e "s|https?://security\\.debian\\.org/debian-security|${scheme}://mirrors.tuna.tsinghua.edu.cn/debian-security|g" \
    -e "s|https?://security\\.debian\\.org/?([[:space:]]|\$)|${scheme}://mirrors.tuna.tsinghua.edu.cn/debian-security\\1|g" \
    -e "s|https?://(deb\\.debian\\.org|cdn-fastly\\.deb\\.debian\\.org|ftp\\.[a-z0-9.-]+\\.debian\\.org)/debian|${scheme}://mirrors.tuna.tsinghua.edu.cn/debian|g" \
    -e "s|https?://(([a-z0-9-]+\\.)?archive|security)\\.ubuntu\\.com/ubuntu|${scheme}://mirrors.tuna.tsinghua.edu.cn/ubuntu|g" \
    -e "s|https?://ports\\.ubuntu\\.com/ubuntu-ports|${scheme}://mirrors.tuna.tsinghua.edu.cn/ubuntu-ports|g" \
    -e "s|https?://ports\\.ubuntu\\.com/ubuntu|${scheme}://mirrors.tuna.tsinghua.edu.cn/ubuntu-ports|g" \
    -e "s|https?://http\\.kali\\.org/kali|${scheme}://mirrors.tuna.tsinghua.edu.cn/kali|g" \
    "$src_file" > "$out_file"
  if [[ "$scheme" == "https" ]]; then
    sed -i -E 's|http://mirrors\.tuna\.tsinghua\.edu\.cn/|https://mirrors.tuna.tsinghua.edu.cn/|g' "$out_file"
  fi
}

configure_pkg_cn_mirror() {
  if [[ "$MIRROR" != "cn" ]]; then
    return 0
  fi
  if [[ "$PKG_MGR" != "apt" ]]; then
    echo "[step:base] Non-APT distro (${DISTRO_ID}/${PKG_MGR}): keeping distro repos untouched; toolchain CN mirrors (PyPI/uv/npm/Go/Rust) are configured."
    return 0
  fi

  local scheme="http"
  if [[ -r /etc/ssl/certs/ca-certificates.crt && -s /etc/ssl/certs/ca-certificates.crt ]]; then
    scheme="https"
  else
    echo "[step:base] CA bundle not yet present; temporarily using http://mirrors.tuna.tsinghua.edu.cn until ca-certificates installs."
  fi

  local apt_files=()
  [[ -f /etc/apt/sources.list ]] && apt_files+=(/etc/apt/sources.list)
  local f
  for f in /etc/apt/sources.list.d/*.sources /etc/apt/sources.list.d/*.list; do
    [[ -f "$f" ]] && apt_files+=("$f")
  done

  if [[ ${#apt_files[@]} -eq 0 ]]; then
    echo "[warn] No /etc/apt/sources.list or /etc/apt/sources.list.d/*.{sources,list} files found; skipping APT mirror rewrite." >&2
    return 0
  fi

  local apt_bk_root="$CONFIG_ROOT/backups/apt"
  if [[ "$DRY_RUN" != "true" ]]; then
    mkdir -p "$apt_bk_root" "$apt_bk_root/sources.list.d"
    chmod 700 "$CONFIG_ROOT" "$CONFIG_ROOT/backups" "$apt_bk_root" "$apt_bk_root/sources.list.d" 2>/dev/null || true
    # Clean legacy .bak inside /etc/apt/sources.list* after migrating pristine snapshot into $apt_bk_root
    local legacy_bak orig_from_bak rel_bak
    for legacy_bak in /etc/apt/sources.list.bak /etc/apt/sources.list.d/*.bak; do
      [[ -f "$legacy_bak" ]] || continue
      orig_from_bak="${legacy_bak%.bak}"
      rel_bak="${orig_from_bak#/etc/apt/}"
      if [[ ! -f "$apt_bk_root/$rel_bak" ]]; then
        mkdir -p "$(dirname "$apt_bk_root/$rel_bak")"
        save_readonly_file "$legacy_bak" "$apt_bk_root/$rel_bak"
      fi
      run_priv rm -f "$legacy_bak"
    done
  fi

  local changed_files=0 already_tuna_files=0
  local changed_names=()
  for f in "${apt_files[@]}"; do
    local tmp_apt orig_hash new_hash rel_apt
    tmp_apt="$(mktemp)"
    rewrite_apt_file_to_tuna "$f" "$scheme" "$tmp_apt"
    orig_hash="$(file_sha256 "$f")"
    new_hash="$(file_sha256 "$tmp_apt")"
    if [[ -n "$new_hash" && "$orig_hash" != "$new_hash" ]]; then
      if [[ "$DRY_RUN" == "true" ]]; then
        changed_files=$((changed_files + 1))
        changed_names+=("$f")
      else
        rel_apt="${f#/etc/apt/}"
        if [[ ! -f "$apt_bk_root/$rel_apt" ]]; then
          mkdir -p "$(dirname "$apt_bk_root/$rel_apt")"
          chmod 700 "$(dirname "$apt_bk_root/$rel_apt")" 2>/dev/null || true
          save_readonly_file "$f" "$apt_bk_root/$rel_apt"
          echo "[backup] Saved pristine $f -> $apt_bk_root/$rel_apt"
        fi
        if [[ "$BACKUP_DIR" != "$CONFIG_ROOT/backups" && ! -f "$BACKUP_DIR/apt/$rel_apt" ]]; then
          mkdir -p "$(dirname "$BACKUP_DIR/apt/$rel_apt")"
          save_readonly_file "$apt_bk_root/$rel_apt" "$BACKUP_DIR/apt/$rel_apt"
        fi
        run_priv cp "$tmp_apt" "$f"
        run_priv chmod 644 "$f"
        changed_files=$((changed_files + 1))
        changed_names+=("$f")
      fi
    elif grep -q 'mirrors\.tuna\.tsinghua\.edu\.cn' "$f" 2>/dev/null; then
      already_tuna_files=$((already_tuna_files + 1))
    fi
    rm -f "$tmp_apt"
  done

  if [[ $changed_files -gt 0 ]]; then
    local mode_tag=""
    [[ "$DRY_RUN" == "true" ]] && mode_tag="[dry-run] "
    echo "${mode_tag}[step:base] Configured Tsinghua TUNA (${scheme}) APT mirror in ${changed_files} file(s): ${changed_names[*]}"
  elif [[ $already_tuna_files -gt 0 ]]; then
    echo "[step:base] Tsinghua TUNA APT mirror already active across ${already_tuna_files} file(s)."
  else
    echo "[warn] Found ${#apt_files[@]} APT source file(s), but 0 matched official Debian/Ubuntu/Kali URLs (left untouched)." >&2
  fi
}

apt_pick_pkg() {
  local cand
  for cand in "$@"; do
    if apt-cache show "$cand" >/dev/null 2>&1; then
      printf '%s\n' "$cand"
      return 0
    fi
  done
  return 1
}

# Ensures curl, ca-certificates, tar, unzip, xz exist even when a single step (--step node/python/go/rust) runs standalone!
ensure_step_prereqs() {
  if [[ "$DRY_RUN" == "true" || "$OFFLINE_MODE" == "true" ]]; then return 0; fi
  local missing="false"
  for bin in curl tar unzip xz; do
    if ! command -v "$bin" >/dev/null 2>&1; then
      missing="true"
      break
    fi
  done
  if [[ "$missing" == "true" ]]; then
    case "$PKG_MGR" in
      apt)    pkg_install ca-certificates curl tar unzip xz-utils gnupg ;;
      dnf)    pkg_install ca-certificates curl tar unzip xz gnupg2 ;;
      pacman) pkg_install ca-certificates curl tar unzip xz gnupg ;;
      zypper) pkg_install ca-certificates curl tar unzip xz gpg2 ;;
      apk)    pkg_install ca-certificates curl tar unzip xz gnupg ;;
    esac
  fi
}

# Discovers any Linux Node.js (>=22) already installed by DSH remote/headless, peer plugins, mise, nvm, fnm, volta, or OS
find_shared_wsl_node() {
  local cand
  local nix_user="${USER:-${HOME##*/}}"
  local search_dirs=(
    "$HOME/.dsh/runtime/bin"
    "$HOME/.local/share/dsh/node/bin"
    "$HOME/.local/share/dsh-wsl-sandbox/toolchains/node/bin"
    "$HOME/.local/share/mise/shims"
    "$HOME/.local/bin"
    "$HOME/.nvm/current/bin"
    "$HOME/.local/share/fnm/aliases/default/bin"
    "$HOME/.volta/bin"
    "$HOME/.nix-profile/bin"
    "/etc/profiles/per-user/${nix_user}/bin"
    "/run/current-system/sw/bin"
    "/nix/var/nix/profiles/default/bin"
    "/opt/dsh-toolchain/shims"
    "/opt/dsh-toolchain/bin"
    "/usr/local/bin"
    "/usr/bin"
    "/bin"
  )
  for d in "$HOME"/.nvm/versions/node/v*/bin; do
    [[ -d "$d" ]] && search_dirs+=("$d")
  done
  for dir in "${search_dirs[@]}"; do
    [[ "$dir" == /mnt/* ]] && continue
    cand="$dir/node"
    if [[ -x "$cand" && ! -d "$cand" ]]; then
      local ver major
      ver="$("$cand" -v 2>/dev/null || true)"
      major="$(echo "$ver" | sed -E 's/^v([0-9]+).*/\1/')"
      if [[ "$major" =~ ^[0-9]+$ ]] && [[ "$major" -ge 20 ]]; then
        printf '%s\t%s\t%s\n' "$cand" "$ver" "$major"
        return 0
      fi
    fi
  done
  return 1
}

# Installs official prebuilt Node.js 24 Active LTS into $HOME/.local/share/dsh-wsl-sandbox/toolchains/node
# verified via official SHASUMS256.txt — ZERO `curl | sudo bash`, ZERO root APT repo/keyring pollution!
install_verified_prebuilt_node24() {
  local node_arch="x64"
  [[ "$ARCH" == "aarch64" ]] && node_arch="arm64"
  local dist_base="https://nodejs.org/dist/latest-v24.x"
  [[ "$MIRROR" == "cn" ]] && dist_base="https://npmmirror.com/mirrors/node/latest-v24.x"

  local tmp_dir
  tmp_dir="$(mktemp -d)"
  curl -fsSL "${dist_base}/SHASUMS256.txt" -o "$tmp_dir/SHASUMS256.txt"
  local tarball_line tarball_name expected_sha
  tarball_line="$(grep -m 1 -E "  node-v24\.[0-9]+\.[0-9]+-linux-${node_arch}\.tar\.xz$" "$tmp_dir/SHASUMS256.txt" || true)"
  if [[ -z "$tarball_line" ]]; then
    rm -rf "$tmp_dir"
    echo "[ERROR] Failed to locate linux-${node_arch} tarball in ${dist_base}/SHASUMS256.txt" >&2
    exit 1
  fi
  expected_sha="$(echo "$tarball_line" | awk '{print $1}')"
  tarball_name="$(echo "$tarball_line" | awk '{print $2}')"

  echo "[step:node] Downloading verified ${tarball_name} (SHA-256=${expected_sha:0:12}...)..."
  curl -fsSL "${dist_base}/${tarball_name}" -o "$tmp_dir/${tarball_name}"
  local actual_sha
  actual_sha="$(file_sha256 "$tmp_dir/${tarball_name}")"
  if [[ "$actual_sha" != "$expected_sha" ]]; then
    rm -rf "$tmp_dir"
    echo "[ERROR] SHA-256 mismatch for ${tarball_name}: expected ${expected_sha}, got ${actual_sha}" >&2
    exit 1
  fi

  local dest_root="$HOME/.local/share/dsh-wsl-sandbox/toolchains/node"
  rm -rf "$dest_root"
  mkdir -p "$dest_root"
  chmod 700 "$HOME/.local/share/dsh-wsl-sandbox" "$HOME/.local/share/dsh-wsl-sandbox/toolchains"
  tar -xJf "$tmp_dir/${tarball_name}" --strip-components=1 -C "$dest_root"
  rm -rf "$tmp_dir"

  mkdir -p "$HOME/.dsh/runtime/bin" "$HOME/.local/bin"
  for b in node npm npx corepack; do
    if [[ -x "$dest_root/bin/$b" ]]; then
      ln -sf "$dest_root/bin/$b" "$HOME/.dsh/runtime/bin/$b"
      [[ ! -e "$HOME/.local/bin/$b" ]] && ln -sf "$dest_root/bin/$b" "$HOME/.local/bin/$b" && record_manifest_entries "path:$HOME/.local/bin/$b"
    fi
  done
  record_manifest_entries "path:$dest_root"
  echo "[step:node] Installed SHA-256 verified Node.js $("$dest_root/bin/node" -v) into $dest_root (zero root APT pollution)."
}

step_base() {
  echo "=== [step:base][profile=${PROFILE}] Installing mandatory sandbox primitives (bwrap, prlimit, socat) on ${DISTRO_PRETTY} (${PKG_MGR}, init=${INIT_SYSTEM}, offline=${OFFLINE_MODE}) ==="
  persist_profile_and_env
  if [[ "$OFFLINE_MODE" != "true" ]]; then
    configure_pkg_cn_mirror
  fi
  if [[ "$PKG_MGR" == "unknown" || "$PKG_MGR" == "nix" ]]; then
    if has_all_bins bwrap prlimit socat bash; then
      echo "[step:base] Declarative/custom package manager (${PKG_MGR}), all mandatory sandbox primitives are already installed; continuing."
    elif [[ "$DRY_RUN" == "true" ]]; then
      echo "[dry-run] Verify NixOS / declarative packages for mandatory bubblewrap, util-linux, socat, bash, curl, tar, unzip, xz"
    else
      [[ "$IS_NIXOS" == "true" ]] && print_nixos_guidance
      echo "[ERROR] Unsupported or declarative package manager (${PKG_MGR}) on '${DISTRO_PRETTY}' and mandatory sandbox binaries (bwrap/prlimit/socat/bash) are missing." >&2
      exit 1
    fi
  elif [[ "$OFFLINE_MODE" == "true" ]] && has_all_bins bwrap prlimit socat bash; then
    echo "[step:base][offline] Mandatory sandbox binaries (bwrap, prlimit, socat, bash) already present; skipping optional uncached package installs."
  else
    local base_rc=0
    case "$PKG_MGR" in
      apt)
        pkg_install bubblewrap util-linux bash ca-certificates socat procps curl wget gnupg tar unzip xz-utils || base_rc=$?
        ;;
      dnf)
        pkg_install bubblewrap util-linux bash ca-certificates socat procps-ng curl wget gnupg2 tar unzip xz || base_rc=$?
        ;;
      pacman)
        pkg_install bubblewrap util-linux bash ca-certificates socat procps-ng curl wget gnupg tar unzip xz || base_rc=$?
        ;;
      zypper)
        pkg_install bubblewrap util-linux bash ca-certificates socat procps curl wget gpg2 tar unzip xz || base_rc=$?
        ;;
      apk)
        pkg_install bubblewrap util-linux bash ca-certificates socat procps curl wget gnupg tar unzip xz || base_rc=$?
        ;;
    esac
    if [[ $base_rc -ne 0 ]]; then
      if [[ "$OFFLINE_MODE" == "true" ]] && has_all_bins bwrap prlimit socat bash; then
        echo "[step:base][offline] Mandatory sandbox primitives are present; ignoring missing optional packages offline."
      else
        exit $base_rc
      fi
    fi
    if [[ "$MIRROR" == "cn" && "$PKG_MGR" == "apt" && "$OFFLINE_MODE" != "true" && -r /etc/ssl/certs/ca-certificates.crt && -s /etc/ssl/certs/ca-certificates.crt ]]; then
      configure_pkg_cn_mirror
    fi
  fi

  if [[ "$INIT_SYSTEM" != "systemd" ]]; then
    echo "[info] Non-systemd init detected (init=${INIT_SYSTEM}, musl=${IS_MUSL}): dsh-wsl-sandbox has ZERO systemd dependency and runs natively without systemd=true in /etc/wsl.conf."
  fi

  # Ubuntu 24.04+ / 26.04 AppArmor unprivileged userns profile for bwrap
  if [[ "$DRY_RUN" == "true" ]]; then
    echo "[dry-run] Configure /etc/apparmor.d/bwrap if AppArmor restricts unprivileged userns"
  elif [[ -d /etc/apparmor.d ]] && command -v apparmor_parser >/dev/null 2>&1; then
    local aa_restrict="0"
    if [[ -r /proc/sys/kernel/apparmor_restrict_unprivileged_userns ]]; then
      aa_restrict="$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo 0)"
    fi
    if [[ "$aa_restrict" == "1" && ! -f /etc/apparmor.d/bwrap ]]; then
      local bwrap_bin tmp_aa
      bwrap_bin="$(command -v bwrap || echo /usr/bin/bwrap)"
      tmp_aa="$(mktemp)"
      cat > "$tmp_aa" <<EOF
abi <abi/4.0>,
include <tunables/global>

profile bwrap ${bwrap_bin} flags=(unconfined) {
  userns,

  include if exists <local/bwrap>
}
EOF
      run_priv cp "$tmp_aa" /etc/apparmor.d/bwrap
      run_priv chmod 644 /etc/apparmor.d/bwrap
      rm -f "$tmp_aa"
      run_priv apparmor_parser -r /etc/apparmor.d/bwrap || true
      record_manifest_entries "path:/etc/apparmor.d/bwrap"
      echo "[step:base] Installed AppArmor unprivileged userns profile -> /etc/apparmor.d/bwrap"
    fi
  fi
}

step_cli() {
  echo "=== [step:cli][profile=${PROFILE}] Installing Codex high-frequency CLI & C/C++ build headers ==="
  persist_profile_and_env
  if [[ "$PKG_MGR" == "unknown" || "$PKG_MGR" == "nix" ]]; then
    if has_all_bins git rg jq python3; then
      echo "[step:cli] Declarative/custom package manager (${PKG_MGR}), core CLI tools are already present; continuing."
      return 0
    elif [[ "$DRY_RUN" == "true" ]]; then
      echo "[dry-run] Verify NixOS / declarative packages for git, rg, fd, jq, python3, gcc, cmake"
      return 0
    else
      [[ "$IS_NIXOS" == "true" ]] && print_nixos_guidance
      echo "[ERROR] Unsupported or declarative package manager (${PKG_MGR}) on '${DISTRO_PRETTY}' and required CLI tools (git/rg/jq/python3) are missing." >&2
      exit 1
    fi
  fi

  # 1. Core layer (all profiles)
  local cli_rc=0
  case "$PKG_MGR" in
    apt)
      local apt_cli_pkgs=(
        git ripgrep fd-find jq rsync zip unzip xz-utils sqlite3
        openssh-client iputils-ping netcat-openbsd
        gawk tree file patch
        build-essential cmake ninja-build
        libssl-dev zlib1g-dev libffi-dev libsqlite3-dev
      )
      local dns_pkg pkgconf_pkg opt_p
      if dns_pkg="$(apt_pick_pkg bind9-dnsutils dnsutils)"; then
        apt_cli_pkgs+=("$dns_pkg")
      fi
      if pkgconf_pkg="$(apt_pick_pkg pkgconf pkg-config)"; then
        apt_cli_pkgs+=("$pkgconf_pkg")
      fi
      for opt_p in git-lfs inotify-tools moreutils universal-ctags; do
        if apt_pick_pkg "$opt_p" >/dev/null 2>&1; then
          apt_cli_pkgs+=("$opt_p")
        else
          echo "[info] Optional APT package '$opt_p' unavailable in repo metadata; skipping."
        fi
      done
      pkg_install "${apt_cli_pkgs[@]}" || cli_rc=$?
      ;;
    dnf)
      pkg_install \
        git git-lfs ripgrep fd-find jq rsync zip unzip xz sqlite \
        openssh-clients bind-utils iputils nmap-ncat inotify-tools \
        moreutils ctags gawk tree file patch \
        gcc gcc-c++ make pkgconf-pkg-config cmake ninja-build \
        openssl-devel zlib-devel libffi-devel sqlite-devel || cli_rc=$?
      ;;
    pacman)
      pkg_install \
        git git-lfs ripgrep fd jq rsync zip unzip xz sqlite \
        openssh bind iputils openbsd-netcat inotify-tools \
        moreutils ctags gawk tree file patch \
        base-devel pkgconf cmake ninja openssl zlib libffi || cli_rc=$?
      ;;
    zypper)
      pkg_install \
        git git-lfs ripgrep fd jq rsync zip unzip xz sqlite3 \
        openssh bind-utils iputils netcat-openbsd inotify-tools \
        moreutils ctags gawk tree file patch \
        gcc gcc-c++ make pkg-config cmake ninja \
        libopenssl-devel zlib-devel libffi-devel sqlite3-devel || cli_rc=$?
      ;;
    apk)
      pkg_install \
        git git-lfs ripgrep fd jq rsync zip unzip xz sqlite \
        openssh-client bind-tools iputils netcat-openbsd inotify-tools \
        moreutils ctags gawk tree file patch \
        build-base pkgconf cmake ninja \
        openssl-dev zlib-dev libffi-dev sqlite-dev || cli_rc=$?
      ;;
  esac
  if [[ $cli_rc -ne 0 ]]; then
    if [[ "$OFFLINE_MODE" == "true" ]]; then
      echo "[step:cli][offline] Skipping uncached CLI OS packages offline; re-run without --offline when online."
      return 0
    fi
    exit $cli_rc
  fi

  if [[ "$DRY_RUN" == "true" ]]; then
    echo "[dry-run] Ensure \$HOME/.local/bin/fd symlink if distro ships fdfind"
  elif command -v fdfind >/dev/null 2>&1 && ! command -v fd >/dev/null 2>&1; then
    run_cmd mkdir -p "$HOME/.local/bin"
    run_cmd ln -sf "$(command -v fdfind)" "$HOME/.local/bin/fd"
    record_manifest_entries "path:$HOME/.local/bin/fd"
  fi

  # 2. Standard & Universal layer (C/C++ extended headers)
  if [[ "$PROFILE" == "standard" || "$PROFILE" == "universal" ]]; then
    echo "[step:cli][profile=${PROFILE}] Installing standard C/C++ build accelerators (ccache, protobuf, libpq, libxml2)..."
    local std_cli_rc=0
    case "$PKG_MGR" in
      apt)    pkg_install ccache protobuf-compiler libpq-dev libxml2-dev || std_cli_rc=$? ;;
      dnf)    pkg_install ccache protobuf-compiler libpq-devel libxml2-devel || std_cli_rc=$? ;;
      pacman) pkg_install ccache protobuf postgresql-libs libxml2 || std_cli_rc=$? ;;
      zypper) pkg_install ccache protobuf-devel postgresql-devel libxml2-devel || std_cli_rc=$? ;;
      apk)    pkg_install ccache protobuf libpq-dev libxml2-dev || std_cli_rc=$? ;;
    esac
    if [[ $std_cli_rc -ne 0 ]]; then
      if [[ "$OFFLINE_MODE" == "true" ]]; then
        echo "[step:cli][offline] Skipping uncached C/C++ optional packages offline."
      else
        exit $std_cli_rc
      fi
    fi
  fi

  # 3. Universal layer (prebuilt clang + bazelisk — ZERO source builds)
  if [[ "$PROFILE" == "universal" ]]; then
    echo "[step:cli][profile=universal] Installing prebuilt clang toolchain & bazelisk binary..."
    local uni_cli_rc=0
    case "$PKG_MGR" in
      apt)    pkg_install clang clang-format clang-tidy || uni_cli_rc=$? ;;
      dnf)    pkg_install clang clang-tools-extra || uni_cli_rc=$? ;;
      pacman) pkg_install clang || uni_cli_rc=$? ;;
      zypper) pkg_install clang || uni_cli_rc=$? ;;
      apk)    pkg_install clang clang-extra-tools || uni_cli_rc=$? ;;
    esac
    if [[ $uni_cli_rc -ne 0 ]]; then
      if [[ "$OFFLINE_MODE" == "true" ]]; then
        echo "[step:cli][offline] Skipping uncached clang packages offline."
      else
        exit $uni_cli_rc
      fi
    fi

    local bazelisk_url="https://github.com/bazelbuild/bazelisk/releases/latest/download/bazelisk-linux-${GO_ARCH}"
    if [[ "$DRY_RUN" == "true" ]]; then
      echo "[dry-run] Download prebuilt bazelisk (${bazelisk_url}) -> \$HOME/.local/bin/bazelisk (+ bazel symlink)"
    elif command -v bazelisk >/dev/null 2>&1; then
      echo "[step:cli] bazelisk already installed: $(command -v bazelisk)"
    elif [[ "$OFFLINE_MODE" == "true" ]]; then
      echo "[offline] Skipping network download for bazelisk; re-run without --offline when internet is available."
    else
      mkdir -p "$HOME/.local/bin"
      curl -fsSL "$bazelisk_url" -o "$HOME/.local/bin/bazelisk"
      chmod +x "$HOME/.local/bin/bazelisk"
      ln -sf "$HOME/.local/bin/bazelisk" "$HOME/.local/bin/bazel"
      record_manifest_entries "path:$HOME/.local/bin/bazelisk" "path:$HOME/.local/bin/bazel"
    fi
  fi
}

step_node() {
  echo "=== [step:node][profile=${PROFILE}] Resolving shared Node.js runtime / Node 24 Active LTS ==="
  persist_profile_and_env
  ensure_step_prereqs

  # Reuse existing compatible Linux Node (>=22, or >=24 when --upgrade-node) shared with DSH / mise / nvm / distro!
  local need_node="true"
  local shared_info=""
  if shared_info="$(find_shared_wsl_node)"; then
    local shared_path shared_ver shared_major
    IFS=$'\t' read -r shared_path shared_ver shared_major <<< "$shared_info"
    if [[ "$UPGRADE_NODE" == "true" && "$shared_major" -lt 24 ]]; then
      echo "[step:node] Found Node ${shared_ver} at ${shared_path}; upgrading to Node 24 Active LTS (--upgrade-node)..."
    else
      echo "[step:node] Sharing existing Linux Node ${shared_ver} at ${shared_path} (zero duplicate Node install!)."
      need_node="false"
      if [[ "$DRY_RUN" != "true" ]]; then
        local shared_dir
        shared_dir="$(dirname "$shared_path")"
        mkdir -p "$HOME/.dsh/runtime/bin" "$HOME/.local/bin"
        local sb
        for sb in node npm npx corepack; do
          if [[ -x "$shared_dir/$sb" ]]; then
            ln -sf "$shared_dir/$sb" "$HOME/.dsh/runtime/bin/$sb"
            [[ ! -e "$HOME/.local/bin/$sb" ]] && ln -sf "$shared_dir/$sb" "$HOME/.local/bin/$sb" && record_manifest_entries "path:$HOME/.local/bin/$sb"
          fi
        done
      fi
    fi
  fi

  if [[ "$need_node" == "true" ]]; then
    if [[ "$DRY_RUN" == "true" ]]; then
      echo "[dry-run] Install SHA-256 verified prebuilt Node.js 24 Active LTS into \$HOME/.local/share/dsh-wsl-sandbox/toolchains/node (zero root repo pollution)"
    elif [[ "$OFFLINE_MODE" == "true" ]]; then
      echo "[OFFLINE] Mandatory Linux Node.js (>=20) not found inside WSL and cannot download Node 24 LTS offline." >&2
      exit 1
    elif [[ "$PKG_MGR" == "apk" || "$IS_MUSL" == "true" ]]; then
      # Alpine/musl uses musl libc rather than glibc tarballs
      pkg_install nodejs npm
    elif [[ "$IS_NIXOS" == "true" ]] && ! has_glibc_dynamic_loader; then
      echo "[ERROR] NixOS detected without Node.js (>=20) and without programs.nix-ld dynamic loader for generic glibc tarballs." >&2
      print_nixos_guidance
      exit 1
    else
      install_verified_prebuilt_node24
    fi
  fi

  if [[ "$PROFILE" == "core" ]]; then
    echo "[step:node][profile=core] Core profile stops at shared Node / Node.js 24 LTS (skipping mise/pnpm/yarn/bun/eslint)."
    return 0
  fi

  # Standard & Universal: mise + pnpm + yarn (corepack/npm) + bun + typescript + eslint + prettier
  echo "[step:node][profile=${PROFILE}] Installing mise, pnpm, yarn, bun, typescript, eslint, prettier..."
  if [[ "$DRY_RUN" == "true" ]]; then
    echo "[dry-run] Ensure prebuilt mise binary (https://mise.run)"
    echo "[dry-run] Enable corepack (yarn/pnpm) and ensure global npm packages: pnpm yarn typescript eslint prettier"
    echo "[dry-run] Ensure prebuilt bun binary (https://bun.sh/install)"
  elif [[ "$OFFLINE_MODE" == "true" ]]; then
    echo "[offline] Node runtime is ready; skipping online downloads for mise/npm/bun tools. Re-run without --offline when internet is available."
  else
    export PATH="$HOME/.dsh/runtime/bin:$HOME/.local/share/dsh-wsl-sandbox/toolchains/node/bin:$HOME/.local/share/mise/shims:$HOME/.local/bin:$HOME/.bun/bin:$PATH"
    if ! command -v mise >/dev/null 2>&1; then
      if [[ "$IS_NIXOS" == "true" ]] && ! has_glibc_dynamic_loader; then
        echo "[warn] Skipping prebuilt mise binary on NixOS without nix-ld; add pkgs.mise to configuration.nix if desired."
      else
        local had_mise_dir="false"
        [[ -d "$HOME/.local/share/mise" ]] && had_mise_dir="true"
        curl -fsSL https://mise.run | sh
        record_manifest_entries "path:$HOME/.local/bin/mise"
        [[ "$had_mise_dir" == "false" ]] && record_manifest_entries "path:$HOME/.local/share/mise"
      fi
    fi

    if command -v corepack >/dev/null 2>&1; then
      mkdir -p "$HOME/.local/bin"
      corepack enable --install-directory "$HOME/.local/bin" 2>/dev/null || true
    fi

    local npm_prefix="$HOME/.local"
    mkdir -p "$npm_prefix/bin"
    local missing_npm_pkgs=()
    command -v pnpm >/dev/null 2>&1 || missing_npm_pkgs+=(pnpm)
    command -v yarn >/dev/null 2>&1 || missing_npm_pkgs+=(yarn)
    command -v tsc >/dev/null 2>&1 || missing_npm_pkgs+=(typescript)
    command -v eslint >/dev/null 2>&1 || missing_npm_pkgs+=(eslint)
    command -v prettier >/dev/null 2>&1 || missing_npm_pkgs+=(prettier)
    if [[ ${#missing_npm_pkgs[@]} -gt 0 ]]; then
      npm install -g --prefix "$npm_prefix" "${missing_npm_pkgs[@]}"
      local np
      for np in "${missing_npm_pkgs[@]}"; do
        record_manifest_entries "npm:$np"
      done
    fi

    if ! command -v bun >/dev/null 2>&1; then
      if [[ "$IS_NIXOS" == "true" ]] && ! has_glibc_dynamic_loader; then
        echo "[warn] Skipping prebuilt bun binary on NixOS without nix-ld; add pkgs.bun to configuration.nix if desired."
      else
        local had_bun="false"
        [[ -d "$HOME/.bun" ]] && had_bun="true"
        if [[ "$MIRROR" == "cn" ]]; then
          NPM_CONFIG_REGISTRY="https://registry.npmmirror.com" npm install -g --prefix "$npm_prefix" bun
          record_manifest_entries "npm:bun"
        else
          curl -fsSL https://bun.sh/install | bash
          [[ "$had_bun" == "false" ]] && record_manifest_entries "path:$HOME/.bun"
        fi
      fi
    fi
  fi

  # Universal only: multi-version Node 22 & 24 Active LTS prebuilt via mise (default global = node@24 aligned with DSH)
  if [[ "$PROFILE" == "universal" ]]; then
    echo "[step:node][profile=universal] Installing prebuilt Node 22 & 24 LTS via mise..."
    if [[ "$DRY_RUN" == "true" ]]; then
      echo "[dry-run] mise install node@22 node@24 && mise use -g node@24"
    elif [[ "$OFFLINE_MODE" == "true" ]]; then
      echo "[offline] Skipping 'mise install node@22 node@24' offline."
    else
      export PATH="$HOME/.local/share/mise/shims:$HOME/.local/bin:$PATH"
      mise install node@22 node@24
      mise use -g node@24
    fi
  fi
}

step_python() {
  echo "=== [step:python][profile=${PROFILE}] Installing Python 3 (binary-only, ZERO pyenv source compilation) ==="
  persist_profile_and_env
  ensure_step_prereqs
  if [[ "$PKG_MGR" == "unknown" || "$PKG_MGR" == "nix" ]]; then
    if ! command -v python3 >/dev/null 2>&1; then
      if [[ "$DRY_RUN" == "true" ]]; then
        echo "[dry-run] Verify NixOS / declarative python3 package"
      elif [[ "$OFFLINE_MODE" == "true" ]]; then
        echo "[offline] python3 not found offline; skipping python step."
        return 0
      else
        [[ "$IS_NIXOS" == "true" ]] && print_nixos_guidance
        echo "[ERROR] Unsupported or declarative package manager (${PKG_MGR}) on '${DISTRO_PRETTY}' and python3 is missing." >&2
        exit 1
      fi
    fi
  else
    local py_rc=0
    case "$PKG_MGR" in
      apt)    pkg_install python3 python3-venv python3-pip || py_rc=$? ;;
      dnf)    pkg_install python3 python3-pip || py_rc=$? ;;
      pacman) pkg_install python python-pip || py_rc=$? ;;
      zypper) pkg_install python3 python3-pip || py_rc=$? ;;
      apk)    pkg_install python3 py3-pip || py_rc=$? ;;
    esac
    if [[ $py_rc -ne 0 ]]; then
      if [[ "$OFFLINE_MODE" == "true" ]]; then
        echo "[offline] Skipping uncached python3 OS packages offline; re-run without --offline when online."
        return 0
      fi
      exit $py_rc
    fi
  fi

  if [[ "$PROFILE" == "core" ]]; then
    echo "[step:python][profile=core] Core profile stops at system python3 + venv (skipping uv/pytest/ruff/mypy/pyright/black)."
    return 0
  fi

  # Standard & Universal: Astral uv + CLI tools
  if [[ "$DRY_RUN" == "true" ]]; then
    if [[ "$MIRROR" == "cn" ]]; then
      echo "[dry-run] Install Astral uv via Tsinghua PyPI mirror (python3 -m pip install --user -i https://pypi.tuna.tsinghua.edu.cn/simple uv)"
    else
      echo "[dry-run] Ensure prebuilt Astral uv binary (https://astral.sh/uv/install.sh)"
    fi
  elif ! command -v uv >/dev/null 2>&1; then
    if [[ "$OFFLINE_MODE" == "true" ]]; then
      echo "[offline] Skipping network download for Astral uv; re-run without --offline when internet is available."
    elif [[ "$IS_NIXOS" == "true" ]] && ! has_glibc_dynamic_loader; then
      echo "[warn] NixOS without nix-ld: cannot execute generic prebuilt uv binary; install pkgs.uv via configuration.nix."
    elif [[ "$MIRROR" == "cn" ]]; then
      python3 -m pip install --user --break-system-packages -i https://pypi.tuna.tsinghua.edu.cn/simple uv 2>/dev/null || \
        python3 -m pip install --user -i https://pypi.tuna.tsinghua.edu.cn/simple uv
      record_manifest_entries "path:$HOME/.local/bin/uv" "path:$HOME/.local/bin/uvx"
    else
      curl -LsSf https://astral.sh/uv/install.sh | sh
      record_manifest_entries "path:$HOME/.local/bin/uv" "path:$HOME/.local/bin/uvx"
    fi
  fi
  export PATH="$HOME/.local/bin:$PATH"

  local tools=(pytest ruff mypy pyright black)
  if [[ "$PROFILE" == "universal" ]]; then
    tools+=(poetry isort)
  fi
  local t
  for t in "${tools[@]}"; do
    if [[ "$DRY_RUN" == "true" ]]; then
      echo "[dry-run] uv tool install ${t}"
    elif ! command -v "$t" >/dev/null 2>&1; then
      if [[ "$OFFLINE_MODE" == "true" ]]; then
        echo "[offline] Skipping network install for python CLI '${t}'; re-run without --offline when online."
      elif ! command -v uv >/dev/null 2>&1; then
        echo "[warn] Skipping python CLI '${t}' because uv is unavailable on this distro."
      else
        run_cmd uv tool install "$t"
        record_manifest_entries "uv:$t"
      fi
    else
      echo "[step:python] ${t} already installed."
    fi
  done
}

step_go() {
  if [[ "$PROFILE" == "core" ]]; then
    echo "=== [step:go][profile=core] Skipped for 'core' profile ==="
    return 0
  fi
  echo "=== [step:go][profile=${PROFILE}] Installing prebuilt Go tarball + prebuilt golangci-lint ==="
  persist_profile_and_env
  ensure_step_prereqs

  local go_ver="1.24.2"
  local go_base="https://go.dev/dl"
  if [[ "$MIRROR" == "cn" ]]; then
    go_base="https://golang.google.cn/dl"
  fi
  local tarball="go${go_ver}.linux-${GO_ARCH}.tar.gz"

  if [[ "$DRY_RUN" == "true" ]]; then
    echo "[dry-run] Download ${go_base}/${tarball} and extract into /usr/local/go"
    echo "[dry-run] Install prebuilt golangci-lint binary -> \$HOME/.local/bin/golangci-lint"
    return 0
  fi

  local go_bin_dir="/usr/local/go/bin"
  if ! command -v go >/dev/null 2>&1; then
    if [[ "$OFFLINE_MODE" == "true" ]]; then
      echo "[offline] Skipping network download for Go ${go_ver}; re-run without --offline when internet is available."
      return 0
    elif [[ "$PKG_MGR" == "apk" || "$IS_MUSL" == "true" ]]; then
      pkg_install go
      go_bin_dir="$(dirname "$(command -v go)")"
    elif [[ "$IS_NIXOS" == "true" ]] && ! has_glibc_dynamic_loader; then
      echo "[ERROR] NixOS detected without Go and without nix-ld dynamic loader; add pkgs.go to /etc/nixos/configuration.nix." >&2
      print_nixos_guidance
      exit 1
    elif [[ -w /usr/local ]] || { [[ "$IS_NIXOS" != "true" ]] && [[ -n "$SUDO_CMD" ]]; }; then
      local had_usr_go="false" go_tmp
      [[ -d /usr/local/go ]] && had_usr_go="true"
      go_tmp="$(mktemp -d)"
      curl -fsSL "${go_base}/${tarball}" -o "${go_tmp}/${tarball}"
      if [[ -w /usr/local ]]; then
        rm -rf /usr/local/go
        tar -C /usr/local -xzf "${go_tmp}/${tarball}"
      else
        run_priv rm -rf /usr/local/go
        run_priv tar -C /usr/local -xzf "${go_tmp}/${tarball}"
      fi
      rm -rf "$go_tmp"
      if [[ "$had_usr_go" == "false" ]]; then
        record_manifest_entries "path:/usr/local/go"
      fi
    else
      # User-local fallback when /usr/local is immutable or sudo/doas is unavailable
      local user_go_parent="$HOME/.local/share/dsh-wsl-sandbox/toolchains"
      local user_go_root="${user_go_parent}/go"
      local go_tmp
      mkdir -p "$user_go_parent"
      go_tmp="$(mktemp -d)"
      curl -fsSL "${go_base}/${tarball}" -o "${go_tmp}/${tarball}"
      rm -rf "$user_go_root"
      tar -C "$user_go_parent" -xzf "${go_tmp}/${tarball}"
      rm -rf "$go_tmp"
      go_bin_dir="${user_go_root}/bin"
      export PATH="${go_bin_dir}:$PATH"
      record_manifest_entries "path:${user_go_root}"
      echo "[step:go] Extracted Go into user-local immutable-safe directory: ${user_go_root}"
    fi
  else
    go_bin_dir="$(dirname "$(command -v go)")"
    echo "[step:go] Go already installed: $(go version)"
  fi

  if ! command -v golangci-lint >/dev/null 2>&1; then
    if [[ "$OFFLINE_MODE" == "true" ]]; then
      echo "[offline] Skipping network install for golangci-lint; re-run without --offline when internet is available."
    else
      mkdir -p "$HOME/.local/bin"
      if [[ "$MIRROR" == "cn" ]]; then
        GOPROXY="https://goproxy.cn,direct" GOBIN="$HOME/.local/bin" "${go_bin_dir}/go" install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@latest 2>/dev/null || \
          GOPROXY="https://goproxy.cn,direct" GOBIN="$HOME/.local/bin" go install github.com/golangci/golangci-lint/cmd/golangci-lint@latest
      else
        curl -sSfL https://raw.githubusercontent.com/golangci/golangci-lint/HEAD/install.sh | sh -s -- -b "$HOME/.local/bin"
      fi
      record_manifest_entries "path:$HOME/.local/bin/golangci-lint"
    fi
  else
    local gl_ver
    gl_ver="$(golangci-lint --version 2>/dev/null | sed -n '1p' || true)"
    echo "[step:go] golangci-lint already installed: ${gl_ver}"
  fi
}

step_rust() {
  if [[ "$PROFILE" == "core" ]]; then
    echo "=== [step:rust][profile=core] Skipped for 'core' profile ==="
    return 0
  fi
  echo "=== [step:rust][profile=${PROFILE}] Installing prebuilt Rust minimal toolchain (rustup + rustfmt + clippy) ==="
  persist_profile_and_env
  ensure_step_prereqs

  if [[ "$DRY_RUN" == "true" ]]; then
    echo "[dry-run] Install Rust minimal profile via rustup (--profile minimal --component rustfmt,clippy)"
    return 0
  fi

  if ! command -v rustc >/dev/null 2>&1; then
    if [[ "$OFFLINE_MODE" == "true" ]]; then
      echo "[offline] Skipping network download for Rust toolchain; re-run without --offline when internet is available."
    elif [[ "$PKG_MGR" == "apk" ]]; then
      pkg_install rust cargo
      echo "[step:rust] Installed Alpine musl Rust toolchain via apk: $(rustc --version)"
    elif [[ "$IS_NIXOS" == "true" ]] && ! has_glibc_dynamic_loader; then
      echo "[ERROR] NixOS detected without rustc and without nix-ld dynamic loader; add pkgs.rustc & pkgs.cargo to /etc/nixos/configuration.nix." >&2
      print_nixos_guidance
      exit 1
    else
      local had_rustup="false" had_cargo="false"
      [[ -d "$HOME/.rustup" ]] && had_rustup="true"
      [[ -d "$HOME/.cargo" ]] && had_cargo="true"
      if [[ "$MIRROR" == "cn" ]]; then
        RUSTUP_DIST_SERVER="https://rsproxy.cn" RUSTUP_UPDATE_ROOT="https://rsproxy.cn/rustup" \
          curl --proto '=https' --tlsv1.2 -sSf https://rsproxy.cn/rustup-init.sh | sh -s -- -y --profile minimal --component rustfmt,clippy
      else
        curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --component rustfmt,clippy
      fi
      if [[ "$had_rustup" == "false" ]]; then
        record_manifest_entries "path:$HOME/.rustup"
      fi
      if [[ "$had_cargo" == "false" ]]; then
        record_manifest_entries "path:$HOME/.cargo"
      fi
    fi
  else
    echo "[step:rust] Rust already installed: $(rustc --version)"
  fi
}

step_extra() {
  if [[ "$PROFILE" != "universal" ]]; then
    echo "=== [step:extra][profile=${PROFILE}] Skipped for '${PROFILE}' profile (universal only) ==="
    return 0
  fi
  echo "=== [step:extra][profile=universal] Installing prebuilt OpenJDK 21, Maven, Gradle, Ruby, PHP CLI + Composer ==="
  persist_profile_and_env
  if [[ "$PKG_MGR" == "unknown" || "$PKG_MGR" == "nix" ]]; then
    if has_all_bins java mvn gradle ruby php; then
      echo "[step:extra] Declarative/custom package manager (${PKG_MGR}), universal tools are already present; continuing."
      return 0
    elif [[ "$DRY_RUN" == "true" ]]; then
      echo "[dry-run] Verify NixOS / declarative packages for openjdk-21-jdk-headless maven gradle ruby php-cli composer"
      return 0
    elif [[ "$OFFLINE_MODE" == "true" ]]; then
      echo "[offline] Skipping universal extras offline."
      return 0
    fi
    [[ "$IS_NIXOS" == "true" ]] && print_nixos_guidance
    echo "[ERROR] Unsupported or declarative package manager (${PKG_MGR}) on '${DISTRO_PRETTY}'." >&2
    exit 1
  fi
  local extra_rc=0
  case "$PKG_MGR" in
    apt)
      local jdk_pkg
      jdk_pkg="$(apt_pick_pkg openjdk-21-jdk-headless default-jdk-headless || echo default-jdk-headless)"
      pkg_install "$jdk_pkg" maven gradle ruby php-cli composer || extra_rc=$?
      ;;
    dnf)    pkg_install java-21-openjdk-headless maven gradle ruby php-cli composer || extra_rc=$? ;;
    pacman) pkg_install jdk21-openjdk maven gradle ruby php composer || extra_rc=$? ;;
    zypper) pkg_install java-21-openjdk-headless maven gradle ruby php8 composer || extra_rc=$? ;;
    apk)    pkg_install openjdk21-jre-headless maven gradle ruby php83 composer || extra_rc=$? ;;
  esac
  if [[ $extra_rc -ne 0 ]]; then
    if [[ "$OFFLINE_MODE" == "true" ]]; then
      echo "[offline] Skipping uncached universal extra packages offline; re-run without --offline when online."
      return 0
    fi
    exit $extra_rc
  fi
}

cleanup_provision_log() {
  local rc=$?
  exec 1>&3 2>&4 3>&- 4>&- 2>/dev/null || true
  wait 2>/dev/null || true
  return "$rc"
}

# Bounded one-shot setup log (0600 inside 0700 logs/, keeps max 5 setup logs; skipped on --dry-run)
if [[ "$DRY_RUN" != "true" ]]; then
  PROVISION_LOG_DIR="$CONFIG_ROOT/logs"
  mkdir -p "$PROVISION_LOG_DIR"
  chmod 700 "$PROVISION_LOG_DIR"
  PROVISION_LOG_FILE="$PROVISION_LOG_DIR/provision-$(date +%Y%m%d-%H%M%S).log"
  touch "$PROVISION_LOG_FILE"
  chmod 600 "$PROVISION_LOG_FILE"
  # Prune older provision-*.log files beyond the 5 most recent
  ls -1t "$PROVISION_LOG_DIR"/provision-*.log 2>/dev/null | tail -n +6 | xargs -r rm -f 2>/dev/null || true
  exec 3>&1 4>&2
  exec > >(tee -a "$PROVISION_LOG_FILE") 2>&1
  trap cleanup_provision_log EXIT
  echo "[log] Saving setup log to $PROVISION_LOG_FILE"
fi

echo "[dsh-wsl-sandbox] Provisioning distro='${DISTRO_PRETTY}' (${PKG_MGR}) profile=${PROFILE} mirror=${MIRROR} step=${STEP} arch=${ARCH}"

case "$STEP" in
  base)    step_base ;;
  cli)     step_cli ;;
  node)    step_node ;;
  python)  step_python ;;
  go)      step_go ;;
  rust)    step_rust ;;
  go-rust) step_go; step_rust ;;
  extra)   step_extra ;;
  all)
    step_base
    step_cli
    step_node
    step_python
    step_go
    step_rust
    step_extra
    ;;
esac

echo "[dsh-wsl-sandbox] Step '${STEP}' finished cleanly for profile '${PROFILE}'. Next: run 'dsh-wsl-doctor --profile ${PROFILE}' to verify kernel isolation & tool matrix."
