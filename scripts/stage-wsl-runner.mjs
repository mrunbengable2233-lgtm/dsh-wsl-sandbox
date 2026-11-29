#!/usr/bin/env node
/**
 * 通过纯 Node.js POSIX ustar 归档流与 `wsl.exe -d <Distro> --cd / -e /bin/sh -c ...`，
 * 将已编译的 `dist/` Runner 与 `packages/bootstrap/provision-wsl.sh` 直接部署进
 * WSL 原生 `ext4`（`$HOME/.local/share/dsh-wsl-sandbox/runner/`）。
 *
 * 设计原因：
 * 1. 零 `/mnt/c` 依赖（即使在 `[automount] enabled = false` 下也可正常部署）。
 * 2. 兼容经 WSL Manager 导入/迁移磁盘后从 Windows 资源管理器左侧栏消失的实例。
 * 3. 不在宿主机插件目录留下任何 Windows NTFS 打开句柄锁，卸载/禁用插件绝不卡死文件夹。
 * 4. 全程配合 PowerShell 7 (pwsh) 与 UTF-8 无 BOM 规范，避开旧版管道二进制损毁问题，WSL 侧仅需基础 `sh` + `tar`。
 */
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

function resolveDefaultRepoRoot() {
  let cur = path.resolve(import.meta.dirname);
  for (let i = 0; i < 6; i++) {
    const pkgPath = path.join(cur, 'package.json');
    if (fs.existsSync(pkgPath)) {
      try {
        const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
        if (pkg && pkg.name === 'dsh-wsl-sandbox') {
          return cur;
        }
      } catch {
        // continue walking up
      }
    }
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return path.resolve(import.meta.dirname, '..');
}

const ROOT = resolveDefaultRepoRoot();
const VALID_LINUX_USERNAME_RE = /^[a-z_][a-z0-9_.-]{0,31}$/;

function isValidDistro(value) {
  if (typeof value !== 'string') return false;
  if (value.length === 0 || value.length > 128) return false;
  if (value.trim() !== value) return false;
  if (value === '.' || value === '..') return false;
  return !/[\x00-\x1f\x7f/\\:*?"<>|]/.test(value);
}

function validateTargetSubdir(rawSubdir) {
  const subdir = (rawSubdir ?? '.local/share/dsh-wsl-sandbox/runner').replace(/\\/g, '/').replace(/\/+$/, '');
  if (!subdir || subdir.startsWith('/') || subdir.includes('\0') || /[\r\n]/.test(subdir)) {
    throw new Error(`Invalid targetSubdir: ${String(rawSubdir)}`);
  }
  const parts = subdir.split('/');
  if (parts.some((p) => p === '' || p === '.' || p === '..')) {
    throw new Error(`Unsafe targetSubdir path traversal: ${subdir}`);
  }
  return subdir;
}

function writeOctal(buf, offset, length, value) {
  const oct = value.toString(8).padStart(length - 1, '0');
  buf.write(oct.slice(-(length - 1)) + '\0', offset, length, 'ascii');
}

export function createTarHeader(relPath, size, mode, typeFlag = '0') {
  const cleanPath = relPath.replace(/\\/g, '/').replace(/^\/+/, '').replace(/\/+/g, '/');
  let name = cleanPath;
  let prefix = '';

  if (Buffer.byteLength(cleanPath, 'utf8') > 100) {
    let splitIdx = -1;
    for (let i = cleanPath.indexOf('/'); i !== -1; i = cleanPath.indexOf('/', i + 1)) {
      const candPrefix = cleanPath.slice(0, i);
      const candName = cleanPath.slice(i + 1);
      if (
        candPrefix.length > 0 &&
        candName.length > 0 &&
        Buffer.byteLength(candPrefix, 'utf8') <= 155 &&
        Buffer.byteLength(candName, 'utf8') <= 100
      ) {
        splitIdx = i;
      }
    }
    if (splitIdx === -1) {
      throw new Error(`Path too long for POSIX ustar tar header: ${cleanPath}`);
    }
    prefix = cleanPath.slice(0, splitIdx);
    name = cleanPath.slice(splitIdx + 1);
  }

  const header = Buffer.alloc(512, 0);
  header.write(name, 0, 100, 'utf8');
  writeOctal(header, 100, 8, mode);
  writeOctal(header, 108, 8, 0); // uid
  writeOctal(header, 116, 8, 0); // gid
  writeOctal(header, 124, 12, size);
  writeOctal(header, 136, 12, Math.floor(Date.now() / 1000));
  header.fill(0x20, 148, 156); // checksum placeholder spaces
  header.write(typeFlag, 156, 1, 'ascii');
  header.write('ustar\0', 257, 6, 'ascii');
  header.write('00', 263, 2, 'ascii');
  if (prefix) {
    header.write(prefix, 345, 155, 'utf8');
  }

  let checksum = 0;
  for (let i = 0; i < 512; i++) checksum += header[i];
  const chkStr = checksum.toString(8).padStart(6, '0') + '\0 ';
  header.write(chkStr, 148, 8, 'ascii');
  return header;
}

export function buildTarBuffer(entries) {
  const chunks = [];
  for (const entry of entries) {
    const data = Buffer.isBuffer(entry.content) ? entry.content : Buffer.from(entry.content, 'utf8');
    const mode = entry.mode ?? 0o644;
    chunks.push(createTarHeader(entry.path, data.length, mode, '0'));
    if (data.length > 0) {
      chunks.push(data);
      const rem = data.length % 512;
      if (rem !== 0) {
        chunks.push(Buffer.alloc(512 - rem, 0));
      }
    }
  }
  // Two 512-byte zero blocks mark end-of-archive
  chunks.push(Buffer.alloc(1024, 0));
  return Buffer.concat(chunks);
}

const LAUNCH_NODE_SH = [
  '#!/bin/sh',
  'case "${HOME:-}" in',
  '  ""|[!/]*|/mnt/*)',
  '    PW_USER="$(id -un 2>/dev/null || true)"',
  '    PW_HOME="$(awk -F: -v u="$PW_USER" \'$1 == u { print $6; exit }\' /etc/passwd 2>/dev/null || true)"',
  '    if [ -z "$PW_HOME" ] && command -v getent >/dev/null 2>&1 && [ -n "$PW_USER" ]; then',
  '      PW_HOME="$(getent passwd "$PW_USER" 2>/dev/null | awk -F: \'{ print $6; exit }\' || true)"',
  '    fi',
  '    case "$PW_HOME" in /*) export HOME="$PW_HOME" ;; esac',
  '    ;;',
  'esac',
  'cd "$HOME" 2>/dev/null || true',
  '[ -f "$HOME/.dsh-wsl-env.sh" ] && . "$HOME/.dsh-wsl-env.sh" >/dev/null 2>&1 || true',
  'unset NODE_OPTIONS',
  'NIX_USER="${USER:-${HOME##*/}}"',
  'CLEAN_PATH=""',
  'WAS_NOGLOB=0; case "$-" in *f*) WAS_NOGLOB=1 ;; esac',
  'set -f',
  'OLD_IFS="$IFS"; IFS=":"',
  'for p in $PATH; do',
  '  case "$p" in /mnt/*|"") ;; *) CLEAN_PATH="${CLEAN_PATH:+$CLEAN_PATH:}$p" ;; esac',
  'done',
  'IFS="$OLD_IFS"',
  '[ "$WAS_NOGLOB" -eq 0 ] && set +f',
  'EXTRA_PATH="$HOME/.dsh/runtime/bin:$HOME/.local/share/dsh/node/bin:$HOME/.local/share/dsh-wsl-sandbox/toolchains/node/bin:$HOME/.local/share/dsh-wsl-sandbox/toolchains/go/bin:$HOME/.local/share/mise/shims:$HOME/.local/bin:$HOME/.nvm/current/bin:$HOME/.local/share/fnm/aliases/default/bin:$HOME/.fnm/aliases/default/bin:$HOME/.volta/bin:$HOME/.asdf/shims:$HOME/.nix-profile/bin:/etc/profiles/per-user/$NIX_USER/bin:/run/current-system/sw/bin:/nix/var/nix/profiles/default/bin:/opt/dsh-toolchain/shims:/opt/dsh-toolchain/bin:/usr/local/bin:/usr/bin:/bin"',
  'export PATH="$EXTRA_PATH${CLEAN_PATH:+:$CLEAN_PATH}"',
  'is_valid_node() {',
  '  c="$1"',
  '  [ -n "$c" ] && [ -x "$c" ] && [ ! -d "$c" ] || return 1',
  '  case "$c" in /mnt/*|*.exe|*.EXE) return 1 ;; esac',
  '  if command -v readlink >/dev/null 2>&1; then',
  '    rp="$(readlink -f "$c" 2>/dev/null || printf "%s" "$c")"',
  '    case "$rp" in /mnt/*|*.exe|*.EXE) return 1 ;; esac',
  '  fi',
  '  ver="$("$c" -v 2>/dev/null || true)"',
  '  maj="${ver#v}"; maj="${maj%%.*}"',
  '  case "$maj" in ""|*[!0-9]*) return 1 ;; esac',
  '  [ "$maj" -ge 20 ]',
  '}',
  'NODE_BIN=""',
  'for d in "$HOME/.dsh/runtime/bin" "$HOME/.local/share/dsh/node/bin" "$HOME/.local/share/dsh-wsl-sandbox/toolchains/node/bin" "$HOME/.local/share/mise/shims" "$HOME/.local/bin" "$HOME/.nvm/current/bin" "$HOME/.local/share/fnm/aliases/default/bin" "$HOME/.fnm/aliases/default/bin" "$HOME/.volta/bin" "$HOME/.asdf/shims" "$HOME/.nix-profile/bin" "/etc/profiles/per-user/$NIX_USER/bin" "/run/current-system/sw/bin"; do',
  '  if is_valid_node "$d/node"; then NODE_BIN="$d/node"; break; fi',
  'done',
  'if [ -z "$NODE_BIN" ] && [ -d "$HOME/.nvm/versions/node" ]; then',
  '  for d in $(ls -1d "$HOME"/.nvm/versions/node/v*/bin 2>/dev/null | sort -V -r 2>/dev/null || ls -1dr "$HOME"/.nvm/versions/node/v*/bin 2>/dev/null || true); do',
  '    if is_valid_node "$d/node"; then NODE_BIN="$d/node"; break; fi',
  '  done',
  'fi',
  'if [ -z "$NODE_BIN" ]; then',
  '  for d in $(ls -1d "$HOME"/.local/share/fnm/node-versions/v*/installation/bin "$HOME"/.fnm/node-versions/v*/installation/bin "$HOME"/.asdf/installs/nodejs/*/bin 2>/dev/null | sort -V -r 2>/dev/null || ls -1dr "$HOME"/.local/share/fnm/node-versions/v*/installation/bin "$HOME"/.fnm/node-versions/v*/installation/bin "$HOME"/.asdf/installs/nodejs/*/bin 2>/dev/null || true); do',
  '    if is_valid_node "$d/node"; then NODE_BIN="$d/node"; break; fi',
  '  done',
  'fi',
  'if [ -z "$NODE_BIN" ]; then',
  '  WAS_NOGLOB=0; case "$-" in *f*) WAS_NOGLOB=1 ;; esac',
  '  set -f',
  '  OLD_IFS="$IFS"; IFS=":"',
  '  for d in $PATH; do',
  '    if is_valid_node "$d/node"; then NODE_BIN="$d/node"; break; fi',
  '  done',
  '  IFS="$OLD_IFS"',
  '  [ "$WAS_NOGLOB" -eq 0 ] && set +f',
  'fi',
  'if [ -z "$NODE_BIN" ] || [ ! -x "$NODE_BIN" ]; then',
  '  echo "[dsh-wsl-sandbox] No Linux Node.js (>=20 / 22 / 24 LTS) found inside WSL. Run provision-wsl.sh --step node to install or link a shared Node runtime." >&2',
  '  exit 127',
  'fi',
  'exec "$NODE_BIN" "$@"',
].join('\n') + '\n';

const RUN_DOCTOR_SH = [
  '#!/bin/sh',
  'SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"',
  'exec /bin/sh "$SCRIPT_DIR/launch-node.sh" "$SCRIPT_DIR/dist/packages/bootstrap/src/doctor.js" "$@"',
].join('\n') + '\n';

function posixSingleQuote(value) {
  return `'${String(value).replace(/'/g, "'\\''")}'`;
}

function collectFiles(repoRoot) {
  const entries = [];
  const walkDir = (absDir) => {
    for (const ent of fs.readdirSync(absDir, { withFileTypes: true })) {
      if (ent.name === '.compiled-tests') continue;
      const full = path.join(absDir, ent.name);
      if (ent.isDirectory()) {
        walkDir(full);
      } else if (ent.isFile()) {
        const rel = path.relative(repoRoot, full).replace(/\\/g, '/');
        const content = fs.readFileSync(full);
        const isExec = rel.endsWith('.sh') || content.subarray(0, 2).toString('ascii') === '#!';
        entries.push({ path: rel, content, mode: isExec ? 0o755 : 0o644 });
      }
    }
  };

  const distDir = path.join(repoRoot, 'dist');
  if (!fs.existsSync(distDir)) {
    throw new Error(`dist/ not found under ${repoRoot}. Run 'node scripts/build.mjs' first.`);
  }
  walkDir(distDir);

  let pkgVersion = '0.0.0';
  const pkgAbs = path.join(repoRoot, 'package.json');
  if (fs.existsSync(pkgAbs)) {
    const rawPkg = fs.readFileSync(pkgAbs);
    try {
      const parsed = JSON.parse(rawPkg.toString('utf8'));
      if (typeof parsed.version === 'string' && parsed.version.trim()) {
        pkgVersion = parsed.version.trim();
      }
    } catch {
      // ignore invalid package.json
    }
    entries.push({ path: 'package.json', content: rawPkg, mode: 0o644 });
  }

  const provRel = 'packages/bootstrap/provision-wsl.sh';
  const provAbs = path.join(repoRoot, provRel);
  if (fs.existsSync(provAbs)) {
    const lfText = fs.readFileSync(provAbs, 'utf8').replace(/\r\n/g, '\n').replace(/\r/g, '');
    entries.push({ path: provRel, content: Buffer.from(lfText, 'utf8'), mode: 0o755 });
  }

  entries.push({
    path: 'launch-node.sh',
    content: Buffer.from(LAUNCH_NODE_SH, 'utf8'),
    mode: 0o755,
  });
  entries.push({
    path: 'run-doctor.sh',
    content: Buffer.from(RUN_DOCTOR_SH, 'utf8'),
    mode: 0o755,
  });

  entries.push({
    path: '.staged-version',
    content: Buffer.from(`${pkgVersion}\n`, 'utf8'),
    mode: 0o644,
  });

  return { entries, version: pkgVersion };
}

function buildStageInvocation(options) {
  const distro = options?.distro;
  const username = options?.username;
  const repoRoot = options?.repoRoot ?? ROOT;
  const targetSubdir = validateTargetSubdir(options?.targetSubdir);
  const wslExecutable = options?.wslExecutable ?? 'wsl.exe';
  const dryRun = Boolean(options?.dryRun);

  if (!isValidDistro(distro)) {
    throw new Error(`Missing or invalid --distro: ${String(distro ?? '')}`);
  }
  if (username !== undefined && username !== '' && !VALID_LINUX_USERNAME_RE.test(username)) {
    throw new Error(`Invalid WSL Linux username: ${username}`);
  }

  const { entries, version } = collectFiles(repoRoot);
  const tarBuf = buildTarBuffer(entries);

  const stageScript = [
    'set -eu',
    'umask 077',
    'detect_fs() {',
    '  p="$1"',
    '  t=""',
    '  if command -v stat >/dev/null 2>&1; then',
    '    t="$(stat -f -c \'%T\' "$p" 2>/dev/null || true)"',
    '    case "$t" in ext*|btrfs|xfs|zfs|f2fs|overlay|tmpfs|9p|v9fs|drvfs|cifs|smb*) printf "%s" "$t"; return 0 ;; esac',
    '  fi',
    '  if command -v df >/dev/null 2>&1; then',
    '    t="$(df -PT "$p" 2>/dev/null | awk \'NR==2 { print $2 }\' || true)"',
    '  fi',
    '  printf "%s" "$t"',
    '}',
    'case "${HOME:-}" in ""|[!/]*|/mnt/*) PW_USER="$(id -un 2>/dev/null || true)"; PW_HOME="$(awk -F: -v u="$PW_USER" \'$1 == u { print $6; exit }\' /etc/passwd 2>/dev/null || true)"; case "$PW_HOME" in /*) export HOME="$PW_HOME" ;; esac ;; esac',
    'case "${HOME:-}" in ""|[!/]*|/mnt/*) echo "[SECURITY] Refusing WSL staging into missing, relative, or Windows /mnt HOME: ${HOME:-}" >&2; exit 2 ;; esac',
    'HOME_FS="$(detect_fs "$HOME")"',
    'case "$HOME_FS" in 9p|v9fs|drvfs|cifs|smb*) echo "[SECURITY] Refusing WSL staging into non-native Windows filesystem ($HOME_FS): $HOME" >&2; exit 2 ;; esac',
    'cd "$HOME" 2>/dev/null || { echo "[SECURITY] Cannot cd to Linux HOME: $HOME" >&2; exit 2; }',
    `SUBDIR=${posixSingleQuote(targetSubdir)}`,
    'TARGET="$HOME/$SUBDIR"',
    'case "$TARGET" in /mnt/*) echo "[SECURITY] Refusing staging target under /mnt/*: $TARGET" >&2; exit 2 ;; esac',
    'PARENT="$(dirname "$TARGET")"',
    'mkdir -p "$PARENT"',
    'chmod 700 "$PARENT" 2>/dev/null || true',
    'PARENT_FS="$(detect_fs "$PARENT")"',
    'case "$PARENT_FS" in 9p|v9fs|drvfs|cifs|smb*) echo "[SECURITY] Refusing staging target on non-native Windows filesystem ($PARENT_FS): $PARENT" >&2; exit 2 ;; esac',
    'TMP_DIR="$TARGET.tmp.$$"',
    'OLD_DIR="$TARGET.old.$$"',
    'rm -rf "$TMP_DIR" "$OLD_DIR"',
    'mkdir -p "$TMP_DIR"',
    'chmod 700 "$TMP_DIR"',
    'tar -xf - -C "$TMP_DIR" <&3 3<&-',
    'exec 3<&-',
    'PROV="$TMP_DIR/packages/bootstrap/provision-wsl.sh"',
    'if [ -f "$PROV" ]; then tr -d "\\r" < "$PROV" > "$PROV.lf" && mv "$PROV.lf" "$PROV" && chmod 700 "$PROV"; fi',
    'for helper in launch-node.sh run-doctor.sh; do if [ -f "$TMP_DIR/$helper" ]; then chmod 755 "$TMP_DIR/$helper" 2>/dev/null || true; fi; done',
    'if [ -d "$TARGET" ]; then mv "$TARGET" "$OLD_DIR"; fi',
    'if ! mv "$TMP_DIR" "$TARGET"; then if [ -d "$OLD_DIR" ] && [ ! -e "$TARGET" ]; then mv "$OLD_DIR" "$TARGET" || true; fi; rm -rf "$TMP_DIR" || true; exit 1; fi',
    'if [ -d "$OLD_DIR" ]; then chmod -R u+rwX "$OLD_DIR" 2>/dev/null || true; rm -rf "$OLD_DIR"; fi',
    'printf "%s\\n" "$TARGET"',
  ].join('\n') + '\n';

  const b64 = Buffer.from(stageScript, 'utf8').toString('base64');
  const bootstrapCmd =
    'export PATH=/run/current-system/sw/bin:/nix/var/nix/profiles/default/bin:/usr/local/bin:/usr/bin:/bin; ' +
    'command -v base64 >/dev/null 2>&1 || exit 126; ' +
    'printf %s YQ== | base64 -d >/dev/null 2>&1 || exit 126; ' +
    `printf %s ${b64} | base64 -d >/dev/null 2>&1 || exit 126; ` +
    `exec 3<&0; printf %s ${b64} | base64 -d | /bin/sh`;

  const args = ['-d', distro, '--cd', '/'];
  if (username) {
    args.push('-u', username);
  }
  args.push('-e', '/bin/sh', '-c', bootstrapCmd, 'stage-wsl');

  return {
    distro,
    username,
    version,
    targetSubdir,
    wslExecutable,
    dryRun,
    entries,
    tarBuf,
    args,
  };
}

function formatResult(plan, stagedRoot) {
  return {
    distro: plan.distro,
    ...(plan.username ? { username: plan.username } : {}),
    version: plan.version,
    fileCount: plan.entries.length,
    tarBytes: plan.tarBuf.length,
    stagedRoot,
    runnerPath: `${stagedRoot}/dist/packages/wsl-runner/src/main.js`,
    doctorPath: `${stagedRoot}/dist/packages/bootstrap/src/doctor.js`,
    provisionScriptPath: `${stagedRoot}/packages/bootstrap/provision-wsl.sh`,
    launchNodePath: `${stagedRoot}/launch-node.sh`,
    runDoctorPath: `${stagedRoot}/run-doctor.sh`,
    ...(plan.dryRun ? { dryRun: true, wslExecutable: plan.wslExecutable, args: plan.args } : {}),
  };
}

function assertAllowedHostWslSpawn(wslExecutable) {
  if (
    process.env.DSH_WSL_NO_HOST_SPAWN === '1' &&
    /^(?:wsl|wsl\.exe)$/i.test(path.basename(String(wslExecutable ?? 'wsl.exe')))
  ) {
    throw new Error('Spawning host wsl.exe is disabled under DSH_WSL_NO_HOST_SPAWN=1');
  }
}

function cleanWslChildEnv() {
  const env = { ...process.env };
  delete env.WSLENV;
  return env;
}

function decodeWslBuffer(buf) {
  if (typeof buf === 'string') {
    return buf.replace(/^\uFEFF/, '').replace(/\0/g, '');
  }
  if (!Buffer.isBuffer(buf) || buf.length === 0) return '';
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) {
    return buf.subarray(2).toString('utf16le').replace(/\0/g, '');
  }
  let zeroCount = 0;
  const sampleLen = Math.min(buf.length, 256);
  for (let i = 1; i < sampleLen; i += 2) {
    if (buf[i] === 0) zeroCount++;
  }
  if (sampleLen >= 4 && zeroCount > sampleLen / 4) {
    return buf.toString('utf16le').replace(/^\uFEFF/, '').replace(/\0/g, '');
  }
  return buf.toString('utf8').replace(/^\uFEFF/, '').replace(/\0/g, '');
}

export function stageRunnerIntoWsl(options) {
  const plan = buildStageInvocation(options);
  if (plan.dryRun) {
    return formatResult(plan, `$HOME/${plan.targetSubdir}`);
  }
  assertAllowedHostWslSpawn(plan.wslExecutable);

  const res = spawnSync(plan.wslExecutable, plan.args, {
    input: plan.tarBuf,
    maxBuffer: 16 * 1024 * 1024,
    timeout: 60_000,
    windowsHide: true,
    env: cleanWslChildEnv(),
  });

  if (res.error) {
    throw res.error;
  }
  if (res.status !== 0) {
    const errOut = decodeWslBuffer(res.stderr);
    throw new Error(`Failed to stage runner into WSL distro '${plan.distro}' (exit ${res.status}): ${errOut.trim()}`);
  }
  const stagedRoot = decodeWslBuffer(res.stdout)
    .trim()
    .split(/\r?\n/)
    .pop() || '';
  if (!stagedRoot.startsWith('/') || stagedRoot.startsWith('/mnt/')) {
    throw new Error(`Refusing invalid or Windows-mounted stagedRoot returned by '${plan.distro}': ${stagedRoot}`);
  }
  return formatResult(plan, stagedRoot);
}

export async function stageRunnerIntoWslAsync(options) {
  const plan = buildStageInvocation(options);
  if (plan.dryRun) {
    return formatResult(plan, `$HOME/${plan.targetSubdir}`);
  }
  assertAllowedHostWslSpawn(plan.wslExecutable);

  return new Promise((resolve, reject) => {
    const child = spawn(plan.wslExecutable, plan.args, {
      stdio: ['pipe', 'pipe', 'pipe'],
      shell: false,
      windowsHide: true,
      env: cleanWslChildEnv(),
    });

    const stdoutChunks = [];
    const stderrChunks = [];
    let settled = false;

    const finishErr = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    };

    const timer = setTimeout(() => {
      try { child.kill('SIGKILL'); } catch { /* ignore */ }
      finishErr(new Error(`Timed out staging runner into WSL distro '${plan.distro}'`));
    }, 60_000);
    timer.unref();

    child.stdin.on('error', () => {});
    child.stdout.on('data', (c) => stdoutChunks.push(c));
    child.stderr.on('data', (c) => stderrChunks.push(c));
    child.once('error', finishErr);

    child.once('close', (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (code !== 0) {
        const errOut = decodeWslBuffer(Buffer.concat(stderrChunks)).trim();
        reject(new Error(`Failed to stage runner into WSL distro '${plan.distro}' (exit ${code}): ${errOut}`));
        return;
      }
      const stagedRoot = decodeWslBuffer(Buffer.concat(stdoutChunks)).trim().split(/\r?\n/).pop() || '';
      if (!stagedRoot.startsWith('/') || stagedRoot.startsWith('/mnt/')) {
        reject(new Error(`Refusing invalid or Windows-mounted stagedRoot returned by '${plan.distro}': ${stagedRoot}`));
        return;
      }
      resolve(formatResult(plan, stagedRoot));
    });

    child.stdin.end(plan.tarBuf);
  });
}

const isDirectRun = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(import.meta.filename);
if (isDirectRun) {
  const args = process.argv.slice(2);
  const readFlag = (name) => {
    const idx = args.indexOf(name);
    return idx !== -1 ? args[idx + 1] : undefined;
  };
  const distro = readFlag('--distro') ?? '';
  const username = readFlag('--username');
  const targetSubdir = readFlag('--target-subdir');
  const dryRun = args.includes('--dry-run');
  const asJson = args.includes('--json');
  const result = stageRunnerIntoWsl({ distro, username, targetSubdir, dryRun });
  if (asJson) {
    process.stdout.write(JSON.stringify(result, null, 2) + '\n');
  } else {
    process.stdout.write(`${result.runnerPath}\n`);
  }
}
