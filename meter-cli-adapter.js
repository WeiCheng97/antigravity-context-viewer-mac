'use strict';

/**
 * Antigravity Context Meter - CLI 终端常驻监控与链路适配器 (meter-cli-adapter.js)
 * 跨平台适配 macOS / Linux (POSIX Shell + Mach-O/ELF 二进制安全备份托管) 与 Windows (CMD / PowerShell)
 * 敲入 agy 即自动常驻显示当前会话上下文，严格保留原有代理设置、参数传递、退出码与 Ctrl+C 信号行为，支持无损安装与还原
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

function deduplicatePaths(paths = []) {
  const out = [];
  const seen = new Set();
  for (const raw of paths) {
    if (!raw || typeof raw !== 'string') continue;
    const resolved = path.resolve(raw);
    let key = process.platform === 'win32' ? resolved.toLowerCase() : resolved;
    try {
      if (fs.existsSync(resolved)) {
        const real = fs.realpathSync(resolved);
        key = process.platform === 'win32' ? `${resolved.toLowerCase()}|${real.toLowerCase()}` : `${resolved}|${real}`;
      }
    } catch {}
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(resolved);
  }
  return out;
}

/**
 * 安全判断目标文件是否为原生二进制可执行文件（Mach-O / ELF / PE / 含 NUL 字节），
 * 严禁将数百 MB 的 Mach-O / PE 二进制当作 UTF-8 脚本读写覆盖！
 */
function isBinaryExecutableFile(filePath) {
  try {
    if (!filePath || !fs.existsSync(filePath)) return false;
    const st = fs.statSync(filePath);
    if (!st.isFile() || st.size === 0) return false;
    const fd = fs.openSync(filePath, 'r');
    try {
      const sampleLen = Math.min(512, st.size);
      const buf = Buffer.alloc(sampleLen);
      const bytesRead = fs.readSync(fd, buf, 0, sampleLen, 0);
      if (bytesRead >= 4) {
        const m32BE = buf.readUInt32BE(0);
        const m32LE = buf.readUInt32LE(0);
        // Mach-O 64/32/Fat
        if (
          m32LE === 0xfeedfacf || m32LE === 0xfeedface ||
          m32BE === 0xfeedfacf || m32BE === 0xfeedface ||
          m32BE === 0xcafebabe || m32BE === 0xbebafeca
        ) {
          return true;
        }
        // ELF
        if (buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) {
          return true;
        }
      }
      // PE (MZ)
      if (bytesRead >= 2 && buf[0] === 0x4d && buf[1] === 0x5a) {
        return true;
      }
      for (let i = 0; i < bytesRead; i++) {
        if (buf[i] === 0x00) return true;
      }
      return false;
    } finally {
      try { fs.closeSync(fd); } catch {}
    }
  } catch {
    return false;
  }
}

function readTextHeadSafe(filePath, maxBytes = 65536) {
  try {
    if (!filePath || !fs.existsSync(filePath) || isBinaryExecutableFile(filePath)) return null;
    const st = fs.statSync(filePath);
    if (st.size <= maxBytes) {
      return fs.readFileSync(filePath, 'utf8');
    }
    const fd = fs.openSync(filePath, 'r');
    try {
      const buf = Buffer.alloc(maxBytes);
      const n = fs.readSync(fd, buf, 0, maxBytes, 0);
      return buf.subarray(0, n).toString('utf8');
    } finally {
      try { fs.closeSync(fd); } catch {}
    }
  } catch {
    return null;
  }
}

function resolvePosixNodeCommand(options = {}) {
  if (options.nodePath && typeof options.nodePath === 'string' && options.nodePath.trim()) {
    return options.nodePath.trim();
  }
  const isElectron = Boolean(process.versions && process.versions.electron);
  if (!isElectron && process.execPath && fs.existsSync(process.execPath)) {
    return process.execPath;
  }
  const candidates = [
    '/opt/homebrew/bin/node',
    '/usr/local/bin/node',
    path.join(os.homedir(), '.volta', 'bin', 'node'),
    path.join(os.homedir(), '.local', 'bin', 'node'),
    '/usr/bin/node'
  ];
  for (const cand of candidates) {
    if (fs.existsSync(cand)) return cand;
  }
  return 'node';
}

function escapePosixDoubleQuoted(val) {
  return String(val || '').replace(/(["\\$`])/g, '\\$1');
}

function isWindowsBatchTarget(filePath, options = {}) {
  const plat = options.platform || process.platform;
  if (filePath && /\.(cmd|bat)$/i.test(filePath)) return true;
  if (filePath && /\.sh$/i.test(filePath)) return false;
  return plat === 'win32';
}

function resolveAgyLaunchChain(options = {}) {
  const customChain = options.launchChain;
  if (Array.isArray(customChain) && customChain.length > 0) {
    const deduped = deduplicatePaths(customChain);
    return {
      proxyScript: deduped.find(p => /proxy-bin[\\/]agy(?:\.(cmd|bat|sh))?$/i.test(p)) || deduped[0],
      binScript: deduped.find(p => /bin[\\/]agy\.(cmd|bat|sh)$/i.test(p)) || null,
      rawBinary: deduped.find(p => /agy\.exe$/i.test(p) || /\.orig-bin$/i.test(p)) || null,
      chain: deduped
    };
  }

  const explicitProxy = options.proxyScript || process.env.AG_CLI_PROXY_SCRIPT;
  if (explicitProxy && fs.existsSync(explicitProxy)) {
    const resolvedProxy = path.resolve(explicitProxy);
    const sidecarOrig = `${resolvedProxy}.orig-bin`;
    return {
      proxyScript: resolvedProxy,
      binScript: options.binScript || null,
      rawBinary: options.rawBinary || (fs.existsSync(sidecarOrig) ? sidecarOrig : null),
      chain: [resolvedProxy]
    };
  }

  const rawFound = [];
  if (process.platform === 'win32') {
    try {
      const out = execFileSync('where.exe', ['agy'], { encoding: 'utf8', timeout: 3000, stdio: ['ignore', 'pipe', 'ignore'] });
      for (const line of out.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (trimmed && fs.existsSync(trimmed)) {
          rawFound.push(path.resolve(trimmed));
        }
      }
    } catch {}
  } else {
    try {
      const out = execFileSync('which', ['-a', 'agy'], { encoding: 'utf8', timeout: 3000, stdio: ['ignore', 'pipe', 'ignore'] });
      for (const line of out.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (trimmed && fs.existsSync(trimmed)) {
          rawFound.push(path.resolve(trimmed));
        }
      }
    } catch {}
  }

  // 若 where / which 没找到，按标准用户目录及可选环境变量配置路径后备探测
  if (rawFound.length === 0) {
    const customBinDir = typeof options.cliBinDir === 'string' && options.cliBinDir.trim()
      ? options.cliBinDir.trim()
      : (typeof process.env.AG_CLI_BIN_DIR === 'string' ? process.env.AG_CLI_BIN_DIR.trim() : '');
    const home = options.homeDir || os.homedir();
    const defaultCandidates = process.platform === 'win32'
      ? [
          ...(customBinDir ? [
            path.join(customBinDir, 'proxy-bin', 'agy.cmd'),
            path.join(customBinDir, 'bin', 'agy.cmd'),
            path.join(customBinDir, 'bin', 'agy.exe'),
            path.join(customBinDir, 'agy.cmd'),
            path.join(customBinDir, 'agy.exe')
          ] : []),
          path.join(home, '.gemini', 'bin', 'agy.cmd'),
          path.join(home, '.gemini', 'bin', 'agy.exe'),
          path.join(home, '.gemini', 'antigravity-cli', 'bin', 'agy.cmd'),
          path.join(home, '.gemini', 'antigravity-cli', 'bin', 'agy.exe')
        ]
      : [
          ...(customBinDir ? [
            path.join(customBinDir, 'proxy-bin', 'agy'),
            path.join(customBinDir, 'bin', 'agy'),
            path.join(customBinDir, 'agy')
          ] : []),
          path.join(home, '.local', 'bin', 'agy'),
          path.join(home, '.gemini', 'bin', 'agy'),
          path.join(home, '.gemini', 'antigravity-cli', 'bin', 'agy'),
          '/opt/homebrew/bin/agy',
          '/usr/local/bin/agy',
          '/Applications/Antigravity.app/Contents/Resources/app/bin/agy'
        ];
    for (const cand of defaultCandidates) {
      if (fs.existsSync(cand)) {
        rawFound.push(path.resolve(cand));
      }
    }
  }

  const chain = deduplicatePaths(rawFound);
  const proxyScript = chain.find(p => /proxy-bin[\\/]agy(?:\.(cmd|bat|sh))?$/i.test(p)) || chain[0] || null;
  const binScript = chain.find(p => /bin[\\/]agy\.(cmd|bat|sh)$/i.test(p)) || null;
  const sidecarOrig = proxyScript && fs.existsSync(`${proxyScript}.orig-bin`) ? `${proxyScript}.orig-bin` : null;
  const rawBinary = sidecarOrig || chain.find(p => /agy\.exe$/i.test(p) || (process.platform !== 'win32' && p !== proxyScript && isBinaryExecutableFile(p))) || null;

  return {
    proxyScript,
    binScript,
    rawBinary,
    chain
  };
}

function getCliSettingsPath(options = {}) {
  const dir = options.agCliDir || process.env.AG_CLI_DIR || path.join(options.homeDir || os.homedir(), '.gemini', 'antigravity-cli');
  return path.join(dir, 'settings.json');
}

function isScriptAdapted(content) {
  if (typeof content !== 'string') return false;
  return content.includes('meter-cli-companion.js') || content.includes('AntigravityContextMeter');
}

/**
 * 生成增强版代理脚本（Windows .cmd/.bat），保留原代理设置与退出码，无缝挂接伴随监视
 */
function buildAdaptedProxyScript(originalContent, companionScriptPath, binaryPath) {
  const normCompanion = path.resolve(companionScriptPath);
  let targetBin = binaryPath ? `"${path.resolve(binaryPath)}"` : null;

  // 分析原脚本中的代理配置行与目标执行行，若存在则原样继承；无代理时不强行注入固定本机端口
  const lines = String(originalContent || '').split(/\r?\n/);
  const proxyLines = [];
  for (const line of lines) {
    const trimmed = line.trim();
    if (/^set\s+["']?(HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|NO_PROXY)/i.test(trimmed)) {
      proxyLines.push(line);
    } else if (/^"[^"]*agy(\.exe|\.cmd|\.bat)?"\s+%\*/i.test(trimmed) || /agy(\.exe|\.cmd|\.bat)?\s+%\*/i.test(trimmed)) {
      const m = trimmed.match(/^("?[^"\r\n]+agy(?:\.exe|\.cmd|\.bat)?"?)/i);
      if (m && m[1] && !targetBin) {
        targetBin = m[1];
      }
    }
  }
  if (!targetBin) targetBin = 'agy.exe';

  return [
    '@echo off',
    ':: Antigravity Context Meter - Enhanced Proxy Wrapper with Context Companion',
    'setlocal',
    ...proxyLines,
    '',
    ':: Launch agy client wrapped by Context Meter Companion',
    ':: Preserves interactive TUI, arguments, Ctrl+C handling, and exit code',
    `node "${normCompanion}" --run ${targetBin} %*`,
    'exit /b %errorlevel%',
    ''
  ].join('\r\n');
}

/**
 * 生成增强版 POSIX Shell 包装脚本（macOS / Linux），保留原 export 代理变量、信号与退出码
 */
function buildAdaptedPosixProxyScript(originalContent, companionScriptPath, binaryPath, options = {}) {
  const normCompanion = path.resolve(companionScriptPath);
  let targetBin = binaryPath ? path.resolve(binaryPath) : null;
  const proxyLines = [];

  if (typeof originalContent === 'string' && originalContent.trim()) {
    for (const line of originalContent.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (/^export\s+(HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|NO_PROXY|http_proxy|https_proxy|all_proxy|no_proxy)=/.test(trimmed)) {
        proxyLines.push(line);
      } else if (!targetBin && !trimmed.startsWith('#') && !trimmed.includes('meter-cli-companion.js')) {
        const execMatch = trimmed.match(/^(?:exec\s+)?(?:"([^"]+)"|'([^']+)'|(\S+))\s+"\$@"/);
        if (execMatch) {
          const cand = execMatch[1] || execMatch[2] || execMatch[3];
          if (cand && cand !== '$0') targetBin = cand;
        } else {
          const prevRun = trimmed.match(/--run\s+(?:"([^"]+)"|'([^']+)'|(\S+))\s+"\$@"/);
          if (prevRun) targetBin = prevRun[1] || prevRun[2] || prevRun[3];
        }
      } else if (!targetBin && trimmed.includes('meter-cli-companion.js')) {
        const prevRun = trimmed.match(/--run\s+(?:"([^"]+)"|'([^']+)'|(\S+))\s+"\$@"/);
        if (prevRun) targetBin = prevRun[1] || prevRun[2] || prevRun[3];
      }
    }
  }
  if (!targetBin) targetBin = 'agy';
  const nodeCmd = resolvePosixNodeCommand(options);

  return [
    '#!/bin/sh',
    '# Antigravity Context Meter - Enhanced POSIX CLI Wrapper with Context Companion',
    ...proxyLines,
    `"${escapePosixDoubleQuoted(nodeCmd)}" "${escapePosixDoubleQuoted(normCompanion)}" --run "${escapePosixDoubleQuoted(targetBin)}" "$@"`,
    'exit $?',
    ''
  ].join('\n');
}

/**
 * Windows 兼容处理：获取 8.3 纯短路径以彻底避免空格被 Go statusline_runner 误分词
 */
function getShortPath(targetPath) {
  if (process.platform !== 'win32' || !targetPath || !targetPath.includes(' ')) {
    return targetPath;
  }
  try {
    const { execSync } = require('child_process');
    const out = execSync(`cmd.exe /c "for %I in (\"${targetPath}\") do @echo %~sI"`, {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 2000
    });
    const trimmed = out.trim();
    if (trimmed && !trimmed.includes(' ') && fs.existsSync(trimmed)) {
      return trimmed;
    }
  } catch {}
  return targetPath;
}

/**
 * 生成与 agy Go 宿主 statusline_runner 深度兼容的命令：
 * 1. 优先使用无空格的正斜杠路径（若含空格则提取 Windows 8.3 短路径）；
 * 2. 严禁在外层拼接转义双引号，因为 Go statusline_runner 会将引号作为字面文件名传给 node 导致模块找不到；
 * 3. 若路径含空格：Windows 生成 acm-statusline.cmd，macOS / Linux 生成可执行 acm-statusline.sh。
 */
function buildCompatibleStatusLineCommand(cliJsPath, options = {}) {
  const isWinAbsInput = /^[A-Za-z]:[\\/]/.test(String(cliJsPath || '')) || /^\\\\/.test(String(cliJsPath || ''));
  const normPath = (isWinAbsInput && process.platform !== 'win32')
    ? path.win32.normalize(String(cliJsPath))
    : path.resolve(cliJsPath);
  const shortPath = getShortPath(normPath);
  const cleanPath = shortPath.replace(/\\/g, '/');
  const plat = options.platform || process.platform;

  if (!cleanPath.includes(' ')) {
    if (plat !== 'win32' && options.nodePath && !String(options.nodePath).includes(' ')) {
      return `${options.nodePath} ${cleanPath} statusline`;
    }
    return `node ${cleanPath} statusline`;
  }

  // 备用方案：生成无空格专属中转脚本
  const stateDir = options.stateDir || (require('./asar-engine').getStateDir ? require('./asar-engine').getStateDir() : null);
  const fallbackPosixDir = path.join(options.homeDir || os.homedir(), '.gemini', 'antigravity-cli');
  const candidateDirs = [
    stateDir,
    plat !== 'win32' ? fallbackPosixDir : null,
    options.proxyScript ? path.dirname(options.proxyScript) : null,
    path.dirname(normPath)
  ].filter(Boolean);
  const launcherDir = candidateDirs.find(d => !String(d).includes(' ')) || candidateDirs[0];

  if (plat !== 'win32') {
    const launcherPath = path.join(launcherDir, 'acm-statusline.sh');
    try {
      fs.mkdirSync(launcherDir, { recursive: true });
      const nodeCmd = resolvePosixNodeCommand(options);
      const scriptContent = `#!/bin/sh\nexec "${escapePosixDoubleQuoted(nodeCmd)}" "${escapePosixDoubleQuoted(normPath)}" statusline "$@"\n`;
      fs.writeFileSync(launcherPath, scriptContent, { encoding: 'utf8', mode: 0o755 });
      try { fs.chmodSync(launcherPath, 0o755); } catch {}
      if (!launcherPath.includes(' ')) {
        return launcherPath;
      }
    } catch {}
    return `/bin/sh -c 'node "${normPath.replace(/'/g, "'\\''")}" statusline'`;
  }

  const launcherPath = path.join(launcherDir, 'acm-statusline.cmd');
  try {
    fs.mkdirSync(launcherDir, { recursive: true });
    const scriptContent = `@echo off\r\nnode "${normPath}" statusline %*\r\n`;
    fs.writeFileSync(launcherPath, scriptContent, 'utf8');
    const shortLauncher = getShortPath(launcherPath).replace(/\\/g, '/');
    if (!shortLauncher.includes(' ')) {
      return shortLauncher;
    }
  } catch {}

  return `cmd.exe /c node "${normPath}" statusline`;
}

/**
 * 安装终端常驻上下文监控 (支持 Windows .cmd 与 macOS/Linux Mach-O/Shell 原生二进制安全隔离备份与 settings.json 联动)
 */
function installCliAdapter(options = {}) {
  const chainInfo = resolveAgyLaunchChain(options);
  const proxyScript = chainInfo.proxyScript;
  if (!proxyScript || !fs.existsSync(proxyScript)) {
    return {
      ok: false,
      code: 'PROXY_SCRIPT_NOT_FOUND',
      error: '未找到可适配的 agy 启动入口 (请在 PATH 中配置 agy 或通过 --proxy-script 指定)'
    };
  }

  const companionPath = options.companionPath || path.resolve(__dirname, 'meter-cli-companion.js');
  if (!fs.existsSync(companionPath)) {
    return {
      ok: false,
      code: 'COMPANION_NOT_FOUND',
      error: `伴随模块文件不存在: ${companionPath}`
    };
  }

  const useWinBatch = isWindowsBatchTarget(proxyScript, options);
  const targetIsBinary = isBinaryExecutableFile(proxyScript);
  const backupPath = options.backupPath || `${proxyScript}.bak`;
  let backupCreated = false;
  let relocatedBinaryPath = null;

  if (targetIsBinary) {
    if (useWinBatch) {
      return {
        ok: false,
        code: 'UNSUPPORTED_WIN_RAW_EXE_OVERWRITE',
        error: `检测到目标为原生 PE 可执行文件 (${proxyScript})，Windows 上请指定 agy.cmd 启动脚本而非直接覆盖 .exe`
      };
    }
    // macOS / Linux: 严禁把 Mach-O / ELF 当文本读取！先逐字节复制原二进制到 .orig-bin 与 .bak，再原子替换为 POSIX 包装脚本
    relocatedBinaryPath = `${proxyScript}.orig-bin`;
    if (!fs.existsSync(relocatedBinaryPath) || !isBinaryExecutableFile(relocatedBinaryPath)) {
      const tmpOrig = `${relocatedBinaryPath}.tmp_${process.pid}`;
      fs.copyFileSync(proxyScript, tmpOrig);
      try { fs.chmodSync(tmpOrig, 0o755); } catch {}
      fs.renameSync(tmpOrig, relocatedBinaryPath);
    }
    if (!fs.existsSync(backupPath)) {
      fs.copyFileSync(relocatedBinaryPath, backupPath);
      try { fs.chmodSync(backupPath, 0o755); } catch {}
      backupCreated = true;
    }
    const adaptedPosix = buildAdaptedPosixProxyScript('', companionPath, relocatedBinaryPath, options);
    const tmpWrapper = `${proxyScript}.wrapper_tmp_${process.pid}`;
    fs.writeFileSync(tmpWrapper, adaptedPosix, { encoding: 'utf8', mode: 0o755 });
    try { fs.chmodSync(tmpWrapper, 0o755); } catch {}
    fs.renameSync(tmpWrapper, proxyScript);
  } else {
    const originalContent = fs.readFileSync(proxyScript, 'utf8');
    if (!fs.existsSync(backupPath)) {
      fs.writeFileSync(backupPath, originalContent, 'utf8');
      if (!useWinBatch) {
        try { fs.chmodSync(backupPath, 0o755); } catch {}
      }
      backupCreated = true;
    }
    const sidecarOrig = fs.existsSync(`${proxyScript}.orig-bin`) ? `${proxyScript}.orig-bin` : null;
    const rawBinary = sidecarOrig || chainInfo.rawBinary || chainInfo.binScript || null;
    const adaptedContent = useWinBatch
      ? buildAdaptedProxyScript(originalContent, companionPath, rawBinary)
      : buildAdaptedPosixProxyScript(originalContent, companionPath, rawBinary, options);
    const tmpWrapper = `${proxyScript}.wrapper_tmp_${process.pid}`;
    fs.writeFileSync(tmpWrapper, adaptedContent, 'utf8');
    if (!useWinBatch) {
      try { fs.chmodSync(tmpWrapper, 0o755); } catch {}
    }
    fs.renameSync(tmpWrapper, proxyScript);
  }

  // 配置 ~/.gemini/antigravity-cli/settings.json 中的 statusLine
  let statusLineConfigured = false;
  const settingsPath = options.settingsPath || getCliSettingsPath(options);
  try {
    fs.mkdirSync(path.dirname(settingsPath), { recursive: true });
    let settingsObj = {};
    if (fs.existsSync(settingsPath)) {
      try {
        settingsObj = JSON.parse(fs.readFileSync(settingsPath, 'utf8')) || {};
      } catch {}
    }
    const settingsBackupPath = options.settingsBackupPath || `${settingsPath}.bak`;
    if (!fs.existsSync(settingsBackupPath) && fs.existsSync(settingsPath)) {
      fs.copyFileSync(settingsPath, settingsBackupPath);
    }
    const originalStatusLineFile = options.originalStatusLineFile || path.join(path.dirname(settingsPath), '.original_statusline.json');
    if (settingsObj.statusLine && !fs.existsSync(originalStatusLineFile)) {
      const cmdStr = String(settingsObj.statusLine.command || '');
      const isOurCmd = cmdStr.includes('cli.js') || cmdStr.includes('AntigravityContextMeter') || cmdStr.includes('acm-statusline');
      if (!isOurCmd) {
        fs.writeFileSync(originalStatusLineFile, JSON.stringify(settingsObj.statusLine, null, 2) + '\n', 'utf8');
      }
    }
    const cliJsPath = options.cliJsPath ? path.resolve(options.cliJsPath) : path.resolve(__dirname, 'cli.js');
    settingsObj.statusLine = {
      command: buildCompatibleStatusLineCommand(cliJsPath, options),
      stack_with_default: true
    };
    fs.writeFileSync(settingsPath, JSON.stringify(settingsObj, null, 2) + '\n', 'utf8');
    statusLineConfigured = true;
  } catch {}

  return {
    ok: true,
    adapted: true,
    proxyScript,
    backupPath,
    backupCreated,
    relocatedBinaryPath,
    binaryWrapperMode: Boolean(relocatedBinaryPath),
    statusLineConfigured,
    settingsPath,
    chainInfo
  };
}

/**
 * 无损还原代理启动脚本（或原版 Mach-O/ELF 二进制）与 CLI 状态行配置
 */
function restoreCliAdapter(options = {}) {
  const chainInfo = resolveAgyLaunchChain(options);
  const proxyScript = chainInfo.proxyScript;
  if (!proxyScript) {
    return {
      ok: false,
      code: 'PROXY_SCRIPT_NOT_FOUND',
      error: '未找到 agy 代理启动脚本'
    };
  }

  const useWinBatch = isWindowsBatchTarget(proxyScript, options);
  const backupPath = options.backupPath || `${proxyScript}.bak`;
  const relocatedBin = `${proxyScript}.orig-bin`;
  let scriptRestored = false;

  if (fs.existsSync(backupPath)) {
    const tmpRestore = `${proxyScript}.restore_tmp_${process.pid}`;
    fs.copyFileSync(backupPath, tmpRestore);
    if (!useWinBatch) {
      try { fs.chmodSync(tmpRestore, 0o755); } catch {}
    }
    fs.renameSync(tmpRestore, proxyScript);
    if (fs.existsSync(relocatedBin)) {
      try { fs.unlinkSync(relocatedBin); } catch {}
    }
    scriptRestored = true;
  } else if (!useWinBatch && fs.existsSync(relocatedBin) && isBinaryExecutableFile(relocatedBin)) {
    const tmpRestore = `${proxyScript}.restore_tmp_${process.pid}`;
    fs.copyFileSync(relocatedBin, tmpRestore);
    try { fs.chmodSync(tmpRestore, 0o755); } catch {}
    fs.renameSync(tmpRestore, proxyScript);
    try { fs.unlinkSync(relocatedBin); } catch {}
    scriptRestored = true;
  } else {
    // 若没有 .bak 文件但当前脚本已被适配，则剥离伴随包装并原样保留代理与目标二进制路径
    const cur = readTextHeadSafe(proxyScript);
    if (cur && isScriptAdapted(cur)) {
      if (useWinBatch) {
        const curLines = cur.split(/\r?\n/);
        const keptProxy = curLines.filter(l => /^set\s+["']?(HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|NO_PROXY)/i.test(l.trim()));
        const runMatch = cur.match(/--run\s+("[^"]+"|\S+)\s+%\*/i);
        const cleanTarget = (runMatch && runMatch[1]) ? runMatch[1] : 'agy.exe';
        const cleanScript = [
          '@echo off',
          'setlocal',
          ...keptProxy,
          `${cleanTarget} %*`,
          'exit /b %errorlevel%',
          ''
        ].join('\r\n');
        fs.writeFileSync(proxyScript, cleanScript, 'utf8');
      } else {
        const curLines = cur.split(/\r?\n/);
        const keptProxy = curLines.filter(l => /^export\s+(HTTP_PROXY|HTTPS_PROXY|ALL_PROXY|NO_PROXY|http_proxy|https_proxy|all_proxy|no_proxy)=/.test(l.trim()));
        const runMatch = cur.match(/--run\s+(?:"([^"]+)"|'([^']+)'|(\S+))\s+"\$@"/);
        const cleanTarget = (runMatch && (runMatch[1] || runMatch[2] || runMatch[3])) || 'agy';
        const cleanScript = [
          '#!/bin/sh',
          ...keptProxy,
          `exec "${escapePosixDoubleQuoted(cleanTarget)}" "$@"`,
          ''
        ].join('\n');
        fs.writeFileSync(proxyScript, cleanScript, { encoding: 'utf8', mode: 0o755 });
        try { fs.chmodSync(proxyScript, 0o755); } catch {}
      }
      scriptRestored = true;
    }
  }

  // 恢复/清理 settings.json 中的 statusLine (若用户原先已配置，则无损原样恢复原配置)
  let statusLineRestored = false;
  const settingsPath = options.settingsPath || getCliSettingsPath(options);
  const originalStatusLineFile = options.originalStatusLineFile || path.join(path.dirname(settingsPath), '.original_statusline.json');
  if (fs.existsSync(settingsPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(settingsPath, 'utf8'));
      if (parsed) {
        if (fs.existsSync(originalStatusLineFile)) {
          try {
            const originalStatusLine = JSON.parse(fs.readFileSync(originalStatusLineFile, 'utf8'));
            parsed.statusLine = originalStatusLine;
            fs.unlinkSync(originalStatusLineFile);
          } catch {
            delete parsed.statusLine;
          }
        } else {
          delete parsed.statusLine;
        }
        fs.writeFileSync(settingsPath, JSON.stringify(parsed, null, 2) + '\n', 'utf8');
        statusLineRestored = true;
      }
    } catch {}
  }

  return {
    ok: true,
    scriptRestored,
    statusLineRestored,
    proxyScript,
    backupPath
  };
}

/**
 * 检查当前 CLI 常驻监控适配状态（安全读取文件头，不将原生大体积二进制载入内存）
 */
function statusCliAdapter(options = {}) {
  const chainInfo = resolveAgyLaunchChain(options);
  const proxyScript = chainInfo.proxyScript;
  let isAdapted = false;
  let backupExists = false;
  if (proxyScript && fs.existsSync(proxyScript)) {
    const content = readTextHeadSafe(proxyScript, 16384);
    isAdapted = Boolean(content && isScriptAdapted(content));
    const backupPath = options.backupPath || `${proxyScript}.bak`;
    backupExists = fs.existsSync(backupPath) || fs.existsSync(`${proxyScript}.orig-bin`);
  }

  const settingsPath = options.settingsPath || getCliSettingsPath(options);
  let statusLineConfigured = false;
  if (fs.existsSync(settingsPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(settingsPath, 'utf8'));
      statusLineConfigured = Boolean(
        parsed?.statusLine?.command &&
        (String(parsed.statusLine.command).includes('statusline') || String(parsed.statusLine.command).includes('acm-statusline'))
      );
    } catch {}
  }

  return {
    ok: true,
    proxyScript,
    isAdapted,
    binaryWrapperMode: Boolean(proxyScript && fs.existsSync(`${proxyScript}.orig-bin`)),
    backupExists,
    statusLineConfigured,
    settingsPath,
    chainInfo
  };
}

module.exports = {
  isBinaryExecutableFile,
  getShortPath,
  buildCompatibleStatusLineCommand,
  resolveAgyLaunchChain,
  getCliSettingsPath,
  isScriptAdapted,
  buildAdaptedProxyScript,
  buildAdaptedPosixProxyScript,
  installCliAdapter,
  restoreCliAdapter,
  statusCliAdapter
};
