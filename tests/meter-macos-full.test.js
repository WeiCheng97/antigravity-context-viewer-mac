'use strict';
process.noAsar = true;
process.env.AG_METER_TEST_MODE = '1';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { spawnSync, execFileSync } = require('child_process');

const { builtinAsar } = require('../lib/asar-engine');
const {
  parseMachO64,
  computeAsarHeaderIntegrityHash,
  readMacInfoPlistAsarIntegrityHash,
  updateMacInfoPlistAsarIntegritySync,
  resignMacAppBundleSync,
  inspectMacAsarIntegrity,
  isExactMacLanguageServerProcess
} = require('../lib/macos-binary-utils');
const {
  isBinaryExecutableFile,
  installCliAdapter,
  statusCliAdapter,
  restoreCliAdapter
} = require('../lib/meter-cli-adapter');
const { createStandaloneNoTunLauncher } = require('../lib/meter-proxy');

function sha256File(p) {
  return crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
}

function buildMinimalMachO64WithZeroUuid(goBuildIdText, payloadText = 'ORIGINAL_SLOT_TEXT') {
  const buf = Buffer.alloc(4096, 0);
  // MH_MAGIC_64 (0xfeedfacf LE), CPU_TYPE_ARM64 (0x0100000c), ncmds = 2
  buf.writeUInt32LE(0xfeedfacf, 0);
  buf.writeUInt32LE(0x0100000c, 4);
  buf.writeUInt32LE(0, 8);
  buf.writeUInt32LE(2, 12);
  buf.writeUInt32LE(2, 16); // ncmds: LC_UUID + LC_SEGMENT_64

  let cmdOff = 32;
  // Command 1: LC_UUID (0x1b), cmdsize = 24, all-zero UUID
  buf.writeUInt32LE(0x1b, cmdOff);
  buf.writeUInt32LE(24, cmdOff + 4);
  cmdOff += 24;

  // Command 2: LC_SEGMENT_64 (0x19), 2 sections (__go_buildinfo + __cstring)
  const nsects = 2;
  const segSize = 72 + nsects * 80;
  buf.writeUInt32LE(0x19, cmdOff);
  buf.writeUInt32LE(segSize, cmdOff + 4);
  buf.write('__DATA', cmdOff + 8, 'ascii');
  buf.writeBigUInt64LE(0x100000000n, cmdOff + 24); // vmaddr
  buf.writeBigUInt64LE(0x1000n, cmdOff + 32); // vmsize
  buf.writeBigUInt64LE(0n, cmdOff + 40); // fileoff
  buf.writeBigUInt64LE(0x1000n, cmdOff + 48); // filesize
  buf.writeInt32LE(3, cmdOff + 56);
  buf.writeInt32LE(3, cmdOff + 60);
  buf.writeUInt32LE(nsects, cmdOff + 64);

  // Section 1: __go_buildinfo at offset 1024, size 256
  const s1 = cmdOff + 72;
  buf.write('__go_buildinfo', s1, 'ascii');
  buf.write('__DATA', s1 + 16, 'ascii');
  buf.writeBigUInt64LE(0x100000400n, s1 + 32);
  buf.writeBigUInt64LE(256n, s1 + 40);
  buf.writeUInt32LE(1024, s1 + 48);

  // Section 2: __cstring at offset 1536, size 256
  const s2 = s1 + 80;
  buf.write('__cstring', s2, 'ascii');
  buf.write('__TEXT', s2 + 16, 'ascii');
  buf.writeBigUInt64LE(0x100000600n, s2 + 32);
  buf.writeBigUInt64LE(256n, s2 + 40);
  buf.writeUInt32LE(1536, s2 + 48);

  buf.writeUInt32LE((cmdOff + segSize) - 32, 20); // sizeofcmds

  // Populate Go buildinfo magic + inline build ID string
  const biOff = 1024;
  buf.write('\xff Go buildinf:', biOff, 'latin1');
  buf[biOff + 14] = 8; // ptrSize
  buf[biOff + 15] = 2; // endianness flag (inline string)
  const idBytes = Buffer.from(goBuildIdText, 'utf8');
  buf[biOff + 32] = idBytes.length;
  idBytes.copy(buf, biOff + 33);

  buf.write(payloadText, 1536, 'utf8');
  return buf;
}

test('macOS 全零 LC_UUID 二进制指纹区分与等长补丁后 buildKey 稳定性', () => {
  const binV1 = buildMinimalMachO64WithZeroUuid('go-build-id-v2.34.0-alpha', 'HELLO_WORLD_ORIG_1');
  const binV2 = buildMinimalMachO64WithZeroUuid('go-build-id-v2.35.2-final', 'HELLO_WORLD_ORIG_1');
  const binV2Patched = buildMinimalMachO64WithZeroUuid('go-build-id-v2.35.2-final', 'HELLO_WORLD_PATCH1');

  const p1 = parseMachO64(binV1);
  const p2 = parseMachO64(binV2);
  const p2Patched = parseMachO64(binV2Patched);

  assert.ok(p1 && p2 && p2Patched);
  assert.equal(p1.uuid, '00000000000000000000000000000000');
  assert.notEqual(p1.buildKey, p2.buildKey, '不同版本的全零 LC_UUID Mach-O 必须生成不同 buildKey，防止跨版本误还原旧备份');
  assert.equal(p2.buildKey, p2Patched.buildKey, '同一版本执行等长补丁后 buildKey 必须保持不变，确保备份可匹配还原');
});

test('isExactMacLanguageServerProcess: 显式指定目标路径时严格隔离沙盒与宿主机进程', () => {
  const realProc = '/Applications/Antigravity.app/Contents/Resources/bin/language_server_macos_arm';
  const sandboxTarget = '/Users/test/code/agy/.sandbox/Antigravity-Test.app/Contents/Resources/bin/language_server';

  assert.equal(
    isExactMacLanguageServerProcess(realProc, [sandboxTarget]),
    false,
    '沙盒测试显式传入目标路径时，绝不能将真实宿主机 /Applications/Antigravity.app 误判为阻塞进程'
  );
  assert.equal(isExactMacLanguageServerProcess(sandboxTarget, [sandboxTarget]), true);
  assert.equal(isExactMacLanguageServerProcess(realProc, []), true, '未传显式路径时仍按默认 macOS language_server 规则识别');
});

test('ASAR Header SHA-256 完整性计算、Info.plist 同步及 macOS 应用包重签与预检策略', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-mac-asar-int-'));
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

  const appDir = path.join(tmpDir, 'AntigravityMock.app');
  const macosDir = path.join(appDir, 'Contents', 'MacOS');
  const resDir = path.join(appDir, 'Contents', 'Resources');
  const srcPackDir = path.join(tmpDir, 'pack-src');
  fs.mkdirSync(macosDir, { recursive: true });
  fs.mkdirSync(resDir, { recursive: true });
  fs.mkdirSync(srcPackDir, { recursive: true });

  fs.writeFileSync(path.join(srcPackDir, 'package.json'), JSON.stringify({ name: 'mock', version: '1.0.0' }), 'utf8');
  fs.writeFileSync(path.join(srcPackDir, 'index.js'), 'console.log("v1");\n', 'utf8');
  const asarPath = path.join(resDir, 'app.asar');
  await builtinAsar.createPackage(srcPackDir, asarPath);

  const hashV1 = computeAsarHeaderIntegrityHash(asarPath);
  assert.match(hashV1, /^[0-9a-f]{64}$/);

  const infoPlistPath = path.join(appDir, 'Contents', 'Info.plist');
  fs.writeFileSync(infoPlistPath, `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
\t<key>CFBundleExecutable</key>
\t<string>AntigravityMock</string>
\t<key>CFBundleIdentifier</key>
\t<string>com.test.antigravity.mock</string>
\t<key>ElectronAsarIntegrity</key>
\t<dict>
\t\t<key>Resources/app.asar</key>
\t\t<dict>
\t\t\t<key>algorithm</key>
\t\t\t<string>SHA256</string>
\t\t\t<key>hash</key>
\t\t\t<string>0000000000000000000000000000000000000000000000000000000000000000</string>
\t\t</dict>
\t</dict>
</dict>
</plist>
`, 'utf8');

  const syncRes = updateMacInfoPlistAsarIntegritySync(infoPlistPath, hashV1);
  assert.equal(syncRes.ok, true);
  assert.equal(syncRes.updated, true);
  assert.equal(readMacInfoPlistAsarIntegrityHash(infoPlistPath), hashV1);

  if (process.platform === 'darwin') {
    const cSrc = path.join(tmpDir, 'stub.c');
    const exePath = path.join(macosDir, 'AntigravityMock');
    fs.writeFileSync(cSrc, 'int main(void) { return 0; }\n', 'utf8');
    execFileSync('clang', [cSrc, '-o', exePath]);

    const entPath = path.join(tmpDir, 'ent.plist');
    fs.writeFileSync(entPath, `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>com.apple.security.cs.allow-jit</key>
  <true/>
</dict>
</plist>\n`, 'utf8');

    const signRes = resignMacAppBundleSync(appDir, { entitlementsPath: entPath });
    assert.equal(signRes.ok, true, signRes.error || '');

    const verify = spawnSync('codesign', ['--verify', '--deep', '--strict', appDir], { encoding: 'utf8' });
    assert.equal(verify.status, 0, verify.stderr || '');

    // 默认策略：真实可重签 .app 返回 auto_resign_ready；加 --strict-mac-signature 时返回 blocked_integrity
    const autoCheck = inspectMacAsarIntegrity(asarPath, { _platform: 'darwin' });
    assert.equal(autoCheck.hasAsarIntegrity, true);
    assert.equal(autoCheck.canAutoSyncMacBundle, true);
    assert.equal(autoCheck.patchRisk, 'auto_resign_ready');

    const strictCheck = inspectMacAsarIntegrity(asarPath, { _platform: 'darwin', enforceMacIntegrityCheck: true });
    assert.equal(strictCheck.patchRisk, 'blocked_integrity');
  }
});

test('CLI 适配器 macOS/POSIX 原生二进制无损包装、含空格路径脚本与逐字节还原', (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'acm-posix-bin-test-'));
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

  const binDir = path.join(tmpDir, 'space dir', 'local-bin');
  fs.mkdirSync(binDir, { recursive: true });
  const agyPath = path.join(binDir, 'agy');
  const companionPath = path.join(tmpDir, 'space dir', 'meter-cli-companion.js');
  const cliJsPath = path.join(tmpDir, 'space dir', 'cli.js');
  const settingsPath = path.join(tmpDir, 'settings.json');

  // 构造带 Mach-O 64 魔数 + NUL 字节的模拟二进制（验证绝不按 UTF-8 破坏字节）
  const fakeMachO = Buffer.alloc(256);
  fakeMachO.writeUInt32LE(0xfeedfacf, 0);
  for (let i = 4; i < fakeMachO.length; i++) fakeMachO[i] = (i * 37) & 0xff;
  fs.writeFileSync(agyPath, fakeMachO, { mode: 0o755 });
  const origSha = sha256File(agyPath);

  assert.equal(isBinaryExecutableFile(agyPath), true, 'Mach-O 二进制必须被准确识别为原生可执行文件');

  // 编写一个真实可执行的模拟 companion，验证 POSIX #!/bin/sh 包装脚本参数转发
  fs.writeFileSync(companionPath, `#!/usr/bin/env node
const idx = process.argv.indexOf('--run');
const bin = idx >= 0 ? process.argv[idx + 1] : '';
const rest = idx >= 0 ? process.argv.slice(idx + 2) : [];
console.log(JSON.stringify({ binExists: require('fs').existsSync(bin), args: rest }));
process.exit(0);
`, 'utf8');
  fs.writeFileSync(cliJsPath, '// mock cli\n', 'utf8');
  fs.writeFileSync(settingsPath, JSON.stringify({ model: 'Gemini 4' }, null, 2), 'utf8');

  const ins = installCliAdapter({
    proxyScript: agyPath,
    companionPath,
    cliJsPath,
    settingsPath,
    platform: 'darwin'
  });
  assert.equal(ins.ok, true);
  assert.equal(ins.binaryWrapperMode, true);
  assert.ok(fs.existsSync(`${agyPath}.orig-bin`), '必须生成 .orig-bin 原生二进制落地文件');
  assert.ok(fs.existsSync(`${agyPath}.bak`), '必须生成 .bak 原生备份');
  assert.equal(sha256File(`${agyPath}.orig-bin`), origSha, '.orig-bin 必须与原始二进制 SHA-256 逐字节一致');
  assert.equal(sha256File(`${agyPath}.bak`), origSha, '.bak 必须与原始二进制 SHA-256 逐字节一致');

  const wrapperText = fs.readFileSync(agyPath, 'utf8');
  assert.ok(wrapperText.startsWith('#!/bin/sh\n'), 'POSIX 平台必须生成 #!/bin/sh 包装器而非 .cmd 批处理');

  const settingsAfter = JSON.parse(fs.readFileSync(settingsPath, 'utf8'));
  assert.equal(settingsAfter.statusLine.command.includes('"'), false, '含空格路径下 statusLine.command 也不得含引号');
  if (process.platform !== 'win32') {
    const execOut = spawnSync('/bin/sh', [agyPath, '--version', 'hello world'], { encoding: 'utf8' });
    assert.equal(execOut.status, 0, execOut.stderr || '');
    const parsed = JSON.parse(execOut.stdout.trim());
    assert.equal(parsed.binExists, true);
    assert.deepEqual(parsed.args, ['--version', 'hello world']);
  }

  const st = statusCliAdapter({ proxyScript: agyPath, settingsPath, platform: 'darwin' });
  assert.equal(st.isAdapted, true);
  assert.equal(st.binaryWrapperMode, true);
  assert.equal(st.backupExists, true);

  const rest = restoreCliAdapter({ proxyScript: agyPath, settingsPath, platform: 'darwin' });
  assert.equal(rest.ok, true);
  assert.equal(rest.scriptRestored, true);
  assert.equal(sha256File(agyPath), origSha, 'restore-cli 后二进制 SHA-256 必须 100% 还原');
  assert.equal(fs.existsSync(`${agyPath}.orig-bin`), false, '还原后应清理多余 .orig-bin');
});

test('macOS 免 TUN 独立启动器生成可执行 .command 脚本', (t) => {
  if (process.platform !== 'darwin') return;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ag-mac-launcher-'));
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));

  const mockApp = path.join(tmpDir, 'Antigravity.app');
  const mockExe = path.join(mockApp, 'Contents', 'MacOS', 'Antigravity');
  fs.mkdirSync(path.dirname(mockExe), { recursive: true });
  fs.writeFileSync(mockExe, '#!/bin/sh\nexit 0\n', { mode: 0o755 });

  const outDir = path.join(tmpDir, 'out');
  const deskDir = path.join(tmpDir, 'Desktop');
  const res = createStandaloneNoTunLauncher({
    exePath: mockExe,
    proxyUrl: 'http://127.0.0.1:7890',
    outDir,
    desktopDir: deskDir
  });
  assert.equal(res.ok, true);
  assert.match(res.shortcutPath, /Antigravity \(No-TUN\)\.command$/);
  assert.ok(fs.existsSync(res.shortcutPath));
  assert.ok(fs.existsSync(res.launcherPath));
  const launcherContent = fs.readFileSync(res.launcherPath, 'utf8');
  assert.match(launcherContent, /--proxy-server='http:\/\/127\.0\.0\.1:7890'|--proxy-server=http:\/\/127\.0\.0\.1:7890/);
  const mode = fs.statSync(res.shortcutPath).mode & 0o111;
  assert.notEqual(mode, 0, '.command 启动器必须带可执行权限');

  // 验证 savePluginSettings 保存 topbarMode / panelDockMode / panelLanguage 不抛 ReferenceError
  const { savePluginSettings, getPluginSettings } = require('../lib/meter-collector');
  const stDir = path.join(tmpDir, 'settings-state');
  const saveRes = savePluginSettings({ topbarMode: 'compact', panelDockMode: 'aux', panelLanguage: 'zh-CN' }, { stateDir: stDir });
  assert.equal(saveRes.ok, true);
  const loaded = getPluginSettings({ stateDir: stDir });
  assert.equal(loaded.topbarMode, 'compact');
  assert.equal(loaded.panelDockMode, 'aux');
  assert.equal(loaded.panelLanguage, 'zh-CN');
});
