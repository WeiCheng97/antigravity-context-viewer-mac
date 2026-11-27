'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { execFile, execFileSync, spawnSync } = require('child_process');

const MH_MAGIC_64 = 0xfeedfacf;
const FAT_MAGIC = 0xcafebabe;
const FAT_CIGAM = 0xbebafeca;
const LC_SEGMENT_64 = 0x19;
const LC_UUID = 0x1b;
const CPU_TYPE_ARM64 = 0x0100000c;
const CPU_TYPE_X86_64 = 0x01000007;
const GO_BUILD_ID_PREFIX = Buffer.from('\xff Go build ID: "', 'latin1');

function isMachO64Buffer(buf) {
  return Buffer.isBuffer(buf) && buf.length >= 64 && buf.readUInt32LE(0) === MH_MAGIC_64;
}

function extractGoBuildIdFromBuffer(buf, sections = []) {
  try {
    const searchOrder = [];
    let goBuildInfoSlice = null;
    for (const s of sections) {
      if (s.size > 0 && s.offset >= 0 && s.offset + s.size <= buf.length) {
        if (s.sectname === '__go_buildinfo') {
          goBuildInfoSlice = buf.subarray(s.offset, Math.min(buf.length, s.offset + Math.min(s.size, 65536)));
          searchOrder.push(goBuildInfoSlice);
        } else if (s.sectname === '__rodata' || s.sectname === '__text') {
          searchOrder.push(buf.subarray(s.offset, Math.min(buf.length, s.offset + Math.min(s.size, 2 * 1024 * 1024))));
        }
      }
    }
    searchOrder.push(buf.subarray(0, Math.min(buf.length, 4 * 1024 * 1024)));
    for (const slice of searchOrder) {
      const idx = slice.indexOf(GO_BUILD_ID_PREFIX);
      if (idx !== -1) {
        const start = idx + GO_BUILD_ID_PREFIX.length;
        const endQuote = slice.indexOf(0x22, start); // '"'
        if (endQuote > start && endQuote - start <= 200) {
          const rawId = slice.subarray(start, endQuote).toString('ascii').trim();
          if (rawId && /^[\x21-\x7e]+$/.test(rawId)) {
            return crypto.createHash('sha256').update(rawId).digest('hex').slice(0, 24);
          }
        }
      }
    }
    // 后备：若存在 __go_buildinfo 节（绝不被 unlock/enhance 等长补丁修改），对其内容取摘要区分构建版本
    if (goBuildInfoSlice && goBuildInfoSlice.length >= 16) {
      return crypto.createHash('sha256').update(goBuildInfoSlice).digest('hex').slice(0, 24);
    }
  } catch {}
  return null;
}

/**
 * 解析 64 位 Mach-O 容器的 CPU 架构、段/节表、UUID 与虚拟地址映射
 * 对损坏、截断、段偏移越界或未知 Load Command 结构严格返回 null，拒绝盲目写入。
 */
function parseMachO64(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 64) return null;
  const magic = buf.readUInt32LE(0);
  if (magic === FAT_MAGIC || magic === FAT_CIGAM) return null;
  if (magic !== MH_MAGIC_64) return null;

  const cputype = buf.readUInt32LE(4);
  const arch = cputype === CPU_TYPE_ARM64 ? 'arm64' : (cputype === CPU_TYPE_X86_64 ? 'x86-64' : null);
  const ncmds = buf.readUInt32LE(16);
  const sizeofcmds = buf.readUInt32LE(20);
  if (ncmds > 4096 || 32 + sizeofcmds > buf.length) return null;

  const cmdsEnd = 32 + sizeofcmds;
  const segments = [];
  const sections = [];
  let uuid = null;
  let hasLinkedit = false;
  let textSize = 0;

  let off = 32;
  for (let c = 0; c < ncmds; c++) {
    if (off + 8 > cmdsEnd) return null;
    const cmd = buf.readUInt32LE(off);
    const cmdsize = buf.readUInt32LE(off + 4);
    if (cmdsize < 8 || (cmdsize % 4) !== 0 || off + cmdsize > cmdsEnd) return null;

    if (cmd === LC_UUID) {
      if (cmdsize < 24) return null;
      uuid = buf.subarray(off + 8, off + 24).toString('hex');
    } else if (cmd === LC_SEGMENT_64) {
      if (cmdsize < 72) return null;
      const segname = buf.subarray(off + 8, off + 24).toString('ascii').replace(/\0.*$/, '');
      const vmaddr = buf.readBigUInt64LE(off + 24);
      const vmsize = buf.readBigUInt64LE(off + 32);
      const rawFileoff = buf.readBigUInt64LE(off + 40);
      const rawFilesize = buf.readBigUInt64LE(off + 48);
      const nsects = buf.readUInt32LE(off + 64);

      if (rawFileoff > BigInt(buf.length) || rawFilesize > BigInt(buf.length) || rawFileoff + rawFilesize > BigInt(buf.length)) {
        return null;
      }
      const fileoff = Number(rawFileoff);
      const filesize = Number(rawFilesize);

      if (nsects > 4096 || 72 + nsects * 80 > cmdsize) {
        return null;
      }

      if (segname === '__LINKEDIT') hasLinkedit = true;
      if (segname === '__TEXT') textSize = filesize;
      segments.push({ segname, vmaddr, vmsize, fileoff, filesize });

      let sectOff = off + 72;
      for (let s = 0; s < nsects; s++) {
        if (sectOff + 80 > off + cmdsize) return null;
        const sectname = buf.subarray(sectOff, sectOff + 16).toString('ascii').replace(/\0.*$/, '');
        const sectSeg = buf.subarray(sectOff + 16, sectOff + 32).toString('ascii').replace(/\0.*$/, '');
        const addr = buf.readBigUInt64LE(sectOff + 32);
        const rawSize = buf.readBigUInt64LE(sectOff + 40);
        const offset = buf.readUInt32LE(sectOff + 48);
        const flags = buf.readUInt32LE(sectOff + 64);
        const sectType = flags & 0xff;
        const isZerofill = sectType === 0x1 || sectType === 0xc; // S_ZEROFILL / S_THREAD_LOCAL_ZEROFILL
        if (!isZerofill && offset > 0 && rawSize > 0n) {
          if (BigInt(offset) + rawSize > BigInt(buf.length)) {
            return null;
          }
        }
        const size = Number(rawSize);
        sections.push({ segname: sectSeg, sectname, addr, size, offset });
        sectOff += 80;
      }
    }
    off += cmdsize;
  }

  const fileOffsetToVA = (foff) => {
    for (const s of sections) {
      if (s.size > 0 && s.offset > 0 && foff >= s.offset && foff < s.offset + s.size) {
        return s.addr + BigInt(foff - s.offset);
      }
    }
    for (const seg of segments) {
      if (seg.filesize > 0 && foff >= seg.fileoff && foff < seg.fileoff + seg.filesize) {
        return seg.vmaddr + BigInt(foff - seg.fileoff);
      }
    }
    return 0n;
  };

  const vaToFileOffset = (va) => {
    for (const s of sections) {
      if (s.size > 0 && s.offset > 0 && va >= s.addr && va < s.addr + BigInt(s.size)) {
        const foff = s.offset + Number(va - s.addr);
        return foff >= 0 && foff <= buf.length ? foff : -1;
      }
    }
    for (const seg of segments) {
      if (seg.filesize > 0 && va >= seg.vmaddr && va < seg.vmaddr + BigInt(seg.filesize)) {
        const foff = seg.fileoff + Number(va - seg.vmaddr);
        return foff >= 0 && foff <= buf.length ? foff : -1;
      }
    }
    return -1;
  };

  // Go 链接器在部分 macOS 构建中会写入全零 LC_UUID；此时结合 Go Build ID 或精确节区布局摘要防止跨版本碰撞，
  // 同时确保原位等长修改（不改节区偏移/长度与 Go Build ID）前后 buildKey 完全恒定。
  const hasNonZeroUuid = Boolean(uuid && !/^0+$/.test(uuid));
  let buildIdentity = hasNonZeroUuid ? uuid : null;
  if (!buildIdentity) {
    const goBuildDigest = extractGoBuildIdFromBuffer(buf, sections);
    const sectLayoutSig = crypto
      .createHash('sha256')
      .update(sections.map(s => `${s.segname}.${s.sectname}:${s.offset}:${s.size}`).join('|'))
      .digest('hex')
      .slice(0, 16);
    buildIdentity = goBuildDigest ? `gobuild-${goBuildDigest}-${sectLayoutSig}` : `${arch || 'unknown'}-${sectLayoutSig}`;
  }
  const buildKey = `macho:${buildIdentity}:${textSize}`;

  return {
    format: 'Mach-O',
    arch,
    cputype,
    uuid,
    buildKey,
    hasLinkedit,
    segments,
    sections,
    fileOffsetToVA,
    vaToFileOffset
  };
}

/**
 * 提取 Mach-O 只读数据区段范围，避免全文件扫描 __text 与 __LINKEDIT
 */
function getMachODataSearchRanges(buf) {
  const info = parseMachO64(buf);
  if (!info || !info.sections.length) return [{ start: 0, end: buf.length }];

  const targetSects = new Set(['__rodata', '__cstring', '__const', '__ustring']);
  const ranges = [];
  for (const s of info.sections) {
    if (s.size <= 0 || s.offset <= 0 || s.offset >= buf.length) continue;
    if (targetSects.has(s.sectname)) {
      ranges.push({ start: s.offset, end: Math.min(buf.length, s.offset + s.size) });
    }
  }
  return ranges.length > 0 ? ranges : [{ start: 0, end: buf.length }];
}

function extractPlistXml(rawOut) {
  const out = String(rawOut || '');
  const idx = out.indexOf('<?xml');
  if (idx !== -1) return out.slice(idx);
  const plistIdx = out.indexOf('<plist');
  if (plistIdx !== -1) return out.slice(plistIdx);
  return null;
}

function extractMachOEntitlementsXmlSync(sourcePath, options = {}) {
  if (!sourcePath || !fs.existsSync(sourcePath)) return null;
  const runSync = typeof options._execFileSync === 'function' ? options._execFileSync : execFileSync;
  const codesignBin = options.codesignBin || 'codesign';
  try {
    const out = runSync(codesignBin, ['-d', '--entitlements', '-', '--xml', sourcePath], {
      encoding: 'utf8',
      timeout: 5000,
      stdio: ['ignore', 'pipe', 'pipe']
    });
    return extractPlistXml(out);
  } catch (e) {
    const fallbackOut = (e && e.stdout ? String(e.stdout) : '') + (e && e.stderr ? String(e.stderr) : '');
    return extractPlistXml(fallbackOut);
  }
}

function extractMachOEntitlementsXmlAsync(sourcePath, options = {}) {
  if (!sourcePath || !fs.existsSync(sourcePath)) return Promise.resolve(null);
  const runAsync = typeof options._execFile === 'function' ? options._execFile : execFile;
  const codesignBin = options.codesignBin || 'codesign';
  return new Promise((resolve) => {
    runAsync(codesignBin, ['-d', '--entitlements', '-', '--xml', sourcePath], {
      encoding: 'utf8',
      timeout: 5000
    }, (err, stdout, stderr) => {
      const combined = String(stdout || '') + String(stderr || '');
      const xml = extractPlistXml(combined);
      if (xml) return resolve(xml);
      if (err) return resolve(null);
      resolve(null);
    });
  });
}

function resolveEnclosingMacAppBundle(targetPath) {
  if (!targetPath || typeof targetPath !== 'string') return null;
  const norm = path.resolve(targetPath).replace(/\\/g, '/');
  const m = norm.match(/^(.*?\.app)\/Contents(?:\/|$)/i);
  if (m && m[1]) return m[1];
  if (/\.app$/i.test(norm)) return norm;
  return null;
}

function readMacInfoPlistExecutableName(plistRaw) {
  if (typeof plistRaw !== 'string' || !plistRaw) return 'Antigravity';
  const m = plistRaw.match(/<key>\s*CFBundleExecutable\s*<\/key>\s*<string>\s*([^<\r\n]+?)\s*<\/string>/i);
  return (m && m[1] ? m[1].trim() : '') || 'Antigravity';
}

function readMacInfoPlistAsarIntegrityHash(plistRawOrPath, relKey = 'Resources/app.asar') {
  if (typeof plistRawOrPath !== 'string' || !plistRawOrPath) return null;
  let plistRaw = plistRawOrPath;
  if (!plistRaw.includes('<') && fs.existsSync(plistRaw)) {
    try { plistRaw = fs.readFileSync(plistRaw, 'utf8'); } catch { return null; }
  }
  const escapedKey = relKey.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re = new RegExp(
    `<key>\\s*${escapedKey}\\s*<\\/key>\\s*<dict>[\\s\\S]*?<key>\\s*hash\\s*<\\/key>\\s*<string>\\s*([0-9a-fA-F]{64})\\s*<\\/string>[\\s\\S]*?<\\/dict>`,
    'i'
  );
  const m = plistRaw.match(re);
  return m && m[1] ? m[1].toLowerCase() : null;
}

/**
 * 计算与 Electron 官方 ElectronAsarIntegrity 完全一致的 ASAR Header SHA-256 摘要：
 * Electron Pickle 头部偏移 12 处为 32-bit LE JSON 字符串长度，偏移 16 起为原始 Header JSON 字节流。
 */
function computeAsarHeaderIntegrityHash(asarPath) {
  const fd = fs.openSync(asarPath, 'r');
  try {
    const hdr = Buffer.alloc(16);
    const readHdr = fs.readSync(fd, hdr, 0, 16, 0);
    if (readHdr !== 16) {
      throw new Error(`ASAR 头部长度不足 16 字节: ${asarPath}`);
    }
    const jsonLen = hdr.readUInt32LE(12);
    if (!Number.isInteger(jsonLen) || jsonLen <= 2 || jsonLen > 128 * 1024 * 1024) {
      throw new Error(`ASAR 头部 JSON 长度异常 (${jsonLen}): ${asarPath}`);
    }
    const jsonBuf = Buffer.alloc(jsonLen);
    const readJson = fs.readSync(fd, jsonBuf, 0, jsonLen, 16);
    if (readJson !== jsonLen) {
      throw new Error(`ASAR 头部 JSON 读取不完整 (${readJson}/${jsonLen}): ${asarPath}`);
    }
    return crypto.createHash('sha256').update(jsonBuf).digest('hex');
  } finally {
    try { fs.closeSync(fd); } catch {}
  }
}

/**
 * 原子更新 macOS Info.plist 中 Resources/app.asar 的 ElectronAsarIntegrity SHA-256 哈希。
 * 优先对 XML Plist 做精确局部替换以保持原缩进与键值顺序；若为二进制 Plist 则在 macOS 下回退 PlistBuddy，并用 plutil -lint 校验。
 */
function updateMacInfoPlistAsarIntegritySync(plistPath, newHash, options = {}) {
  const cleanHash = String(newHash || '').trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(cleanHash)) {
    throw new Error(`无效的 ASAR 完整性 SHA-256 哈希: ${newHash}`);
  }
  if (!plistPath || !fs.existsSync(plistPath)) {
    throw new Error(`Info.plist 不存在: ${plistPath}`);
  }

  const rawBuf = fs.readFileSync(plistPath);
  const isBinaryPlist = rawBuf.length >= 6 && rawBuf.subarray(0, 6).toString('ascii') === 'bplist';
  const dir = path.dirname(plistPath);
  const tmpPath = path.join(dir, `.Info.plist.tmp_${process.pid}_${Date.now()}`);

  try {
    if (!isBinaryPlist) {
      const rawXml = rawBuf.toString('utf8');
      if (!/<key>\s*ElectronAsarIntegrity\s*<\/key>/i.test(rawXml)) {
        return { updated: false, reason: 'no_asar_integrity_key', hash: cleanHash };
      }
      const blockRe = /(<key>\s*Resources\/app\.asar\s*<\/key>\s*<dict>[\s\S]*?<key>\s*hash\s*<\/key>\s*<string>\s*)([0-9a-fA-F]+)(\s*<\/string>[\s\S]*?<\/dict>)/i;
      if (blockRe.test(rawXml)) {
        const nextXml = rawXml.replace(blockRe, `$1${cleanHash}$3`);
        fs.writeFileSync(tmpPath, nextXml, 'utf8');
      } else if (process.platform === 'darwin' && fs.existsSync('/usr/libexec/PlistBuddy')) {
        fs.copyFileSync(plistPath, tmpPath);
        execFileSync('/usr/libexec/PlistBuddy', ['-c', `Set :ElectronAsarIntegrity:Resources/app.asar:hash ${cleanHash}`, tmpPath], {
          encoding: 'utf8',
          timeout: 5000,
          stdio: ['ignore', 'pipe', 'pipe']
        });
      } else {
        throw new Error('Info.plist 中未找到可更新的 Resources/app.asar 完整性哈希节点');
      }
    } else {
      if (process.platform !== 'darwin' || !fs.existsSync('/usr/libexec/PlistBuddy')) {
        throw new Error('检测到二进制格式 Info.plist，但当前环境缺少 PlistBuddy');
      }
      fs.copyFileSync(plistPath, tmpPath);
      execFileSync('/usr/libexec/PlistBuddy', ['-c', `Set :ElectronAsarIntegrity:Resources/app.asar:hash ${cleanHash}`, tmpPath], {
        encoding: 'utf8',
        timeout: 5000,
        stdio: ['ignore', 'pipe', 'pipe']
      });
    }

    if ((options._platform || process.platform) === 'darwin' && !options._skipPlutilLint && fs.existsSync('/usr/bin/plutil')) {
      execFileSync('/usr/bin/plutil', ['-lint', tmpPath], {
        encoding: 'utf8',
        timeout: 5000,
        stdio: ['ignore', 'pipe', 'pipe']
      });
    }
    try {
      const origMode = fs.statSync(plistPath).mode;
      fs.chmodSync(tmpPath, origMode & 0o777);
    } catch {}
    fs.renameSync(tmpPath, plistPath);
    return { ok: true, updated: true, hash: cleanHash };
  } catch (err) {
    try { if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath); } catch {}
    throw err;
  }
}

/**
 * 对外层 macOS .app 应用包执行保留原有 entitlements 的本地重签名并深度严格校验：
 * 注意：绝不传 --deep 覆盖重签内部嵌套 Frameworks / Helpers，从而完整保留内部官方框架签名与沙盒权限。
 */
function resignMacAppBundleSync(appBundlePath, options = {}) {
  if (!appBundlePath || !fs.existsSync(appBundlePath)) {
    throw new Error(`macOS 应用包不存在: ${appBundlePath}`);
  }
  const runSync = typeof options._execFileSync === 'function' ? options._execFileSync : execFileSync;
  const codesignBin = options.codesignBin || 'codesign';
  const xml = options.entitlementsXml !== undefined
    ? options.entitlementsXml
    : (options.entitlementsPath && fs.existsSync(options.entitlementsPath)
      ? fs.readFileSync(options.entitlementsPath, 'utf8')
      : extractMachOEntitlementsXmlSync(options.entitlementsSourcePath || appBundlePath, options));

  let entPath = null;
  try {
    const args = ['--force', '--sign', '-'];
    if (options.hardenedRuntime === true) {
      args.push('--options', 'runtime');
    }
    if (xml) {
      entPath = path.join(os.tmpdir(), `ag-app-ent-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}.plist`);
      fs.writeFileSync(entPath, xml, 'utf8');
      args.push('--entitlements', entPath);
    }
    args.push(appBundlePath);
    runSync(codesignBin, args, { encoding: 'utf8', timeout: 45000, stdio: ['ignore', 'pipe', 'pipe'] });
    if (process.platform === 'darwin' && !options._execFileSync && fs.existsSync('/usr/bin/xattr')) {
      try {
        execFileSync('/usr/bin/xattr', ['-dr', 'com.apple.quarantine', appBundlePath], {
          encoding: 'utf8',
          timeout: 5000,
          stdio: ['ignore', 'pipe', 'ignore']
        });
      } catch {}
    }
    runSync(codesignBin, ['--verify', '--deep', '--strict', '--verbose=1', appBundlePath], {
      encoding: 'utf8',
      timeout: 30000,
      stdio: ['ignore', 'pipe', 'pipe']
    });
    return { ok: true, appBundlePath, entitlementsPreserved: Boolean(xml), signatureMode: 'ad-hoc' };
  } finally {
    if (entPath) {
      try { fs.unlinkSync(entPath); } catch {}
    }
  }
}

async function resignMacAppBundleAsync(appBundlePath, options = {}) {
  if (!appBundlePath || !fs.existsSync(appBundlePath)) {
    throw new Error(`macOS 应用包不存在: ${appBundlePath}`);
  }
  const runAsync = typeof options._execFile === 'function' ? options._execFile : execFile;
  const codesignBin = options.codesignBin || 'codesign';
  const xml = options.entitlementsXml !== undefined
    ? options.entitlementsXml
    : await extractMachOEntitlementsXmlAsync(options.entitlementsSourcePath || appBundlePath, options);

  let entPath = null;
  try {
    const args = ['--force', '--sign', '-'];
    if (options.hardenedRuntime === true) {
      args.push('--options', 'runtime');
    }
    if (xml) {
      entPath = path.join(os.tmpdir(), `ag-app-ent-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}.plist`);
      await fs.promises.writeFile(entPath, xml, 'utf8');
      args.push('--entitlements', entPath);
    }
    args.push(appBundlePath);
    await new Promise((resolve, reject) => {
      runAsync(codesignBin, args, { encoding: 'utf8', timeout: 45000 }, (err, _stdout, stderr) => {
        if (err) reject(new Error(stderr || err.message));
        else resolve();
      });
    });
    if (process.platform === 'darwin' && !options._execFile && fs.existsSync('/usr/bin/xattr')) {
      await new Promise((resolve) => {
        execFile('/usr/bin/xattr', ['-dr', 'com.apple.quarantine', appBundlePath], { encoding: 'utf8', timeout: 5000 }, () => resolve());
      });
    }
    await new Promise((resolve, reject) => {
      runAsync(codesignBin, ['--verify', '--deep', '--strict', '--verbose=1', appBundlePath], { encoding: 'utf8', timeout: 30000 }, (err, _stdout, stderr) => {
        if (err) reject(new Error(stderr || err.message));
        else resolve();
      });
    });
    return { ok: true, appBundlePath, entitlementsPreserved: Boolean(xml), signatureMode: 'ad-hoc' };
  } finally {
    if (entPath) {
      try { await fs.promises.unlink(entPath); } catch {}
    }
  }
}

function resignMachOFileSync(filePath, entitlementsSourcePath = null, options = {}) {
  const runSync = typeof options._execFileSync === 'function' ? options._execFileSync : execFileSync;
  const codesignBin = options.codesignBin || 'codesign';
  const xml = extractMachOEntitlementsXmlSync(entitlementsSourcePath || filePath, options);
  let entPath = null;
  try {
    const args = ['--force', '--sign', '-', '--options', 'runtime'];
    if (xml) {
      entPath = path.join(os.tmpdir(), `ag-ent-${process.pid}-${Date.now()}.plist`);
      fs.writeFileSync(entPath, xml, 'utf8');
      args.push('--entitlements', entPath);
    }
    args.push(filePath);
    runSync(codesignBin, args, { encoding: 'utf8', timeout: 30000, stdio: ['ignore', 'pipe', 'pipe'] });
    runSync(codesignBin, ['--verify', '--deep', '--strict', '--verbose=1', filePath], {
      encoding: 'utf8',
      timeout: 15000,
      stdio: ['ignore', 'pipe', 'pipe']
    });
    return { ok: true, entitlementsPreserved: Boolean(xml), signatureMode: 'ad-hoc' };
  } finally {
    if (entPath) {
      try { fs.unlinkSync(entPath); } catch {}
    }
  }
}

async function resignMachOFileAsync(filePath, entitlementsSourcePath = null, options = {}) {
  const runAsync = typeof options._execFile === 'function' ? options._execFile : execFile;
  const codesignBin = options.codesignBin || 'codesign';
  const xml = await extractMachOEntitlementsXmlAsync(entitlementsSourcePath || filePath, options);
  let entPath = null;
  try {
    const args = ['--force', '--sign', '-', '--options', 'runtime'];
    if (xml) {
      entPath = path.join(os.tmpdir(), `ag-ent-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}.plist`);
      await fs.promises.writeFile(entPath, xml, 'utf8');
      args.push('--entitlements', entPath);
    }
    args.push(filePath);
    await new Promise((resolve, reject) => {
      runAsync(codesignBin, args, { encoding: 'utf8', timeout: 30000 }, (err, _stdout, stderr) => {
        if (err) reject(new Error(stderr || err.message));
        else resolve();
      });
    });
    await new Promise((resolve, reject) => {
      runAsync(codesignBin, ['--verify', '--deep', '--strict', '--verbose=1', filePath], { encoding: 'utf8', timeout: 15000 }, (err, _stdout, stderr) => {
        if (err) reject(new Error(stderr || err.message));
        else resolve();
      });
    });
    return { ok: true, entitlementsPreserved: Boolean(xml), signatureMode: 'ad-hoc' };
  } finally {
    if (entPath) {
      try { await fs.promises.unlink(entPath); } catch {}
    }
  }
}

function shouldResignMachO(buf, options = {}) {
  if (options.skipCodesign === true) return false;
  const info = parseMachO64(buf);
  if (!info) return false;
  if (options.forceCodesign === true) return true;
  if (process.platform !== 'darwin') return false;
  return Boolean(info.hasLinkedit);
}

function canResignEnclosingBundle(appBundlePath, options = {}) {
  if (!appBundlePath || options.resignEnclosingAppBundle === false) return false;
  if (typeof options._execFileSync === 'function' || typeof options._execFile === 'function') {
    return options.forceBundleResign === true;
  }
  if (process.platform !== 'darwin') return false;
  const plistPath = path.join(appBundlePath, 'Contents', 'Info.plist');
  if (!fs.existsSync(plistPath)) return false;
  let exeName = 'Antigravity';
  try {
    exeName = readMacInfoPlistExecutableName(fs.readFileSync(plistPath, 'utf8'));
  } catch {}
  return fs.existsSync(path.join(appBundlePath, 'Contents', 'MacOS', exeName));
}

/**
 * macOS 安全原子写盘（写入临时文件 -> 重签名并校验 -> chmod 0755 -> rename 原子切换 inode；
 * 若目标位于完整 .app 包内则同步重签外层 .app 包封条，确保 codesign --verify --deep --strict 通过）
 */
function atomicWriteMachOBinarySync(targetPath, buf, options = {}) {
  const info = parseMachO64(buf);
  if (!info) {
    throw new Error('目标 Mach-O 二进制格式损坏或结构异常，拒绝写入');
  }
  const dir = path.dirname(targetPath);
  const tmpPath = path.join(dir, `${path.basename(targetPath)}.tmp_${process.pid}_${Date.now()}`);
  const needSign = shouldResignMachO(buf, options);
  const enclosingApp = needSign ? resolveEnclosingMacAppBundle(targetPath) : null;
  const shouldSignBundle = Boolean(enclosingApp && canResignEnclosingBundle(enclosingApp, options));
  const outerEntXml = shouldSignBundle ? extractMachOEntitlementsXmlSync(enclosingApp, options) : null;
  let signResult = { entitlementsPreserved: false, signatureMode: 'unchanged' };
  try {
    fs.writeFileSync(tmpPath, buf);
    try { fs.chmodSync(tmpPath, 0o755); } catch {}
    if (needSign) {
      signResult = resignMachOFileSync(tmpPath, options.entitlementsSourcePath || targetPath, options);
    }
    fs.renameSync(tmpPath, targetPath);
    if (shouldSignBundle) {
      resignMacAppBundleSync(enclosingApp, { ...options, entitlementsXml: outerEntXml });
      signResult.bundleResigned = true;
      signResult.appBundlePath = enclosingApp;
    }
    return signResult;
  } catch (err) {
    try { if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath); } catch {}
    throw err;
  }
}

async function atomicWriteMachOBinaryAsync(targetPath, buf, options = {}) {
  const info = parseMachO64(buf);
  if (!info) {
    throw new Error('目标 Mach-O 二进制格式损坏或结构异常，拒绝写入');
  }
  const dir = path.dirname(targetPath);
  const tmpPath = path.join(dir, `${path.basename(targetPath)}.tmp_${process.pid}_${Date.now()}`);
  const needSign = shouldResignMachO(buf, options);
  const enclosingApp = needSign ? resolveEnclosingMacAppBundle(targetPath) : null;
  const shouldSignBundle = Boolean(enclosingApp && canResignEnclosingBundle(enclosingApp, options));
  const outerEntXml = shouldSignBundle ? await extractMachOEntitlementsXmlAsync(enclosingApp, options) : null;
  let signResult = { entitlementsPreserved: false, signatureMode: 'unchanged' };
  try {
    await fs.promises.writeFile(tmpPath, buf);
    try { await fs.promises.chmod(tmpPath, 0o755); } catch {}
    if (needSign) {
      signResult = await resignMachOFileAsync(tmpPath, options.entitlementsSourcePath || targetPath, options);
    }
    await fs.promises.rename(tmpPath, targetPath);
    if (shouldSignBundle) {
      await resignMacAppBundleAsync(enclosingApp, { ...options, entitlementsXml: outerEntXml });
      signResult.bundleResigned = true;
      signResult.appBundlePath = enclosingApp;
    }
    return signResult;
  } catch (err) {
    try { await fs.promises.unlink(tmpPath); } catch {}
    throw err;
  }
}

function parsePsOutput(stdout) {
  const procs = [];
  const lineRe = /^\s*(\d+)\s+([A-Za-z]{3}\s+[A-Za-z]{3}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+\d{4})\s+(.+?)\s*$/;
  for (const line of String(stdout || '').split(/\r?\n/)) {
    const m = line.match(lineRe);
    if (!m) continue;
    const pid = Number(m[1]);
    const parsedTime = Date.parse(m[2]);
    const comm = m[3].trim();
    if (Number.isFinite(pid) && pid > 0 && comm) {
      procs.push({
        pid,
        startTimeMs: Number.isFinite(parsedTime) ? parsedTime : null,
        path: comm
      });
    }
  }
  return procs;
}

/**
 * 精确判定进程可执行路径是否为目标 Antigravity language_server（绝不按宽泛名称误杀其他应用）
 * 若显式提供了非空 knownTargetPaths，则严格仅匹配这些指定目标路径，避免操作隔离副本时误判宿主机进程。
 */
function isExactMacLanguageServerProcess(procPath, knownTargetPaths = []) {
  if (!procPath || typeof procPath !== 'string') return false;
  const resolved = path.resolve(procPath.trim());
  const validTargets = Array.isArray(knownTargetPaths)
    ? knownTargetPaths.filter(Boolean).map(kt => path.resolve(String(kt)))
    : [];
  if (validTargets.length > 0) {
    return validTargets.includes(resolved);
  }
  const norm = resolved.replace(/\\/g, '/');
  return (
    /\/(Antigravity|Antigravity IDE|Google Antigravity)\.app\/Contents\/Resources\/bin\/language_server(?:_macos_arm|_darwin_arm64|_darwin_x64)?$/.test(norm) ||
    norm.endsWith('/Contents/Resources/app/extensions/antigravity/bin/language_server_darwin_arm64') ||
    norm.endsWith('/Contents/Resources/app/extensions/antigravity/bin/language_server_darwin_x64')
  );
}

function listMacProcessesSync() {
  if (process.platform !== 'darwin') return [];
  try {
    const out = execFileSync('ps', ['-ax', '-o', 'pid=,lstart=,comm='], {
      encoding: 'utf8',
      timeout: 3000,
      stdio: ['ignore', 'pipe', 'ignore']
    });
    return parsePsOutput(out);
  } catch {
    return [];
  }
}

function listMacProcessesAsync() {
  if (process.platform !== 'darwin') return Promise.resolve([]);
  return new Promise((resolve) => {
    execFile('ps', ['-ax', '-o', 'pid=,lstart=,comm='], {
      encoding: 'utf8',
      timeout: 3000
    }, (err, stdout) => {
      if (err) return resolve([]);
      resolve(parsePsOutput(stdout));
    });
  });
}

/**
 * 预检 macOS .app 包的 Info.plist ElectronAsarIntegrity 与 codesign 签名状态（Issue #80 + macOS 自动同步重签增强）
 * - 在真实 macOS 完整 .app 包环境下（具备 Contents/MacOS/<Executable> 且未强制开启只读拦截模式），
 *   标记 canAutoSyncMacBundle=true 与 patchRisk='auto_resign_ready'，允许 install / restore 自动同步 Info.plist 哈希并重签应用包；
 * - 在缺少主可执行文件的不完整目录、非 macOS 环境或显式 enforceMacIntegrityCheck=true 时，严格保持写前拦截保护。
 */
function inspectMacAsarIntegrity(asarPath, options = {}) {
  const platform = options._platform || process.platform;
  const existsFn = options._existsSync || fs.existsSync;
  const readFn = options._readFileSync || ((p) => fs.readFileSync(p, 'utf8'));

  const result = {
    isMacAppBundle: false,
    appBundlePath: options.appBundlePath || null,
    plistPath: null,
    plistExists: false,
    bundleExecutablePath: null,
    bundleExecutableExists: false,
    hasAsarIntegrity: null,
    integrityAlgorithm: null,
    integrityHash: null,
    signatureStatus: 'not_checked',
    teamIdentifier: null,
    hardenedRuntime: null,
    canAutoSyncMacBundle: false,
    patchRisk: 'safe',
    recommendedEntry: 'node cli.js install',
    reason: '非 macOS .app 结构，无需 ElectronAsarIntegrity 拦截'
  };

  if (!asarPath && !options.appBundlePath) {
    return result;
  }

  let appBundlePath = options.appBundlePath || null;
  if (!appBundlePath && asarPath) {
    const norm = path.resolve(String(asarPath)).replace(/\\/g, '/');
    const m = norm.match(/^(.*?\.app)\/Contents\/Resources\/app\.asar$/i);
    if (m) {
      appBundlePath = m[1];
    } else if (/\.app$/i.test(norm)) {
      appBundlePath = norm;
    }
  }

  const isMacTarget = Boolean(appBundlePath) || platform === 'darwin' || options.forceMacInspect === true;
  if (!appBundlePath || (!isMacTarget && platform !== 'darwin')) {
    return result;
  }

  result.isMacAppBundle = true;
  result.appBundlePath = appBundlePath;
  const plistPath = path.join(appBundlePath, 'Contents', 'Info.plist');
  result.plistPath = plistPath;

  let plistRaw = null;
  try {
    if (existsFn(plistPath)) {
      result.plistExists = true;
      plistRaw = String(readFn(plistPath, 'utf8') || '');
    }
  } catch {
    result.plistExists = false;
  }

  let exeName = 'Antigravity';
  if (plistRaw !== null) {
    exeName = readMacInfoPlistExecutableName(plistRaw);
    const hasKey = /<key>\s*ElectronAsarIntegrity\s*<\/key>/i.test(plistRaw);
    result.hasAsarIntegrity = hasKey;
    if (hasKey) {
      const algM = plistRaw.match(/<key>\s*algorithm\s*<\/key>\s*<string>\s*([^<\s]+)\s*<\/string>/i);
      result.integrityAlgorithm = algM ? algM[1] : 'SHA256';
      result.integrityHash = readMacInfoPlistAsarIntegrityHash(plistRaw);
    }
  } else {
    result.hasAsarIntegrity = null;
  }

  const bundleExecutablePath = path.join(appBundlePath, 'Contents', 'MacOS', exeName);
  result.bundleExecutablePath = bundleExecutablePath;
  try {
    result.bundleExecutableExists = Boolean(existsFn(bundleExecutablePath));
  } catch {
    result.bundleExecutableExists = false;
  }

  if (platform === 'darwin' || typeof options._execFileSync === 'function') {
    const args = ['-dv', '--verbose=4', appBundlePath];
    const spawnOptions = { encoding: 'utf8', timeout: 3000, stdio: ['ignore', 'pipe', 'pipe'] };
    let signOut = '';
    try {
      if (options._execFileSync) {
        signOut = String(options._execFileSync('codesign', args, spawnOptions) || '');
      } else {
        const output = spawnSync('codesign', args, spawnOptions);
        signOut = `${output.stdout || ''}\n${output.stderr || ''}`;
      }
    } catch (err) {
      signOut = String(err?.stderr || err?.stdout || err?.message || '');
    }
    const teamVal = signOut.match(/^TeamIdentifier=([^\r\n]+)/m)?.[1].trim();
    result.teamIdentifier = teamVal && teamVal.toLowerCase() !== 'not set' ? teamVal : null;
    result.hardenedRuntime = /flags=0x[0-9a-f]+\(runtime\)|Runtime Version/i.test(signOut);
    if (/not signed at all/i.test(signOut)) {
      result.signatureStatus = 'unsigned';
    } else if (/^Signature=adhoc/im.test(signOut)) {
      result.signatureStatus = 'adhoc';
    } else if (result.teamIdentifier || /^(?:Authority=|Signature=signed)/im.test(signOut)) {
      result.signatureStatus = 'signed';
    } else {
      result.signatureStatus = 'unknown';
    }
  }

  const canAutoSync = Boolean(
    platform === 'darwin' &&
    process.platform === 'darwin' &&
    result.plistExists &&
    result.bundleExecutableExists &&
    options.enforceMacIntegrityCheck !== true &&
    options.disableAutoMacResign !== true &&
    (typeof options._execFileSync !== 'function' || options.allowAutoResign === true) &&
    fs.existsSync('/usr/bin/codesign')
  );
  result.canAutoSyncMacBundle = canAutoSync;

  if (result.hasAsarIntegrity === null || result.signatureStatus === 'unknown') {
    result.patchRisk = 'unknown_signature';
    result.recommendedEntry = 'node cli.js watch';
    result.reason = '无法读取 Info.plist ElectronAsarIntegrity 或 codesign 签名状态，为避免破坏 macOS 完整性校验，优先推荐使用免改盘 node cli.js watch';
  } else if (canAutoSync && (result.hasAsarIntegrity === true || result.signatureStatus === 'signed' || result.signatureStatus === 'adhoc')) {
    result.patchRisk = 'auto_resign_ready';
    result.recommendedEntry = 'node cli.js install';
    result.reason = `已就绪 macOS 自动完整性同步与本地重签（自动更新 Info.plist ElectronAsarIntegrity SHA256 并保留外层 entitlements 执行 codesign 重签；亦可使用免改盘 node cli.js watch）`;
  } else if (result.hasAsarIntegrity === true) {
    result.patchRisk = 'blocked_integrity';
    result.recommendedEntry = 'node cli.js watch';
    result.reason = `检测到 macOS ElectronAsarIntegrity (${result.integrityAlgorithm || 'SHA256'})` +
      (result.teamIdentifier ? ` 与官方签名 TeamIdentifier=${result.teamIdentifier}` : '') +
      '，直接改写 app.asar 会导致客户端启动完整性校验失败或破坏系统权限，建议使用免改盘 node cli.js watch';
  } else if (result.signatureStatus === 'signed') {
    result.patchRisk = 'blocked_signature';
    result.recommendedEntry = 'node cli.js watch';
    result.reason = '检测到 macOS 应用包签名，改写 app.asar 会破坏已签名的应用包资源，建议使用免改盘 node cli.js watch';
  } else {
    result.patchRisk = 'safe';
    result.recommendedEntry = 'node cli.js install';
    result.reason = '未检测到 ElectronAsarIntegrity 强制校验，可执行常规安装';
  }

  return result;
}

module.exports = {
  MH_MAGIC_64,
  FAT_MAGIC,
  FAT_CIGAM,
  LC_SEGMENT_64,
  LC_UUID,
  CPU_TYPE_ARM64,
  CPU_TYPE_X86_64,
  isMachO64Buffer,
  parseMachO64,
  getMachODataSearchRanges,
  extractMachOEntitlementsXmlSync,
  extractMachOEntitlementsXmlAsync,
  resolveEnclosingMacAppBundle,
  readMacInfoPlistExecutableName,
  readMacInfoPlistAsarIntegrityHash,
  computeAsarHeaderIntegrityHash,
  updateMacInfoPlistAsarIntegritySync,
  resignMacAppBundleSync,
  resignMacAppBundleAsync,
  resignMachOFileSync,
  resignMachOFileAsync,
  atomicWriteMachOBinarySync,
  atomicWriteMachOBinaryAsync,
  parsePsOutput,
  isExactMacLanguageServerProcess,
  listMacProcessesSync,
  listMacProcessesAsync,
  inspectMacAsarIntegrity
};
