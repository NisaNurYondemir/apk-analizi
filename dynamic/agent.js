// Frida ajanı: uygulama sürecinin içinde çalışır.
// 1) Açılan kod/kütüphane dosyalarını kaydeder (D2: dinamik kod yükleme)
// 2) İstendiğinde belleği "://" için tarar (D4: bellekteki string'ler)
// Frida 17 ile uyumlu; Java köprüsü gerektirmez (yalnızca native kancalar).
'use strict';

const INTERESTING = /\.(dex|jar|apk|odex|vdex|oat|art|so|zip|bin|dat)$/i;
const seen = new Set();

function findExport(name) {
  try { if (Module.findGlobalExportByName) return Module.findGlobalExportByName(name); } catch (e) {}
  try { return Module.findExportByName(null, name); } catch (e) {}
  return null;
}

// kind: 'fd' -> dönüş değeri dosya tanımlayıcısı, 'ptr' -> dönüş değeri işaretçi
function hookPath(name, argIndex, kind) {
  const addr = findExport(name);
  if (!addr) return;
  Interceptor.attach(addr, {
    onEnter(args) { this.p = args[argIndex]; },
    onLeave(ret) {
      try {
        if (!this.p || this.p.isNull()) return;
        const path = this.p.readUtf8String();
        if (!path || !INTERESTING.test(path)) return;
        const key = name + '|' + path;
        if (seen.has(key)) return;
        seen.add(key);
        const ok = kind === 'fd' ? ret.toInt32() >= 0 : !ret.isNull();
        send({ type: 'file', api: name, path: path, ok: ok, t: Date.now() });
      } catch (e) { /* okunamayan yol: atla */ }
    }
  });
}

hookPath('open', 0, 'fd');
hookPath('__open_2', 0, 'fd');
hookPath('openat', 1, 'fd');
hookPath('dlopen', 0, 'ptr');
hookPath('android_dlopen_ext', 0, 'ptr');

const PATTERNS = [
  { hex: '3a 2f 2f', width: 1 },            // "://" (ASCII / Latin-1, ART sıkıştırılmış string'ler)
  { hex: '3a 00 2f 00 2f 00', width: 2 },   // "://" (UTF-16LE)
];

function toText(bytes, width) {
  let s = '';
  for (let i = 0; i + width - 1 < bytes.length; i += width) {
    const c = bytes[i];
    if (width === 2 && bytes[i + 1] !== 0) { s += ' '; continue; }
    s += (c >= 0x20 && c < 0x7f) ? String.fromCharCode(c) : ' ';
  }
  return s.replace(/ {2,}/g, ' ').trim();
}

// /proc/self/maps'tan anonim bellek bölgelerini adlarıyla okur; Java (ART) ve native heap önce taranır
function heapRanges() {
  const out = [];
  let text = '';
  try { text = File.readAllText('/proc/self/maps'); } catch (e) { return null; }
  for (const line of text.split('\n')) {
    const m = line.match(/^([0-9a-f]+)-([0-9a-f]+)\s+(\S+)\s+\S+\s+\S+\s+(\d+)\s*(.*)$/);
    if (!m || m[3].indexOf('rw') !== 0) continue;
    const name = (m[5] || '').trim();
    if (name !== '' && name.indexOf('[anon:') !== 0 && name !== '[heap]') continue; // dosyaya bağlı bölgeleri atla
    let prio = 3;
    if (name.indexOf('dalvik-main') >= 0 || name.indexOf('dalvik-large object') >= 0 ||
        name.indexOf('dalvik-non moving') >= 0 || name.indexOf('dalvik-zygote') >= 0) prio = 0;
    else if (name.indexOf('scudo') >= 0 || name.indexOf('malloc') >= 0 || name === '[heap]') prio = 1;
    else if (name === '') prio = 2;
    out.push({ base: ptr('0x' + m[1]), size: parseInt(m[2], 16) - parseInt(m[1], 16), name: name, prio: prio });
  }
  out.sort((a, b) => a.prio - b.prio);
  return out;
}

// v2: snippet'ten "://" eşleşmesini içeren boşluksuz parça (URL belirteci). Pencerenin sonuna
// dayanan (kesilmiş olabilecek) belirteç null döner.
function urlToken(txtBytes, width, matchOff) {
  const n = Math.floor(txtBytes.length / width);
  const at = Math.floor(matchOff / width);
  const ok = (i) => {
    const c = txtBytes[i * width];
    if (width === 2 && txtBytes[i * width + 1] !== 0) return false;
    return c > 0x20 && c < 0x7f && c !== 0x22 && c !== 0x27 && c !== 0x3c && c !== 0x3e;
  };
  let s = at, e = at;
  while (s > 0 && ok(s - 1)) s--;
  while (e < n && ok(e)) e++;
  if (e >= n) return null;
  let t = '';
  for (let i = s; i < e; i++) t += String.fromCharCode(txtBytes[i * width]);
  return t.length > 6 ? t : null;
}

rpc.exports = {
  // v2 taraması: eşleşme tavanı YOK (süre/MB bütçesi aynı). İlk firstHits eşleşmenin snippet'leri v1 ile
  // birebir aynı biçimde döner (v2(b) için); tüm eşleşmelerden benzersiz URL belirteçleri ayrıca döner (v2(a)).
  scan2(budgetMs, maxTotalMb, firstHits, maxTokens) {
    const t0 = Date.now();
    const limit = maxTotalMb * 1024 * 1024;
    const CHUNK = 4 * 1024 * 1024;
    const first = new Set();
    const tokens = new Set();
    let bytes = 0, ranges = 0, hits = 0, errors = 0, truncated = false, tokensCapped = false;
    let bytesAtFirstCap = null, msAtFirstCap = null;
    let list = heapRanges();
    const source = list ? 'proc_maps' : 'enumerateRanges';
    if (!list) list = Process.enumerateRanges({ protection: 'rw-', coalesce: false })
      .filter(r => !r.file).map(r => ({ base: r.base, size: r.size, name: '', prio: 2 }));
    outer:
    for (const r of list) {
      ranges++;
      const span = Math.min(r.size, 64 * 1024 * 1024);
      for (let off = 0; off < span; off += CHUNK) {
        if (Date.now() - t0 > budgetMs || bytes >= limit) { truncated = true; break outer; }
        const len = Math.min(CHUNK, span - off);
        const base = r.base.add(off);
        bytes += len;
        for (const pt of PATTERNS) {
          let matches;
          try { matches = Memory.scanSync(base, len, pt.hex); } catch (e) { errors++; continue; }
          for (const m of matches) {
            hits++;
            const o = m.address.sub(base).toUInt32();
            let before = Math.min(48 * pt.width, o);
            before -= before % pt.width;
            const after = Math.min(256 * pt.width, len - o);
            try {
              const buf = new Uint8Array(m.address.sub(before).readByteArray(before + after));
              if (hits <= firstHits) {
                const txt = toText(buf, pt.width);
                if (txt.length > 6) first.add(txt);
              }
              if (tokens.size < maxTokens) {
                const tk = urlToken(buf, pt.width, before);
                if (tk) tokens.add(tk);
              } else tokensCapped = true;
            } catch (e) { errors++; }
            if (hits === firstHits) { bytesAtFirstCap = bytes; msAtFirstCap = Date.now() - t0; }
          }
        }
      }
    }
    return {
      snippets: Array.from(first), tokens: Array.from(tokens), source: source,
      ranges_visited: ranges, ranges_total: list.length, bytes_scanned: bytes, hits: hits,
      first_cap_reached: hits >= firstHits, bytes_at_first_cap: bytesAtFirstCap, ms_at_first_cap: msAtFirstCap,
      tokens_capped: tokensCapped, errors: errors, truncated: truncated, ms: Date.now() - t0
    };
  },


  // budgetMs: süre bütçesi (bitince kısmi sonuç döner), maxTotalMb: toplam üst sınır, maxHits: eşleşme üst sınırı
  scan(budgetMs, maxTotalMb, maxHits) {
    const t0 = Date.now();
    const limit = maxTotalMb * 1024 * 1024;
    const CHUNK = 4 * 1024 * 1024;
    const out = new Set();
    let bytes = 0, ranges = 0, hits = 0, errors = 0, truncated = false;
    let list = heapRanges();
    const source = list ? 'proc_maps' : 'enumerateRanges';
    if (!list) list = Process.enumerateRanges({ protection: 'rw-', coalesce: false })
      .filter(r => !r.file).map(r => ({ base: r.base, size: r.size, name: '', prio: 2 }));
    outer:
    for (const r of list) {
      ranges++;
      const span = Math.min(r.size, 64 * 1024 * 1024);  // tek bölgeden en fazla 64 MB: diğer bölgelere de sıra gelsin
      for (let off = 0; off < span; off += CHUNK) {
        if (Date.now() - t0 > budgetMs || bytes >= limit || hits >= maxHits) { truncated = true; break outer; }
        const len = Math.min(CHUNK, span - off);
        const base = r.base.add(off);
        bytes += len;
        for (const pt of PATTERNS) {
          let matches;
          try { matches = Memory.scanSync(base, len, pt.hex); } catch (e) { errors++; continue; }
          for (const m of matches) {
            if (hits >= maxHits) break;
            hits++;
            const o = m.address.sub(base).toUInt32();
            let before = Math.min(48 * pt.width, o);
            before -= before % pt.width;
            const after = Math.min(256 * pt.width, len - o);
            try {
              const buf = new Uint8Array(m.address.sub(before).readByteArray(before + after));
              const txt = toText(buf, pt.width);
              if (txt.length > 6) out.add(txt);
            } catch (e) { errors++; }
          }
        }
      }
    }
    return {
      snippets: Array.from(out), source: source, ranges_visited: ranges, ranges_total: list.length,
      bytes_scanned: bytes, hits: hits, errors: errors, truncated: truncated, ms: Date.now() - t0
    };
  }
};
