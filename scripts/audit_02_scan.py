#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Mach-O 解析器 + 付费功能点全量扫描
不依赖外部工具，纯 Python 解析 load commands / section table / 符号表
"""
import re
import json
import struct
import sys
from pathlib import Path

WORK = Path(r"C:\Users\xingyouchu\WorkBuddy\2026-12-26-19-02-01\work")
BIN = WORK / "extract" / "Payload" / "Reader.app" / "Reader"
OUT = WORK / "audit"

# ---------------- Mach-O 解析 ----------------

class MachO:
    def __init__(self, path):
        self.data = Path(path).read_bytes()
        self.d = self.data
        self.is64 = False
        self.isFat = False
        self.sections = []
        self.symbols = []
        self.load_cmds = []
        self.parse()

    def parse(self):
        magic = struct.unpack_from('<I', self.d, 0)[0]
        if magic == 0xcafebabe:
            self.isFat = True
            nfat = struct.unpack_from('>I', self.d, 4)[0]
            print(f"[*] FAT 二进制, {nfat} 个架构")
            for i in range(nfat):
                cputype, cpusub, off, size, align = struct.unpack_from('>IIIII', self.d, 8 + i*20)
                print(f"    arch[{i}] cputype={cputype} offset={off} size={size}")
                # 取第一个 arm64 slice
                if cputype == 0x0100000C:
                    self.d = self.data[off:off+size]
                    break
            else:
                self.d = self.data
            magic = struct.unpack_from('<I', self.d, 0)[0]

        self.is64 = (magic == 0xfeedfacf)
        if magic not in (0xfeedface, 0xfeedfacf):
            raise ValueError(f"未知 magic: {magic:#x}")

        if self.is64:
            (self.cputype, self.cpusubtype, self.filetype, self.ncmds,
             self.sizecmds, self.flags, self.reserved) = struct.unpack_from('<IIIIIII', self.d, 4)
            off = 32
        else:
            (self.cputype, self.cpusubtype, self.filetype, self.ncmds,
             self.sizecmds, self.flags) = struct.unpack_from('<IIIIII', self.d, 4)
            off = 28

        # CPU type mapping
        ct = {0x0100000C:'arm64', 0x0000000C:'arm', 0x01000007:'x86_64',
              0x00000007:'i386'}.get(self.cputype, hex(self.cputype))
        print(f"[*] 架构: {ct}  filetype={self.filetype}  ncmds={self.ncmds}")

        for _ in range(self.ncmds):
            cmd, cmdsize = struct.unpack_from('<II', self.d, off)
            self.load_cmds.append((cmd, cmdsize, off))
            if cmd == 0x19:  # LC_SEGMENT_64
                self._parse_segment64(off)
            elif cmd == 0x01:  # LC_SEGMENT
                self._parse_segment32(off)
            elif cmd == 0x02:  # LC_SYMTAB
                self._parse_symtab(off)
            off += cmdsize

    def _parse_segment64(self, off):
        (segname,) = struct.unpack_from('<16s', self.d, off+8)
        segname = segname.split(b'\x00')[0].decode('ascii', 'ignore')
        vmaddr, vmsize, fileoff, filesize = struct.unpack_from('<QQQQ', self.d, off+24)
        nsects = struct.unpack_from('<I', self.d, off+64)[0]
        so = off + 72
        for i in range(nsects):
            sectname = self.d[so:so+16].split(b'\x00')[0].decode('ascii', 'ignore')
            seg2 = self.d[so+16:so+32].split(b'\x00')[0].decode('ascii', 'ignore')
            (addr, size, offset, align, reloff, nreloc, sflags,
             r1, r2, r3) = struct.unpack_from('<QQIIIIIIII', self.d, so+32)
            self.sections.append({
                'seg': seg2, 'sect': sectname, 'addr': addr, 'size': size,
                'offset': offset, 'flags': sflags,
            })
            so += 80

    def _parse_segment32(self, off):
        (segname,) = struct.unpack_from('<16s', self.d, off+8)
        vmaddr, vmsize, fileoff, filesize = struct.unpack_from('<IIII', self.d, off+24)
        nsects = struct.unpack_from('<I', self.d, off+48)[0]
        so = off + 56
        for i in range(nsects):
            sectname = self.d[so:so+16].split(b'\x00')[0].decode('ascii', 'ignore')
            seg2 = self.d[so+16:so+32].split(b'\x00')[0].decode('ascii', 'ignore')
            (addr, size, offset, align, reloff, nreloc, sflags,
             r1, r2) = struct.unpack_from('<IIIIIIIII', self.d, so+32)
            self.sections.append({'seg': seg2, 'sect': sectname, 'addr': addr,
                                  'size': size, 'offset': offset, 'flags': sflags})
            so += 68

    def _parse_symtab(self, off):
        symoff, nsyms, stroff, strsize = struct.unpack_from('<IIII', self.d, off+8)
        for i in range(nsyms):
            s_off = symoff + i * 16
            if s_off + 16 > len(self.d):
                break
            n_strx, n_type, n_sect, n_desc, n_value = struct.unpack_from('<IBBHQ', self.d, s_off)
            if n_strx == 0 or n_strx >= strsize:
                continue
            end = self.d.index(b'\x00', stroff + n_strx) if b'\x00' in self.d[stroff+n_strx:stroff+strsize] else stroff+strsize
            name = self.d[stroff+n_strx:end].decode('utf-8', 'ignore')
            if not name:
                continue
            self.symbols.append({
                'name': name, 'addr': n_value, 'type': n_type,
                'sect': n_sect, 'desc': n_desc,
            })

    def file_offset(self, vmaddr):
        for s in self.sections:
            if s['addr'] <= vmaddr < s['addr'] + s['size']:
                return s['offset'] + (vmaddr - s['addr'])
        return None

    def section(self, seg, sect):
        for s in self.sections:
            if s['seg'] == seg and s['sect'] == sect:
                return s
        return None


# ---------------- 扫描逻辑 ----------------

PAID_KEYWORDS = [
    # 英文
    'vip', 'premium', 'pro', 'paid', 'pay', 'payment', 'purchase', 'purchased',
    'subscribe', 'subscription', 'subscribed', 'trial', 'expire', 'expiry',
    'receipt', 'transaction', 'iap', 'inapp', 'in_app', 'storekit', 'productid',
    'product_id', 'consumable', 'nonconsumable', 'autorenew', 'restore',
    'isvip', 'isvipuser', 'ispremium', 'haspaid', 'haspurchase', 'ispro',
    'needbuy', 'needpurchase', 'needsubscribe', 'canbuy', 'unlock', 'locked',
    'member', 'membership', 'vipuser', 'vipmember', 'buyvip', 'buymember',
    'charge', 'paidstatus', 'paidstate', 'freeuse', 'trialperiod', 'freedays',
    'advancelimit', 'booklimit', 'downloadlimit', 'chaptlimit', 'chapterlimit',
    'limit', 'quota', 'freechapter', 'freebook',
    # 中文
    '会员', '付费', '专业版', '订阅', '购买', '解锁', '充值', '续费', '试用',
    '免费', '限制', '次数', '广告', '去广告', '开通', '激活', '特权',
    '升级', '内购', '订阅会员', '永久',
    # 网络/接口
    '/api/vip', '/api/pay', '/api/order', '/api/subscribe', '/api/member',
    'paywall', 'purchase', 'subscribe', 'receipt', 'verify',
]

API_PAT = re.compile(rb'https?://[A-Za-z0-9._\-/%\?=&:]{10,200}')
OBJC_CLASS_PAT = re.compile(rb'[A-Za-z_$][A-Za-z0-9_$.]{6,120}')
USERDEFAULTS_PAT = re.compile(rb'[A-Za-z][A-Za-z0-9_]{2,60}')

def load_strings(data, minlen=4):
    """提取可打印 ASCII 字符串（带偏移）"""
    out = []
    cur = bytearray()
    start = 0
    for i, b in enumerate(data):
        if 32 <= b < 127:
            if not cur:
                start = i
            cur.append(b)
        else:
            if len(cur) >= minlen:
                out.append((start, cur.decode('ascii')))
            cur = bytearray()
    if len(cur) >= minlen:
        out.append((start, cur.decode('ascii')))
    return out

def main():
    OUT.mkdir(parents=True, exist_ok=True)
    print("="*90)
    print("🔬 Mach-O 全量符号与字符串扫描")
    print("="*90)

    mo = MachO(BIN)
    print(f"\n[*] Sections ({len(mo.sections)}):")
    for s in mo.sections:
        print(f"    {s['seg']:14s}.{s['sect']:22s} addr={s['addr']:#x} size={s['size']:>10} off={s['offset']:#x}")

    print(f"\n[*] 符号表条目: {len(mo.symbols)}")

    # ---- 1. 符号名扫描 ----
    print("\n" + "="*90)
    print("【1】符号表扫描（函数/方法名含付费语义）")
    print("="*90)
    low_kw = [k.lower() for k in PAID_KEYWORDS]
    sym_hits = []
    for sym in mo.symbols:
        nl = sym['name'].lower()
        for k in low_kw:
            if k in nl:
                sym_hits.append({**sym, 'keyword': k})
                break
    # 去重按名称
    seen = set()
    uniq = []
    for h in sym_hits:
        if h['name'] in seen:
            continue
        seen.add(h['name'])
        uniq.append(h)
    print(f"命中 {len(uniq)} 个符号")
    for h in sorted(uniq, key=lambda x: x['addr'])[:120]:
        fo = mo.file_offset(h['addr'])
        print(f"    {h['addr']:#012x}  kw={h['keyword']:<12s} {h['name'][:90]}")

    # ---- 2. __objc_classname / __objc_methname 全量 ----
    print("\n" + "="*90)
    print("【2】ObjC 类名/方法名段扫描")
    print("="*90)
    objc_names = []
    for s in mo.sections:
        if 'objc' in s['sect'] or s['sect'] in ('__objc_classname','__objc_methname','__objc_methtype'):
            blob = mo.d[s['offset']:s['offset']+s['size']]
            for off, st in load_strings(blob, 4):
                objc_names.append((s['sect'], s['addr']+off, st))
    print(f"ObjC 名称总数: {len(objc_names)}")
    objc_hits = [(sec, addr, st) for sec, addr, st in objc_names
                 if any(k in st.lower() for k in low_kw)]
    print(f"付费相关 ObjC 名称: {len(objc_hits)}")
    for sec, addr, st in objc_hits[:150]:
        fo = mo.file_offset(addr)
        print(f"    [{sec:22s}] {addr:#012x}  {st[:100]}")

    # ---- 3. cstring 全量 ----
    print("\n" + "="*90)
    print("【3】__cstring 段付费相关字符串")
    print("="*90)
    cstr = []
    for s in mo.sections:
        if s['sect'] == '__cstring':
            blob = mo.d[s['offset']:s['offset']+s['size']]
            for off, st in load_strings(blob, 3):
                cstr.append((s['addr']+off, st))
    print(f"__cstring 总数: {len(cstr)}")
    cstr_hits = [(a, st) for a, st in cstr if any(k in st.lower() for k in low_kw)]
    print(f"付费相关: {len(cstr_hits)}")
    for a, st in cstr_hits[:200]:
        fo = mo.file_offset(a)
        print(f"    {a:#012x} (file {fo:#x})  {st[:110]}")

    # ---- 4. API URL 扫描 ----
    print("\n" + "="*90)
    print("【4】API URL 扫描")
    print("="*90)
    urls = set()
    for m in API_PAT.finditer(mo.d):
        u = m.group().decode('ascii', 'ignore')
        if any(k in u.lower() for k in low_kw):
            urls.add(u)
    print(f"付费相关 URL: {len(urls)}")
    for u in sorted(urls):
        print(f"    {u}")

    # ---- 5. UserDefaults key 候选 ----
    print("\n" + "="*90)
    print("【5】UserDefaults / NSUserDefaults key 候选")
    print("="*90)
    ud = set()
    for a, st in cstr:
        if re.fullmatch(r'[a-zA-Z][a-zA-Z0-9_]{2,60}', st):
            if any(k in st.lower() for k in low_kw):
                ud.add(st)
    print(f"候选 key: {len(ud)}")
    for k in sorted(ud):
        print(f"    {k}")

    # 保存结果
    result = {
        'binary': str(BIN),
        'size': len(mo.d),
        'arch': 'arm64',
        'sections': len(mo.sections),
        'symbols_total': len(mo.symbols),
        'symbol_hits': [{'addr': hex(h['addr']), 'name': h['name'], 'kw': h['keyword']} for h in uniq],
        'objc_names_total': len(objc_names),
        'objc_hits': [{'sect': s, 'addr': hex(a), 'str': t} for s, a, t in objc_hits],
        'cstring_total': len(cstr),
        'cstring_hits': [{'addr': hex(a), 'str': t} for a, t in cstr_hits],
        'api_urls': sorted(urls),
        'userdefaults_candidates': sorted(ud),
    }
    p = OUT / "01_scan_results.json"
    p.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
    print(f"\n[+] 扫描结果已保存: {p}")

if __name__ == "__main__":
    main()
