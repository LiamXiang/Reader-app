#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
深度定位：找到 isVip / MJMembers / unlockModel 等付费判断点的实际代码地址
1. 从 __swift5_reflstr 字段描述符反查 mangled accessor 名
2. 从符号表筛选 Reader 模块自有符号（带真实地址）
3. 从 __objc_methname/__objc_selrefs 找 ObjC selector 引用
4. 反汇编定位 isVip 返回点
"""
import re
import json
import struct
from pathlib import Path

WORK = Path(r"C:\Users\xingyouchu\WorkBuddy\2026-12-26-19-02-01\work")
BIN = WORK / "extract" / "Payload" / "Reader.app" / "Reader"
OUT = WORK / "audit"

APP_MODULE_PREFIXES = ('$s6Reader', '$s12AliyunpanSDK')

class M:
    def __init__(self, path):
        self.d = Path(path).read_bytes()
        self.sections = []
        self.symbols = []
        self.parse()

    def parse(self):
        d = self.d
        magic = struct.unpack_from('<I', d, 0)[0]
        assert magic == 0xfeedfacf
        (ct, cs, ft, ncmds, sc, fl, res) = struct.unpack_from('<IIIIIII', d, 4)
        off = 32
        self.dysym = None
        self.dysymtab = None
        for _ in range(ncmds):
            cmd, cmdsize = struct.unpack_from('<II', d, off)
            if cmd == 0x19:
                nsects = struct.unpack_from('<I', d, off+64)[0]
                so = off + 72
                for i in range(nsects):
                    sect = d[so:so+16].split(b'\x00')[0].decode('ascii','ignore')
                    seg = d[so+16:so+32].split(b'\x00')[0].decode('ascii','ignore')
                    addr, size, offset = struct.unpack_from('<QQI', d, so+32)
                    self.sections.append({'seg':seg,'sect':sect,'addr':addr,'size':size,'offset':offset})
                    so += 80
            elif cmd == 0x02:
                symoff, nsyms, stroff, strsize = struct.unpack_from('<IIII', d, off+8)
                for i in range(nsyms):
                    so = symoff + i*16
                    if so+16 > len(d): break
                    n_strx, n_type, n_sect, n_desc, n_value = struct.unpack_from('<IBBHQ', d, so)
                    if n_strx == 0 or n_strx >= strsize: continue
                    end = d.find(b'\x00', stroff+n_strx, stroff+strsize)
                    if end < 0: continue
                    name = d[stroff+n_strx:end].decode('utf-8','ignore')
                    self.symbols.append({'name':name,'addr':n_value,'type':n_type,'sect':n_sect,'desc':n_desc})
            elif cmd == 0x0B:  # LC_DYSYMTAB
                self.dysymtab = off
            off += cmdsize

    def sec(self, name):
        for s in self.sections:
            if s['sect'] == name: return s
        return None

    def fo(self, vmaddr):
        for s in self.sections:
            if s['addr'] <= vmaddr < s['addr']+s['size']:
                return s['offset'] + (vmaddr - s['addr'])
        return None


def strings(data, minlen=3):
    out=[]; cur=bytearray(); start=0
    for i,b in enumerate(data):
        if 32 <= b < 127:
            if not cur: start=i
            cur.append(b)
        else:
            if len(cur)>=minlen: out.append((start,cur.decode('ascii')))
            cur=bytearray()
    if len(cur)>=minlen: out.append((start,cur.decode('ascii')))
    return out


def main():
    mo = M(BIN)
    OUT.mkdir(parents=True, exist_ok=True)
    print("="*95)
    print("🔬 深度定位付费判断代码点")
    print("="*95)

    # ---------- 1. Reader 模块自有符号（带真实地址） ----------
    print("\n【1】Reader 模块符号（定义型，有真实地址）")
    app_syms = []
    for s in mo.symbols:
        if not s['name'].startswith(APP_MODULE_PREFIXES): continue
        if s['addr'] == 0: continue
        if (s['type'] & 0x0e) != 0x0e: continue   # 需为 N_SECT
        app_syms.append(s)
    print(f"  定义型 Reader 符号: {len(app_syms)}")
    pat = re.compile(r'(vip|member|purchas|subscri|entitle|unlock|pay|plan|limit|premium|pro)', re.I)
    hits = [s for s in app_syms if pat.search(s['name'])]
    print(f"  付费语义命中: {len(hits)}\n")
    for s in sorted(hits, key=lambda x:x['addr'])[:200]:
        fo = mo.fo(s['addr'])
        print(f"    {s['addr']:#012x} fo={fo if fo is None else hex(fo)}  {s['name'][:110]}")

    # ---------- 2. __swift5_reflstr -> 字段描述符 ----------
    print("\n" + "="*95)
    print("【2】Swift 字段描述符定位 isVip")
    print("="*95)
    s = mo.sec('__swift5_reflstr')
    blob = mo.d[s['offset']:s['offset']+s['size']]
    refl = {t: s['addr']+o for o,t in strings(blob,3)}
    targets = ['isVip','member','oldMember','vipView','unlockModel','planName','planType','diyPlanType']
    for t in targets:
        if t in refl:
            print(f"    reflstr '{t}' @ {refl[t]:#012x}")

    # field descriptor 段
    sfd = mo.sec('__swift5_fieldmd')
    print(f"\n  __swift5_fieldmd: addr={sfd['addr']:#x} size={sfd['size']}")

    # 在 fieldmd 中找指向 isVip 的记录（反射字符串地址以相对偏移形式出现）
    isvip_addr = refl.get('isVip')
    if isvip_addr:
        # field descriptor: 相对字段名指针 (int32 rel to descriptor start)
        # 扫描所有 field descriptor，找 fieldName 相对偏移指向 isVip
        found = []
        base = sfd['addr']
        for off in range(0, sfd['size'], 4):
            rel = struct.unpack_from('<i', mo.d, sfd['offset']+off)[0]
            if base + off + rel == isvip_addr:
                found.append(off)
        print(f"\n  引用 isVip 的 field descriptor 偏移: {[hex(base+o) for o in found]}")

        # 遍历 field descriptor 记录，每条 12 字节: mangledTypeName(rel), superclass(rel), kind(u16), fieldRecordSize(u16), numFields(u32)
        # field record: flags(u16), mangledTypeName(rel i32), fieldName(rel i32)
        for fd_off in found:
            rec_start = fd_off + 8
            num_fields = struct.unpack_from('<I', mo.d, sfd['offset']+rec_start+6)[0] if False else None
            # 结构: FieldDescriptor: RelativeDirectPointer<MangledTypeName> (4), RelativeDirectPointer<Superclass>(4), FieldDescriptorKind(u16), fieldRecordSize(u16), numFields(u32) = 16 bytes
            kind, recsize = struct.unpack_from('<HH', mo.d, sfd['offset']+fd_off+8)
            numf = struct.unpack_from('<I', mo.d, sfd['offset']+fd_off+12)[0]
            print(f"\n    FieldDescriptor @{base+fd_off:#x}: kind={kind} recSize={recsize} numFields={numf}")
            fbase = fd_off + 16
            for i in range(min(numf, 40)):
                fo_off = fbase + i*recsize
                if sfd['offset']+fo_off+8 > len(mo.d): break
                flags = struct.unpack_from('<H', mo.d, sfd['offset']+fo_off)[0]
                mtype_rel, fname_rel = struct.unpack_from('<ii', mo.d, sfd['offset']+fo_off+4)
                mtype_addr = base + fo_off + 4 + mtype_rel
                fname_addr = base + fo_off + 8 + fname_rel
                # 解析 mangled type name
                def relstr(addr):
                    fo = mo.fo(addr)
                    if fo is None: return None
                    e = mo.d.find(b'\x00', fo)
                    return mo.d[fo:e].decode('utf-8','ignore')
                mt = relstr(mtype_addr); fn = relstr(fname_addr)
                mark = '  <<<< isVip' if fn == 'isVip' else ''
                if fn and (fn in targets or 'vip' in fn.lower() or 'member' in fn.lower() or 'unlock' in fn.lower()):
                    print(f"      field[{i}] flags={flags:#x} mangledType={mt} name={fn}{mark}")

    # ---------- 3. ObjC selector 引用 ----------
    print("\n" + "="*95)
    print("【3】ObjC selector 'isVip' 引用链")
    print("="*95)
    s = mo.sec('__objc_methname')
    blob = mo.d[s['offset']:s['offset']+s['size']]
    methnames = {t: s['addr']+o for o,t in strings(blob,3)}
    for key in ['isVip','vipView','unlockModel','member','isMember','isPro','hasPaid']:
        if key in methnames:
            print(f"    methname '{key}' @ {methnames[key]:#012x}")
    # selrefs 里找指向 isVip 的指针
    if 'isVip' in methnames:
        want = methnames['isVip']
        sr = mo.sec('__objc_selrefs')
        srd = mo.d[sr['offset']:sr['offset']+sr['size']]
        hits = []
        for i in range(0, len(srd), 8):
            v = struct.unpack_from('<Q', srd, i)[0]
            if v == want:
                hits.append(sr['addr']+i)
        print(f"    __objc_selrefs 引用数: {len(hits)}")
        for h in hits:
            print(f"      selref @ {h:#012x}")

    # ---------- 4. 反汇编：找 isVip getter ----------
    print("\n" + "="*95)
    print("【4】isVip 相关代码点（ARM64 指令扫描）")
    print("="*95)
    text = mo.sec('__text')
    tdata = mo.d[text['offset']:text['offset']+text['size']]
    # 找所有以 ret(0xd65f03c0) 结尾、且开头 mov w0,#1 的函数（返回 true 的 getter）
    # mov w0, #1  => 0x52800020
    TRUE_RET = []
    i = 0
    while True:
        i = tdata.find(b'\x20\x00\x80\x52', i)   # mov w0, #1
        if i < 0: break
        TRUE_RET.append(text['addr']+i)
        i += 4
    print(f"  'mov w0,#1' 出现次数: {len(TRUE_RET)}")

    # 找 mgr 相关：读取 __objc_const 中的方法列表太复杂，改用字符串 xref
    # 扫描 cstring 中所有与 entitlement/product/plan 相关的字符串
    s = mo.sec('__cstring')
    blob = mo.d[s['offset']:s['offset']+s['size']]
    cs = {t: s['addr']+o for o,t in strings(blob,3)}
    KEY_IDS = {}
    for t,a in cs.items():
        tl = t.lower()
        if re.search(r'(pro[-_]?free|vip|monthly|yearly|annual|lifetime|premium|com\.reader\.book\.)', tl):
            KEY_IDS[t]=a
    print(f"\n  产品/权益 ID 候选 ({len(KEY_IDS)}):")
    for t,a in sorted(KEY_IDS.items(), key=lambda x:x[1]):
        print(f"    {a:#012x}  {t}")

    # ---------- 5. 存盘 ----------
    res = {
        'app_symbols_defined': len(app_syms),
        'paid_symbol_hits': [{'addr':hex(s['addr']),'name':s['name']} for s in hits],
        'reflstr_targets': {k:hex(v) for k,v in refl.items() if k in targets},
        'key_product_ids': {t:hex(a) for t,a in KEY_IDS.items()},
    }
    p = OUT / "03_deep_locate.json"
    p.write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding='utf-8')
    print(f"\n[+] 保存: {p}")

if __name__ == "__main__":
    main()
