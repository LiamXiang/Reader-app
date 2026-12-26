#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Swift 元数据解析：__swift5_types -> NominalTypeDescriptor -> MethodDescriptor
定位 Swift 属性 getter 的真实实现地址
"""
import struct, re, json
from pathlib import Path

WORK=Path(r"C:\Users\xingyouchu\WorkBuddy\2026-12-26-19-02-01\work")
d=(WORK/'extract'/'Payload'/'Reader.app'/'Reader').read_bytes()
nc=struct.unpack_from('<I',d,16)[0]
sections=[];off=32
for _ in range(nc):
    cmd,csz=struct.unpack_from('<II',d,off)
    if cmd==0x19:
        ns=struct.unpack_from('<I',d,off+64)[0];so=off+72
        for i in range(ns):
            sect=d[so:so+16].split(b'\x00')[0].decode('ascii','ignore')
            seg=d[so+16:so+32].split(b'\x00')[0].decode('ascii','ignore')
            addr,sz,offset=struct.unpack_from('<QQI',d,so+32)
            sections.append((seg,sect,addr,sz,offset));so+=80
    off+=csz
def fo(va):
    for seg,sect,addr,sz,offset in sections:
        if addr<=va<addr+sz: return offset+(va-addr)
    return None
def cstr(va,ml=400):
    o=fo(va)
    if o is None: return None
    e=d.find(b'\x00',o,o+ml)
    return d[o:e].decode('utf-8','ignore') if e>0 else None
def sec(n):
    for s in sections:
        if s[1]==n: return s
def relptr(slot_va, rel):
    """Swift RelativeDirectPointer: signed int32, bit31=indirect"""
    rel &= 0xFFFFFFFF
    if rel & 0x80000000:
        rel &= 0x7FFFFFFF
        # indirect: 目标存放在 slot+rel 处
        o = fo(slot_va + rel)
        if o is None: return None
        v = struct.unpack_from('<Q', d, o)[0]
        return v & 0x0000FFFFFFFFFFFF if v else None
    return (slot_va + rel) & 0xFFFFFFFFFFFFFFFF

types_sec = sec('__swift5_types')
print(f"__swift5_types: vm={types_sec[2]:#x} size={types_sec[3]} entries={types_sec[3]//8}")

# 收集所有类型描述符
descs = []
f = types_sec[4]
for i in range(types_sec[3]//8):
    raw = struct.unpack_from('<I', d, f+i*8)[0]
    slot = types_sec[2] + i*8
    addr = relptr(slot, raw)
    if addr: descs.append(addr)
print(f"候选描述符: {len(descs)}")

def parse_descriptor(addr):
    o = fo(addr)
    if o is None: return None
    flags = struct.unpack_from('<I', d, o)[0]
    kind = flags & 0x1F           # TypeContextDescriptorKind
    parent = relptr(addr, struct.unpack_from('<i', d, o+4)[0])
    name_rel = struct.unpack_from('<i', d, o+8)[0]
    name = cstr(relptr(addr+8, name_rel))
    access = relptr(addr+16, struct.unpack_from('<i', d, o+16)[0])
    fields = relptr(addr+24, struct.unpack_from('<i', d, o+24)[0])
    # nominal: +28 superclass, +32 negsize, +36 possize, +40 numImmediate, +44 numFields, +48 fieldOffsetVec
    res = {'addr':addr,'kind':kind,'name':name,'flags':flags}
    if kind in (0,1,2,3,4,8,20,21,22,23,24,25,26,27):  # NominalTypeDescriptor kinds
        res['numFields'] = struct.unpack_from('<I', d, o+44)[0] if o+48<=len(d) else 0
        # method list starts after the descriptor; find via MethodDescriptor scan
        res['desc_size'] = None
    return res

parsed=[]
for a in descs:
    p = parse_descriptor(a)
    if p and p['name']: parsed.append(p)
print(f"解析出带名的描述符: {len(parsed)}")

# 找 Reader 模块的类型
readers = [p for p in parsed if p['name'] and ('Reader' in p['name'] or 'MJMember' in p['name'])]
print(f"\nReader 相关类型: {len(readers)}")
for p in readers[:40]:
    print(f"  {p['addr']:#012x} kind={p['kind']:2d}  {p['name']}")

# 全量打印所有名称含关键词的
print("\n" + "="*95)
print("【1】所有含 Member/VIP/Purchase/Plan/Entitle 的类型描述符")
print("="*95)
KW = re.compile(r'(Member|VIP|vip|Purchase|purchase|Plan|Entitle|entitle|Subscri|subscri|Pro|premium)', re.I)
kw_types = [p for p in parsed if p['name'] and KW.search(p['name'])]
print(f"命中: {len(kw_types)}\n")
for p in kw_types:
    print(f"  {p['addr']:#012x} kind={p['kind']:2d}  {p['name']}")

# 尝试解析 MJMembers 的方法列表
print("\n" + "="*95)
print("【2】尝试解析类型描述符的方法列表（MethodDescriptor）")
print("="*95)
def try_methods(desc_addr, name):
    o = fo(desc_addr)
    if o is None: return []
    # NominalTypeDescriptor 布局后紧跟 MethodDescriptor[]
    # 起始偏移尝试 52 (0x34) 起
    out=[]
    for start in range(48, 120, 4):
        pos = o + start
        if pos+8 > len(d): break
        mflags, nent = struct.unpack_from('<II', d, pos)
        if mflags & 0x80000000:
            nent2 = mflags & 0x00FFFFFF
            rel = True
        else:
            nent2 = mflags
            rel = False
        if nent2==0 or nent2>300: continue
        ent_size = 16 if rel else 16
        got=[]
        ok=True
        for j in range(min(nent2, 200)):
            e = pos + 8 + j*ent_size
            if e+16>len(d): ok=False; break
            nrel, irel, fl = struct.unpack_from('<iii', d, e)
            slot_n = desc_addr + start + 8 + j*ent_size
            slot_i = slot_n + 4
            naddr = relptr(slot_n, nrel)
            iaddr = relptr(slot_i, irel)
            if naddr is None or iaddr is None: ok=False; break
            nm = cstr(naddr)
            if not nm: ok=False; break
            got.append((nm, iaddr))
        if ok and got and len(got)>=1:
            return got, start, nent2
    return [], None, None

for p in kw_types[:25]:
    ms, start, n = try_methods(p['addr'], p['name'])
    if ms:
        print(f"\n📦 {p['name']}  (methodOffset={start}, entries={n})")
        for nm, imp in ms[:25]:
            print(f"    {imp:#012x}  {nm}")

(OUT:=(WORK/'audit')).mkdir(exist_ok=True)
(WORK/'audit'/'14_swift_types.json').write_text(json.dumps(
    {'all':[{'addr':hex(p['addr']),'kind':p['kind'],'name':p['name']} for p in parsed],
     'keyword':[{'addr':hex(p['addr']),'kind':p['kind'],'name':p['name']} for p in kw_types]},
    ensure_ascii=False,indent=2),encoding='utf-8')
print(f"\n[+] 解析类型总数 {len(parsed)}")
