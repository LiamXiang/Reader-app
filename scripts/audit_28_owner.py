#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""通过反向引用（type descriptor -> Fields -> field descriptor）定位属性所属类"""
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
def cstr(va,ml=300):
    o=fo(va)
    if o is None: return None
    e=d.find(b'\x00',o,o+ml)
    return d[o:e].decode('utf-8','ignore') if e>0 else None
def dec(r): return (r & 0xFFFFFFFF)+0x100000000
TEXT=[s for s in sections if s[1]=='__text'][0]
txt=d[TEXT[4]:TEXT[4]+TEXT[3]]; tbase=TEXT[2]

def rel_candidates(slot, raw):
    """返回该相对指针的所有可能解"""
    v=raw & 0xFFFFFFFF
    out=[]
    # 1) 直接相对
    out.append(('direct', (slot + struct.unpack('<i',struct.pack('<I',v))[0]) & 0xFFFFFFFFFFFFFFFF))
    # 2) 间接 (bit31)
    if v & 0x80000000:
        o=fo(slot + (v & 0x7FFFFFFF))
        if o is not None:
            out.append(('indirect', struct.unpack_from('<Q',d,o)[0]))
    # 3) 绝对 (低32位 + image base)
    out.append(('abs32', (v & 0xFFFFFFFF)+0x100000000))
    return out

def resolve_str(slot, raw):
    for kind,addr in rel_candidates(slot,raw):
        s=cstr(addr)
        if s and len(s)<200 and re.fullmatch(r'[\x20-\x7e]+',s or ''):
            return kind, addr, s
    return None,None,None

# __swift5_types 描述符
ts=[s for s in sections if s[1]=='__swift5_types'][0]
descs=[]
for i in range(ts[3]//8):
    raw=struct.unpack_from('<I',d,ts[4]+i*8)[0]
    slot=ts[2]+i*8
    signed=struct.unpack('<i',struct.pack('<I',raw))[0]
    descs.append((slot+signed) & 0xFFFFFFFFFFFFFFFF)

print("="*100); print("🔗 反向引用: type descriptor → Fields → field descriptor"); print("="*100)
# 目标 field descriptor
TARGET_FDS={0x102258650:'isSubscription/isTrial/isSubscriptionActive (MJMembers?)',
            0x10224eff0:'isVip',
            0x102246998:'isLocked',
            0x1022a0190:'isActive/willRenew'}

# 先 dump 一个 descriptor 看结构
if descs:
    a=descs[0]; o=fo(a)
    print(f"\n样本 descriptor @{a:#x} 前 32 字节:")
    for j in range(0,32,4):
        raw=struct.unpack_from('<I',d,o+j)[0]
        kinds=rel_candidates(a+j, raw)
        shows=[]
        for k,ad in kinds:
            s=cstr(ad)
            shows.append(f"{k}->{ad:#x}"+(f"={s[:28]!r}" if s else ""))
        print(f"  +{j:2d} raw={raw:#010x}  {'  |  '.join(shows)}")

# 遍历找 Fields 指向目标的 descriptor
print(f"\n扫描 {len(descs)} 个描述符:")
owner={}
for a in descs:
    o=fo(a)
    if o is None: continue
    for j in range(8, 40, 4):
        raw=struct.unpack_from('<I',d,o+j)[0]
        for kind,ad in rel_candidates(a+j, raw):
            if ad in TARGET_FDS:
                namek,na,nm=resolve_str(a+8, struct.unpack_from('<I',d,o+8)[0])
                owner.setdefault(ad,[]).append({'desc':hex(a),'name':nm,'name_kind':namek,'fields_at':j})
                break
for fd,desc in TARGET_FDS.items():
    hits=owner.get(fd,[])
    print(f"\n  ▸ {desc}")
    print(f"     field descriptor @{fd:#x}")
    if hits:
        for h in hits:
            print(f"       ← type descriptor {h['desc']}  Name={h['name']!r} ({h['name_kind']})")
    else:
        print(f"       (未找到反向引用)")

# 备选：直接在 fieldmd 里找 class 名（用 mangledTypeName 相对指针解码）
print("\n"+"="*100); print("🔁 备选方案：field descriptor 内 mangledTypeName 直接解码"); print("="*100)
fdsec=[s for s in sections if s[1]=='__swift5_fieldmd'][0]
for fda in (0x102258650, 0x10224eff0):
    o=fo(fda)
    raw=struct.unpack_from('<I',d,o)[0]
    print(f"\n  fd @{fda:#x} mangledTypeName raw={raw:#010x}")
    for kind,ad in rel_candidates(fda, raw):
        s=cstr(ad)
        print(f"     {kind:9s} -> {ad:#014x}  {s!r}")
