#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
解析 Swift 元数据，找到 MJMembers.isSubscriptionActive 的 getter 实现地址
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
def cstr(va,ml=300):
    o=fo(va)
    if o is None: return None
    e=d.find(b'\x00',o,o+ml)
    return d[o:e].decode('utf-8','ignore') if e>0 else None
def sec(n):
    for s in sections:
        if s[1]==n: return s
TEXT=[s for s in sections if s[1]=='__text'][0]
def is_code(va): return TEXT[2]<=va<TEXT[2]+TEXT[3]

def sw_rel(slot, raw):
    """Swift RelativeDirectPointer: int32 signed; bit31=indirect"""
    v = raw & 0xFFFFFFFF
    if v & 0x80000000:
        off = v & 0x7FFFFFFF
        o = fo(slot + off)
        if o is None: return None
        return struct.unpack_from('<Q', d, o)[0]
    return (slot + struct.unpack('<i', struct.pack('<I', v))[0]) & 0xFFFFFFFFFFFFFFFF

print("="*95); print("🧬 Swift 类型描述符扫描"); print("="*95)
ts=sec('__swift5_types')
descs=[]
for i in range(ts[3]//8):
    raw=struct.unpack_from('<I', d, ts[4]+i*8)[0]
    slot=ts[2]+i*8
    signed=struct.unpack('<i', struct.pack('<I', raw))[0]
    va=(slot+signed) & 0xFFFFFFFFFFFFFFFF
    descs.append(va)
print(f"  描述符候选: {len(descs)}")

def desc_name(addr):
    o=fo(addr)
    if o is None: return None,None
    flags=struct.unpack_from('<I',d,o)[0]
    nptr=sw_rel(addr+8, struct.unpack_from('<I',d,o+8)[0])
    nm=cstr(nptr) if nptr else None
    return flags, nm

# 先看前几个
for a in descs[:5]:
    fl,nm=desc_name(a)
    print(f"    {a:#x} flags={fl if fl is None else hex(fl)} name={nm!r}")

# 全量扫，找 MJMembers
target_desc=None
allnames=[]
for a in descs:
    fl,nm=desc_name(a)
    if nm:
        allnames.append((a,nm,fl))
print(f"  解析出名称: {len(allnames)}")
mj=[x for x in allnames if 'MJMembers' in (x[1] or '')]
print(f"  MJMembers 匹配: {mj}")

# 也找其它 Reader 的会员相关类型
for a,nm,fl in allnames:
    if nm and re.search(r'(MJMember|MJPurchas|MemberFunc|SubscriptionDesc)', nm):
        print(f"    {a:#x} {nm}")

if mj:
    addr=mj[0][0]
    o=fo(addr)
    print(f"\n📦 MJMembers descriptor @{addr:#x}")
    print("   前 64 字节:")
    for j in range(0,64,4):
        q=struct.unpack_from('<I',d,o+j)[0]
        print(f"     +{j:2d}: {q:#010x}")
    # 扫描 MethodDescriptor
    print("\n   扫描 MethodDescriptor:")
    for start in range(0, 260, 4):
        p=o+start
        if p+8>len(d): break
        mflags, nent = struct.unpack_from('<II', d, p)
        if not (mflags & 0x80000000): continue
        n = mflags & 0x00FFFFFF
        if n==0 or n>200: continue
        got=[]
        ok=True
        for j in range(n):
            e=p+8+j*16
            if e+16>len(d): ok=False; break
            nrel,irel,fl2 = struct.unpack_from('<iii', d, e)
            slot_n = addr+start+8+j*16
            slot_i = addr+start+8+j*16+4
            naddr = sw_rel(slot_n, nrel & 0xFFFFFFFF)
            iaddr = sw_rel(slot_i, irel & 0xFFFFFFFF)
            nm2 = cstr(naddr) if naddr else None
            if not nm2: ok=False; break
            got.append((nm2, iaddr, fl2))
        if ok and got:
            print(f"   ▸ methodList @desc+{start}  entries={n}")
            for nm2,iaddr,fl2 in got[:80]:
                mark=' ★★★' if re.search(r'(isSubscriptionActive|isVip|isSubscription|isTrial|isExpired)', nm2) else ''
                code=is_code(iaddr) if iaddr else False
                print(f"       {iaddr if iaddr is None else hex(iaddr)}  {nm2}{mark}  code={code}")
