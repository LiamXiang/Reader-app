#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""聚焦：解析 ObjC 类 RCEntitlementInfo / RCPurchases 的方法列表，反推编码"""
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
def sec(n):
    for s in sections:
        if s[1]==n: return s

mn=sec('__objc_methname'); mnames={};cur=bytearray();start=0
for i,b in enumerate(d[mn[4]:mn[4]+mn[3]]):
    if 32<=b<127:
        if not cur: start=i
        cur.append(b)
    else:
        if len(cur)>=2: mnames[mn[2]+start]=cur.decode('ascii')
        cur=bytearray()

cl=sec('__objc_classlist'); cld=d[cl[4]:cl[4]+cl[3]]
classes={}
for i in range(len(cld)//8):
    raw=struct.unpack_from('<Q',cld,i*8)[0]
    ctf=fo(dec(raw))
    if ctf is None: continue
    bits=struct.unpack_from('<Q',d,ctf+32)[0]
    rof=fo(dec(bits & ~0x7))
    if rof is None: continue
    nm=cstr(dec(struct.unpack_from('<Q',d,rof+24)[0]))
    if not nm: continue
    bm=dec(struct.unpack_from('<Q',d,rof+32)[0])
    classes[nm]={'ro':dec(bits&~0x7),'bm':bm}
print(f"类数: {len(classes)}")

TARGETS=['RCEntitlementInfo','RCEntitlementInfos','RCPurchases','RCPurchaserInfo','RCProductPaidPrice','RCSubscriptionInfo']
for t in TARGETS:
    if t not in classes:
        print(f"\n[!] {t} 不在 classlist 中"); continue
    c=classes[t]; bm=c['bm']
    bmf=fo(bm)
    print(f"\n{'='*90}\n📦 {t}  baseMethods={bm:#x} fo={bmf if bmf is None else hex(bmf)}")
    if bmf is None: continue
    for j in range(0, 96, 4):
        q=struct.unpack_from('<I',d,bmf+j)[0]
        print(f"   +{j:3d}: {q:#010x} ({q})")
    # 尝试解释
    ef,cnt=struct.unpack_from('<II',d,bmf)
    print(f"   -> entsize_flags={ef:#x} count={cnt}")
    for es_try in (12,16,24,32):
        if es_try==12: continue
    # 尝试：直接绝对指针 (name, types, imp)
    for j in range(min(cnt,6)):
        e=bmf+8+j*24
        if e+24>len(d): break
        s,t2,i2=struct.unpack_from('<QQQ',d,e)
        print(f"      abs[{j}] name={cstr(dec(s))!r} imp={dec(i2):#x}")
    # 尝试：relative
    for j in range(min(cnt,6)):
        e=bmf+8+j*12
        if e+12>len(d): break
        nr,tr,ir=struct.unpack_from('<iii',d,e)
        print(f"      rel[{j}] noff={nr} ioff={ir} -> name@slot+noff, imp@slot+8+ioff")
