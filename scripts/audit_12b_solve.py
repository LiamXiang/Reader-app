#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""求解 __objc_methlist 相对指针 base"""
import struct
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
def cstr(va,ml=200):
    o=fo(va)
    if o is None: return None
    e=d.find(b'\x00',o,o+ml)
    return d[o:e].decode('utf-8','ignore') if e>0 else None

mn=[s for s in sections if s[1]=='__objc_methname'][0]
mnames={};cur=bytearray();start=0
for i,b in enumerate(d[mn[4]:mn[4]+mn[3]]):
    if 32<=b<127:
        if not cur: start=i
        cur.append(b)
    else:
        if len(cur)>=2: mnames[mn[2]+start]=cur.decode('ascii')
        cur=bytearray()
maddrs=set(mnames.keys())
print(f"methname: {len(maddrs)} 条")

mls=[s for s in sections if s[1]=='__objc_methlist'][0]
bva,f=mls[2],mls[4]
print(f"methlist: vm={bva:#x} fo={f:#x} size={mls[3]}")

entries=[]
pos=f
for k in range(300):
    ef,cnt=struct.unpack_from('<II',d,pos)
    es=ef & 0x7FFFFFFC
    if k<3: print(f"  list[{k}] ef={ef:#x} es={es} cnt={cnt} @fo={pos:#x}")
    if es!=12 or cnt==0 or cnt>500: break
    for j in range(cnt):
        e=pos+8+j*12
        n_off,t_off,i_off=struct.unpack_from('<iii',d,e)
        entries.append({'slot':bva+(e-f),'name':n_off,'types':t_off,'imp':i_off})
    pos += ((8+cnt*12+7)//8)*8
print(f"entries: {len(entries)}")

if entries:
    # 求解 base
    cand=None
    for e in sorted(entries,key=lambda x:-abs(x['name']))[:5]:
        s={m-e['name'] for m in maddrs}
        cand = s if cand is None else (cand & s)
    print(f"候选 base: {len(cand)}")
    best=None
    for c in sorted(cand):
        ok=sum(1 for e in entries[:80] if mnames.get(c+e['name']))
        if best is None or ok>best[1]: best=(c,ok)
        if ok>60:
            print(f"  ★ base={c:#x} 命中 {ok}/80")
            break
    if best:
        c=best[0]; print(f"  最佳 base={c:#x} 命中 {best[1]}/80")
        for e in entries[:12]:
            print(f"    name={mnames.get(c+e['name'])!r:36s} imp={c+8+e['imp']:#x} (off={e['imp']})")
