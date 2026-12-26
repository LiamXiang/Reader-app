#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
求解 __objc_methlist 的相对指针基准地址
方法：对多个 method entry，求解恒定 base 使 base+offset 落在 __objc_methname 内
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
def cstr(va,ml=200):
    o=fo(va)
    if o is None: return None
    e=d.find(b'\x00',o,o+ml)
    return d[o:e].decode('utf-8','ignore') if e>0 else None
def sec(n):
    for s in sections:
        if s[1]==n: return s

# methname 地址集合
mn=sec('__objc_methname')
mnames={}; cur=bytearray(); start=0
for i,b in enumerate(d[mn[4]:mn[4]+mn[3]]):
    if 32<=b<127:
        if not cur: start=i
        cur.append(b)
    else:
        if len(cur)>=2: mnames[mn[2]+start]=cur.decode('ascii')
        cur=bytearray()
maddrs=set(mnames.keys())
print(f"methname 条目: {len(maddrs)}, 段范围 {hex(mn[2])}..{hex(mn[2]+mn[3])}")

ml=sec('__objc_methlist'); base_va=ml[2]; f=ml[4]
# 解析前 200 个 method_list entry
entries=[]
pos=f
for k in range(200):
    ef,cnt=struct.unpack_from('<II',d,pos)
    es=ef & 0xFFFFFFFC
    if es!=12 or cnt==0 or cnt>500: break
    for j in range(cnt):
        e=pos+8+j*12
        n_off,t_off,i_off=struct.unpack_from('<iii',d,e)
        slot=base_va+(e-f)
        entries.append({'slot':slot,'name':n_off,'types':t_off,'imp':i_off})
    pos += ((8+cnt*12+7)//8)*8
print(f"解析 entry 数: {len(entries)}")

# 求解 base: base + name_off ∈ maddrs
# 取 name_off 最大的前 3 个 entry 交集
sample=sorted(entries,key=lambda e:-abs(e['name']))[:4]
cands=None
for e in sample:
    s=set()
    for m in maddrs:
        b=m-e['name']
        s.add(b)
    cands = s if cands is None else (cands & s)
print(f"候选 base 数量: {len(cands) if cands is not None else 0}")
if cands:
    print("候选 base (前 10):", [hex(x) for x in sorted(cands)[:10]])
    # 选一个验证
    for cand in sorted(cands)[:5]:
        ok=0
        for e in entries[:50]:
            nm=mnames.get(cand+e['name'])
            if nm: ok+=1
        print(f"  base={cand:#x} -> 前50个中 {ok} 个 name 可解析")
        if ok>30:
            print(f"  ★ 采纳 base = {cand:#x}")
            for e in entries[:15]:
                nm=mnames.get(cand+e['name'])
                imp = cand+8+e['imp'] if e['imp']>0 else None
                print(f"     name={nm!r:40s} imp={imp if imp is None else hex(imp)}")
            break
