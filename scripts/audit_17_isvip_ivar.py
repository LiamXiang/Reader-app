#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
定位应用侧 isVip：解析 MJMembers 的 ivar list + 搜索 isVip 字符串位置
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
def dec(r): return (r & 0xFFFFFFFF)+0x100000000
def sec(n):
    for s in sections:
        if s[1]==n: return s

print("="*95); print("🔍 isVip 字符串全量定位"); print("="*95)
pat=b'isVip'
idx=0
locs=[]
while True:
    idx=d.find(pat,idx)
    if idx<0: break
    # 反查所属段
    where=None
    for seg,sect,addr,sz,offset in sections:
        if offset<=idx<offset+sz: where=f"{seg}.{sect}@{addr+(idx-offset):#x}"
    print(f"  fileoff={idx:#x}  {where}")
    locs.append((idx,where))
    idx+=1

print("\n"+"="*95); print("🔍 MJMembers ivar list 解析"); print("="*95)
# 找 MJMembers 的 class_ro
cl=sec('__objc_classlist'); cld=d[cl[4]:cl[4]+cl[3]]
for i in range(len(cld)//8):
    raw=struct.unpack_from('<Q',cld,i*8)[0]
    ctf=fo(dec(raw))
    if ctf is None: continue
    bits=struct.unpack_from('<Q',d,ctf+32)[0]
    rof=fo(dec(bits & ~0x7))
    if rof is None: continue
    nm=cstr(dec(struct.unpack_from('<Q',d,rof+24)[0]))
    if nm!='_TtC6Reader9MJMembers': continue
    ivars_va=dec(struct.unpack_from('<Q',d,rof+48)[0])
    print(f"  MJMembers class_ro@{dec(bits&~0x7):#x}  ivars={ivars_va:#x}")
    ivf=fo(ivars_va)
    if ivf is None:
        print("   ivars 不在段内"); break
    print(f"   ivar_list 前 64 字节:")
    for j in range(0,64,8):
        q=struct.unpack_from('<Q',d,ivf+j)[0]
        print(f"     +{j:2d}: {q:#018x} dec={dec(q):#x} str={cstr(dec(q))!r}")
    # ivar_list_t: entsize_and_flags(u32), count(u32), then ivar_t[]
    ef,cnt=struct.unpack_from('<II',d,ivf)
    print(f"   entsize={ef:#x} count={cnt}")
    es=ef & 0xFFFFFFFC
    if es==0: es=32
    for j in range(min(cnt,40)):
        e=ivf+8+j*es
        if e+es>len(d): break
        vals=struct.unpack_from('<'+('I'*(es//4)),d,e)
        # 找能解析成字符串的字段
        s=[]
        for v in vals:
            if isinstance(v,int):
                s.append(cstr(dec(v)) or dec(v))
        print(f"     ivar[{j}]: {vals} -> {s}")
    break

print("\n"+"="*95); print("🔍 Swift __swift5_types 调试"); print("="*95)
ts=sec('__swift5_types')
f=ts[4]
print(f"  __swift5_types vm={ts[2]:#x} size={ts[3]}")
for i in range(8):
    raw=struct.unpack_from('<I',d,f+i*8)[0]
    slot=ts[2]+i*8
    print(f"   [{i}] raw={raw:#010x}  slot+raw={slot+raw:#x}  str={cstr(slot+raw)!r}")
