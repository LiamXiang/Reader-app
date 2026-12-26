#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
解码 MJMembers ivar 偏移 -> 定位 isSubscriptionActive getter -> patch
"""
import struct, json
from pathlib import Path
WORK=Path(r"C:\Users\xingyouchu\WorkBuddy\2026-12-26-19-02-01\work")
BIN=WORK/'extract'/'Payload'/'Reader.app'/'Reader'
AUD=WORK/'audit'
d=BIN.read_bytes()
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
TEXT=sec('__text'); txt=d[TEXT[4]:TEXT[4]+TEXT[3]]; tbase=TEXT[2]

# MJMembers ivars
IVARS_VA=0x10255ad48
f=fo(IVARS_VA)
ef,cnt=struct.unpack_from('<II',d,f)
es=ef & 0xFFFFFFFC
print("="*100); print("🧩 MJMembers ivar 偏移解码"); print("="*100)
print(f"  ivar_list entsize={es} count={cnt}")
ivars=[]
for j in range(cnt):
    e=f+8+j*es
    vals=struct.unpack_from('<'+('I'*(es//4)), d, e)
    name_ptr=dec(vals[2]); type_ptr=dec(vals[4])
    off_ptr=dec(vals[0])
    name=cstr(name_ptr); typ=cstr(type_ptr)
    # 读偏移值（4 字节 int32）
    of=fo(off_ptr)
    ivoff=None
    if of is not None:
        ivoff=struct.unpack_from('<i', d, of)[0]
    align=vals[6]; size=vals[7]
    ivars.append({'name':name,'type':typ,'offset':ivoff,'align':align,'size':size,
                  'off_ptr':hex(off_ptr)})
    print(f"  [{j}] {name:24s} offset={ivoff!s:>6}  align={align} size={size}  type={typ!r}")

# 候选 isSubscriptionActive
tgt=[x for x in ivars if x['name']=='isSubscriptionActive']
print(f"\n  isSubscriptionActive: {tgt}")

# 扫描 getter：ldrb w0,[x0,#imm] ; ret
RET=0xD65F03C0
def find_getter(imm):
    hits=[]
    pat=struct.pack('<I', 0x39400000 | (imm<<10))
    i=0
    while True:
        i=txt.find(pat,i)
        if i<0: break
        if i%4==0 and i+8<=len(txt) and struct.unpack_from('<I',txt,i+4)[0]==RET:
            # Rn must be 0, Rt must be 0
            ins=struct.unpack_from('<I',txt,i)[0]
            if (ins&0x1F)==0 and ((ins>>5)&0x1F)==0:
                hits.append(tbase+i)
        i+=4
    return hits

if tgt:
    imm=tgt[0]['offset']
    print(f"\n[*] 在 offset={imm} 上搜索 getter ...")
    gs=find_getter(imm)
    print(f"    命中 {len(gs)} 个: {[hex(x) for x in gs[:10]]}")

    # 交叉验证：谁调用它
    if gs:
        gset=set(gs)
        callers={}
        for j in range(0, len(txt)-4, 4):
            ins=struct.unpack_from('<I',txt,j)[0]
            if (ins & 0xFC000000)!=0x94000000: continue
            imm2=ins & 0x03FFFFFF
            if imm2 & 0x02000000: imm2-=0x04000000
            t=tbase+j+imm2*4
            if t in gset:
                callers.setdefault(t,[]).append(tbase+j)
        print(f"    调用方统计:")
        for g,cs in callers.items():
            print(f"      getter {g:#012x} <- {len(cs)} 处: {[hex(x) for x in cs[:8]]}")
        (AUD/'21_isSubscriptionActive.json').write_text(json.dumps(
            {'ivars':ivars,'offset':imm,'getters':[hex(x) for x in gs],
             'callers':{hex(k):[hex(x) for x in v] for k,v in callers.items()}},
            ensure_ascii=False,indent=2),encoding='utf-8')
        print(f"\n[+] 保存 21_isSubscriptionActive.json")
