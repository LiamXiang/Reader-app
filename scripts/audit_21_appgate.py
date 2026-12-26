#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
定位并 patch 应用侧 isSubscriptionActive getter
方法：扫描 __text 中所有 "ldrb w0,[x0,#imm] ; ret" 形态的 8 字节 getter，
      再用调用方（app 会员逻辑区域）交叉验证
"""
import struct, json, hashlib, re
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
TEXT=[s for s in sections if s[1]=='__text'][0]
txt=d[TEXT[4]:TEXT[4]+TEXT[3]]
tbase=TEXT[2]

print("="*100); print("🔬 扫描 Bool getter 形态: ldrb w0,[x0,#imm] ; ret"); print("="*100)
RET=0xD65F03C0
getters={}
for i in range(0, len(txt)-8, 4):
    ins=struct.unpack_from('<I',txt,i)[0]
    if (ins & 0xFFC003E0)!=0x39400000: continue   # ldrb w0,[x0,#imm]
    if ins & 0x1F: continue                      # Rt must be 0
    if ((ins>>5)&0x1F)!=0: continue              # Rn must be 0 (x0)
    if struct.unpack_from('<I',txt,i+4)[0]!=RET: continue
    imm=(ins>>10)&0xFFF
    getters.setdefault(imm,[]).append(tbase+i)
print(f"  找到 getter 形态: {sum(len(v) for v in getters.values())} 个，涉及 {len(getters)} 个不同偏移")
print(f"  偏移 < 128 的:")
for imm in sorted(getters):
    if imm<128:
        print(f"    offset {imm:3d} -> {len(getters[imm])} 个: {[hex(x) for x in getters[imm][:6]]}")

# MJMembers 候选 ivar 偏移（按 8 字节对齐布局推算）
CAND=[64,65,66,67,68,69,70,71,72,73,74,75,76,77,78,79,80]
print(f"\n[*] 候选 isSubscriptionActive 偏移: {CAND}")

# 交叉验证：这些 getter 是否被 app 会员逻辑区域调用
# app 会员逻辑区域: MJPurchasesController(0x1003cb000-0x1003d8000), MJMoreViewController(0x100400000-0x100410000)
REGIONS=[(0x1003c0000,0x1003e0000,'MJPurchasesController区'),
         (0x100400000,0x100420000,'MJMoreViewController区'),
         (0x1003d0000,0x100400000,'Reader会员UI区')]
print(f"\n[*] 交叉验证调用方:")
best=[]
for imm in CAND:
    for g in getters.get(imm,[]):
        callers=[]
        # 在各区域内找 bl g
        for rs,re_,rname in REGIONS:
            ro=fo(rs)
            if ro is None: continue
            rend=fo(re_)
            if rend is None: continue
            seg=txt[ro-(TEXT[4]):rend-(TEXT[4])]
            base=rs
            for j in range(0, len(seg)-4, 4):
                ins2=struct.unpack_from('<I',seg,j)[0]
                if (ins2 & 0xFC000000)!=0x94000000: continue
                imm2=ins2 & 0x03FFFFFF
                if imm2 & 0x02000000: imm2-=0x04000000
                tgt=base+j+imm2*4
                if tgt==g:
                    callers.append((base+j, rname))
        if callers:
            print(f"    offset {imm:3d}  getter@{g:#012x}  <- 调用方 {len(callers)} 处")
            for c in callers[:6]:
                print(f"         {c[0]:#012x}  ({c[1]})")
            best.append((imm,g,callers))

(OUTF:=AUD/'20_bool_getters.json').write_text(json.dumps(
    {'getters_by_offset':{str(k):[hex(x) for x in v] for k,v in getters.items() if k<128},
     'cross_validated':[{'offset':b[0],'getter':hex(b[1]),'callers':[hex(c[0]) for c in b[2]]} for b in best]},
    ensure_ascii=False,indent=2),encoding='utf-8')
print(f"\n[+] 保存 20_bool_getters.json")
