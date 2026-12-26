#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
带调用解析的反汇编器 + 应用侧会员逻辑追踪
"""
import struct, re, json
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
def sec(n):
    for s in sections:
        if s[1]==n: return s
TEXT=sec('__text')

# 载入 selector->IMP 映射
m=json.load(open(AUD/'15_sel2imp_full.json',encoding='utf-8'))
imp2sel={}
for k,v in m.items():
    for h in v:
        imp2sel.setdefault(int(h,16),[]).append(k)

def disasm(va, n=40, annotate=True):
    o=fo(va); out=[]
    for i in range(n):
        if o is None or o+i*4+4>len(d): break
        ins=struct.unpack_from('<I',d,o+i*4)[0]
        pc=va+i*4
        t=f"{ins:#010x}"
        if ins==0xD65F03C0: t+="  ret"
        elif (ins & 0x7E000000)==0x34000000:
            imm=(ins>>5)&0x7FFFF
            if imm & 0x40000: imm-=0x80000
            t+=f"  cbz w{ins&0x1F}, {pc+imm*4:#x}"
        elif (ins & 0x7E000000)==0x35000000:
            imm=(ins>>5)&0x7FFFF
            if imm & 0x40000: imm-=0x80000
            t+=f"  cbnz w{ins&0x1F}, {pc+imm*4:#x}"
        elif (ins & 0x7E000000)==0x36000000:
            imm=(ins>>5)&0x7FFFF
            if imm & 0x40000: imm-=0x80000
            t+=f"  tbz w{ins&0x1F}, #{(ins>>19)&0x1F}, {pc+imm*4:#x}"
        elif (ins & 0x7E000000)==0x37000000:
            imm=(ins>>5)&0x7FFFF
            if imm & 0x40000: imm-=0x80000
            t+=f"  tbnz w{ins&0x1F}, #{(ins>>19)&0x1F}, {pc+imm*4:#x}"
        elif (ins & 0xFC000000)==0x94000000:
            imm=ins & 0x03FFFFFF
            if imm & 0x02000000: imm-=0x04000000
            tgt=pc+imm*4
            extra=''
            if annotate and tgt in imp2sel:
                extra='   ; '+' | '.join(imp2sel[tgt][:2])[:50]
            t+=f"  bl {tgt:#x}{extra}"
        elif (ins & 0xFC000000)==0x14000000:
            imm=ins & 0x03FFFFFF
            if imm & 0x02000000: imm-=0x04000000
            tgt=pc+imm*4
            extra=''
            if annotate and tgt in imp2sel:
                extra='   ; '+' | '.join(imp2sel[tgt][:2])[:50]
            t+=f"  b {tgt:#x}{extra}"
        elif (ins & 0xFF000000)==0x90000000:
            immlo=(ins>>29)&3; immhi=(ins>>5)&0x7FFFF
            imm=(immhi<<2)|immlo
            if imm & 0x100000: imm-=0x200000
            pg=(pc & ~0xFFF)+(imm<<12)
            t+=f"  adrp x{ins&0x1F}, {pg:#x}"
        elif (ins & 0xFFC00000)==0x91000000:
            t+=f"  add x{ins&0x1F}, x{(ins>>5)&0x1F}, #{(ins>>10)&0xFFF}"
        elif (ins & 0xFFC00000)==0xF9400000:
            t+=f"  ldr x{ins&0x1F}, [x{(ins>>5)&0x1F}, #{((ins>>10)&0xFFF)*8}]"
        elif (ins & 0xFFC00000)==0xB9400000:
            t+=f"  ldr w{ins&0x1F}, [x{(ins>>5)&0x1F}, #{((ins>>10)&0xFFF)*4}]"
        elif (ins & 0xFFC00000)==0x39400000:
            t+=f"  ldrb w{ins&0x1F}, [x{(ins>>5)&0x1F}, #{(ins>>10)&0xFFF}]"
        elif (ins & 0xFFC00000)==0x39000000:
            t+=f"  ldrb w{ins&0x1F}, [x{(ins>>5)&0x1F}, #{(ins>>10)&0xFFF}]"
        elif (ins & 0xFFC00000)==0xB9000000:
            t+=f"  str w{ins&0x1F}, [x{(ins>>5)&0x1F}, #{((ins>>10)&0xFFF)*4}]"
        elif (ins & 0xFFC00000)==0xF9000000:
            t+=f"  str x{ins&0x1F}, [x{(ins>>5)&0x1F}, #{((ins>>10)&0xFFF)*8}]"
        elif (ins & 0x7E000000)==0x12000000:
            t+=f"  mov w{ins&0x1F}, #{(ins>>5)&0xFFFF}"
        elif (ins & 0xFF800000)==0xD2800000:
            t+=f"  mov x{ins&0x1F}, #{(ins>>5)&0xFFFF}"
        elif (ins & 0xFFE00000)==0xAA000000:
            t+=f"  mov x{ins&0x1F}, x{(ins>>16)&0x1F}"
        elif (ins & 0x7FE00000)==0x2A000000:
            t+=f"  mov w{ins&0x1F}, w{(ins>>16)&0x1F}"
        elif (ins & 0xFFC00000)==0x91000000: pass
        elif (ins & 0xFF000000)==0xD1000000:
            t+=f"  sub sp, sp, #{(ins>>10)&0xFFF}"
        elif (ins & 0xFF000000)==0x91000000: pass
        elif (ins & 0xFFC00000)==0xF8400000:
            t+=f"  ldr x{ins&0x1F}, [x{(ins>>5)&0x1F}, #{(ins>>10)&0xFFF}]!"
        elif (ins & 0xFFC00000)==0xF8400400:
            t+=f"  ldr x{ins&0x1F}, [x{(ins>>5)&0x1F}, #{(ins>>10)&0xFFF}]!"
        elif (ins & 0xFFC00000)==0xF8C00000:
            t+=f"  ldr x{ins&0x1F}, [x{(ins>>5)&0x1F}, #{(ins>>10)&0xFFF}]"
        out.append((pc,ins,t))
    return out

TARGETS=[
    (0x1004079bc,'-[MJMoreViewController reloadMembersStatus]'),
    (0x0101848928,'-[RCEntitlementInfo isActive]'),
    (0x0101847490,'-[RCEntitlementInfo isActiveInAnyEnvironment]'),
    (0x010164fb24,'-[RCSubscriptionInfo isActive]'),
    (0x010163d5e4,'-[RCCustomerInfo entitlements]'),
    (0x010163d610,'-[RCCustomerInfo activeSubscriptions]'),
]
print("="*110); print("🔬 带调用标注的反汇编"); print("="*110)
for va,name in TARGETS:
    print(f"\n{'━'*110}\n📍 {name}   @{va:#012x}")
    for a,i,t in disasm(va,26):
        print(f"   {a:#012x}: {t}")
