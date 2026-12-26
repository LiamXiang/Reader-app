#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
反汇编 + XREF 分析
1. 反汇编关键 patch 目标 (ARM64)
2. 对产品ID/权益ID字符串做交叉引用，定位应用自身的会员判断代码
"""
import struct, re, json
from pathlib import Path

WORK=Path(r"C:\Users\xingyouchu\WorkBuddy\2026-12-26-19-02-01\work")
BIN=WORK/'extract'/'Payload'/'Reader.app'/'Reader'
OUT=WORK/'audit'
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
def cstr(va,ml=300):
    o=fo(va)
    if o is None: return None
    e=d.find(b'\x00',o,o+ml)
    return d[o:e].decode('utf-8','ignore') if e>0 else None
def dec(r): return (r & 0xFFFFFFFF)+0x100000000
TEXT=[s for s in sections if s[1]=='__text'][0]

# ---------- 最小 ARM64 反汇编器 ----------
REGS=['x0','x1','x2','x3','x4','x5','x6','x7','x8','x9','x10','x11','x12','x13','x14','x15',
      'x16','x17','x18','x19','x20','x21','x22','x23','x24','x25','x26','x27','x28',
      'x29','x30','xzr','sp','w0','w1','w2','w3','w4','w5','w6','w7','w8','w9','w10','w11','w12',
      'w13','w14','w15','w16','w17','w18','w19','w20','w21','w22','w23','w24','w25','w26','w27','w28']

def disasm(va, n=24):
    o=fo(va)
    out=[]
    for i in range(n):
        if o is None or o+i*4+4>len(d): break
        ins=struct.unpack_from('<I',d,o+i*4)[0]
        txt=f"{ins:#010x}"
        # ret
        if ins==0xD65F03C0: txt+="  ret"
        elif ins==0xD65F03C0: txt+="  ret"
        # mov w0,#1 / mov w0,#0
        elif (ins & 0x7FE0FFE0)==0x52800000:
            imm=(ins>>5)&0xFFFF; txt+=f"  mov w0, #{imm}"
        elif (ins & 0x7FE0FFE0)==0x52800000: pass
        elif (ins & 0xFF800000)==0xD2800000:
            imm=(ins>>5)&0xFFFF; rd=ins&0x1F; txt+=f"  mov x{rd}, #{imm}"
        elif (ins & 0xFFC00000)==0xF9400000:
            imm=(ins>>10)&0xFFF; rt=ins&0x1F; rn=(ins>>5)&0x1F
            txt+=f"  ldr x{rt}, [x{rn}, #{imm*8}]"
        elif (ins & 0xFFC00000)==0xB9400000:
            imm=(ins>>10)&0xFFF; rt=ins&0x1F; rn=(ins>>5)&0x1F
            txt+=f"  ldr w{rt}, [x{rn}, #{imm*4}]"
        elif (ins & 0xFFC00000)==0x39400000 or (ins & 0xFFC00000)==0x39000000:
            imm=(ins>>10)&0xFFF; rt=ins&0x1F; rn=(ins>>5)&0x1F
            txt+=f"  ldrb w{rt}, [x{rn}, #{imm}]"
        elif (ins & 0xFF000000)==0xD1000000:
            imm=(ins>>10)&0xFFF; rn=(ins>>5)&0x1F; rt=ins&0x1F
            txt+=f"  sub sp, sp, #{imm}"
        elif (ins & 0xFFC00000)==0xA9000000:
            imm=(ins>>10)&0xFFF; rt=ins&0x1F; rn=(ins>>5)&0x1F
            txt+=f"  stp x{rt}, x{rt}, [x{rn}, #{imm*8}]"
        elif (ins & 0xFC000000)==0x14000000:
            imm=ins & 0x03FFFFFF
            if imm & 0x02000000: imm-=0x04000000
            txt+=f"  b {va+i*4+imm*4:#x}"
        elif (ins & 0xFF000000)==0x54000000:
            imm=(ins>>5)&0x7FFFF
            if imm & 0x40000: imm-=0x80000
            txt+=f"  b.{'cond'} {va+i*4+imm*4:#x}"
        elif (ins & 0x7E000000)==0x34000000:
            imm=(ins>>5)&0x7FFFF
            if imm & 0x40000: imm-=0x80000
            txt+=f"  cbz w{ins&0x1F}, {va+i*4+imm*4:#x}"
        elif (ins & 0x7E000000)==0x35000000:
            imm=(ins>>5)&0x7FFFF
            if imm & 0x40000: imm-=0x80000
            txt+=f"  cbnz w{ins&0x1F}, {va+i*4+imm*4:#x}"
        elif (ins & 0xFFC00000)==0x91000000:
            imm=(ins>>10)&0xFFF; rt=ins&0x1F; rn=(ins>>5)&0x1F
            txt+=f"  add x{rt}, x{rn}, #{imm}"
        elif (ins & 0xFFC00000)==0xD1000400:
            imm=(ins>>10)&0xFFF; rn=(ins>>5)&0x1F
            txt+=f"  sub sp, sp, #{imm}"
        elif (ins & 0xFF000000)==0x90000000:
            imm=ins & 0x00FFFFFF
            txt+=f"  adrp x0, ..."
        else:
            txt+="  ?"
        out.append((va+i*4, ins, txt))
    return out

TARGETS=[
    (0x0101848928, '-[RCEntitlementInfo isActive]'),
    (0x0101847490, '-[RCEntitlementInfo isActiveInAnyEnvironment]'),
    (0x01018473d4, '-[RCEntitlementInfo isActiveInCurrentEnvironment]'),
    (0x010164fb24, '-[RCSubscriptionInfo isActive]'),
    (0x010164fb50, '-[RCSubscriptionInfo willRenew]'),
    (0x101c9dffc, '-[UMInnerRemoteConfig unlockModel]'),
    (0x1003cd080, '-[MJPurchasesController restorePurchases]'),
    (0x1003cbee8, '-[MJPurchasesController syncCloudKitRevenuecatIDSuccess]'),
    (0x1003cbebc, '-[MJPurchasesController memberUpdated]'),
]
print("="*100); print("🔬 关键目标反汇编"); print("="*100)
for va,name in TARGETS:
    print(f"\n{'─'*100}\n📍 {name}   @{va:#012x}")
    for a,i,t in disasm(va,16):
        print(f"   {a:#012x}: {t}")

# ---------- XREF：产品ID / 权益ID ----------
print("\n"+"="*100); print("🔗 产品ID/权益ID 字符串交叉引用"); print("="*100)
cs=[s for s in sections if s[1]=='__cstring'][0]
blob=d[cs[4]:cs[4]+cs[3]]
strings={}
cur=bytearray();st=0
for i,b in enumerate(blob):
    if 32<=b<127:
        if not cur: st=i
        cur.append(b)
    else:
        if len(cur)>=3: strings[cs[2]+st]=cur.decode('ascii')
        cur=bytearray()
KEYS=['reader.lifetime.pro','reader.lifetimeFamily.pro','com.reader.autoRenewableYearly',
      's2.1-pro-free','/v1.0/user/getVipInfo','/business/v1.0/vip/feature/list',
      '/business/v1.0/vip/feature/trial','you_have_lifetime']
xrefs={}
for k in KEYS:
    addr=None
    for a,s in strings.items():
        if s==k: addr=a; break
    if addr is None:
        print(f"\n  [!] 未找到: {k}"); continue
    print(f"\n  🔗 {k!r} @ {addr:#012x}")
    # ARM64 ADRP+ADD/LDR 引用扫描
    # adrp: bits 31=1, immlo 30:29, immhi 23:5 ; page = (pc & ~0xFFF) + (immhi:immlo << 12) sign-extended
    found=[]
    txt=d[TEXT[4]:TEXT[4]+TEXT[3]]
    tbase=TEXT[2]
    i=0
    while True:
        i=txt.find(b'\x00',0)  # noop
        break
    # 用扫描：找 adrp 目标 == addr>>12
    page=addr & ~0xFFF
    for off in range(0, len(txt)-4, 4):
        ins=struct.unpack_from('<I',txt,off)[0]
        if (ins & 0x9F000000)!=0x90000000: continue
        immlo=(ins>>29)&3; immhi=(ins>>5)&0x7FFFF
        imm=(immhi<<2)|immlo
        if imm & 0x100000: imm-=0x200000
        pc=tbase+off
        pg=(pc & ~0xFFF) + (imm<<12)
        if pg!=page: continue
        rd=ins&0x1F
        # 看后续 4 条指令里是否有 add/ldr 带 addr 低 12 位
        for k2 in range(1,6):
            if off+k2*4+4>len(txt): break
            i2=struct.unpack_from('<I',txt,off+k2*4)[0]
            if (i2 & 0xFFC00000)==0x91000000 and (i2&0x1F)==rd:
                imm2=(i2>>10)&0xFFF
                if (page+imm2)==addr:
                    found.append(pc)
            if (i2 & 0xFFC00000)==0xF9400000 and (i2&0x1F)==rd:
                pass
        if found and pc not in found:
            found.append(pc)
    for f in sorted(set(found)):
        print(f"      xref @ {f:#012x}")
    xrefs[k]=[hex(x) for x in sorted(set(found))]

(OUT/'18_xrefs.json').write_text(json.dumps(xrefs,ensure_ascii=False,indent=2),encoding='utf-8')
print(f"\n[+] 保存 18_xrefs.json")
