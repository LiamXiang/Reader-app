#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
应用侧 Swift getter 精确定位
策略：MJMembers 的 Swift field descriptor 字段顺序 == ObjC ivar list 顺序
      → 按 Swift 类布局推算每个 Bool 属性的字节偏移
      → 全量扫描 "ldrb w0,[x0,#imm]; ret" getter
      → 用调用方所在模块区间判定归属（Reader 模块 = 0x1002xxxxx~0x100Axxxxx）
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
def dec(r): return (r & 0xFFFFFFFF)+0x100000000
TEXT=[s for s in sections if s[1]=='__text'][0]
txt=d[TEXT[4]:TEXT[4]+TEXT[3]]; tbase=TEXT[2]
RET=0xD65F03C0

# Reader 模块（应用自身 Swift 代码）大致区间：从 __text 中找出 Reader 类方法 IMP 分布
cls_all=json.loads((WORK/'audit'/'16_classes_full.json').read_text(encoding='utf-8'))
reader_imps=[]
for cn,ms in cls_all.items():
    if cn.startswith('_TtC6Reader'):
        for x in ms: reader_imps.append(int(x['imp'],16))
reader_imps.sort()
READER_LO=reader_imps[0] if reader_imps else 0x100200000
READER_HI=reader_imps[-1] if reader_imps else 0x100A00000
print(f"Reader 模块 IMP 区间: {READER_LO:#x} ~ {READER_HI:#x}  ({len(reader_imps)} 个)")

# ---- MJMembers ivar 顺序（来自 ObjC ivar list，已实证） ----
IVAR_ORDER=[('uuid',16),('revenuecatUserId',16),('productId',16),('latestPurchaseDate',8),
            ('expiredDate',16),('isSubscription',1),('isTrial',1),('isSubscriptionActive',1),
            ('noNetWorkCount',8),('illegalAccount',40)]
# 推算偏移：obj header 16 字节起
cur=16; layout=[]
for n,sz in IVAR_ORDER:
    if sz>=8: cur=(cur+7)//8*8
    layout.append((n,cur,sz)); cur+=sz
print("\nMJMembers 推算布局:")
for n,o,sz in layout: print(f"    {n:24s} offset={o:3d} size={sz}")

BOOL_OFF={n:o for n,o,sz in layout if sz==1}
print(f"\nBool 属性推算偏移: {BOOL_OFF}")

# ---- 扫描 getter ----
def find_getters(imm):
    hits=[]
    pat=struct.pack('<I', 0x39400000 | (imm<<10))
    i=0
    while True:
        i=txt.find(pat,i)
        if i<0: break
        if i%4==0 and i+8<=len(txt):
            ins=struct.unpack_from('<I',txt,i)[0]
            if (ins&0x1F)==0 and ((ins>>5)&0x1F)==0 and struct.unpack_from('<I',txt,i+4)[0]==RET:
                hits.append(tbase+i)
        i+=4
    return hits

# 预先建立 bl 目标索引
print("\n建立 bl 调用索引 (全量扫描 __text)...")
bl_targets={}
for j in range(0,len(txt)-4,4):
    ins=struct.unpack_from('<I',txt,j)[0]
    if (ins&0xFC000000)!=0x94000000: continue
    imm=ins&0x03FFFFFF
    if imm&0x02000000: imm-=0x04000000
    bl_targets.setdefault(tbase+j+imm*4,[]).append(tbase+j)

print("\n"+"="*100); print("🎯 应用层 Bool getter 候选（按 Reader 模块调用数排序）"); print("="*100)
results=[]
for name,imm in BOOL_OFF.items():
    gs=find_getters(imm)
    for g in gs:
        cs=bl_targets.get(g,[])
        app=[c for c in cs if READER_LO<=c<=READER_HI]
        results.append({'prop':name,'offset':imm,'getter':hex(g),
                        'callers_total':len(cs),'callers_app':len(app),
                        'app_callers':[hex(c) for c in app[:12]]})
        if cs:
            print(f"\n  ▸ {name} (offset {imm})  getter @{g:#012x}")
            print(f"      总调用 {len(cs)} / Reader 模块内 {len(app)}")
            for c in app[:10]:
                print(f"         <- {c:#012x}")
            for c in cs[:4]:
                if not (READER_LO<=c<=READER_HI):
                    print(f"         (外部) {c:#012x}")

# 额外：扫描所有偏移 <160 的 getter，找 Reader 模块调用最多的
print("\n"+"="*100); print("🔎 全偏移扫描：Reader 模块调用数 TOP 20"); print("="*100)
rank=[]
for imm in range(0,160):
    for g in find_getters(imm):
        cs=bl_targets.get(g,[])
        app=[c for c in cs if READER_LO<=c<=READER_HI]
        if len(app)>=3:
            rank.append((len(app),imm,g,app))
rank.sort(reverse=True)
for n,imm,g,app in rank[:20]:
    print(f"  offset {imm:3d}  getter {g:#012x}  Reader模块内调用 {n} 次   例: {[hex(x) for x in app[:5]]}")

(WORK/'audit'/'25_app_getters.json').write_text(json.dumps(
    {'bool_offsets':BOOL_OFF,'layout':[{'n':n,'o':o,'s':s} for n,o,s in layout],
     'candidates':results,'ranked':[{'calls':n,'offset':imm,'getter':hex(g),
        'app_callers':[hex(x) for x in a]} for n,imm,g,a in rank]},
    ensure_ascii=False,indent=2),encoding='utf-8')
print(f"\n[+] 保存 25_app_getters.json")
