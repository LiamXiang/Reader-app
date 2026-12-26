#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""精确定位 isVip getter 与所属类"""
import re, json, struct
from pathlib import Path
WORK=Path(r"C:\Users\xingyouchu\WorkBuddy\2026-12-26-19-02-01\work")
BIN=WORK/"extract"/"Payload"/"Reader.app"/"Reader"
d=BIN.read_bytes()

# --- 1. 符号表中所有含 isVip / Members 的符号 ---
off=32
nc=struct.unpack_from('<I',d,16)[0]
syms=[]
for _ in range(nc):
    cmd,csz=struct.unpack_from('<II',d,off)
    if cmd==0x02:
        symoff,nsyms,stroff,strsize=struct.unpack_from('<IIII',d,off+8)
        for i in range(nsyms):
            so=symoff+i*16
            if so+16>len(d): break
            ns,nt,nsect,ndesc,nval=struct.unpack_from('<IBBHQ',d,so)
            if ns==0 or ns>=strsize: continue
            e=d.find(b'\x00',stroff+ns,stroff+strsize)
            if e<0: continue
            nm=d[stroff+ns:e].decode('utf-8','ignore')
            syms.append((nm,nt,nsect,nval))
    off+=csz
print("="*95); print("【A】符号表中 isVip / Members / Purchases 相关"); print("="*95)
pats=['isVip','MJMembers','PurchasesController','VIPScope','Entitlement']
seen=set()
for nm,nt,nsect,nval in syms:
    if any(p in nm for p in pats) and nm not in seen:
        seen.add(nm)
        print(f"  addr={nval:#012x} type={nt:#04x} sect={nsect}  {nm}")

print()
print("="*95); print("【B】$s6Reader* 符号统计（有无真实地址）"); print("="*95)
rs=[s for s in syms if s[0].startswith('$s6Reader')]
print(f"  Reader 模块符号总数: {len(rs)}")
withaddr=[s for s in rs if s[3]!=0]
print(f"  其中 addr!=0: {len(withaddr)}")
for nm,nt,nsect,nval in withaddr[:60]:
    print(f"    {nval:#012x}  {nm[:120]}")
# 类型分布
from collections import Counter
print("  type 分布:", Counter(f"{s[1]:#04x}" for s in rs).most_common(8))

# --- 2. 找 field descriptor 所属类名 ---
print()
print("="*95); print("【C】isVip 字段描述符 -> 所属类"); print("="*95)
# 定位 __swift5_fieldmd
off=32; fmd=None
for _ in range(nc):
    cmd,csz=struct.unpack_from('<II',d,off)
    if cmd==0x19:
        ns=struct.unpack_from('<I',d,off+64)[0]; so=off+72
        for i in range(ns):
            sect=d[so:so+16].split(b'\x00')[0].decode('ascii','ignore')
            seg=d[so+16:so+32].split(b'\x00')[0].decode('ascii','ignore')
            addr,size,offset=struct.unpack_from('<QQI',d,so+32)
            if sect=='__swift5_fieldmd': fmd=(addr,size,offset)
            so+=80
    off+=csz
base,size,foff=fmd
blob=d[foff:foff+size]

def relptr_decode(slot_va, rel):
    """Swift RelativeDirectPointer"""
    if rel & 0x80000000:   # indirect
        return None
    return slot_va + rel

def cstr(va):
    for s_ in range(len(d)):
        pass
    # 找所属段
    return None

# 直接顺序遍历找 isVip
off2=0
while off2+16<=len(blob):
    kind,recsize,numf=struct.unpack_from('<HHI',blob,off2+8)
    if kind>3 or recsize==0 or numf==0 or numf>4096 or recsize<12 or recsize%4:
        off2+=4; continue
    fbase=off2+16
    if fbase+numf*recsize>len(blob): off2+=4; continue
    for i in range(numf):
        f2=fbase+i*recsize
        mrel,frel=struct.unpack_from('<ii',blob,f2+4)
        fname_va=base+f2+8+frel
        # 取字符串
        # 简易：直接搜
        pass
    off2=fbase+numf*recsize

# 用 section 表找 cstring
sections=[]
off=32
for _ in range(nc):
    cmd,csz=struct.unpack_from('<II',d,off)
    if cmd==0x19:
        ns=struct.unpack_from('<I',d,off+64)[0]; so=off+72
        for i in range(ns):
            sect=d[so:so+16].split(b'\x00')[0].decode('ascii','ignore')
            seg=d[so+16:so+32].split(b'\x00')[0].decode('ascii','ignore')
            addr,sz,offset=struct.unpack_from('<QQI',d,so+32)
            sections.append((seg,sect,addr,sz,offset))
            so+=80
    off+=csz
def cstr2(va):
    for seg,sect,addr,sz,offset in sections:
        if addr<=va<addr+sz:
            o=offset+(va-addr); e=d.find(b'\x00',o); return d[o:e].decode('utf-8','ignore')
    return None

# 重新遍历，这次用 cstr2
print("  顺序遍历 field descriptor，定位 isVip 所属类型:")
off2=0; total=0
while off2+16<=len(blob):
    kind,recsize,numf=struct.unpack_from('<HHI',blob,off2+8)
    if kind>3 or recsize==0 or numf==0 or numf>4096 or recsize<12 or recsize%4:
        off2+=4; continue
    fbase=off2+16
    if fbase+numf*recsize>len(blob): off2+=4; continue
    # 类名 = field descriptor 的 mangledTypeName
    cls_rel=struct.unpack_from('<i',blob,off2)[0]
    cls_name=cstr2(base+off2+cls_rel)
    for i in range(numf):
        f2=fbase+i*recsize
        mrel,frel=struct.unpack_from('<ii',blob,f2+4)
        fname=cstr2(base+f2+8+frel)
        if fname in ('isVip',):
            mtype=cstr2(base+f2+4+mrel)
            print(f"    ★ 字段 '{fname}' 类型={mtype}")
            print(f"      所属类 mangled: {cls_name}")
            print(f"      field descriptor @{base+off2:#x}")
            print(f"      flags={struct.unpack_from('<H',blob,f2)[0]:#x}  fieldRecordSize={recsize}")
            total+=1
    off2=fbase+numf*recsize
print(f"  共定位 {total} 处 isVip")

# --- 3. 找 mangled getter 符号名 ---
print()
print("="*95); print("【D】推导 isVip getter 的 mangled 名并在符号表/字符串中查找"); print("="*95)
# 从类名反推:  cls_name 形如 $s6Reader9MJMembersC
m=re.match(r'\$s(\d+)([A-Za-z_][A-Za-z0-9_]*)', cls_name or '')
if m:
    mod=m.group(2); print(f"  模块: {mod}")
    for cn in re.findall(r'\d+([A-Z][A-Za-z0-9_]*)', cls_name or ''):
        getter=f"$s{len(mod)}{mod}{len(cn)}{cn}5isVipSivg"
        setter=f"$s{len(mod)}{mod}{len(cn)}{cn}5isVipSivs_"
        print(f"    候选 getter: {getter}")
        print(f"    候选 setter: {setter}")
        for cand in (getter,setter):
            idx=d.find(cand.encode())
            if idx>=0:
                print(f"      ✓ 二进制中找到 @fileoff {idx:#x}")
            else:
                print(f"      ✗ 未找到")

# 通用：搜索符号表中所有 *isVip* 名字（不限 mangled）
print()
print("  符号表中所有含 'isVip' 的条目:")
for nm,nt,nsect,nval in syms:
    if 'isVip' in nm:
        print(f"    addr={nval:#012x} type={nt:#04x}  {nm}")
