#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Swift 方法表全量解析
遍历 __swift5_types 的每个 nominal type descriptor，扫描其 MethodDescriptor，
解析出 (mangled类名, mangled方法名, 实现地址) 全量清单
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
def cstr(va,ml=400):
    o=fo(va)
    if o is None: return None
    e=d.find(b'\x00',o,o+ml)
    return d[o:e].decode('utf-8','ignore') if e>0 else None
TEXT=[s for s in sections if s[1]=='__text'][0]
def is_code(va): return TEXT[2]<=va<TEXT[2]+TEXT[3]

def rel_ptr(slot, raw):
    """Swift RelativeDirectPointer"""
    v=raw & 0xFFFFFFFF
    if v & 0x80000000:
        o=fo(slot + (v & 0x7FFFFFFF))
        if o is None: return None
        return struct.unpack_from('<Q',d,o)[0]
    return (slot + struct.unpack('<i',struct.pack('<I',v))[0]) & 0xFFFFFFFFFFFFFFFF

ts=[s for s in sections if s[1]=='__swift5_types'][0]
descs=[]
for i in range(ts[3]//8):
    raw=struct.unpack_from('<I',d,ts[4]+i*8)[0]
    slot=ts[2]+i*8
    descs.append((slot + struct.unpack('<i',struct.pack('<I',raw))[0]) & 0xFFFFFFFFFFFFFFFF)

print("="*100); print("🧬 Swift 方法表全量解析"); print("="*100)
print(f"  描述符 {len(descs)} 个")

all_methods=[]
for A in descs:
    o=fo(A)
    if o is None: continue
    # 类名：+8 relptr
    cname=None
    for off_try in (8,):
        raw=struct.unpack_from('<I',d,o+off_try)[0]
        addr=rel_ptr(A+off_try, raw)
        s=cstr(addr) if addr else None
        if s and len(s)<300 and re.fullmatch(r'[\x20-\x7e]+',s):
            cname=s; break
    # 扫描 MethodDescriptor
    for start in range(32, 200, 4):
        p=o+start
        if p+8>len(d): break
        mflags, nent = struct.unpack_from('<II', d, p)
        if not (mflags & 0x80000000): continue
        n = mflags & 0x00FFFFFF
        if n==0 or n>300: continue
        # 校验：第一个 entry 的 Name 能解析成 mangled 名
        e0=p+8
        if e0+16>len(d): continue
        nrel,irel,f2 = struct.unpack_from('<iii', d, e0)
        slot_n = A+start+8
        naddr = rel_ptr(slot_n, nrel & 0xFFFFFFFF)
        if not naddr: continue
        nm = cstr(naddr)
        if not nm or len(nm)>250 or not re.fullmatch(r'[\x20-\x7e]+', nm): continue
        if not (nm.startswith('$s') or nm.startswith('_$s') or nm.startswith('s') or 'Reader' in nm or 'RevenueCat' in nm): continue
        # 解析全部 entry
        entries=[]
        ok=True
        for j in range(n):
            e=p+8+j*16
            if e+16>len(d): ok=False; break
            nr,ir,fl = struct.unpack_from('<iii', d, e)
            sn = A+start+8+j*16
            si = A+start+8+j*16+4
            na = rel_ptr(sn, nr & 0xFFFFFFFF)
            ia = rel_ptr(si, ir & 0xFFFFFFFF)
            if na is None or ia is None: ok=False; break
            n2 = cstr(na)
            if not n2: ok=False; break
            entries.append((n2, ia))
        if ok and entries:
            for n2, ia in entries:
                if is_code(ia):
                    all_methods.append({'cls':cname,'name':n2,'imp':ia})
            break

print(f"  解析出 Swift 方法: {len(all_methods)} 个")
# 去重
seen=set(); uniq=[]
for m in all_methods:
    k=(m['cls'],m['name'],m['imp'])
    if k in seen: continue
    seen.add(k); uniq.append(m)
print(f"  去重后: {len(uniq)} 个")

# 找目标
TARGETS=re.compile(r'(isVip|isSubscriptionActive|isSubscription|isTrial|isLocked|vip|member|'
                    r'premium|pro\b|unlock|purchase|subscribe|entitle|trial|expire|pay)',re.I)
print("\n【付费相关 Swift 方法】")
hits=[m for m in uniq if TARGETS.search(m['name'])]
print(f"  命中 {len(hits)} 个\n")
for m in sorted(hits,key=lambda x:x['imp'])[:80]:
    print(f"    {m['imp']:#012x}  {(m['cls'] or '?')[:40]:40s} {m['name'][:80]}")

# 查关键地址
for probe in (0x010053fe18,):
    own=[m for m in uniq if m['imp']==probe]
    print(f"\n  0x{probe:#x} 归属: {own}")

(WORK/'audit'/'26_swift_methods.json').write_text(json.dumps(
    [{'cls':m['cls'],'name':m['name'],'imp':hex(m['imp'])} for m in uniq],
    ensure_ascii=False,indent=2),encoding='utf-8')
print(f"\n[+] 保存 26_swift_methods.json")
