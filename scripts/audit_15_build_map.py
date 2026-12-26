#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
完整 selector->IMP 映射构建（解码规则已破解）
relative method list:
  +8  : name_off  -> (slot+off) 处存放绝对指针 -> 指向选择器名字符串
  +12 : imp_off   -> (slot+off) 处存放绝对指针 -> __text 中的实现地址
  +16 : types_off -> (slot+off) 直接是类型编码字符串
"""
import struct, re, json, sys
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
def sec(n):
    for s in sections:
        if s[1]==n: return s
def sect_of(va):
    for seg,sect,addr,sz,offset in sections:
        if addr<=va<addr+sz: return f"{seg}.{sect}"
    return None

TEXT = sec('__text')
def is_code(va): return TEXT[2]<=va<TEXT[2]+TEXT[3]

def parse_list(bm_va):
    """解析一个 method_list_t（relative 格式）"""
    res=[]
    f=fo(bm_va)
    if f is None: return res
    ef,cnt=struct.unpack_from('<II',d,f)
    es=ef & 0x7FFFFFFC
    if es!=12 or cnt==0 or cnt>2000: return res
    for j in range(cnt):
        e=f+8+j*12
        if e+12>len(d): break
        nr,f1,f2=struct.unpack_from('<iii',d,e)
        slot_n=bm_va+8+j*12
        slot_1=bm_va+12+j*12
        slot_2=bm_va+16+j*12
        # field0 = name (间接: slot+off 处存绝对指针 -> 字符串)
        name=None
        na=slot_n+nr
        nf=fo(na)
        if nf is not None:
            p=dec(struct.unpack_from('<Q',d,nf)[0])
            name=cstr(p)
            if not name or len(name)>160: name=cstr(na)
        # field1 = types (直接: 类型编码字符串)
        typ=None
        ta=slot_1+f1
        if fo(ta) is not None: typ=cstr(ta)
        # field2 = imp (直接: __text 中的代码地址)
        imp=None
        ia=slot_2+f2
        if is_code(ia): imp=ia
        if name and imp:
            res.append({'name':name,'imp':imp,'types':typ})
    return res

# 遍历所有类
cl=sec('__objc_classlist'); cld=d[cl[4]:cl[4]+cl[3]]
classes={}
for i in range(len(cld)//8):
    raw=struct.unpack_from('<Q',cld,i*8)[0]
    ctf=fo(dec(raw))
    if ctf is None: continue
    bits=struct.unpack_from('<Q',d,ctf+32)[0]
    rof=fo(dec(bits & ~0x7))
    if rof is None: continue
    nm=cstr(dec(struct.unpack_from('<Q',d,rof+24)[0]))
    if not nm: continue
    bm=dec(struct.unpack_from('<Q',d,rof+32)[0])
    ms=parse_list(bm)
    if nm not in classes or len(ms)>len(classes[nm]):
        classes[nm]={'methods':ms,'bm':bm}

sel2imp={}; imp2cls={}
for nm,c in classes.items():
    for m in c['methods']:
        sel2imp.setdefault(m['name'],set()).add(m['imp'])
        imp2cls.setdefault(m['imp'],set()).add(nm)
tot=sum(len(v['methods']) for v in classes.values())
print(f"类数={len(classes)}  方法总数={tot}  唯一selector={len(sel2imp)}")

# 保存
(OUT/'15_sel2imp_full.json').write_text(json.dumps(
  {k:sorted(hex(x) for x in v) for k,v in sel2imp.items()},ensure_ascii=False,indent=2),encoding='utf-8')
(OUT/'16_classes_full.json').write_text(json.dumps(
  {k:[{'sel':m['name'],'imp':hex(m['imp']),'types':m['types']} for m in v['methods']] for k,v in classes.items()},
  ensure_ascii=False,indent=2),encoding='utf-8')

# ---- 审计：付费相关 ----
PAY=re.compile(r'(vip|member|premium|subscrib|purchas|entitle|unlock|receipt|transaction|'
               r'trial|expire|paid|pay|pro\b|limit|quota|order|price|plan|feature|'
               r'isActive|renew|restore|store|product)',re.I)
STATE=re.compile(r'^(is|has|can|should|need|will|get|check|use|are)[A-Z]')
print("\n"+"="*95); print("【1】★ 付费状态判断方法（可 patch 候选）"); print("="*95)
rows=[]
for s in sorted(sel2imp):
    if not STATE.match(s) or not PAY.search(s): continue
    for imp in sorted(sel2imp[s]):
        own=sorted(imp2cls.get(imp,[]))
        rows.append({'sel':s,'imp':imp,'imp_hex':hex(imp),'classes':own})
        print(f"  {imp:#012x}  -[{s}]  类: {', '.join(own[:3])[:70]}")

print("\n"+"="*95); print("【2】Reader / RevenueCat / Aliyunpan 关键类全量方法"); print("="*95)
for nm in sorted(classes):
    if not (nm.startswith('_TtC6Reader') or nm.startswith('_TtC10RevenueCat')
            or nm.startswith('_TtC12AliyunpanSDK') or nm.startswith('RC')): continue
    ms=[m for m in classes[nm]['methods'] if PAY.search(m['name'])]
    if not ms: continue
    print(f"\n📦 {nm}")
    for m in ms:
        print(f"    {m['imp']:#012x}  -[{m['name']}]")

(OUT/'17_patch_candidates.json').write_text(json.dumps(rows,ensure_ascii=False,indent=2),encoding='utf-8')
print(f"\n[+] 保存 15/16/17")
