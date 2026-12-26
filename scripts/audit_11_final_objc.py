#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
最终 ObjC 解析器（结构已确认）
class_t: isa@0, superclass@8, cache@16..31, bits@32
class_ro_t: flags@0, instStart@4, instSize@8, rsvd@12, ivarLayout@16, name@24,
            baseMethods@32, baseProtocols@40, ivars@48, weakIvarLayout@56, baseProps@64
"""
import re, json, struct
from pathlib import Path

WORK=Path(r"C:\Users\xingyouchu\WorkBuddy\2026-12-26-19-02-01\work")
BIN=WORK/"extract"/"Payload"/"Reader.app"/"Reader"
OUT=WORK/"audit"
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
            sections.append({'seg':seg,'sect':sect,'addr':addr,'size':sz,'offset':offset});so+=80
    off+=csz

def fo(va):
    for x in sections:
        if x['addr']<=va<x['addr']+x['size']:
            return x['offset']+(va-x['addr'])
    return None
def cstr(va,ml=300):
    o=fo(va)
    if o is None: return None
    e=d.find(b'\x00',o,o+ml)
    if e<0: return None
    try: return d[o:e].decode('utf-8')
    except: return None
def dec(raw): return (raw & 0xFFFFFFFF) + 0x100000000
def sec(n):
    for x in sections:
        if x['sect']==n: return x

# methname
mn=sec('__objc_methname'); mnames={}; cur=bytearray(); start=0
for i,b in enumerate(d[mn['offset']:mn['offset']+mn['size']]):
    if 32<=b<127:
        if not cur: start=i
        cur.append(b)
    else:
        if len(cur)>=2: mnames[mn['addr']+start]=cur.decode('ascii')
        cur=bytearray()

def parse_methods(bm_va):
    """解析 method_list_t（支持 relative 与 absolute）"""
    out=[]
    off_ = fo(bm_va)
    if off_ is None: return out
    # 可能有多个 method_list 连续
    pos = off_
    while True:
        ef, cnt = struct.unpack_from('<II', d, pos)
        es = ef & 0xFFFFFFF8
        if cnt==0 or cnt>2000 or es not in (12,16,24,32): break
        rel = (es==12)
        ok=True; items=[]
        for j in range(cnt):
            e = pos+8+j*es
            if e+es>len(d): ok=False; break
            if rel:
                nrel,trel,irel = struct.unpack_from('<iii', d, e)
                slot = bm_va + (e - off_)
                n_va = slot + nrel
                i_va = slot + 8 + irel
            else:
                s2,t2,i2 = struct.unpack_from('<QQQ', d, e)
                n_va = s2; i_va = i2
            nm = mnames.get(n_va) or cstr(n_va)
            if not nm or len(nm)>160 or not re.fullmatch(r'[A-Za-z_][\w:.<>\[\]$/+-]*', nm):
                ok=False; break
            items.append((nm, i_va, slot if rel else None))
        if not ok or not items: break
        out.extend(items)
        pos = pos + 8 + cnt*es
        # 下一个 list 紧随其后；防止无限循环
        if pos - off_ > 4_000_000: break
        if pos+8>len(d): break
    return out

def main():
    print("="*95); print("🔬 ObjC 全量类解析（结构已确认）"); print("="*95)
    cl=sec('__objc_classlist'); cld=d[cl['offset']:cl['offset']+cl['size']]
    classes={}
    for i in range(len(cld)//8):
        raw=struct.unpack_from('<Q',cld,i*8)[0]
        ct_va=dec(raw); ctf=fo(ct_va)
        if ctf is None: continue
        bits_raw=struct.unpack_from('<Q',d,ctf+32)[0]
        ro_va=dec(bits_raw & ~0x7)
        rof=fo(ro_va)
        if rof is None: continue
        flags,istart,isize,rsvd = struct.unpack_from('<IIII',d,rof)
        name_va=dec(struct.unpack_from('<Q',d,rof+24)[0])
        bm_va  =dec(struct.unpack_from('<Q',d,rof+32)[0])
        nm = cstr(name_va)
        if not nm or len(nm)>120: continue
        ms = parse_methods(bm_va) if bm_va else []
        if nm not in classes or len(ms)>len(classes[nm]['methods']):
            classes[nm]={'ro':ro_va,'methods':ms,'flags':flags,'instSize':isize}
    print(f"  解析类数: {len(classes)}")
    tot=sum(len(v['methods']) for v in classes.values())
    print(f"  解析方法总数: {tot}")

    # 关键类
    print("\n"+"="*95); print("【1】应用自有付费类（Reader 模块前缀）"); print("="*95)
    sel2imp={}; imp2cls={}
    for nm,c in classes.items():
        for m,iv,slot in c['methods']:
            sel2imp.setdefault(m,set()).add(iv)
            imp2cls.setdefault(iv,set()).add(nm)

    PAYPAT=re.compile(r'(vip|member|premium|subscrib|purchas|entitle|unlock|receipt|transaction|'
                      r'trial|expire|paid|pay|pro\b|limit|quota|order|price|plan|feature|'
                      r'Members|Purchases|Subscription|MemberFunction|PurchaseFeature|SubscriptionDesc|'
                      r'ThemePlan|VIPScope|Entitlement|ProductPaidPrice|RC)', re.I)
    STATEPAT=re.compile(r'^(is|has|can|should|need|will|get|check|use)[A-Z]')

    key_classes=[]
    for nm in sorted(classes):
        if nm.startswith('_TtC6Reader') or nm.startswith('_TtC10RevenueCat') or nm.startswith('_TtC12AliyunpanSDK'):
            ms=[m for m in classes[nm]['methods'] if PAYPAT.search(m[0])]
            if ms:
                key_classes.append(nm)
                print(f"\n📦 {nm}")
                for m,iv,slot in ms:
                    o=fo(iv); byts=' '.join(f'{b:02x}' for b in d[o:o+8]) if o else '?'
                    print(f"    {iv:#012x}  -[{m}]   {byts}")

    # 状态判断型（可 patch 候选）
    print("\n"+"="*95); print("【2】★ 可 patch 的状态判断型方法（返回 Bool）"); print("="*95)
    cands={}
    for s,imps in sel2imp.items():
        if not STATEPAT.match(s): continue
        if not PAYPAT.search(s): continue
        for iv in imps:
            cands.setdefault(s,[]).append(iv)
    for s in sorted(cands):
        for iv in sorted(cands[s]):
            own=sorted(imp2cls.get(iv,[]))
            o=fo(iv); byts=' '.join(f'{b:02x}' for b in d[o:o+8]) if o else '?'
            rel=re.search(r'Reader|RevenueCat', ' '.join(own))
            flag=' ★★★' if rel else ''
            print(f"    {iv:#012x}  -[{s}]  {byts}  类:{','.join(own)[:60]}{flag}")

    (OUT/'12_classes.json').write_text(json.dumps(
        {k:{'methods':[{'sel':m,'imp':hex(iv)} for m,iv,_ in v['methods']]} for k,v in classes.items()},
        ensure_ascii=False,indent=2),encoding='utf-8')
    (OUT/'13_sel2imp.json').write_text(json.dumps(
        {k:sorted(hex(x) for x in v) for k,v in sel2imp.items()},ensure_ascii=False,indent=2),encoding='utf-8')
    print(f"\n[+] 保存 12_classes.json ({len(classes)} 类) / 13_sel2imp.json ({len(sel2imp)} selector)")

if __name__=='__main__':
    main()
