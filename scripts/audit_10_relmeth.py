#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
扫描 __objc_methlist / __objc_const 的 relative method_list_t
建立 selector -> IMP 完整映射
"""
import re, json, struct
from pathlib import Path

WORK=Path(r"C:\Users\xingyouchu\WorkBuddy\2026-12-26-19-02-01\work")
BIN=WORK/"extract"/"Payload"/"Reader.app"/"Reader"
OUT=WORK/"audit"

d=BIN.read_bytes()
nc=struct.unpack_from('<I',d,16)[0]
sections=[]; off=32
for _ in range(nc):
    cmd,csz=struct.unpack_from('<II',d,off)
    if cmd==0x19:
        ns=struct.unpack_from('<I',d,off+64)[0]; so=off+72
        for i in range(ns):
            sect=d[so:so+16].split(b'\x00')[0].decode('ascii','ignore')
            seg=d[so+16:so+32].split(b'\x00')[0].decode('ascii','ignore')
            addr,sz,offset=struct.unpack_from('<QQI',d,so+32)
            sections.append({'seg':seg,'sect':sect,'addr':addr,'size':sz,'offset':offset})
            so+=80
    off+=csz
def fo(va):
    for x in sections:
        if x['addr']<=va<x['addr']+x['size']:
            return x['offset']+(va-x['addr'])
    return None
def cstr(va,maxlen=300):
    o=fo(va)
    if o is None: return None
    e=d.find(b'\x00',o,o+maxlen)
    if e<0: return None
    try: return d[o:e].decode('utf-8')
    except: return None
def sec(n):
    for x in sections:
        if x['sect']==n: return x

# methname 表
mn=sec('__objc_methname')
mnames={}; cur=bytearray(); start=0
for i,b in enumerate(d[mn['offset']:mn['offset']+mn['size']]):
    if 32<=b<127:
        if not cur: start=i
        cur.append(b)
    else:
        if len(cur)>=2: mnames[mn['addr']+start]=cur.decode('ascii')
        cur=bytearray()

print("="*95); print("🔬 relative method_list_t 扫描 (__objc_methlist)"); print("="*95)

def scan_region(sect, base_label):
    global sel2imp, imp2owner
    blob=d[sect['offset']:sect['offset']+sect['size']]
    base=sect['addr']
    n=0
    for off2 in range(0, len(blob)-16, 4):
        ef, cnt = struct.unpack_from('<II', blob, off2)
        if cnt==0 or cnt>800: continue
        es = ef & 0xFFFFFFF8
        rel = bool(ef & 0x80000000)
        if es==12 and rel:
            # relative method list
            good=0; items=[]
            for j in range(min(cnt,200)):
                e=off2+8+j*12
                if e+12>len(blob): break
                nrel,trel,irel = struct.unpack_from('<iii', blob, e)
                slot_addr = base + e
                name_va = slot_addr + nrel
                imp_va  = slot_addr + 8 + irel
                nm = mnames.get(name_va) or cstr(name_va)
                if not nm or len(nm)>140: break
                if not re.fullmatch(r'[A-Za-z_][\w:.<>\[\]$/+-]*', nm): break
                items.append((nm, imp_va)); good+=1
            if good>=1:
                n+=1
                for nm,imp_va in items:
                    sel2imp.setdefault(nm,set()).add(imp_va)
                # 记录 owner 候选：若后面跟着 class_ro
        elif es in (24,32) and not rel:
            e=off2+8
            if e+24>len(blob): continue
            s2,t2,i2=struct.unpack_from('<QQQ',blob,e)
            nm=mnames.get(s2) or cstr(s2)
            if nm and re.fullmatch(r'[A-Za-z_][\w:.<>\[\]$/+-]*',nm) and len(nm)<=140 and i2:
                n+=1
                for j in range(min(cnt,200)):
                    ee=off2+8+j*es
                    if ee+24>len(blob): break
                    a,b,c=struct.unpack_from('<QQQ',blob,ee)
                    n2=mnames.get(a) or cstr(a)
                    if n2 and c: sel2imp.setdefault(n2,set()).add(c)
    print(f"  [{base_label}] method_list_t: {n}")

sel2imp={}
for name in ('__objc_methlist','__objc_const'):
    s=sec(name)
    if s: scan_region(s,name)

print(f"\n  唯一 selector: {len(sel2imp)}")

# ---- 付费相关 ----
print()
print("="*95); print("【1】付费/会员状态判断 selector -> IMP"); print("="*95)
STATE=re.compile(r'^(is|has|can|should|need|will|get|check)[A-Z]')
PAT=re.compile(r'(vip|member|premium|subscrib|purchas|entitle|unlock|receipt|transaction|'
               r'trial|expire|paid|pay|pro\b|limit|quota|order|price|plan)',re.I)
cands={k:v for k,v in sel2imp.items() if PAT.search(k) and STATE.match(k)}
print(f"  命中 {len(cands)} 个\n")
rows=[]
for k in sorted(cands, key=lambda x:min(cands[x])):
    for imp in sorted(cands[k]):
        o=fo(imp)
        byts=' '.join(f'{b:02x}' for b in d[o:o+12]) if o else '?'
        rows.append({'sel':k,'imp':imp,'imp_hex':hex(imp),'bytes':byts})
        print(f"    {imp:#012x}  -[{k}]   {byts}")

# ---- 找 isVip 所在类：扫 class_ro_t (name + baseMethods) ----
print()
print("="*95); print("【2】类归属定位"); print("="*95)
imp2cls={}
oc=sec('__objc_const')
blob=d[oc['offset']:oc['offset']+oc['size']]; base=oc['addr']
for off2 in range(0,len(blob)-40,4):
    try: name_ptr, bm = struct.unpack_from('<QQ', blob, off2+16)
    except Exception: continue
    nm = mnames.get(name_ptr) or cstr(name_ptr)
    if not nm or len(nm)>100 or not re.fullmatch(r'[\w$.<>]+',nm): continue
    bmf=fo(bm) if bm else None
    if bmf is None: continue
    ef,cnt=struct.unpack_from('<II',d,bmf); es=ef&0xFFFFFFF8
    if ef & 0x80000000:
        if es!=12: continue
        for j in range(min(cnt,300)):
            e=bmf+8+j*12
            if e+12>len(d): break
            nrel,trel,irel=struct.unpack_from('<iii',d,e)
            nm2=mnames.get(base+bmf+8+j*12+nrel) or cstr(base+bmf+8+j*12+nrel)
            if nm2:
                imp2cls.setdefault(base+bmf+8+j*12+8+irel,set()).add(nm)
    else:
        if es not in (24,32): continue
        for j in range(min(cnt,300)):
            e=bmf+8+j*es
            if e+24>len(d): break
            a,b,c=struct.unpack_from('<QQQ',d,e)
            nm2=mnames.get(a) or cstr(a)
            if nm2 and c: imp2cls.setdefault(c,set()).add(nm)
print(f"  带类归属的 IMP: {len(imp2cls)}")
for r in rows:
    own=sorted(imp2cls.get(r['imp'],[]))
    if own:
        print(f"    {r['imp']:#012x}  -[{r['sel']}]   类: {', '.join(own)}")
        r['classes']=own

(OUT/'09_sel2imp.json').write_text(json.dumps({k:sorted(hex(x) for x in v) for k,v in sel2imp.items() if PAT.search(k)},ensure_ascii=False,indent=2),encoding='utf-8')
(OUT/'10_imp_owner.json').write_text(json.dumps({hex(k):sorted(v) for k,v in imp2cls.items()},ensure_ascii=False,indent=2),encoding='utf-8')
(OUT/'11_candidates.json').write_text(json.dumps(rows,ensure_ascii=False,indent=2),encoding='utf-8')
print(f"\n[+] 保存 09/10/11")
