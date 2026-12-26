#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
终极定位器：扫描 __objc_const 中所有 method_list_t，
建立完整的 selector -> IMP 映射，然后定位所有付费判断点。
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
def cstr(va,maxlen=400):
    o=fo(va)
    if o is None: return None
    e=d.find(b'\x00',o,o+maxlen)
    if e<0: return None
    try: return d[o:e].decode('utf-8')
    except: return None
def decode_ptr(raw):
    if (raw & 0x00FFFFFF00000000)==0x00FFFFFF00000000:
        return (raw & 0xFFFFFFFF) + 0x100000000
    return raw
def sec(n):
    for x in sections:
        if x['sect']==n: return x

# ---------- 1. methname 表 ----------
mn=sec('__objc_methname')
mnames={}
cur=bytearray(); start=0
blob=d[mn['offset']:mn['offset']+mn['size']]
for i,b in enumerate(blob):
    if 32<=b<127:
        if not cur: start=i
        cur.append(b)
    else:
        if len(cur)>=2: mnames[mn['addr']+start]=cur.decode('ascii')
        cur=bytearray()

# ---------- 2. 扫描 __objc_const 所有 method_list_t ----------
print("="*95); print("🔬 method_list_t 全扫描 -> selector/IMP 映射"); print("="*95)
oc=sec('__objc_const')
ocd=d[oc['offset']:oc['offset']+oc['size']]
sel2imp={}
imps=[]
count_lists=0
for off2 in range(0, len(ocd)-8, 8):
    ef, cnt = struct.unpack_from('<II', ocd, off2)
    if cnt==0 or cnt>600: continue
    es = ef & 0xFFFFFFF8
    if es not in (24,32): continue
    # 校验第一个 method
    e = off2+8
    if e+24>len(ocd): continue
    sel,typ,imp = struct.unpack_from('<QQQ', ocd, e)
    name = mnames.get(sel) or cstr(sel)
    if not name or len(name)>120: continue
    if not re.fullmatch(r'[A-Za-z_][\w:.<>\[\]$]*', name): continue
    if imp==0: continue
    count_lists+=1
    lst=[]
    for j in range(cnt):
        ee=off2+8+j*es
        if ee+24>len(ocd): break
        s2,t2,i2=struct.unpack_from('<QQQ',ocd,ee)
        n2=mnames.get(s2) or cstr(s2)
        if n2 and i2:
            lst.append((n2,i2))
            sel2imp.setdefault(n2,[]).append(i2)
            imps.append(i2)
    imps[-len(lst):] = list(dict.fromkeys(imps[-len(lst):]))
print(f"  找到 method_list_t: {count_lists} 个")
print(f"  唯一 selector: {len(sel2imp)}")
print(f"  唯一 IMP: {len(set(imps))}")

# ---------- 3. 付费相关 selector ----------
print()
print("="*95); print("【1】付费/会员相关 selector -> IMP"); print("="*95)
PAT=re.compile(r'(isVip|isVipUser|vipActive|isMember|isPro\b|isPremium|hasPaid|isPurchased|'
               r'isSubscribed|isUnlocked|isLocked|needBuy|shouldPay|canBuy|payRequired|'
               r'isTrial|isExpired|isSubscriptionActive|hasActiveSubscription|'
               r'entitlement|purchase|subscription|unlock|receipt|transaction|'
               r'vip|Member|Pro|Premium|Trial|Expire|Paid|Purchase)', re.I)
hits={k:v for k,v in sel2imp.items() if PAT.search(k)}
# 聚焦状态判断型
STATE=re.compile(r'^(is|has|can|should|need|will|get)[A-Z]')
state_hits={k:v for k,v in hits.items() if STATE.match(k)}
print(f"  付费语义 selector: {len(hits)}   其中状态判断型: {len(state_hits)}\n")
for k in sorted(state_hits, key=lambda x: state_hits[x][0]):
    for imp in state_hits[k]:
        fo_ = fo(imp)
        byts = ' '.join(f'{b:02x}' for b in d[fo_:fo_+12]) if fo_ else '?'
        print(f"    {imp:#012x}  -[{k}]   {byts}")

# ---------- 4. 找 belongsTo class（通过 class_ro 的 baseMethods 反查） ----------
print()
print("="*95); print("【2】类归属：class_ro_t -> baseMethods -> 类名"); print("="*95)
cls_of_imp={}
for off2 in range(0, len(ocd)-40, 8):
    try:
        name_ptr, bm = struct.unpack_from('<QQ', ocd, off2+16)
    except Exception: continue
    nm = mnames.get(name_ptr) or cstr(name_ptr)
    if not nm or len(nm)>100: continue
    if not re.fullmatch(r'[A-Za-z_$][\w$.<>]*', nm): continue
    bmf=fo(bm) if bm else None
    if bmf is None: continue
    ef,cnt=struct.unpack_from('<II',d,bmf)
    es=ef&0xFFFFFFF8
    if es not in (24,32) or cnt==0 or cnt>600: continue
    for j in range(cnt):
        ee=bmf+8+j*es
        if ee+24>len(d): break
        s2,t2,i2=struct.unpack_from('<QQQ',d,ee)
        n2=mnames.get(s2) or cstr(s2)
        if n2 and i2:
            cls_of_imp.setdefault(i2,set()).add(nm)
print(f"  解析出类名归属的 IMP: {len(cls_of_imp)}")
# 交叉：状态判断 selector 属于哪些类
print("\n  状态判断型付费方法的所属类:")
for k in sorted(state_hits):
    for imp in state_hits[k]:
        owners=cls_of_imp.get(imp,set())
        if owners:
            print(f"    {imp:#012x}  -[{k}]   类: {', '.join(sorted(owners))}")

# ---------- 5. 保存 ----------
(OUT/'09_sel2imp.json').write_text(json.dumps(
   {k:[hex(x) for x in v] for k,v in sel2imp.items() if PAT.search(k)},
   ensure_ascii=False,indent=2),encoding='utf-8')
(OUT/'10_imp_owner.json').write_text(json.dumps(
   {hex(k):sorted(v) for k,v in cls_of_imp.items()},ensure_ascii=False,indent=2),encoding='utf-8')
print(f"\n[+] 保存 09_sel2imp.json / 10_imp_owner.json")
