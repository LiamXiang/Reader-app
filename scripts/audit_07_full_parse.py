#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
完整 Mach-O / Swift / ObjC 解析器
- decode_ptr: 处理 0x00FFFFFF 高位编码的指针
- ObjC: class_t -> class_ro_t -> method_list -> IMP
- Swift: FieldDescriptor 顺序遍历 -> 字段名 + mangled type
- 输出: 每一个付费判断点的确切地址
"""
import re, json, struct
from pathlib import Path

WORK = Path(r"C:\Users\xingyouchu\WorkBuddy\2026-12-26-19-02-01\work")
BIN  = WORK/"extract"/"Payload"/"Reader.app"/"Reader"
OUT  = WORK/"audit"

class M:
    def __init__(s,p):
        s.d=Path(p).read_bytes(); s.sections=[]; s.parse()
    def parse(s):
        d=s.d; off=32
        (ct,cs,ft,nc,sc,fl,res)=struct.unpack_from('<IIIIIII',d,4)
        for _ in range(nc):
            cmd,csz=struct.unpack_from('<II',d,off)
            if cmd==0x19:
                ns=struct.unpack_from('<I',d,off+64)[0]; so=off+72
                for i in range(ns):
                    sect=d[so:so+16].split(b'\x00')[0].decode('ascii','ignore')
                    seg=d[so+16:so+32].split(b'\x00')[0].decode('ascii','ignore')
                    addr,size,offset=struct.unpack_from('<QQI',d,so+32)
                    s.sections.append({'seg':seg,'sect':sect,'addr':addr,'size':size,'offset':offset})
                    so+=80
            off+=csz
    def sec(s,n):
        for x in s.sections:
            if x['sect']==n: return x
        return None
    def fo(s,va):
        for x in s.sections:
            if x['addr']<=va<x['addr']+x['size']:
                return x['offset']+(va-x['addr'])
        return None
    def cstr(s,va):
        o=s.fo(va)
        if o is None: return None
        e=s.d.find(b'\x00',o)
        return s.d[o:e].decode('utf-8','ignore')

def decode_ptr(mo, raw):
    """解码带 0x00FFFFFF 高位标记的指针"""
    if raw & 0x00FFFFFF00000000 == 0x00FFFFFF00000000:
        return (raw & 0xFFFFFFFF) + 0x100000000
    return raw

def parse_class(mo, class_t_va):
    """class_t -> name + methods"""
    fo = mo.fo(class_t_va)
    if fo is None: return None
    # class_t: isa(0) superclass(8) cache(16..40) bits(40)
    bits_raw = struct.unpack_from('<Q', mo.d, fo+40)[0]
    ro_va = decode_ptr(mo, bits_raw & ~0x7)
    rofo = mo.fo(ro_va)
    if rofo is None: return None
    try:
        flags, iStart, iSize, resv = struct.unpack_from('<IIII', mo.d, rofo)
        name_ptr, bm, bp, iv, wl, bpz = struct.unpack_from('<QQQQQQ', mo.d, rofo+16)
    except Exception:
        return None
    nm = mo.cstr(name_ptr)
    methods=[]
    bmf = mo.fo(bm) if bm else None
    if bmf:
        ef, cnt = struct.unpack_from('<II', mo.d, bmf)
        es = ef & 0xFFFFFFF8
        if es == 0: es = 24
        for j in range(min(cnt,500)):
            e = bmf+8+j*es
            if e+24>len(mo.d): break
            sel, typ, imp = struct.unpack_from('<QQQ', mo.d, e)
            sn = mo.cstr(sel)
            if sn: methods.append({'sel':sn,'imp':imp,'types':mo.cstr(typ) if typ else None})
    return {'name':nm,'ro':ro_va,'flags':flags,'instSize':iSize,'methods':methods}

def swift_fields(mo):
    """遍历 __swift5_fieldmd，返回 {fieldName: [(mangledTypeName, fieldAddr, classHint)]}"""
    fd = mo.sec('__swift5_fieldmd')
    if not fd: return {}
    base = fd['addr']; blob = mo.d[fd['offset']:fd['offset']+fd['size']]
    out = {}
    off = 0
    while off + 16 <= len(blob):
        kind, recsize, numfields = struct.unpack_from('<HHI', blob, off+8)
        if kind > 3 or recsize == 0 or numfields == 0 or numfields > 4096:
            off += 4; continue
        if recsize < 12 or recsize % 4: off += 4; continue
        fbase = off + 16
        if fbase + numfields*recsize > len(blob): off += 4; continue
        for i in range(numfields):
            fo2 = fbase + i*recsize
            flags = struct.unpack_from('<H', blob, fo2)[0]
            mtype_rel, fname_rel = struct.unpack_from('<ii', blob, fo2+4)
            fname_slot = base + fo2 + 8
            fname_va = fname_slot + fname_rel
            fn = mo.cstr(fname_va)
            if not fn: continue
            mtype_slot = base + fo2 + 4
            mt = mo.cstr(mtype_slot + mtype_rel)
            out.setdefault(fn, []).append({'mangledType':mt,'flags':flags,'fd_va':base+off,'field_va':fname_va})
        off = fbase + numfields*recsize
    return out

def disasm_region(mo, va, length=64):
    fo = mo.fo(va)
    if fo is None: return ''
    return ' '.join(f'{b:02x}' for b in mo.d[fo:fo+length])

def main():
    mo=M(BIN); OUT.mkdir(parents=True,exist_ok=True)
    print("="*95); print("🔬 完整解析：付费判断点精确地址定位"); print("="*95)

    # ---------- ObjC 类 ----------
    cl=mo.sec('__objc_classlist')
    cld=mo.d[cl['offset']:cl['offset']+cl['size']]
    classes={}
    for i in range(len(cld)//8):
        raw=struct.unpack_from('<Q',cld,i*8)[0]
        va=decode_ptr(mo,raw)
        c=parse_class(mo,va)
        if c and c['name'] and c['name'] not in classes:
            classes[c['name']]=c
    print(f"\n[*] ObjC 类解析: {len(classes)} 个")

    # 关键类方法
    KEY=['MJMembers','MJPurchases','MJPurchaseFeature','SubscriptionDesc','MemberFunction',
         'VIPScope','UserScope','RCPurchases','EntitlementInfo','ThemePlan','ThemesPlans',
         'MemberActivity','RemoteCfg']
    pat=re.compile(r'(vip|member|purchas|subscri|entitle|unlock|pay|plan|limit|premium|pro|buy|trial|receipt|transaction|price|feature|isVip|active)',re.I)
    print("\n"+"="*95); print("【1】关键付费类方法 IMP"); print("="*95)
    report_classes={}
    for nm,c in classes.items():
        if not any(k in nm for k in KEY): continue
        ms=[m for m in c['methods'] if pat.search(m['sel'])]
        if not ms: continue
        report_classes[nm]=[{'sel':m['sel'],'imp':m['imp']} for m in ms]
        print(f"\n📦 {nm}  ({len(c['methods'])} 方法 / 命中 {len(ms)})")
        for m in ms:
            print(f"    {m['imp']:#012x}  -[{m['sel']}]")

    # MJMembers 全量
    print("\n"+"="*95); print("【2】MJMembers / Purchases 全量方法"); print("="*95)
    for nm,c in classes.items():
        if 'MJMembers' in nm or 'MJPurchasesController' in nm:
            print(f"\n📦 {nm} ({len(c['methods'])})")
            for m in c['methods']:
                print(f"    {m['imp']:#012x}  -[{m['sel']}]")

    # ---------- Swift 字段 ----------
    print("\n"+"="*95); print("【3】Swift 字段描述符 -> isVip 所属类型"); print("="*95)
    sf = swift_fields(mo)
    print(f"  解析字段名种类: {len(sf)}")
    for t in ['isVip','isVipUser','vipView','unlockModel','planName','planType','diyPlanType',
              'member','oldMember','isRestoreOldVersion','serviceForMembersUrl']:
        if t in sf:
            print(f"\n  ▸ 字段 '{t}':")
            for e in sf[t]:
                print(f"      mangledType = {e['mangledType']}")
                print(f"      flags={e['flags']:#x}  fd@{e['fd_va']:#x}")

    # ---------- ObjC methname 里的付费 selector + selrefs 反查 ----------
    print("\n"+"="*95); print("【4】ObjC selector 反查（selrefs -> class method）"); print("="*95)
    mn = mo.sec('__objc_methname')
    mnames={}
    cur=bytearray(); start=0
    for i,b in enumerate(mo.d[mn['offset']:mn['offset']+mn['size']]):
        if 32<=b<127:
            if not cur: start=i
            cur.append(b)
        else:
            if len(cur)>=3: mnames[mn['addr']+start]=cur.decode('ascii')
            cur=bytearray()
    sr = mo.sec('__objc_selrefs')
    srd = mo.d[sr['offset']:sr['offset']+sr['size']]
    selmap={}
    for i in range(0,len(srd),8):
        raw=struct.unpack_from('<Q',srd,i)[0]
        va=decode_ptr(mo,raw)
        nm=mnames.get(va)
        if nm: selmap.setdefault(nm,[]).append(sr['addr']+i)
    for want in ['isVip','vipView','unlockModel','setUnlockModel:','umUnlockScreen:','canMakePayments',
                 'restorePurchasesWithCompletion:','purchasePackage:withCompletion:','isTrial','billingPlanType',
                 'member','oldMember','activeSubscriptions']:
        if want in selmap:
            print(f"    '{want}' -> {len(selmap[want])} 个 selref")

    # ---------- 最终：收集所有候选 patch 点 ----------
    print("\n"+"="*95); print("【5】候选 Patch 点汇总"); print("="*95)
    patches=[]
    for nm,c in classes.items():
        for m in c['methods']:
            s=m['sel']
            if re.search(r'^(isVip|isMember|isPro|isPremium|hasPaid|isPurchased|isSubscribed|'
                         r'isVipUser|vipActive|isPaidUser|memberActive|isUnlocked|isLocked|'
                         r'canUse|isAllowed|needBuy|shouldPay|isTrial|isExpired)$', s):
                patches.append({'class':nm,'sel':s,'imp':m['imp'],'fo':mo.fo(m['imp'])})
    for p in patches:
        print(f"  {p['imp']:#012x}  {p['class']}  -[{p['sel']}]  bytes={disasm_region(mo,p['imp'],16)}")

    (OUT/'08_full_parse.json').write_text(json.dumps({
        'objc_classes_count':len(classes),
        'key_classes':report_classes,
        'swift_fields':{k:v for k,v in sf.items() if re.search(r'(vip|member|unlock|plan|premium|purchas|entitle|trial|pay)',k,re.I)},
        'candidate_patches':[{'class':p['class'],'sel':p['sel'],'imp':hex(p['imp']),'fo':p['fo']} for p in patches],
        'selector_refs':{k:[hex(x) for x in v] for k,v in selmap.items() if k in
            ['isVip','vipView','unlockModel','setUnlockModel:','umUnlockScreen:','member','oldMember',
             'activeSubscriptions','isTrial','canMakePayments']},
    },ensure_ascii=False,indent=2),encoding='utf-8')
    print(f"\n[+] 保存 {OUT/'08_full_parse.json'}")

if __name__=='__main__':
    main()
