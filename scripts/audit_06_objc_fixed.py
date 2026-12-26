#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
修正版：ObjC 类解析（处理高位指针标记）+ 二进制 plist 本地化解析
"""
import re, json, struct, plistlib, sys
from pathlib import Path

WORK = Path(r"C:\Users\xingyouchu\WorkBuddy\2026-12-26-19-02-01\work")
BIN = WORK/"extract"/"Payload"/"Reader.app"/"Reader"
APP = WORK/"extract"/"Payload"/"Reader.app"
OUT = WORK/"audit"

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
    def fo(s,va):
        for x in s.sections:
            if x['addr']<=va<x['addr']+x['size']:
                return x['offset']+(va-x['addr'])
    def cstr(s,va):
        o=s.fo(va)
        if o is None: return None
        e=s.d.find(b'\x00',o)
        return s.d[o:e].decode('utf-8','ignore')

def main():
    mo=M(BIN)
    cl=mo.sec('__objc_classlist')
    cld=mo.d[cl['offset']:cl['offset']+cl['size']]
    n=len(cld)//8

    # 探测指针编码：第一个 entry
    v0=struct.unpack_from('<Q',cld,0)[0]
    print(f"[*] classlist[0] raw = {v0:#018x}")
    cands={
      'raw': v0,
      'low32+base': (v0 & 0xFFFFFFFF) + 0x100000000,
      'low32': v0 & 0xFFFFFFFF,
      'mask56': v0 & 0x00FFFFFFFFFFFFFF,
      'strip_hi16': v0 & 0x0000FFFFFFFFFFFF,
      'xor_hi': v0 ^ 0x0010000000000000,
    }
    for k,v in cands.items():
        fo=mo.fo(v)
        sec=None
        if fo is not None:
            for x in mo.sections:
                if x['offset']<=fo<x['offset']+x['size']: sec=f"{x['seg']}.{x['sect']}"
        preview=''
        if fo is not None:
            preview=repr(mo.d[fo:fo+24])
        print(f"   {k:14s} -> vm={v:#014x} fo={fo if fo is None else hex(fo)} sec={sec} {preview}")

    # 正确编码探测后统一解析
    def resolve(v):
        # 尝试: 去掉高位标记后 + 0x100000000 基址
        lo = v & 0xFFFFFFFF
        for cand in (v, lo + 0x100000000, lo, v & 0x00FFFFFFFFFFFFFF):
            fo = mo.fo(cand)
            if fo is None: continue
            # class_ro_t: flags,instanceStart,instanceSize,reserved,name@+16
            try:
                nameptr = struct.unpack_from('<Q', mo.d, fo+16)[0]
            except Exception:
                continue
            nm = mo.cstr(nameptr)
            if nm and re.fullmatch(r'[\w.$\[\]<>]+', nm):
                return cand, fo, nm
        return None, None, None

    print("\n[*] 解析类列表...")
    classes={}
    for i in range(n):
        v=struct.unpack_from('<Q',cld,i*8)[0]
        va, fo, nm = resolve(v)
        if not nm: continue
        # 解析 baseMethods
        methods=[]
        try:
            bm = struct.unpack_from('<Q', mo.d, fo+24)[0]
            bmf = mo.fo(bm)
            if bmf:
                ef, cnt = struct.unpack_from('<II', mo.d, bmf)
                es = ef & 0xFFFFFFF8
                for j in range(min(cnt,400)):
                    e = bmf+8+j*es
                    if e+24>len(mo.d): break
                    sel, typ, imp = struct.unpack_from('<QQQ', mo.d, e)
                    sn = mo.cstr(sel)
                    if sn: methods.append({'sel':sn,'imp':imp,'types':mo.cstr(typ) if typ else None})
        except Exception:
            pass
        classes[nm]={'ro_va':va,'ro_fo':fo,'methods':methods,'count':len(methods)}

    print(f"[*] 解析成功类数: {len(classes)}")
    got = list(classes.items())[:5]
    for nm,c in got:
        print(f"    {nm}  methods={c['count']}")

    # 关键类
    KEY=['MJMembers','MJPurchasesController','MJPurchaseFeature','SubscriptionDesc','MemberFunction',
         'AliyunpanVIPScope','AliyunpanUserScope','RCPurchases','RCEntitlementInfo','OldReaderThemePlan',
         'MJThemeAddPlanController','MJThemesPlansController','MJMemberActivityController','UMInnerRemoteCfgModel']
    print("\n"+"="*95); print("【1】关键付费类的方法 IMP"); print("="*95)
    pat=re.compile(r'(vip|member|purchas|subscri|entitle|unlock|pay|plan|limit|premium|pro|buy|trial|receipt|transaction|price|feature)',re.I)
    for nm,c in classes.items():
        if not any(k in nm for k in KEY): continue
        ms=[m for m in c['methods'] if pat.search(m['sel'])]
        print(f"\n📦 {nm}   (共 {c['count']} 方法, 命中 {len(ms)})")
        for m in ms:
            print(f"    {m['imp']:#012x}  -[{m['sel']}]")

    print("\n"+"="*95); print("【2】MJMembers 完整方法列表"); print("="*95)
    for nm,c in classes.items():
        if 'MJMembers' in nm:
            print(f"\n📦 {nm} ({c['count']})")
            for m in c['methods']:
                print(f"    {m['imp']:#012x}  -[{m['sel']}]")

    # 本地化（bplist）
    print("\n"+"="*95); print("【3】本地化付费文案（bplist 解析）"); print("="*95)
    feats=[]
    for loc in sorted(APP.glob('*.lproj/AppLocalizable.strings')):
        try:
            with open(loc,'rb') as f: pl=plistlib.load(f)
        except Exception as e:
            print(f"  {loc.parent.name}: 解析失败 {e}"); continue
        hits={k:v for k,v in pl.items() if isinstance(v,str) and
              re.search(r'(会员|VIP|专业版|订阅|购买|解锁|免费|试用|付费|广告|限制|次数|章节|导出|同步|备份|翻译|词典|高级|无限|永久|到期|续费|权益|VIP|Pro|premium)',k+v,re.I)}
        print(f"  {loc.parent.name}: {len(pl)} 条, 付费相关 {len(hits)} 条")
        feats.append({'locale':loc.parent.name,'items':hits})
    (OUT/'06_localized.json').write_text(json.dumps(feats,ensure_ascii=False,indent=2),encoding='utf-8')

    # 打印 zh-Hans 详情
    for f in feats:
        if f['locale']=='zh-Hans':
            print(f"\n  --- zh-Hans 付费文案 ({len(f['items'])}) ---")
            for k,v in list(f['items'].items())[:120]:
                print(f"    [{k}] = {v[:90]}")

    (OUT/'07_classes_full.json').write_text(json.dumps(
        {k:{'ro_va':hex(v['ro_va']),'methods':[{'sel':m['sel'],'imp':hex(m['imp'])} for m in v['methods']]}
         for k,v in classes.items()},ensure_ascii=False,indent=2),encoding='utf-8')
    print(f"\n[+] 保存: {OUT/'07_classes_full.json'}  类数={len(classes)}")

if __name__=='__main__':
    main()
