#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ObjC 类元数据解析 -> 精确定位每个付费功能的方法实现 (IMP)
同时解析本地化 .strings 确认被限制的功能清单
"""
import re, json, struct, plistlib
from pathlib import Path

WORK = Path(r"C:\Users\xingyouchu\WorkBuddy\2026-12-26-19-02-01\work")
BIN = WORK / "extract" / "Payload" / "Reader.app" / "Reader"
APP = WORK / "extract" / "Payload" / "Reader.app"
OUT = WORK / "audit"

class M:
    def __init__(self, path):
        self.d = Path(path).read_bytes()
        self.sections=[]; self.parse()
    def parse(self):
        d=self.d
        (ct,cs,ft,nc,sc,fl,res)=struct.unpack_from('<IIIIIII',d,4)
        off=32
        for _ in range(nc):
            cmd,csz=struct.unpack_from('<II',d,off)
            if cmd==0x19:
                ns=struct.unpack_from('<I',d,off+64)[0]; so=off+72
                for i in range(ns):
                    sect=d[so:so+16].split(b'\x00')[0].decode('ascii','ignore')
                    seg=d[so+16:so+32].split(b'\x00')[0].decode('ascii','ignore')
                    addr,size,offset=struct.unpack_from('<QQI',d,so+32)
                    self.sections.append({'seg':seg,'sect':sect,'addr':addr,'size':size,'offset':offset})
                    so+=80
            off+=csz
    def sec(self,n):
        for s in self.sections:
            if s['sect']==n: return s
        return None
    def fo(self,va):
        for s in self.sections:
            if s['addr']<=va<s['addr']+s['size']:
                return s['offset']+(va-s['addr'])
        return None
    def cstr_at(self,va):
        o=self.fo(va)
        if o is None: return None
        e=self.d.find(b'\x00',o)
        return self.d[o:e].decode('utf-8','ignore')

def parse_objc_class(mo, class_ro_addr):
    """解析 class_ro_t，返回类名 + 方法列表"""
    ro = mo.fo(class_ro_addr)
    if ro is None: return None
    flags, instStart, instSize = struct.unpack_from('<III', mo.d, ro)
    # arm64: reserved(4) at +12, name(8) at +16, baseMethods(8) at +24, baseProtocols +32, ivars +40, weakIvarLayout +48, baseProperties +56
    name_ptr, baseMethods, baseProtos, ivars, weakLayout, baseProps = struct.unpack_from('<QQQQQQ', mo.d, ro+16)
    cname = mo.cstr_at(name_ptr) if name_ptr else None
    methods = []
    if baseMethods:
        mo_off = mo.fo(baseMethods)
        if mo_off:
            entsize_flags, count = struct.unpack_from('<II', mo.d, mo_off)
            entsize = entsize_flags & 0xFFFFFFF8
            for i in range(min(count, 300)):
                e = mo_off + 8 + i*entsize
                if e+16 > len(mo.d): break
                sel_ptr, types_ptr, imp = struct.unpack_from('<QQQ', mo.d, e)
                sel = mo.cstr_at(sel_ptr)
                if sel:
                    methods.append({'sel':sel,'imp':imp,'types':mo.cstr_at(types_ptr) if types_ptr else None})
    return {'name':cname,'ro':class_ro_addr,'flags':flags,'instSize':instSize,'methods':methods}

def main():
    mo = M(BIN); OUT.mkdir(parents=True, exist_ok=True)
    print("="*95); print("🎯 ObjC 类元数据解析 -> 方法 IMP 定位"); print("="*95)

    # __objc_classlist
    cl = mo.sec('__objc_classlist')
    cld = mo.d[cl['offset']:cl['offset']+cl['size']]
    n = len(cld)//8
    print(f"\n[*] __objc_classlist 条目: {n}")

    classes = {}
    for i in range(n):
        ro_addr = struct.unpack_from('<Q', cld, i*8)[0]
        c = parse_objc_class(mo, ro_addr)
        if c and c['name']:
            classes[c['name']] = c

    print(f"[*] 解析出类: {len(classes)}")

    # 找 Reader / RevenueCat / Aliyunpan 相关
    INTEREST = ('Reader','RevenueCat','Aliyunpan')
    pat = re.compile(r'(vip|member|purchas|subscri|entitle|unlock|pay|plan|limit|premium|pro|buy|trial|receipt|transaction)', re.I)
    print("\n" + "="*95)
    print("【1】付费相关类的全部方法 IMP")
    print("="*95)
    found_classes = {}
    for cname, c in classes.items():
        if not any(m in cname for m in INTEREST): continue
        ms = [m for m in c['methods'] if pat.search(m['sel'])]
        if not ms: continue
        found_classes[cname] = {'ro':hex(c['ro']),'methods':[{'sel':m['sel'],'imp':hex(m['imp'])} for m in ms]}
        print(f"\n📦 {cname}  (ro={c['ro']:#x}, {len(c['methods'])} 方法)")
        for m in ms:
            print(f"    {m['imp']:#012x}  -[{m['sel']}]")

    # MJMembers 完整方法列表
    print("\n" + "="*95)
    print("【2】MJMembers / MJPurchasesController 完整方法列表")
    print("="*95)
    key = {k:v for k,v in classes.items() if 'MJMembers' in k or 'MJPurchases' in k or 'MJPurchaseFeature' in k or 'SubscriptionDesc' in k or 'MemberFunction' in k}
    for cname, c in key.items():
        print(f"\n📦 {cname} ({len(c['methods'])} 方法)")
        for m in c['methods']:
            print(f"    {m['imp']:#012x}  -[{m['sel']}]")

    # __objc_classrefs 找类引用（调用点线索）
    print("\n" + "="*95)
    print("【3】__objc_classrefs 中的关键类指针")
    print("="*95)
    cr = mo.sec('__objc_classrefs')
    crd = mo.d[cr['offset']:cr['offset']+cr['size']]
    for i in range(0, len(crd), 8):
        p = struct.unpack_from('<Q', crd, i)[0]
        ro = mo.fo(p)
        if ro is None: continue
        try:
            flags, is_, isz = struct.unpack_from('<III', mo.d, ro)
            name_ptr = struct.unpack_from('<Q', mo.d, ro+16)[0]
        except Exception:
            continue
        nm = mo.cstr_at(name_ptr)
        if nm and ('MJMembers' in nm or 'MJPurchases' in nm or 'VIPScope' in nm):
            print(f"    classref @{cr['addr']+i:#012x} -> {nm}")

    # ---------- 本地化字符串：确认被限制功能 ----------
    print("\n" + "="*95)
    print("【4】本地化字符串中的付费功能清单（zh-Hans）")
    print("="*95)
    loc = APP / "zh-Hans.lproj" / "AppLocalizable.strings"
    if not loc.exists():
        cands = list(APP.glob('*.lproj/AppLocalizable.strings'))
        loc = cands[0] if cands else None
    features = []
    if loc and loc.exists():
        raw = loc.read_bytes()
        print(f"  文件: {loc.name} ({len(raw)} bytes)")
        # .strings 可能是 UTF-16 或 UTF-8
        for enc in ('utf-16','utf-8'):
            try:
                text = raw.decode(enc); break
            except Exception:
                continue
        # 提取 "key" = "value";
        for m in re.finditer(r'"([^"]{2,60})"\s*=\s*"([^"]{0,300})"\s*;', text):
            k, v = m.group(1), m.group(2)
            if re.search(r'(会员|VIP|专业版|订阅|购买|解锁|免费|试用|付费|广告|限制|次数|字|章节|导出|同步|备份|翻译|词典|去广告|高级|无限|永久|到期|续费|权益)', k+v, re.I):
                features.append((k, v))
        print(f"  付费相关文案: {len(features)} 条\n")
        for k,v in features[:150]:
            print(f"    [{k}] = {v[:80]}")
        (OUT/'04_localized_features.json').write_text(json.dumps([{'key':k,'value':v} for k,v in features],ensure_ascii=False,indent=2),encoding='utf-8')

    # 保存
    (OUT/'05_objc_classes.json').write_text(json.dumps(found_classes,ensure_ascii=False,indent=2),encoding='utf-8')
    print(f"\n[+] 保存: {OUT/'05_objc_classes.json'}")

if __name__=='__main__':
    main()
