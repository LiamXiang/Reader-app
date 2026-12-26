#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
通用 Mach-O 全量审计引擎
对任意二进制穷尽枚举：
  D1 内购/权益 SDK 识别
  D2 权益判定方法全集（所有 Bool 型，不预筛）
  D3 Swift 反射属性全集（功能开关语义）
  D4 限制类常量全集（免费额度/次数）
  D5 UserDefaults / 持久化 key 全集
  D6 API 端点与主机全集
  D7 第三方 SDK 风险面
输出结构化审计矩阵
"""
import struct, re, json, os
from pathlib import Path

WORK=Path(r"C:\Users\xingyouchu\WorkBuddy\2026-12-26-19-02-01\work")
ROOT=WORK/'extract'/'Payload'/'Reader.app'
OUT=WORK/'audit'

# ---------------- Mach-O 解析 ----------------
class MO:
    def __init__(s, path):
        s.path=Path(path); s.d=s.path.read_bytes(); s.sections=[]; s.symbols=[]; s.parse()
    def parse(s):
        d=s.d
        if len(d)<64: raise ValueError("too small")
        magic=struct.unpack_from('<I',d,0)[0]
        if magic==0xcafebabe:
            n=struct.unpack_from('>I',d,4)[0]
            for i in range(n):
                ct,cs,off,size,al=struct.unpack_from('>IIIII',d,8+i*20)
                if ct==0x0100000C: s.d=d[off:off+size]; break
            else: s.d=d
            magic=struct.unpack_from('<I',s.d,0)[0]
        if magic not in (0xfeedface,0xfeedfacf): raise ValueError(f"magic {magic:#x}")
        s.is64 = magic==0xfeedfacf
        if s.is64:
            (s.cputype,s.cpusub,s.filetype,s.ncmds,s.sizecmds,s.flags,s.res)=struct.unpack_from('<IIIIIII',d,4); off=32
        else:
            (s.cputype,s.cpusub,s.filetype,s.ncmds,s.sizecmds,s.flags)=struct.unpack_from('<IIIIII',d,4); off=28
        for _ in range(s.ncmds):
            cmd,csz=struct.unpack_from('<II',d,off)
            if cmd==0x19: s._seg64(off)
            elif cmd==0x01: s._seg32(off)
            elif cmd==0x02: s._symtab(off)
            off+=csz
    def _seg64(s,off):
        ns=struct.unpack_from('<I',s.d,off+64)[0]; so=off+72
        for i in range(ns):
            sect=s.d[so:so+16].split(b'\x00')[0].decode('ascii','ignore')
            seg=s.d[so+16:so+32].split(b'\x00')[0].decode('ascii','ignore')
            addr,size,offset=struct.unpack_from('<QQI',s.d,so+32)
            s.sections.append({'seg':seg,'sect':sect,'addr':addr,'size':size,'offset':offset}); so+=80
    def _seg32(s,off):
        ns=struct.unpack_from('<I',s.d,off+48)[0]; so=off+56
        for i in range(ns):
            sect=s.d[so:so+16].split(b'\x00')[0].decode('ascii','ignore')
            seg=s.d[so+16:so+32].split(b'\x00')[0].decode('ascii','ignore')
            addr,size,offset=struct.unpack_from('<III',s.d,so+32)
            s.sections.append({'seg':seg,'sect':sect,'addr':addr,'size':size,'offset':offset}); so+=68
    def _symtab(s,off):
        symoff,nsyms,stroff,strsize=struct.unpack_from('<IIII',s.d,off+8)
        for i in range(nsyms):
            so=symoff+i*16
            if so+16>len(s.d): break
            ns,nt,nsec,nd,nv=struct.unpack_from('<IBBHQ',s.d,so)
            if ns==0 or ns>=strsize: continue
            e=s.d.find(b'\x00',stroff+ns,stroff+strsize)
            if e<0: continue
            nm=s.d[stroff+ns:e].decode('utf-8','ignore')
            s.symbols.append({'name':nm,'addr':nv,'type':nt})
    def sec(s,n):
        for x in s.sections:
            if x['sect']==n: return x
        return None
    def fo(s,va):
        for x in s.sections:
            if x['addr']<=va<x['addr']+x['size']:
                return x['offset']+(va-x['addr'])
        return None
    def cstr(s,va,ml=400):
        o=s.fo(va)
        if o is None: return None
        e=s.d.find(b'\x00',o,o+ml)
        return s.d[o:e].decode('utf-8','ignore') if e>0 else None
    def strings(s,sectname,minlen=3):
        sc=s.sec(sectname)
        if not sc: return []
        out=[]; cur=bytearray(); st=0
        blob=s.d[sc['offset']:sc['offset']+sc['size']]
        for i,b in enumerate(blob):
            if 32<=b<127:
                if not cur: st=i
                cur.append(b)
            else:
                if len(cur)>=minlen: out.append((sc['addr']+st,cur.decode('ascii')))
                cur=bytearray()
        if len(cur)>=minlen: out.append((sc['addr']+st,cur.decode('ascii')))
        return out
    def dec(s,r): return (r & 0xFFFFFFFF)+0x100000000

# ---------------- 语义分类 ----------------
PAT_ENTITLE = re.compile(r'(isVip|isMember|isPro\b|isPremium|hasPaid|isPurchased|isSubscribed|'
    r'isUnlocked|isLocked|needBuy|shouldPay|canBuy|payRequired|isTrial|isExpired|'
    r'isSubscriptionActive|isActive|willRenew|entitle|purchase|subscription|'
    r'unlock|receipt|transaction|renew|vip|member|premium|trial|expire|paid|purchase|'
    r'billingPlan|productPaidPrice|restore)',re.I)
PAT_STATE = re.compile(r'^(is|has|can|should|need|will|get|check|use|are|allow|enable|support|show|open)[A-Z]')
PAT_LIMIT = re.compile(r'(limit|quota|maxCount|countLimit|freeLimit|freeCount|freeChapter|freeBook|'
    r'adFree|removeAd|noAd|advert|popUp|popup|upgrade|charge|paywall|pricing|price|order|'
    r'purchasePrice|freeUse|freeDays|trialPeriod)',re.I)
PAT_CN = re.compile(r'(会员|付费|专业版|订阅|购买|解锁|充值|续费|试用|免费|限制|次数|广告|'
    r'去广告|开通|激活|特权|升级|内购|永久|到期|字数|章节|导出|翻译|词典|云盘)')

IAP_SDKS = {
    'StoreKit1':'SKPayment','StoreKit2':'Product.products','StoreKit2SwiftUI':'SubscriptionStoreView',
    'RevenueCat':'RCPurchases','StoreKitTest':'SKTestSession','Adapty':'Adapty',
    'Paddle':'Paddle','Stripe':'STPPayment','PayPal':'PayPal','BMesh':'BMPurchase',
    'SwiftyStore':'SwiftyStore','Y unmall':'Y unmall',
}
THIRD_PARTY = re.compile(r'(Aliyunpan|UMCommon|UMDevice|UMeng|AMSMB2|EncryptedZIP|JXPatternLock|'
    r'GRDB|Kingfisher|Tiercel|IQKeyboard|IQText|ZLPhotoBrowser|UMBuild|UMInApp|'
    r'Cosmos|DeviceKit|Sentry|Firebase|GoogleMobileAds|AppLovin|Adjust|AppsFlyer|'
    r'JPush|UMPush|TalkingData|MobClick|GrowingIO|SensorsData|)')
THIRD_PARTY_B = re.compile(rb'(Aliyunpan|UMCommon|UMDevice|UMeng|AMSMB2|EncryptedZIP|JXPatternLock|GRDB|Kingfisher|Tiercel|IQKeyboard|IQText|ZLPhotoBrowser|UMBuild|UMInApp|Cosmos|DeviceKit|Sentry|Firebase|GoogleMobileAds|AppLovin|Adjust|AppsFlyer|JPush|UMPush|TalkingData|MobClick|GrowingIO|SensorsData)')
SERVER_VIP = re.compile(r'(/vip/|vipInfo|vip/feature|VipInfo|VIPInfo|getVip|member/info|member/status|'
    r'user/vip|/member/|premium/status|isVip|isMember|isPro)',re.I)

def bool_methods(mo):
    """解析所有 ObjC 类方法"""
    cl=mo.sec('__objc_classlist')
    if not cl: return {}, {}
    mn=mo.sec('__objc_methname')
    mnames={}
    if mn:
        cur=bytearray(); st=0
        for a,t in mo.strings('__objc_methname',2):
            mnames[a]=t
    cld=mo.d[cl['offset']:cl['offset']+cl['size']]
    TEXT=mo.sec('__text')
    def is_code(va): return TEXT and TEXT['addr']<=va<TEXT['addr']+TEXT['size']
    classes={}
    for i in range(len(cld)//8):
        raw=struct.unpack_from('<Q',cld,i*8)[0]
        ctf=mo.fo(mo.dec(raw))
        if ctf is None: continue
        bits=struct.unpack_from('<Q',mo.d,ctf+32)[0]
        rof=mo.fo(mo.dec(bits & ~0x7))
        if rof is None: continue
        nm=mo.cstr(mo.dec(struct.unpack_from('<Q',mo.d,rof+24)[0]))
        if not nm or len(nm)>120: continue
        bm=mo.dec(struct.unpack_from('<Q',mo.d,rof+32)[0])
        bmf=mo.fo(bm)
        if bmf is None: continue
        ef,cnt=struct.unpack_from('<II',mo.d,bmf)
        es=ef & 0x7FFFFFFC
        if es!=12 or cnt==0 or cnt>2000: continue
        ms=[]
        for j in range(cnt):
            e=bmf+8+j*12
            if e+12>len(mo.d): break
            nr,f1,f2=struct.unpack_from('<iii',mo.d,e)
            slot_n=bm+8+j*12; slot_2=bm+16+j*12
            na=slot_n+nr; nf=mo.fo(na)
            name=None
            if nf is not None:
                name=mo.cstr(mo.dec(struct.unpack_from('<Q',mo.d,nf)[0]))
            ia=slot_2+f2
            imp=ia if is_code(ia) else None
            if name and imp: ms.append({'name':name,'imp':imp})
        if ms and nm not in classes: classes[nm]=ms
    return classes, mnames

def audit_binary(path, label):
    print("\n"+"="*100)
    print(f"🔬 全量审计: {label}")
    print(f"   {path}")
    print("="*100)
    try:
        mo=MO(path)
    except Exception as e:
        print(f"   [!] 无法解析: {e}")
        return None
    res={'label':label,'path':str(path),'size':len(mo.d)}
    print(f"  大小 {len(mo.d)/1024/1024:.2f} MB · sections {len(mo.sections)} · 符号 {len(mo.symbols)}")

    classes, mnames = bool_methods(mo)
    res['objc_classes']=len(classes)

    # ---- D2 权益/状态判定方法全集 ----
    hits=[]
    for cn,ms in classes.items():
        for m in ms:
            s=m['name']
            if PAT_STATE.match(s) and (PAT_ENTITLE.search(s) or PAT_LIMIT.search(s)):
                hits.append({'class':cn,'sel':s,'imp':hex(m['imp'])})
    res['D2_entitlement_methods']=hits
    print(f"\n  【D2】权益/限制判定方法全集: {len(hits)} 个")
    for h in hits[:60]:
        print(f"      {h['imp']}  {h['class'][:46]:46s} -[{h['sel']}]")

    # ---- D3 Swift 反射属性全集 ----
    refl=[]
    for a,t in mo.strings('__swift5_reflstr',3):
        if PAT_CN.search(t) or (PAT_STATE.match(t) and PAT_ENTITLE.search(t)):
            refl.append({'addr':hex(a),'name':t})
    res['D3_swift_props']=refl
    print(f"\n  【D3】Swift 反射功能开关属性: {len(refl)} 个")
    for r in refl[:60]:
        print(f"      {r['addr']}  {r['name']}")

    # ---- D5 UserDefaults / 持久化 key ----
    keys=set()
    for a,t in mo.strings('__cstring',3):
        if re.fullmatch(r'[A-Za-z][A-Za-z0-9_.]{2,60}',t) and (PAT_ENTITLE.search(t) or PAT_LIMIT.search(t) or PAT_CN.search(t)):
            keys.add(t)
    res['D5_state_keys']=sorted(keys)
    print(f"\n  【D5】状态/限制持久化 key: {len(keys)} 个")
    for k in sorted(keys)[:50]: print(f"      {k}")

    # ---- D6 API 端点 / 主机 ----
    eps=set(); hosts=set()
    for m in re.finditer(rb'(/(?:api|business|v[0-9]|user|member|vip|account|order|pay|product|subscription)[A-Za-z0-9._/\-]{2,80})', mo.d):
        eps.add(m.group().decode('ascii','ignore'))
    for m in re.finditer(rb'https?://([A-Za-z0-9.\-]{4,60})', mo.d):
        hosts.add(m.group(1).decode('ascii','ignore'))
    vip_eps=sorted(e for e in eps if SERVER_VIP.search(e))
    res['D6_api_endpoints']=sorted(eps); res['D6_vip_endpoints']=vip_eps; res['D6_hosts']=sorted(hosts)
    print(f"\n  【D6】API 端点 {len(eps)} 个 / 主机 {len(hosts)} 个 · 其中 VIP 相关端点 {len(vip_eps)} 个")
    for e in vip_eps[:30]: print(f"      {e}")
    print(f"      主机: {', '.join(sorted(hosts)[:14])}")

    # ---- D7 第三方 SDK ----
    sdks=sorted(set(k for k in IAP_SDKS if k.encode() in mo.d))
    tp=sorted(set(m.group().decode('ascii','ignore') for m in THIRD_PARTY_B.finditer(mo.d)))
    res['D1_iap_sdks']=sdks; res['D7_third_party']=tp
    print(f"\n  【D1】内购 SDK: {sdks}")
    print(f"  【D7】第三方 SDK 标识: {tp[:14]}")

    # ---- D4 限制类常量 ----
    cons=[]
    for a,t in mo.strings('__cstring',3):
        if PAT_LIMIT.search(t) or PAT_CN.search(t):
            if len(t)<=140: cons.append({'addr':hex(a),'str':t})
    res['D4_limit_constants']=cons
    print(f"\n  【D4】限制/额度类常量: {len(cons)} 个")
    for c in cons[:50]: print(f"      {c['addr']}  {c['str']}")

    return res

def main():
    OUT.mkdir(parents=True,exist_ok=True)
    targets=[
        (ROOT/'Reader','主应用 Reader (42.45MB)'),
        (ROOT/'PlugIns'/'ShareExtension.appex'/'ShareExtension','分享扩展 ShareExtension'),
        (ROOT/'PlugIns'/'ShareUI.appex'/'ShareUI','分享扩展 ShareUI'),
        (ROOT/'Frameworks'/'AMSMB2.framework'/'AMSMB2','Framework AMSMB2 (阿里云盘SMB)'),
        (ROOT/'Frameworks'/'EncryptedZIP.framework'/'EncryptedZIP','Framework EncryptedZIP'),
        (ROOT/'Frameworks'/'UMCommon.framework'/'UMCommon','Framework UMCommon (友盟)'),
        (ROOT/'Frameworks'/'UMDevice.framework'/'UMDevice','Framework UMDevice (友盟)'),
    ]
    all_res=[]
    for p,label in targets:
        if not p.exists():
            print(f"\n[!] 缺失: {p}"); continue
        r=audit_binary(p,label)
        if r: all_res.append(r)
    (OUT/'23_full_matrix.json').write_text(json.dumps(all_res,ensure_ascii=False,indent=2),encoding='utf-8')
    print(f"\n[+] 审计矩阵: {OUT/'23_full_matrix.json'}")

if __name__=='__main__':
    main()
