#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
精准审计：过滤系统框架符号，聚焦应用自身的付费/会员逻辑
"""
import re
import json
import struct
from pathlib import Path

WORK = Path(r"C:\Users\xingyouchu\WorkBuddy\2026-12-26-19-02-01\work")
BIN = WORK / "extract" / "Payload" / "Reader.app" / "Reader"
OUT = WORK / "audit"

SYSTEM_MODULES = {
    'Foundation','SwiftUI','UIKit','Combine','StoreKit','_StoreKit_SwiftUI',
    'PhotosUI','AVFoundation','CoreData','CloudKit','Swift','Dispatch','CryptoKit',
    'SwiftProtobuf','ObjectiveC','libc','Darwin','CoreFoundation','CoreGraphics',
    'CoreImage','CoreText','CoreML','QuartzCore','Metal','MetalKit','ARKit',
    'Vision','NaturalLanguage','PDFKit','WebKit','MapKit','AVKit','MediaPlayer',
    'Network','os','UniformTypeIdentifiers','AppKit','AuthenticationServices',
    'BackgroundTasks','Intents','WidgetKit','Charts','MetricKit','OSLog',
    'Accessibility','Speech','SafariServices','HealthKit','Contacts','EventKit',
    'LocalAuthentication','PencilKit','ReplayKit','ScreenCaptureKit','VideoToolbox',
    'Social','GameKit','StoreKitTest','Testing','XCTest','FoundationNetworking',
    'FoundationEssentials','FoundationInternationalization','swift','FoundationXML',
}

# 应用业务相关的付费关键词（更强的语义）
STRONG_PAID = re.compile(
    r'(vip|premium|pro\b|member|pay|purchas|subscri|receipt|transaction|iap|'
    r'inapp|product.?id|consumable|renew|restore|trial|expire|unlock|lock|'
    r'charge|order|price|quota|limit|free|trial|paid|plan|tier|entitle|'
    r'canBuy|needBuy|isPaid|isVip|hasPaid|isPro|isMember|isPremium|'
    r'adfree|noAd|removeAd|advanced|bonus|exclusive|unlimited)',
    re.I
)

# 中文付费词
CN_PAID = re.compile(r'(会员|付费|专业|订阅|购买|解锁|充值|续费|试用|免费|限制|'
                     r'次数|广告|去广告|开通|激活|特权|升级|内购|永久|期限|到期|'
                     r'字数|章节|书库|导出|备份|同步|导入|标注|翻译|词典)')

def load_strings(data, minlen=4):
    out = []
    cur = bytearray()
    start = 0
    for i, b in enumerate(data):
        if 32 <= b < 127:
            if not cur:
                start = i
            cur.append(b)
        else:
            if len(cur) >= minlen:
                out.append((start, cur.decode('ascii')))
            cur = bytearray()
    if len(cur) >= minlen:
        out.append((start, cur.decode('ascii')))
    return out

def is_system_swift_sym(name):
    """判断是否为系统 Swift 符号（$s + 模块名）"""
    if not name.startswith('$s'):
        return True
    m = re.match(r'\$s(\d+)([A-Za-z_][A-Za-z0-9_]*)', name)
    if not m:
        return True
    mod = m.group(2)
    return mod in SYSTEM_MODULES or mod.startswith('_')

def main():
    data = BIN.read_bytes()
    OUT.mkdir(parents=True, exist_ok=True)

    # 复用上一轮的 Mach-O 解析（简化版：直接定位段）
    # 重新解析 section 表
    magic = struct.unpack_from('<I', data, 0)[0]
    assert magic == 0xfeedfacf
    (cputype, cpusub, filetype, ncmds, sizecmds, flags, res) = struct.unpack_from('<IIIIIII', data, 4)
    off = 32
    sections = []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from('<II', data, off)
        if cmd == 0x19:
            nsects = struct.unpack_from('<I', data, off+64)[0]
            so = off + 72
            for i in range(nsects):
                sect = data[so:so+16].split(b'\x00')[0].decode('ascii','ignore')
                seg = data[so+16:so+32].split(b'\x00')[0].decode('ascii','ignore')
                addr, size, offset = struct.unpack_from('<QQI', data, so+32)
                sections.append({'seg':seg,'sect':sect,'addr':addr,'size':size,'offset':offset})
                so += 80
        off += cmdsize

    def sec(name):
        for s in sections:
            if s['sect'] == name:
                return s
        return None

    print("="*95)
    print("🎯 精准审计：应用自有付费逻辑（过滤系统框架）")
    print("="*95)

    # ---------- A. ObjC 类名 ----------
    print("\n" + "="*95)
    print("【A】应用自有 ObjC 类名（付费/会员相关）")
    print("="*95)
    s = sec('__objc_classname')
    blob = data[s['offset']:s['offset']+s['size']]
    all_cls = [(s['addr']+o, t) for o, t in load_strings(blob, 4)]
    app_cls = [(a,t) for a,t in all_cls
               if STRONG_PAID.search(t) or CN_PAID.search(t)]
    # 过滤明显系统类
    sys_pat = re.compile(r'^(NS|UI|CA|CG|CF|CI|CT|MK|SK|PK|VN|ML|AV|SCN|SL|AS|IN|SF|WK|QL)')
    app_cls = [(a,t) for a,t in app_cls if not sys_pat.match(t)]
    print(f"全部类名 {len(all_cls)} -> 应用相关付费类 {len(app_cls)}\n")
    for a,t in app_cls:
        print(f"  {a:#012x}  {t}")

    # ---------- B. ObjC 方法名 ----------
    print("\n" + "="*95)
    print("【B】应用自有 ObjC 方法名（付费/会员相关）")
    print("="*95)
    s = sec('__objc_methname')
    blob = data[s['offset']:s['offset']+s['size']]
    all_m = [(s['addr']+o, t) for o, t in load_strings(blob, 4)]
    app_m = [(a,t) for a,t in all_m if STRONG_PAID.search(t) or CN_PAID.search(t)]
    app_m = [(a,t) for a,t in app_m if not sys_pat.match(t)]
    print(f"全部方法名 {len(all_m)} -> 应用相关 {len(app_m)}\n")
    for a,t in app_m[:250]:
        print(f"  {a:#012x}  {t}")

    # ---------- C. Swift 反射字符串 ----------
    print("\n" + "="*95)
    print("【C】Swift5 反射字符串（应用自有类型/字段名）")
    print("="*95)
    s = sec('__swift5_reflstr')
    blob = data[s['offset']:s['offset']+s['size']]
    all_r = [(s['addr']+o, t) for o, t in load_strings(blob, 4)]
    app_r = [(a,t) for a,t in all_r if STRONG_PAID.search(t) or CN_PAID.search(t)]
    print(f"反射字符串 {len(all_r)} -> 相关 {len(app_r)}\n")
    for a,t in app_r[:200]:
        print(f"  {a:#012x}  {t}")

    # ---------- D. __cstring 中的付费常量 ----------
    print("\n" + "="*95)
    print("【D】__cstring 付费语义常量（排除系统 URL/框架名）")
    print("="*95)
    s = sec('__cstring')
    blob = data[s['offset']:s['offset']+s['size']]
    all_c = [(s['addr']+o, t) for o, t in load_strings(blob, 3)]
    cand = []
    for a,t in all_c:
        if STRONG_PAID.search(t) or CN_PAID.search(t):
            if len(t) <= 160:
                cand.append((a,t))
    print(f"__cstring {len(all_c)} -> 付费相关 {len(cand)}\n")
    for a,t in cand[:300]:
        print(f"  {a:#012x}  {t}")

    # ---------- E. __cfstring (Swift String 常量) ----------
    print("\n" + "="*95)
    print("【E】__cfstring 段（CFString 常量）")
    print("="*95)
    s = sec('__cfstring')
    print(f"  __cfstring addr={s['addr']:#x} size={s['size']} 条目数≈{s['size']//32}")

    # ---------- F. 二进制中所有 "isVip"/"vip" 类小写 key ----------
    print("\n" + "="*95)
    print("【F】UserDefaults / 状态键候选（完整）")
    print("="*95)
    keys = set()
    for a,t in all_c:
        if re.fullmatch(r'[A-Za-z][A-Za-z0-9_]{1,60}', t) and (STRONG_PAID.search(t) or CN_PAID.search(t)):
            keys.add(t)
    for k in sorted(keys):
        print(f"  {k}")

    # ---------- G. 完整 URL 列表 ----------
    print("\n" + "="*95)
    print("【G】全部 API URL")
    print("="*95)
    urls = sorted(set(m.group().decode('ascii','ignore')
                      for m in re.finditer(rb'https?://[A-Za-z0-9._\-/%\?=&:]{8,200}', data)))
    pay_urls = [u for u in urls if STRONG_PAID.search(u) or CN_PAID.search(u)]
    print(f"总计 {len(urls)} 个 URL, 付费相关 {len(pay_urls)}\n")
    for u in pay_urls:
        print(f"  {u}")
    print("\n  --- 其他域名概览 ---")
    doms = sorted(set(re.sub(r'^https?://([^/]+).*$', r'\1', u) for u in urls))
    for dm in doms:
        print(f"    {dm}")

    # 保存
    res = {
        'objc_classes': [{'addr':hex(a),'name':t} for a,t in app_cls],
        'objc_methods': [{'addr':hex(a),'name':t} for a,t in app_m],
        'swift_reflect': [{'addr':hex(a),'name':t} for a,t in app_r],
        'cstrings': [{'addr':hex(a),'name':t} for a,t in cand],
        'state_keys': sorted(keys),
        'pay_urls': pay_urls,
        'all_domains': doms,
    }
    p = OUT / "02_precise_scan.json"
    p.write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding='utf-8')
    print(f"\n[+] 保存: {p}")

if __name__ == "__main__":
    main()
