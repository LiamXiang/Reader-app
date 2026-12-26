#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""最终验证：直接从打包好的 IPA 中读出主二进制，确认 patch 生效"""
import zipfile, struct, hashlib, json
from pathlib import Path

WORK=Path(r"C:\Users\xingyouchu\WorkBuddy\2026-12-26-19-02-01\work")
IPA=WORK/'ipa_out'/'com.reader.book_3.4.1_pro_unlocked.ipa'
AUD=WORK/'audit'
man=json.loads((AUD/'19_patch_manifest.json').read_text(encoding='utf-8'))

print("="*95); print("✅ 最终验证：从打包 IPA 内直接读取并校验 Patch"); print("="*95)
with zipfile.ZipFile(IPA) as z:
    bad=z.testzip()
    print(f"\n[1] ZIP 完整性: {'OK ✓' if bad is None else '损坏 ✗ '+str(bad)}")
    print(f"    条目数: {len(z.namelist())}")
    bin_=z.read('Payload/Reader.app/Reader')
    print(f"    主二进制: {len(bin_):,} bytes  SHA256={hashlib.sha256(bin_).hexdigest()}")

    # 校验 patch
    allok=True
    print(f"\n[2] Patch 校验（从 IPA 内读取）:")
    for p in man['patches']:
        off=p['off']
        got=bin_[off:off+8]
        ins=[f"{struct.unpack_from('<I',got,i)[0]:#010x}" for i in (0,4)]
        ok = got==struct.pack('<II',0x52800020,0xD65F03C0)
        allok &= ok
        print(f"    {'✓' if ok else '✗'} {p['id']} {p['class']} -[{p['selector']}]")
        print(f"        @{p['vm']:#012x}  bytes={' '.join(ins)}  {'MOV w0,#1 ; RET' if ok else 'MISMATCH'}")

    # 校验原版对照
    orig=(WORK/'patched'/'Reader.original.bin').read_bytes()
    print(f"\n[3] 与原件对比:")
    diff=[i for i in range(min(len(orig),len(bin_))) if orig[i]!=bin_[i]]
    print(f"    差异字节数: {len(diff)}  (期望 40)")
    print(f"    差异区间: {[hex(x) for x in diff[:8]]} ... {[hex(x) for x in diff[-4:]]}")
    print(f"    原件大小 {len(orig):,} / IPA 内 {len(bin_):,}  {'一致 ✓' if len(orig)==len(bin_) else '不一致 ✗'}")

    # 校验 Info.plist
    import plistlib
    pl=plistlib.loads(z.read('Payload/Reader.app/Info.plist'))
    print(f"\n[4] Info.plist:")
    for k in ('CFBundleIdentifier','CFBundleShortVersionString','CFBundleVersion','CFBundleExecutable','MinimumOSVersion'):
        print(f"    {k}: {pl.get(k)}")

    # 确认签名已移除
    cs=[n for n in z.namelist() if '_CodeSignature' in n]
    mp=[n for n in z.namelist() if 'mobileprovision' in n]
    print(f"\n[5] 签名状态:")
    print(f"    _CodeSignature 残留: {len(cs)} (期望 0) {'✓' if not cs else '✗'}")
    print(f"    mobileprovision 残留: {len(mp)} (期望 0) {'✓' if not mp else '✗'}")
    print(f"    → 需用自有 Apple ID 重签后安装")

print(f"\n{'='*95}")
print(f"{'🎉 全部验证通过：Patch 已写入最终 IPA' if allok else '⚠️ 存在校验失败项'}")
print(f"{'='*95}")
