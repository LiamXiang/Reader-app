#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
IPA 解压与 Mach-O 二进制提取
"""
import os
import sys
import zipfile
import plistlib
import json
from pathlib import Path

IPA = Path(r"C:\Users\xingyouchu\Desktop\com.reader.book_3.4.1_decrypted.ipa")
WORK = Path(r"C:\Users\xingyouchu\WorkBuddy\2026-12-26-19-02-01\work")
EXTRACT = WORK / "extract"

def main():
    WORK.mkdir(parents=True, exist_ok=True)
    if EXTRACT.exists():
        print("[*] 已存在解压目录，先清理")
        import shutil
        shutil.rmtree(EXTRACT)
    EXTRACT.mkdir(parents=True, exist_ok=True)

    print(f"[*] IPA: {IPA}")
    print(f"[*] 大小: {IPA.stat().st_size/1024/1024:.2f} MB")

    with zipfile.ZipFile(IPA) as z:
        names = z.namelist()
        print(f"[*] 条目总数: {len(names)}")

        # 关键文件清单
        app_root = None
        for n in names:
            if n.startswith("Payload/") and ".app/" in n:
                app_root = n.split(".app/")[0] + ".app"
                break
        print(f"[*] App 根目录: {app_root}")

        # 提取 Payload 全部内容
        print("[*] 开始解压 Payload ...")
        count = 0
        for n in names:
            if n.startswith("Payload/"):
                z.extract(n, EXTRACT)
                count += 1
        print(f"[*] 解压 {count} 个文件")

        # 统计顶层结构
        payload = EXTRACT / "Payload"
        for child in sorted(payload.iterdir()):
            if child.is_dir():
                print(f"    [APP DIR] {child.name}")
            else:
                print(f"    [FILE]     {child.name} ({child.stat().st_size} bytes)")

    app_dir = EXTRACT / "Payload" / "Reader.app"
    print(f"\n[*] App 目录: {app_dir}")
    if not app_dir.exists():
        print("[!] Reader.app 不存在，列出实际内容:")
        for c in sorted(payload.iterdir()):
            print("   ", c.name)
        return

    # 主二进制
    main_bin = app_dir / "Reader"
    print(f"\n[*] 主二进制: {main_bin}")
    print(f"[*] 存在: {main_bin.exists()}")
    if main_bin.exists():
        print(f"[*] 大小: {main_bin.stat().st_size/1024/1024:.2f} MB")

    # 读取 Mach-O magic
    with open(main_bin, 'rb') as f:
        magic = f.read(4)
    print(f"[*] Magic: {magic.hex()} ({magic})")
    macho = {
        b'\xfeedface': '32-bit',
        b'\xfeedfacf': '64-bit',
        b'\xcefaedfe': '32-bit (LE)',
        b'\xcffaedfe': '64-bit (LE)',
        b'\xcafebabe': 'FAT',
    }
    print(f"[*] 架构: {macho.get(magic, 'UNKNOWN')}")

    # Info.plist
    ip = app_dir / "Info.plist"
    if ip.exists():
        with open(ip, 'rb') as f:
            pl = plistlib.load(f)
        out = WORK / "Info.plist.json"
        out.write_text(json.dumps(pl, indent=2, ensure_ascii=False, default=str), encoding='utf-8')
        print(f"\n[*] Info.plist 已解析 -> {out}")
        for k in ("CFBundleIdentifier","CFBundleName","CFBundleShortVersionString",
                  "CFBundleVersion","CFBundleExecutable","MinimumOSVersion",
                  "DTPlatformVersion","DTSDKName","CFBundleExecutablePath"):
            if k in pl:
                print(f"    {k}: {pl[k]}")

    # 列出 Frameworks / PlugIns / 可执行文件
    print("\n[*] 内部可执行文件:")
    for p in sorted(app_dir.rglob("*")):
        if p.is_file() and not p.name.endswith(('.plist','.png','.jpg','.json','.strings','.nib')):
            try:
                with open(p,'rb') as f:
                    m = f.read(4)
            except Exception:
                continue
            if m in macho:
                rel = p.relative_to(app_dir)
                print(f"    {str(rel):60s} {p.stat().st_size/1024:.0f} KB  {macho[m]}")

    # embedded.mobileprovision
    prov = app_dir / "embedded.mobileprovision"
    print(f"\n[*] embedded.mobileprovision: {'存在' if prov.exists() else '不存在'}")
    if prov.exists():
        prov.rename(app_dir / "embedded.mobileprovision.bak")
        print("    已重命名为 .bak（重新打包时需移除旧签名）")

    # entitlements
    for cand in (app_dir / "Reader.entitlements", app_dir / "entitlements.plist"):
        if cand.exists():
            print(f"[*] 发现 entitlements: {cand.name}")

    print("\n[+] 完成")

if __name__ == "__main__":
    main()
