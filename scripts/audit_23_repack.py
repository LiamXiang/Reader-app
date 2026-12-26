#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
重新打包 IPA（保留符号链接、清除旧签名）
"""
import os, zipfile, shutil, hashlib, json, stat
from pathlib import Path

WORK=Path(r"C:\Users\xingyouchu\WorkBuddy\2026-12-26-19-02-01\work")
SRC=WORK/'extract'
OUTDIR=WORK/'ipa_out'
IPA=OUTDIR/'com.reader.book_3.4.1_pro_unlocked.ipa'

# 清除旧签名与描述文件（签名必须在重签时由用户证书完成）
DROP_DIRS=[
    'Payload/Reader.app/_CodeSignature',
    'Payload/Reader.app/PlugIns/ShareUI.appex/_CodeSignature',
    'Payload/Reader.app/PlugIns/ShareExtension.appex/_CodeSignature',
]
DROP_FILES=[
    'Payload/Reader.app/embedded.mobileprovision',
    'Payload/Reader.app/embedded.mobileprovision.bak',
]

def should_drop(arc):
    """动态匹配任何 _CodeSignature 目录及其内容，以及描述文件"""
    if '/_CodeSignature' in arc or arc.endswith('/_CodeSignature'):
        return True
    if arc in DROP_FILES:
        return True
    return False

def collect(root):
    """收集所有条目，保留符号链接信息"""
    items=[]
    for base, dirs, files in os.walk(root):
        base_p=Path(base)
        for d in sorted(dirs):
            p=base_p/d
            items.append(('dir', p, root))
        for f in sorted(files):
            p=base_p/f
            items.append(('file', p, root))
    # 把所有目录放前面（保证 zip 顺序正确）
    dirs=[i for i in items if i[0]=='dir']
    files=[i for i in items if i[0]=='file']
    return dirs+files

def main():
    if OUTDIR.exists(): shutil.rmtree(OUTDIR)
    OUTDIR.mkdir(parents=True)

    items=collect(SRC)
    total=0; symlinks=0; skipped=0
    print("="*90); print("📦 重新打包 IPA"); print("="*90)

    with zipfile.ZipFile(IPA,'w',zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for kind,p,root in items:
            arc=str(p.relative_to(root)).replace('\\','/')
            if should_drop(arc):
                skipped+=1; continue
            st=p.lstat()
            if stat.S_ISLNK(st.st_mode):
                target=os.readlink(p).replace('\\','/')
                zi=zipfile.ZipInfo(arc)
                zi.create_system=3
                zi.external_attr=(0xA1FF)<<16     # symlink
                z.writestr(zi, target)
                symlinks+=1
            elif p.is_dir():
                zi=zipfile.ZipInfo(arc.rstrip('/')+'/')
                zi.external_attr=(0o40755 << 16) | 0x10
                z.writestr(zi,b'')
            else:
                zi=zipfile.ZipInfo(arc)
                zi.compress_type=zipfile.ZIP_DEFLATED
                zi.external_attr=(st.st_mode & 0xFFFF) << 16
                zi.date_time=(2026,12,26,19,0,0)
                z.writestr(zi, p.read_bytes())
                total+=1

    size=IPA.stat().st_size
    h=hashlib.sha256(IPA.read_bytes()).hexdigest()
    print(f"\n  条目: 文件 {total} / 目录+符号链接 {symlinks}")
    print(f"  跳过(旧签名/描述文件): {skipped}")
    print(f"  输出: {IPA}")
    print(f"  大小: {size:,} bytes ({size/1024/1024:.2f} MB)")
    print(f"  SHA256: {h}")

    # 校验：能读回 + 关键文件存在
    with zipfile.ZipFile(IPA) as z:
        names=z.namelist()
        bad=z.testzip()
        print(f"\n  ZIP 完整性: {'OK' if bad is None else 'CORRUPT '+bad}")
        must=['Payload/Reader.app/Reader','Payload/Reader.app/Info.plist',
              'Payload/Reader.app/PlugIns/ShareUI.appex/ShareUI']
        for m in must:
            print(f"    {'✓' if m in names else '✗'} {m}")
        # 符号链接校验
        sl=[n for n in names if z.getinfo(n).external_attr>>16 & 0xF000 == 0xA000]
        print(f"    符号链接: {len(sl)} 个")
        for n in sl[:5]:
            print(f"      {n} -> {z.read(n).decode()}")
        # 确认 _CodeSignature 已移除
        cs=[n for n in names if '_CodeSignature' in n]
        print(f"    旧签名残留: {len(cs)} (应为 0)")

    (WORK/'audit'/'22_ipa_repack.json').write_text(json.dumps({
        'ipa':str(IPA),'size':size,'sha256':h,'files':total,'symlinks':symlinks,
        'removed_signatures':skipped},ensure_ascii=False,indent=2),encoding='utf-8')
    print(f"\n[+] 完成")

if __name__=='__main__':
    main()
