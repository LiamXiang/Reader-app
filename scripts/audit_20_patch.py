#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Reader App 二进制 Patch 执行器
把付费判断函数改写为恒返回 YES (mov w0,#1 ; ret)
ARM64: mov w0,#1 = 0x52800020 ; ret = 0xD65F03C0
"""
import struct, json, hashlib, shutil, os
from pathlib import Path

WORK=Path(r"C:\Users\xingyouchu\WorkBuddy\2026-12-26-19-02-01\work")
APP=WORK/'extract'/'Payload'/'Reader.app'
BIN=APP/'Reader'
AUD=WORK/'audit'
OUT=WORK/'patched'

MOV_W0_1 = 0x52800020
RET      = 0xD65F03C0
PATCH_BYTES = struct.pack('<II', MOV_W0_1, RET)

# ============ Patch 清单（全部来自二进制实证定位） ============
PATCHES = [
    {
        'id':'RC-01',
        'class':'RCEntitlementInfo',
        'selector':'isActive',
        'vm':0x0101848928,
        'why':'RevenueCat 权益激活判定主入口（尾调用 isActiveInAnyEnvironment）',
        'layer':'RevenueCat 权益层',
    },
    {
        'id':'RC-02',
        'class':'RCEntitlementInfo',
        'selector':'isActiveInAnyEnvironment',
        'vm':0x0101847490,
        'why':'权益在任意环境(生产/沙盒)是否有效——真实计算体',
        'layer':'RevenueCat 权益层',
    },
    {
        'id':'RC-03',
        'class':'RCEntitlementInfo',
        'selector':'isActiveInCurrentEnvironment',
        'vm':0x01018473d4,
        'why':'当前环境权益有效性',
        'layer':'RevenueCat 权益层',
    },
    {
        'id':'RC-04',
        'class':'RCSubscriptionInfo',
        'selector':'isActive',
        'vm':0x010164fb24,
        'why':'订阅信息有效性判定',
        'layer':'RevenueCat 权益层',
    },
    {
        'id':'RC-05',
        'class':'RCSubscriptionInfo',
        'selector':'willRenew',
        'vm':0x010164fb50,
        'why':'自动续订状态判定（影响订阅管理展示）',
        'layer':'RevenueCat 权益层',
    },
]

def build_section_map(data):
    nc=struct.unpack_from('<I',data,16)[0]
    sections=[];off=32
    for _ in range(nc):
        cmd,csz=struct.unpack_from('<II',data,off)
        if cmd==0x19:
            ns=struct.unpack_from('<I',data,off+64)[0];so=off+72
            for i in range(ns):
                sect=data[so:so+16].split(b'\x00')[0].decode('ascii','ignore')
                seg=data[so+16:so+32].split(b'\x00')[0].decode('ascii','ignore')
                addr,sz,offset=struct.unpack_from('<QQI',data,so+32)
                sections.append((seg,sect,addr,sz,offset));so+=80
        off+=csz
    return sections

def main():
    print("="*100); print("🔧 Reader App 二进制 Patch 执行器"); print("="*100)
    data=bytearray(BIN.read_bytes())
    sections=build_section_map(data)

    def fo(va):
        for seg,sect,addr,sz,offset in sections:
            if addr<=va<addr+sz: return offset+(va-addr)
        return None

    # ---------- 1. 备份 ----------
    OUT.mkdir(parents=True, exist_ok=True)
    bak=OUT/'Reader.original.bin'
    if not bak.exists():
        shutil.copy2(BIN, bak)
        print(f"\n[1] 原件已备份: {bak}")
    orig_hash=hashlib.sha256(bak.read_bytes()).hexdigest()
    print(f"    原件 SHA256: {orig_hash}")
    print(f"    原件大小  : {len(bak.read_bytes()):,} bytes")

    # ---------- 2. 校验 patch 前字节 ----------
    print(f"\n[2] Patch 前校验:")
    for p in PATCHES:
        off=fo(p['vm'])
        if off is None:
            p['status']='FAILED: 地址不在任何 section 内'
            print(f"    ✗ {p['id']} {p['class']} -[{p['selector']}] 地址 {p['vm']:#x} 无效")
            continue
        before=data[off:off+8]
        p['off']=off
        p['before']=before.hex()
        p['before_insn']=[f"{struct.unpack_from('<I',before,i)[0]:#010x}" for i in (0,4)]
        print(f"    · {p['id']} {p['class']} -[{p['selector']}]")
        print(f"        vm={p['vm']:#012x} fo={off:#x}  before: {' '.join(p['before_insn'])}")

    # ---------- 3. 执行 patch ----------
    print(f"\n[3] 执行 Patch:")
    ok=0
    for p in PATCHES:
        if 'off' not in p: continue
        off=p['off']
        data[off:off+8]=PATCH_BYTES
        after=data[off:off+8]
        p['after']=after.hex()
        p['after_insn']=[f"{struct.unpack_from('<I',after,i)[0]:#010x}" for i in (0,4)]
        p['status']='OK'
        ok+=1
        print(f"    ✓ {p['id']} {p['class']} -[{p['selector']}]")
        print(f"        after : {' '.join(p['after_insn'])}   (mov w0,#1 ; ret)")
    print(f"\n    成功 {ok}/{len(PATCHES)} 处")

    # ---------- 4. 写回 ----------
    BIN.write_bytes(bytes(data))
    new_hash=hashlib.sha256(bytes(data)).hexdigest()
    print(f"\n[4] 写回完成")
    print(f"    新 SHA256: {new_hash}")
    print(f"    变化字节: {sum(1 for a,b in zip(bak.read_bytes(), bytes(data)) if a!=b)}")

    # ---------- 5. 验证 ----------
    print(f"\n[5] 回读验证:")
    data2=BIN.read_bytes()
    for p in PATCHES:
        if 'off' not in p: continue
        got=data2[p['off']:p['off']+8]
        good = got==PATCH_BYTES
        print(f"    {'✓' if good else '✗'} {p['id']} @{p['vm']:#012x}  {got.hex()}  {'MOV w0,#1 ; RET' if good else 'MISMATCH'}")

    # ---------- 6. 保存清单 ----------
    manifest={
        'binary':str(BIN),
        'original_sha256':orig_hash,
        'patched_sha256':new_hash,
        'original_size':len(bak.read_bytes()),
        'patched_size':len(data2),
        'patch_instruction':'mov w0, #1 ; ret  (0x52800020 / 0xD65F03C0)',
        'patches':PATCHES,
    }
    (AUD/'19_patch_manifest.json').write_text(json.dumps(manifest,ensure_ascii=False,indent=2),encoding='utf-8')
    print(f"\n[+] Patch 清单: {AUD/'19_patch_manifest.json'}")

if __name__=='__main__':
    main()
