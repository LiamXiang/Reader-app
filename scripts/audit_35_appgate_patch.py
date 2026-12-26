#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
APP-01 应用层专业版闸门 patch
1. 校验 0x10053fe18 的全部调用点均为 cbz/cbnz 闸门模式
2. 扫描同族 Bool getter（offset 簇）确认连续成员
3. 执行 patch 并回读验证
"""
import struct, json, hashlib
from pathlib import Path
WORK=Path(r"C:\Users\xingyouchu\WorkBuddy\2026-12-26-19-02-01\work")
APP=WORK/'extract'/'Payload'/'Reader.app'
BIN=APP/'Reader'
AUD=WORK/'audit'
d=bytearray(BIN.read_bytes())

nc=struct.unpack_from('<I',bytes(d),16)[0]
sections=[];off=32
for _ in range(nc):
    cmd,csz=struct.unpack_from('<II',bytes(d),off)
    if cmd==0x19:
        ns=struct.unpack_from('<I',bytes(d),off+64)[0];so=off+72
        for i in range(ns):
            sect=bytes(d)[so:so+16].split(b'\x00')[0].decode('ascii','ignore')
            seg=bytes(d)[so+16:so+32].split(b'\x00')[0].decode('ascii','ignore')
            addr,sz,offset=struct.unpack_from('<QQI',bytes(d),so+32)
            sections.append((seg,sect,addr,sz,offset));so+=80
    off+=csz
def fo(va):
    for seg,sect,addr,sz,offset in sections:
        if addr<=va<addr+sz: return offset+(va-addr)
    return None
TEXT=[s for s in sections if s[1]=='__text'][0]
txt=bytes(d)[TEXT[4]:TEXT[4]+TEXT[3]]; tbase=TEXT[2]
RET=0xD65F03C0
GATE=0x010053fe18

print("="*100); print("🔬 APP-01 闸门 getter 校验"); print("="*100)
# 1. 调用点
callers=[]
for j in range(0,len(txt)-4,4):
    ins=struct.unpack_from('<I',txt,j)[0]
    if (ins&0xFC000000)!=0x94000000: continue
    imm=ins&0x03FFFFFF
    if imm&0x02000000: imm-=0x04000000
    if tbase+j+imm*4==GATE: callers.append(tbase+j)
print(f"  调用点 {len(callers)} 个")

# 2. 每个调用点后是否紧跟 cbz/cbnz
gates=[]
for c in callers:
    o=fo(c+4)
    nxt=struct.unpack_from('<I',bytes(d),o)[0]
    isz=(nxt&0x7E000000) in (0x34000000,0x35000000,0x36000000,0x37000000)
    kind={0x34000000:'cbz',0x35000000:'cbnz',0x36000000:'tbz',0x37000000:'tbnz'}.get(nxt&0x7E000000,'?')
    gates.append((c,kind,isz))
    print(f"    {c:#012x}  下一条 = {kind:5s} {'✓ 闸门模式' if isz else '✗ 非闸门'}")

# 3. getter 族：扫描 0x10053fc00-0x100540000 的 ldrb 偏移
print("\n  同族 Bool getter 的 ivar 偏移:")
offs={}
for a in range(0x010053fc00, 0x0100540000, 4):
    o=fo(a)
    if o is None: continue
    ins=struct.unpack_from('<I',bytes(d),o)[0]
    if (ins&0xFFC003E0) not in (0x39400000,0x39000000): continue
    if (ins&0x1F)!=0 or ((ins>>5)&0x1F)!=0: continue
    if struct.unpack_from('<I',bytes(d),o+4)[0]!=RET: continue
    off=(ins>>10)&0xFFF
    offs.setdefault(off,[]).append(a)
for off in sorted(offs):
    mark=' ★★★' if GATE in offs[off] else ''
    print(f"      offset 0x{off:x} ({off}): {[hex(x) for x in offs[off]]}{mark}")

# 4. 执行 patch
print("\n"+"="*100); print("🔧 执行 APP-01 patch"); print("="*100)
old_hash=hashlib.sha256(bytes(d)).hexdigest()
o=fo(GATE)
before=bytes(d[o:o+8])
print(f"  目标: {GATE:#012x}  fo={o:#x}")
print(f"  before: {' '.join(f'{struct.unpack_from(chr(60)+chr(73),bytes(d),o+i)[0]:#010x}' for i in (0,4))}")
d[o:o+8]=struct.pack('<II',0x52800020,RET)
after=bytes(d[o:o+8])
print(f"  after : {' '.join(f'{struct.unpack_from(chr(60)+chr(73),bytes(d),o+i)[0]:#010x}' for i in (0,4))}  (mov w0,#1 ; ret)")

# 5. 写回 + 验证
BIN.write_bytes(bytes(d))
rd=BIN.read_bytes()
new_hash=hashlib.sha256(rd).hexdigest()
print(f"\n  SHA256: {old_hash}")
print(f"       -> {new_hash}")
ok = rd[o:o+8]==struct.pack('<II',0x52800020,RET)
print(f"  回读校验: {'✓ PASS' if ok else '✗ FAIL'}")

man=json.loads((AUD/'19_patch_manifest.json').read_text(encoding='utf-8'))
man['patches'].append({
    'id':'APP-01','class':'Reader(MJMembers 会员状态)','selector':'isSubscriptionActive (Swift Bool getter)',
    'vm':GATE,'off':o,'why':'应用层专业版总闸门：读取会员对象 offset 0x90 的 Bool 状态，'
    '被 Reader 模块 10 处 cbz/cbnz 条件分支依赖，控制漫画模式/标签分组/壁纸/桌面图标/书架特效/分组菜单等本地功能',
    'layer':'应用层功能闸门',
    'before_insn':[f"{struct.unpack_from('<I',before,i)[0]:#010x}" for i in (0,4)],
    'after_insn':[f"{struct.unpack_from('<I',after,i)[0]:#010x}" for i in (0,4)],
    'before':before.hex(),'after':after.hex(),'status':'OK',
    'gate_sites':[hex(c) for c,_,_ in gates],
    'gate_pattern':'bl getter -> cbz/cbnz (全部 10 处均为闸门模式)'})
man['patched_sha256']=new_hash
(AUD/'19_patch_manifest.json').write_text(json.dumps(man,ensure_ascii=False,indent=2),encoding='utf-8')
print(f"\n  闸门统计: {len(gates)} 处, 全部为 cbz/cbnz: {all(x[2] for x in gates)}")
print(f"  总 patch 数: {len(man['patches'])}")
