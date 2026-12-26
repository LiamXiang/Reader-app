#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
应用层付费闸门全量反查 v2
从本地化 .strings 提取真实付费文案 → 在二进制中按 UTF-8 字节搜索 →
定位引用点 → 回溯分支条件 → 汇总闸门 getter
"""
import struct, re, json, plistlib
from pathlib import Path
WORK=Path(r"C:\Users\xingyouchu\WorkBuddy\2026-12-26-19-02-01\work")
APP=WORK/'extract'/'Payload'/'Reader.app'
d=(APP/'Reader').read_bytes()
nc=struct.unpack_from('<I',d,16)[0]
sections=[];off=32
for _ in range(nc):
    cmd,csz=struct.unpack_from('<II',d,off)
    if cmd==0x19:
        ns=struct.unpack_from('<I',d,off+64)[0];so=off+72
        for i in range(ns):
            sect=d[so:so+16].split(b'\x00')[0].decode('ascii','ignore')
            seg=d[so+16:so+32].split(b'\x00')[0].decode('ascii','ignore')
            addr,sz,offset=struct.unpack_from('<QQI',d,so+32)
            sections.append((seg,sect,addr,sz,offset));so+=80
    off+=csz
def fo(va):
    for seg,sect,addr,sz,offset in sections:
        if addr<=va<addr+sz: return offset+(va-addr)
    return None
def cstrb(va,ml=400):
    o=fo(va)
    if o is None: return None
    e=d.find(b'\x00',o,o+ml)
    return d[o:e].decode('utf-8','ignore') if e>0 else None
TEXT=[s for s in sections if s[1]=='__text'][0]
txt=d[TEXT[4]:TEXT[4]+TEXT[3]]; tbase=TEXT[2]

# ---------- 1. 本地化付费文案 ----------
PAY=re.compile(r'(需要升级|升级到专业版|专业版|会员|订阅|购买后|开通|付费|去解锁|解锁后|'
               r'免费试用|试用结束|已过期|开通会员|永久|升级|'
               r'upgrad\w*\s+to\s+pro|requires\s+pro|pro\s+version|premium\s+required|'
               r'vip\s+required|purchase\s+to\s+unlock)',re.I)
cands={}
for loc in sorted(APP.glob('*.lproj/AppLocalizable.strings')):
    try:
        with open(loc,'rb') as f: pl=plistlib.load(f)
    except Exception: continue
    for k,v in pl.items():
        if not isinstance(v,str): continue
        for piece in re.split(r'[\n\r]', v):
            piece=piece.strip()
            if len(piece)>=4 and PAY.search(piece):
                cands.setdefault(piece,set()).add(loc.parent.name)
print("="*100); print(f"💰 本地化付费文案: {len(cands)} 条"); print("="*100)

# ---------- 2. 在二进制中搜索 ----------
print("\n[*] 在二进制中搜索文案字节...")
found={}
for text in cands:
    b=text.encode('utf-8')
    idx=0
    while True:
        idx=d.find(b,idx)
        if idx<0: break
        # 定位所属 section 与 vm 地址
        for seg,sect,addr,sz,offset in sections:
            if offset<=idx<offset+sz:
                found.setdefault(idx,{'text':text,'vm':addr+(idx-offset),'sect':f"{seg}.{sect}"})
                break
        idx+=1
print(f"    命中 {len(found)} 处")

# ---------- 3. ADRP 索引 ----------
adrp_idx={}
for j in range(0,len(txt)-4,4):
    ins=struct.unpack_from('<I',txt,j)[0]
    if (ins&0xFF000000)!=0x90000000: continue
    immlo=(ins>>29)&3; immhi=(ins>>5)&0x7FFFF
    imm=(immhi<<2)|immlo
    if imm&0x100000: imm-=0x200000
    pc=tbase+j
    adrp_idx.setdefault((pc&~0xFFF)+(imm<<12),[]).append((pc,ins&0x1F))

# ---------- 4. 反查分支 → getter ----------
print("\n"+"="*100); print("🎯 应用层付费闸门 → 条件 getter"); print("="*100)
gate_map={}
for foff,info in sorted(found.items()):
    vm=info['vm']; page=vm & ~0xFFF; low=vm & 0xFFF
    for pc,rd in adrp_idx.get(page,[]):
        j=pc-tbase
        for k in range(1,10):
            if j+k*4+4>len(txt): break
            i2=struct.unpack_from('<I',txt,j+k*4)[0]
            if (i2&0xFFC00000)==0x91000000 and (i2&0x1F)==rd and page+((i2>>10)&0xFFF)==vm:
                # 找到引用点，向前回溯分支
                for back in range(1,50):
                    if j-back*4<0: break
                    ib=struct.unpack_from('<I',txt,j-back*4)[0]
                    if (ib&0x7E000000) not in (0x34000000,0x35000000,0x36000000,0x37000000): continue
                    for b2 in range(back+1,back+14):
                        if b2>=j: break
                        i3=struct.unpack_from('<I',txt,j-b2*4)[0]
                        if (i3&0xFC000000)!=0x94000000: continue
                        imm=i3&0x03FFFFFF
                        if imm&0x02000000: imm-=0x04000000
                        tgt=pc-b2*4+imm*4
                        if not (TEXT[2]<=tgt<TEXT[2]+TEXT[3]): continue
                        to=fo(tgt)
                        if to is None: continue
                        ia=struct.unpack_from('<I',d,to)[0]
                        ib2=struct.unpack_from('<I',d,to+4)[0]
                        if ((ia&0xFFC003E0) in (0x39400000,0x39000000) and (ia&0x1F)==0
                                and ((ia>>5)&0x1F)==0 and ib2==0xD65F03C0):
                            off=(ia>>10)&0xFFF
                            g=gate_map.setdefault(tgt,{'offset':off,'gates':[],'texts':set()})
                            g['gates'].append(pc)
                            g['texts'].add(info['text'])
                        break
                    break
                break
            if (i2&0xFFC003E0)==0xF9400000 and (i2&0x1F)==rd:
                # ldr x, [x, #imm] 形式（指针加载）
                if page+((i2>>10)&0xFFF)*8==vm:
                    for back in range(1,50):
                        if j-back*4<0: break
                        ib=struct.unpack_from('<I',txt,j-back*4)[0]
                        if (ib&0x7E000000) not in (0x34000000,0x35000000,0x36000000,0x37000000): continue
                        for b2 in range(back+1,back+14):
                            if b2>=j: break
                            i3=struct.unpack_from('<I',txt,j-b2*4)[0]
                            if (i3&0xFC000000)!=0x94000000: continue
                            imm=i3&0x03FFFFFF
                            if imm&0x02000000: imm-=0x04000000
                            tgt=pc-b2*4+imm*4
                            if not (TEXT[2]<=tgt<TEXT[2]+TEXT[3]): continue
                            to=fo(tgt)
                            if to is None: continue
                            ia=struct.unpack_from('<I',d,to)[0]
                            ib2=struct.unpack_from('<I',d,to+4)[0]
                            if ((ia&0xFFC003E0) in (0x39400000,0x39000000) and (ia&0x1F)==0
                                    and ((ia>>5)&0x1F)==0 and ib2==0xD65F03C0):
                                off=(ia>>10)&0xFFF
                                g=gate_map.setdefault(tgt,{'offset':off,'gates':[],'texts':set()})
                                g['gates'].append(pc)
                                g['texts'].add(info['text'])
                            break
                        break
                    break

print(f"\n识别付费闸门 getter: {len(gate_map)} 个\n")
rows=[]
for tgt,info in sorted(gate_map.items(), key=lambda x:-len(x[1]['gates'])):
    print(f"  ★ getter {tgt:#012x}   ivar offset {info['offset']}   门控 {len(info['gates'])} 处")
    for t in sorted(info['texts'])[:12]:
        print(f"      · {t[:78]}")
    rows.append({'getter':hex(tgt),'offset':info['offset'],'gate_count':len(info['gates']),
                 'texts':sorted(info['texts']),'gate_sites':[hex(g) for g in info['gates'][:60]]})

(WORK/'audit'/'27_app_gates.json').write_text(json.dumps(rows,ensure_ascii=False,indent=2),encoding='utf-8')
print(f"\n[+] 保存 27_app_gates.json")
