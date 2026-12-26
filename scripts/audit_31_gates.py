#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
应用层付费闸门全量反查
1. 全量扫描 __text 中引用「需要升级/专业版/会员/订阅」提示文案的代码点
2. 每个文案引用点向上回溯到分支，回溯分支条件所依赖的 getter（bl 目标）
3. 汇总「功能闸门 → getter 地址」映射
4. 对每个 getter 统计被多少个付费文案分支依赖
"""
import struct, re, json
from pathlib import Path
WORK=Path(r"C:\Users\xingyouchu\WorkBuddy\2026-12-26-19-02-01\work")
d=(WORK/'extract'/'Payload'/'Reader.app'/'Reader').read_bytes()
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
def cstr(va,ml=400):
    o=fo(va)
    if o is None: return None
    e=d.find(b'\x00',o,o+ml)
    return d[o:e].decode('utf-8','ignore') if e>0 else None
TEXT=[s for s in sections if s[1]=='__text'][0]
txt=d[TEXT[4]:TEXT[4]+TEXT[3]]; tbase=TEXT[2]

# ---------- 1. 全量付费提示文案 ----------
PAY_STR=re.compile(r'(需要升级|升级到专业版|专业版|会员|订阅|购买后|开通|付费|'
                    r'免费试用|试用结束|已过期|去解锁|解锁后|开通会员|'
                    r'upgrad\w*\s+to\s+pro|requires\s+pro|pro\s+version|'
                    r'subscribe\s+to|premium\s+required|vip\s+required|'
                    r'purchase\s+to\s+unlock|unlock(ed)?\s+after)', re.I)
strings={}
for secname in ('__cstring','__cfstring','__swift5_reflstr'):
    sc=[s for s in sections if s[1]==secname]
    if not sc: continue
    s=sc[0]
    cur=bytearray(); st=0
    blob=d[s[4]:s[4]+s[3]]
    for i,b in enumerate(blob):
        if 32<=b<127:
            if not cur: st=i
            cur.append(b)
        else:
            if len(cur)>=4:
                strings.setdefault(s[2]+st, cur.decode('ascii'))
            cur=bytearray()
pay_strings={a:t for a,t in strings.items() if PAY_STR.search(t)}
print("="*100); print(f"💰 付费提示文案: {len(pay_strings)} 条"); print("="*100)
for a,t in sorted(pay_strings.items()):
    print(f"  {a:#012x}  {t[:90]}")

# ---------- 2. 建立 ADRP+ADD/LDR 引用索引 ----------
print("\n[*] 建立 ADRP 引用索引 (全量 __text)...")
# page -> [(pc, rd)]
adrp_idx={}
for j in range(0,len(txt)-4,4):
    ins=struct.unpack_from('<I',txt,j)[0]
    if (ins&0xFF000000)!=0x90000000: continue
    immlo=(ins>>29)&3; immhi=(ins>>5)&0x7FFFF
    imm=(immhi<<2)|immlo
    if imm&0x100000: imm-=0x200000
    pc=tbase+j
    pg=(pc&~0xFFF)+(imm<<12)
    adrp_idx.setdefault(pg,[]).append((pc,ins&0x1F))

# ---------- 3. 为每个文案找引用点 ----------
print("[*] 定位文案的代码引用点...")
xref_map={}
for a,text in pay_strings.items():
    page=a & ~0xFFF
    low=a & 0xFFF
    for pc,rd in adrp_idx.get(page,[]):
        # 向后 8 条指令找 add/ldr 带 low12
        j=pc-tbase
        for k in range(1,10):
            if j+k*4+4>len(txt): break
            i2=struct.unpack_from('<I',txt,j+k*4)[0]
            if (i2&0xFFC00000)==0x91000000 and (i2&0x1F)==rd:
                if page+((i2>>10)&0xFFF)==a:
                    xref_map.setdefault(a,[]).append(pc); break
            if (i2&0xFFC003E0)==0xF9400000 and (i2&0x1F)==rd:
                pass
print(f"    文案引用点: {sum(len(v) for v in xref_map.values())} 处")

# ---------- 4. 每个引用点回溯分支 → 找 getter ----------
print("\n"+"="*100); print("🎯 应用层付费闸门反查 (文案引用点 → 条件 getter)"); print("="*100)
gate_map={}
for a,text in sorted(pay_strings.items()):
    for pc in xref_map.get(a,[]):
        # 从 pc 向前回溯 40 条指令，找 cbz/cbnz/tbz/tbnz，其前 6 条内的 bl 目标
        j=pc-tbase
        for back in range(1,45):
            if j-back*4 < 0: break
            i2=struct.unpack_from('<I',txt,j-back*4)[0]
            isbranch = ((i2&0x7E000000) in (0x34000000,0x35000000,0x36000000,0x37000000))
            if not isbranch: continue
            # 找分支之前的 bl
            for b2 in range(back+1, back+12):
                if b2>=j: break
                i3=struct.unpack_from('<I',txt,j-b2*4)[0]
                if (i3&0xFC000000)!=0x94000000: continue
                imm=i3&0x03FFFFFF
                if imm&0x02000000: imm-=0x04000000
                tgt=pc-b2*4+imm*4
                if not (TEXT[2]<=tgt<TEXT[2]+TEXT[3]): continue
                # 目标是否为 2 指令 getter 形态
                to=fo(tgt)
                if to is None: continue
                i_a=struct.unpack_from('<I',d,to)[0]
                i_b=struct.unpack_from('<I',d,to+4)[0]
                is_getter = ((i_a & 0xFFC003E0)==0x39400000 and (i_a&0x1F)==0
                             and ((i_a>>5)&0x1F)==0 and i_b==0xD65F03C0)
                is_getter2 = ((i_a & 0xFFC003E0)==0x39000000 and (i_a&0x1F)==0
                             and ((i_a>>5)&0x1F)==0 and i_b==0xD65F03C0)
                if is_getter or is_getter2:
                    imm_off=(i_a>>10)&0xFFF
                    gate_map.setdefault(tgt,{'offset':imm_off,'gates':[],'texts':set()})
                    gate_map[tgt]['gates'].append(pc)
                    gate_map[tgt]['texts'].add(text)
                break
            break

print(f"\n识别出付费闸门 getter: {len(gate_map)} 个\n")
rows=[]
for tgt,info in sorted(gate_map.items(), key=lambda x:-len(x[1]['gates'])):
    print(f"  ★ getter {tgt:#012x}  (读取 ivar offset {info['offset']})")
    print(f"      门控付费文案 {len(info['gates'])} 处:")
    for t in sorted(info['texts'])[:8]:
        print(f"        · {t[:80]}")
    rows.append({'getter':hex(tgt),'offset':info['offset'],
                 'gate_count':len(info['gates']),
                 'texts':sorted(info['texts']),
                 'gate_sites':[hex(g) for g in info['gates'][:40]]})

(WORK/'audit'/'27_app_gates.json').write_text(json.dumps(rows,ensure_ascii=False,indent=2),encoding='utf-8')
print(f"\n[+] 保存 27_app_gates.json")
