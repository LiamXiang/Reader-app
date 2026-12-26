#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
最终版：UTF-8 感知的付费闸门全量反查 + Patch
"""
import struct, re, json, hashlib
from pathlib import Path
WORK=Path(r"C:\Users\xingyouchu\WorkBuddy\2026-12-26-19-02-01\work")
APP=WORK/'extract'/'Payload'/'Reader.app'
BIN=APP/'Reader'
d=BIN.read_bytes()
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
TEXT=[s for s in sections if s[1]=='__text'][0]
txt=d[TEXT[4]:TEXT[4]+TEXT[3]]; tbase=TEXT[2]

# ---------- UTF-8 感知字符串提取 ----------
def utf8_strings(section):
    sc=[s for s in sections if s[1]==section]
    if not sc: return []
    s=sc[0]; blob=d[s[4]:s[4]+s[3]]
    out=[]; start=None; buf=bytearray()
    i=0
    while i<len(blob):
        b=blob[i]
        if b==0:
            if start is not None and len(buf)>=4:
                try:
                    t=buf.decode('utf-8')
                    if t.strip(): out.append((s[2]+start, t))
                except Exception: pass
            start=None; buf=bytearray(); i+=1; continue
        if b<0x80:
            ch=chr(b)
            if not (32<=b<127 or b in (9,10,13)):
                if start is not None and len(buf)>=4:
                    try:
                        t=buf.decode('utf-8')
                        if t.strip(): out.append((s[2]+start,t))
                    except Exception: pass
                start=None; buf=bytearray(); i+=1; continue
            if start is None: start=i
            buf.append(b); i+=1; continue
        # multi-byte
        if 0xC0<=b<0xF5:
            n=2 if b<0xE0 else (3 if b<0xF0 else 4)
            if i+n<=len(blob):
                try:
                    ch=blob[i:i+n].decode('utf-8')
                except Exception:
                    ch=None
                if ch and ch.isprintable():
                    if start is None: start=i
                    buf+=blob[i:i+n]; i+=n; continue
        # 非法字节
        if start is not None and len(buf)>=4:
            try:
                t=buf.decode('utf-8')
                if t.strip(): out.append((s[2]+start,t))
            except Exception: pass
        start=None; buf=bytearray(); i+=1
    return out

print("="*100); print("📝 UTF-8 字符串提取 (__cstring)"); print("="*100)
allstr=utf8_strings('__cstring')
print(f"  提取 {len(allstr)} 条")
PAY=re.compile(r'(需要升级|升级到专业版|专业版|会员|订阅|购买后|开通|付费|去解锁|解锁后|'
               r'免费试用|试用结束|已过期|开通会员|永久会员|升级|仅限|'
               r'upgrad\w*\s+to\s+pro|requires\s+pro|pro\s+version|premium\s+required|'
               r'vip\s+required|purchase\s+to\s+unlock|unlock)',re.I)
pay=[(a,t) for a,t in allstr if PAY.search(t)]
print(f"  付费相关 {len(pay)} 条:")
for a,t in sorted(pay):
    print(f"    {a:#012x}  {t[:100]}")

# ---------- ADRP 索引 ----------
adrp_idx={}
for j in range(0,len(txt)-4,4):
    ins=struct.unpack_from('<I',txt,j)[0]
    if (ins&0xFF000000)!=0x90000000: continue
    immlo=(ins>>29)&3; immhi=(ins>>5)&0x7FFFF
    imm=(immhi<<2)|immlo
    if imm&0x100000: imm-=0x200000
    pc=tbase+j
    adrp_idx.setdefault((pc&~0xFFF)+(imm<<12),[]).append((pc,ins&0x1F))

print("\n[*] 定位代码引用...")
refs=[]
for a,t in pay:
    page=a & ~0xFFF
    for pc,rd in adrp_idx.get(page,[]):
        j=pc-tbase
        for k in range(1,10):
            if j+k*4+4>len(txt): break
            i2=struct.unpack_from('<I',txt,j+k*4)[0]
            if (i2&0xFFC00000)==0x91000000 and (i2&0x1F)==rd:
                if page+((i2>>10)&0xFFF)==a:
                    refs.append((pc,a,t,'add')); break
            if (i2&0xFFC003E0)==0xF9400000 and (i2&0x1F)==rd:
                if page+((i2>>10)&0xFFF)*8==a:
                    refs.append((pc,a,t,'ldr')); break
print(f"    引用点 {len(refs)} 处")

# ---------- 回溯分支 → getter ----------
def getter_at(tgt):
    to=fo(tgt)
    if to is None: return None
    ia=struct.unpack_from('<I',d,to)[0]
    ib=struct.unpack_from('<I',d,to+4)[0]
    if ((ia&0xFFC003E0) in (0x39400000,0x39000000) and (ia&0x1F)==0
            and ((ia>>5)&0x1F)==0 and ib==0xD65F03C0):
        return (ia>>10)&0xFFF
    return None

gates={}
for pc,a,t,kind in refs:
    j=pc-tbase
    found=False
    for back in range(1,60):
        if j-back*4<0: break
        ib=struct.unpack_from('<I',txt,j-back*4)[0]
        if (ib&0x7E000000) not in (0x34000000,0x35000000,0x36000000,0x37000000): continue
        for b2 in range(back+1,back+16):
            if b2>=j: break
            i3=struct.unpack_from('<I',txt,j-b2*4)[0]
            if (i3&0xFC000000)!=0x94000000: continue
            imm=i3&0x03FFFFFF
            if imm&0x02000000: imm-=0x04000000
            tgt=pc-b2*4+imm*4
            if not (TEXT[2]<=tgt<TEXT[2]+TEXT[3]): continue
            off=getter_at(tgt)
            if off is not None:
                g=gates.setdefault(tgt,{'offset':off,'gates':[],'texts':set(),'refs':[]})
                g['gates'].append(pc); g['texts'].add(t); g['refs'].append(hex(pc))
            break
        break

print("\n"+"="*100); print("🎯 付费闸门 getter 汇总"); print("="*100)
print(f"识别 {len(gates)} 个\n")
rows=[]
for tgt,g in sorted(gates.items(), key=lambda x:-len(x[1]['gates'])):
    print(f"  ★ {tgt:#012x}  ivar_offset={g['offset']}  门控 {len(g['gates'])} 处")
    for t in sorted(g['texts'])[:10]:
        print(f"       · {t[:76]}")
    rows.append({'getter':hex(tgt),'offset':g['offset'],'gate_count':len(g['gates']),
                 'texts':sorted(g['texts']),'gate_sites':[hex(x) for x in g['gates'][:80]]})

(WORK/'audit'/'27_app_gates.json').write_text(json.dumps(rows,ensure_ascii=False,indent=2),encoding='utf-8')
(WORK/'audit'/'28_pay_strings.json').write_text(json.dumps(
    [{'addr':hex(a),'text':t} for a,t in sorted(pay)],ensure_ascii=False,indent=2),encoding='utf-8')
print(f"\n[+] 保存 27_app_gates.json / 28_pay_strings.json")
