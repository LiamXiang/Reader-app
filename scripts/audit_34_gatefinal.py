#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
最终闸门反查：候选 getter → 调用点 → 邻近付费文案 关联
"""
import struct, re, json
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
TEXT=[s for s in sections if s[1]=='__text'][0]
txt=d[TEXT[4]:TEXT[4]+TEXT[3]]; tbase=TEXT[2]
RET=0xD65F03C0

# --- UTF-8 字符串表 ---
def utf8_strings(section):
    sc=[s for s in sections if s[1]==section]
    if not sc: return []
    s=sc[0]; blob=d[s[4]:s[4]+s[3]]; out=[]; start=None; buf=bytearray(); i=0
    while i<len(blob):
        b=blob[i]
        if b==0:
            if start is not None and len(buf)>=3:
                try:
                    t=buf.decode('utf-8')
                    if t.strip(): out.append((s[2]+start,t))
                except Exception: pass
            start=None; buf=bytearray(); i+=1; continue
        if b<0x80:
            if 32<=b<127:
                if start is None: start=i
                buf.append(b); i+=1; continue
        elif 0xC0<=b<0xF5:
            n=2 if b<0xE0 else (3 if b<0xF0 else 4)
            if i+n<=len(blob):
                try: ch=blob[i:i+n].decode('utf-8')
                except Exception: ch=None
                if ch and ch.isprintable():
                    if start is None: start=i
                    buf+=blob[i:i+n]; i+=n; continue
        if start is not None and len(buf)>=3:
            try:
                t=buf.decode('utf-8')
                if t.strip(): out.append((s[2]+start,t))
            except Exception: pass
        start=None; buf=bytearray(); i+=1
    return out

ALLSTR=[]
for secn in ('__cstring','__ustring','__swift5_reflstr'):
    ALLSTR+=utf8_strings(secn)
STR={a:t for a,t in ALLSTR}
PAY=re.compile(r'(专业版|会员|订阅|付费|购买后|开通|升级|试用|仅限|免费体验|解锁|到期|过期)',re.I)
PAYTEXT={a:t for a,t in STR.items() if PAY.search(t) and len(t)>5}

# --- ADRP 索引 ---
adrp_idx={}
for j in range(0,len(txt)-4,4):
    ins=struct.unpack_from('<I',txt,j)[0]
    if (ins&0xFF000000)!=0x90000000: continue
    immlo=(ins>>29)&3; immhi=(ins>>5)&0x7FFFF
    imm=(immhi<<2)|immlo
    if imm&0x100000: imm-=0x200000
    pc=tbase+j
    adrp_idx.setdefault((pc&~0xFFF)+(imm<<12),[]).append((pc,ins&0x1F))

def nearby_pay_text(pc, span=40):
    """在 pc 附近 ±span 条指令内找被引用的付费文案"""
    j=pc-tbase
    res=[]
    for k in range(-span, span):
        if j+k*4+4>len(txt) or j+k*4<0: continue
        ins=struct.unpack_from('<I',txt,j+k*4)[0]
        if (ins&0xFF000000)!=0x90000000: continue
        immlo=(ins>>29)&3; immhi=(ins>>5)&0x7FFFF
        imm=(immhi<<2)|immlo
        if imm&0x100000: imm-=0x200000
        at=j+k*4
        pg=(tbase+at&~0xFFF)+(imm<<12)
        rd=ins&0x1F
        for k2 in (1,2,3,4):
            if at+k2*4+4>len(txt): break
            i2=struct.unpack_from('<I',txt,j+k*4+k2*4)[0]
            if (i2&0xFFC00000)==0x91000000 and (i2&0x1F)==rd:
                a=pg+((i2>>10)&0xFFF)
                if a in PAYTEXT: res.append((tbase+at+k*4, PAYTEXT[a]))
                break
    return res

# --- 候选 getter：ldrb/ldrb w0,[x0,#imm]; ret，且被 Reader 代码调用 ---
print("="*100); print("🎯 候选 getter → 调用点 → 关联付费文案"); print("="*100)
cls_all=json.loads((WORK/'audit'/'16_classes_full.json').read_text(encoding='utf-8'))
reader_imps=[int(x['imp'],16) for cn,ms in cls_all.items() if cn.startswith('_TtC6Reader') for x in ms]
RLO,RHI=min(reader_imps),max(reader_imps)

# 全部 getter 形态
getters=[]
for j in range(0,len(txt)-8,4):
    ia=struct.unpack_from('<I',txt,j)[0]
    if (ia&0xFFC003E0) not in (0x39400000,0x39000000): continue
    if (ia&0x1F)!=0 or ((ia>>5)&0x1F)!=0: continue
    if struct.unpack_from('<I',txt,j+4)[0]!=RET: continue
    getters.append((tbase+j,(ia>>10)&0xFFF))
print(f"  getter 形态总数: {len(getters)}")

# 建立 bl 索引
bl_idx={}
for j in range(0,len(txt)-4,4):
    ins=struct.unpack_from('<I',txt,j)[0]
    if (ins&0xFC000000)!=0x94000000: continue
    imm=ins&0x03FFFFFF
    if imm&0x02000000: imm-=0x04000000
    bl_idx.setdefault(tbase+j+imm*4,[]).append(tbase+j)

results=[]
for g,off in getters:
    cs=bl_idx.get(g,[])
    app=[c for c in cs if RLO<=c<=RHI]
    if len(app)<1: continue
    texts={}
    for c in app:
        for site,t in nearby_pay_text(c):
            texts.setdefault(t,[]).append(site)
    if texts:
        results.append({'getter':hex(g),'offset':off,'app_calls':len(app),
                        'texts':{k:[hex(x) for x in v] for k,v in texts.items()},
                        'n_texts':len(texts)})

results.sort(key=lambda x:-x['n_texts'])
print(f"\n  关联到付费文案的 getter: {len(results)} 个\n")
for r in results[:14]:
    print(f"  ★ {r['getter']}  ivar_offset={r['offset']}  Reader调用 {r['app_calls']} 次  关联文案 {r['n_texts']} 条")
    for t,sites in list(r['texts'].items())[:6]:
        print(f"      · {t[:72]}")

(WORK/'audit'/'29_gate_getters.json').write_text(json.dumps(results,ensure_ascii=False,indent=2),encoding='utf-8')
print(f"\n[+] 保存 29_gate_getters.json")
