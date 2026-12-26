#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
定位 Swift 功能开关属性的所属类 + getter 实现
方法：__swift5_fieldmd 顺序遍历 -> 所属类 mangled type name -> ObjC class_ro -> ivar 偏移
      -> 扫描 "ldrb w0,[x0,#imm]; ret" 形态 getter -> 调用方交叉验证
"""
import struct, re, json
from pathlib import Path
WORK=Path(r"C:\Users\xingyouchu\WorkBuddy\2026-12-26-19-02-01\work")
BIN=WORK/'extract'/'Payload'/'Reader.app'/'Reader'
AUD=WORK/'audit'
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
def cstr(va,ml=300):
    o=fo(va)
    if o is None: return None
    e=d.find(b'\x00',o,o+ml)
    return d[o:e].decode('utf-8','ignore') if e>0 else None
def dec(r): return (r & 0xFFFFFFFF)+0x100000000
TEXT=[s for s in sections if s[1]=='__text'][0]
txt=d[TEXT[4]:TEXT[4]+TEXT[3]]; tbase=TEXT[2]

def sw_rel(slot, raw):
    """Swift RelativeDirectPointer"""
    v=raw & 0xFFFFFFFF
    if v & 0x80000000:
        off=v & 0x7FFFFFFF
        o=fo(slot+off)
        if o is None: return None
        return struct.unpack_from('<Q',d,o)[0]
    return (slot + struct.unpack('<i',struct.pack('<I',v))[0]) & 0xFFFFFFFFFFFFFFFF

# ---------- 1. fieldmd 遍历：属性名 -> 所属类 mangled name ----------
fd=[s for s in sections if s[1]=='__swift5_fieldmd'][0]
base=fd[2]; blob=d[fd[4]:fd[4]+fd[3]]
TARGETS={'isVip','isSubscriptionActive','isSubscription','isTrial','isRestoreOldVersion',
         'isLocked','isActive','willRenew','hasSubscriptionMetadata','isInTrialPeriod',
         'checkPastPurchases','canRestoreContentOffset'}
found={}
o2=0
while o2+16<=len(blob):
    kind,recsize,numf=struct.unpack_from('<HHI',blob,o2+8)
    if kind>3 or recsize==0 or numf==0 or numf>4096 or recsize<12 or recsize%4:
        o2+=4; continue
    fbase=o2+16
    if fbase+numf*recsize>len(blob): o2+=4; continue
    # 所属类 mangled type name
    cls_raw=struct.unpack_from('<I',blob,o2)[0]
    cls_addr=sw_rel(base+o2, cls_raw)
    cls_name=cstr(cls_addr) if cls_addr else None
    for i in range(numf):
        f2=fbase+i*recsize
        mrel,frel=struct.unpack_from('<ii',blob,f2+4)
        fname=cstr(base+f2+8+frel)
        if fname in TARGETS:
            mtype=cstr(base+f2+4+mrel)
            found.setdefault(fname,[]).append({
                'mangledType':mtype,'class_mangled':cls_name,
                'fd_va':hex(base+o2),'field_va':hex(base+f2+8+frel)})
    o2=fbase+numf*recsize

print("="*100); print("🧬 Swift 功能开关属性 -> 所属类"); print("="*100)
for k in sorted(found):
    print(f"\n  ▸ {k}")
    for e in found[k]:
        print(f"      类型={e['mangledType']}  所属类={e['class_mangled']}")
        print(f"      field descriptor @ {e['fd_va']}")

# ---------- 2. mangled 类名 -> ObjC class_ro -> ivar 偏移 ----------
print("\n"+"="*100); print("🧩 反查 ivar 偏移（通过 ObjC class_ro）"); print("="*100)
cl=[s for s in sections if s[1]=='__objc_classlist'][0]
cld=d[cl[4]:cl[4]+cl[3]]
class_ro={}
for i in range(len(cld)//8):
    raw=struct.unpack_from('<Q',cld,i*8)[0]
    ctf=fo(dec(raw))
    if ctf is None: continue
    bits=struct.unpack_from('<Q',d,ctf+32)[0]
    rof=fo(dec(bits & ~0x7))
    if rof is None: continue
    nm=cstr(dec(struct.unpack_from('<Q',d,rof+24)[0]))
    if not nm: continue
    ivars=dec(struct.unpack_from('<Q',d,rof+48)[0])
    class_ro[nm]={'ro':dec(bits&~0x7),'ivars':ivars}

def ivar_offsets(ivars_va):
    out={}
    f=fo(ivars_va)
    if f is None: return out
    ef,cnt=struct.unpack_from('<II',d,f)
    es=ef & 0xFFFFFFFC
    if es==0: es=32
    for j in range(min(cnt,64)):
        e=f+8+j*es
        if e+es>len(d): break
        vals=struct.unpack_from('<'+('I'*(es//4)),d,e)
        name=cstr(dec(vals[2]))
        off_ptr=dec(vals[0])
        of=fo(off_ptr)
        ivoff=None
        if of is not None: ivoff=struct.unpack_from('<i',d,of)[0]
        out[name]={'offset':ivoff,'size':vals[7],'align':vals[6]}
    return out

# ---------- 3. 找 getter：ldrb w0,[x0,#imm]; ret ----------
def find_getters(imm):
    hits=[]
    pat=struct.pack('<I', 0x39400000 | (imm<<10))
    i=0
    while True:
        i=txt.find(pat,i)
        if i<0: break
        if i%4==0 and i+8<=len(txt):
            ins=struct.unpack_from('<I',txt,i)[0]
            if (ins&0x1F)==0 and ((ins>>5)&0x1F)==0 and struct.unpack_from('<I',txt,i+4)[0]==0xD65F03C0:
                hits.append(tbase+i)
        i+=4
    return hits

def callers_of(target):
    res=[]
    for j in range(0,len(txt)-4,4):
        ins=struct.unpack_from('<I',txt,j)[0]
        if (ins&0xFC000000)!=0x94000000: continue
        imm=ins&0x03FFFFFF
        if imm&0x02000000: imm-=0x04000000
        if tbase+j+imm*4==target: res.append(tbase+j)
    return res

# imp -> class
imp2cls={}
cls_all=json.loads((AUD/'16_classes_full.json').read_text(encoding='utf-8'))
for cn,ms in cls_all.items():
    for x in ms:
        imp2cls.setdefault(int(x['imp'],16),[]).append(cn)

print("\n"+"="*100); print("🎯 Getter 定位 + 调用方归属"); print("="*100)
cands=[]
for prop in ('isVip','isSubscriptionActive','isSubscription','isTrial'):
    for e in found.get(prop,[]):
        cname=e['class_mangled']
        if not cname: continue
        # 从 mangled 类名找到 ObjC 类
        objc=None
        for cn in class_ro:
            if cn==cname or (cname and cname.replace('C','') in cn) or cn.endswith(cname.split('C')[-1].replace('C','')):
                objc=cn; break
        if not objc:
            # 退而用 ObjC 类名后缀匹配
            suffix=cname.split('C')[-1] if cname else ''
            for cn in class_ro:
                if suffix and cn.endswith(suffix): objc=cn; break
        print(f"\n  ▸ {prop}  类(mangled)={cname}  -> ObjC类={objc}")
        if not objc: continue
        ivs=ivar_offsets(class_ro[objc]['ivars'])
        print(f"      ivars: {list(ivs.keys())}")
        if prop in ivs:
            imm=ivs[prop]['offset']
            print(f"      ★ {prop} offset = {imm}  size={ivs[prop]['size']}")
            if imm is not None and 0<=imm<4096:
                gs=find_getters(imm)
                for g in gs:
                    cs=callers_of(g)
                    owners=sorted(set(imp2cls.get(g,[])))
                    print(f"      getter @{g:#012x}  调用方 {len(cs)} 处  所属ObjC类={owners[:3]}")
                    for c in cs[:8]:
                        co=sorted(set(imp2cls.get(c,[])))
                        print(f"         <- {c:#012x}  {co[:2]}")
                    cands.append({'prop':prop,'class':objc,'offset':imm,'getter':hex(g),
                                  'callers':[hex(c) for c in cs],'owners':owners})
        else:
            print(f"      (ivar list 中无 {prop})")

(AUD/'24_swift_props.json').write_text(json.dumps(
    {'props':found,'candidates':cands},ensure_ascii=False,indent=2),encoding='utf-8')
print(f"\n[+] 保存 24_swift_props.json · 候选 getter {len(cands)} 个")
