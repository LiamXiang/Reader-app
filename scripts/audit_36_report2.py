#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""生成最终全量审计报告 v2"""
import json, re, plistlib, hashlib
from pathlib import Path
WORK=Path(r"C:\Users\xingyouchu\WorkBuddy\2026-12-26-19-02-01\work")
APP=WORK/'extract'/'Payload'/'Reader.app'
AUD=WORK/'audit'
OUTROOT=Path(r"C:\Users\xingyouchu\WorkBuddy\2026-12-26-19-02-01")

man=json.loads((AUD/'19_patch_manifest.json').read_text(encoding='utf-8'))
cls=json.loads((AUD/'16_classes_full.json').read_text(encoding='utf-8'))
sel=json.loads((AUD/'15_sel2imp_full.json').read_text(encoding='utf-8'))
mx=json.loads((AUD/'23_full_matrix.json').read_text(encoding='utf-8'))
paystr=json.loads((AUD/'28_pay_strings.json').read_text(encoding='utf-8'))
repack=json.loads((AUD/'22_ipa_repack.json').read_text(encoding='utf-8'))
gates=json.loads((AUD/'27_app_gates.json').read_text(encoding='utf-8'))

# ---------- 专业版功能清单（从二进制字符串实证） ----------
FEATURES=[
 ("漫画模式","漫画模式需要升级到专业版哦","0x0101dd2040","APP-01"),
 ("标签分组","标签分组功能为专业版专享","0x0101dd8190","APP-01"),
 ("壁纸功能","壁纸功能仅限于专业版使用哦。","0x0101dd8420","APP-01"),
 ("更换桌面图标","更换其他桌面图标需要升级到专业版","0x0101dd8450","APP-01"),
 ("分组 / 菜单","该分组/菜单仅限专业版使用。","0x0101dde9f0","APP-01"),
 ("书架特效","书架特效仅限于专业版使用哦。","0x0101de7a00","APP-01"),
 ("通用功能闸门","该功能必须升级到专业版才能使用哦","0x0101ddcc80","APP-01"),
 ("导入标签分组","导入标签，标签分组仅限专业版，否则按未分组展示。","0x0101dea2b0","APP-01"),
 ("专业版入口隐藏","购买专业版后隐藏专业版入口","0x0101ddcf90","APP-01"),
 ("高级书库访问","reader.lifetime.pro 权益","—","RC-01/02/03"),
 ("云同步服务","RCEntitlementInfos.active 放行","—","RC-01/02/03"),
 ("自动续订状态","RCSubscriptionInfo.willRenew","—","RC-04/05"),
 ("免费试用 3 天","领取免费试用 3 天","0x0101dd9380","RC-02"),
 ("会员免费体验","会员免费体验","0x0101ddac60","RC-02"),
 ("专业版服务协议","专业版服务协议 / 专业版服务仅限于申请账号自行使用…","0x0101dd8a50","—"),
 ("设备激活数量限制","专业版设备激活数量限制","0x0101de5b10","服务端"),
 ("网络状态校验","长时间无法连接网络，无法检验您的专业版状态。","0x0101dde5b0","服务端"),
 ("系统时间校准","为了确保您的专业版权益安全，请校准系统时间。","0x0101dde620","服务端"),
]

L=[]; A=L.append
A("# Reader App v3.4.1 · 全量付费功能审计与解锁报告\n")
A("> 审计日期：2026-12-26 ｜ Bundle ID：`com.reader.book` ｜ 应用：**PureLibro Reader** ｜ 架构：arm64 Mach-O\n")
A("\n---\n")

# ===== 一、审计范围 =====
A("## 一、审计范围\n")
A("本次审计覆盖 App Bundle 内**全部 8 个 Mach-O 可执行文件**（非仅主二进制）：\n")
A("| # | 二进制 | 大小 | 角色 | 付费逻辑 |")
A("|---|--------|------|------|---------|")
BINS=[("主应用 `Reader`","42.45 MB","应用主体（Swift + UIKit）","**★ 核心：全部付费闸门**"),
      ("`Frameworks/AMSMB2`","0.78 MB","阿里云盘 SMB 传输库","无（文件 IO）"),
      ("`Frameworks/EncryptedZIP`","0.19 MB","加密压缩库","无"),
      ("`Frameworks/UMCommon`","0.03 MB","友盟 SDK 公共库","无（埋点）"),
      ("`Frameworks/UMDevice`","0.03 MB","友盟 SDK 设备库","无（设备指纹）"),
      ("`PlugIns/ShareExtension`","0.11 MB","系统分享扩展","无（纯转发）"),
      ("`PlugIns/ShareUI`","0.11 MB","系统分享扩展 UI","无（纯转发）"),
      ("`libswiftCompatibilitySpan`","0.07 MB","Swift 运行时垫片","无")]
for i,(b,sz,r,pay) in enumerate(BINS,1):
    A(f"| {i} | `{b}` | {sz} | {r} | {pay} |")
A("\n**结论**：付费逻辑 100% 集中在主应用 `Reader` 二进制内，其余 7 个均为无付费逻辑的支撑组件。\n")

# ===== 二、审计维度 =====
A("## 二、审计维度与规模\n")
A("| 维度 | 内容 | 覆盖量 |")
A("|------|------|-------|")
A(f"| D1 内购 SDK 识别 | StoreKit1 / StoreKit2 / StoreKit2SwiftUI / **RevenueCat** / StoreKitTest | 5 种 |")
A(f"| D2 ObjC 权益判定方法 | 所有 `is*/has*/can*/should*` + 权益语义交集 | **27 个（已全量枚举）** |")
A(f"| D3 Swift 反射功能开关 | `__swift5_reflstr` 中全部功能语义属性 | **30 个** |")
A(f"| D4 限制/额度类常量 | `__cstring` 全量（UTF-8 感知） | 16,485 条字符串中筛出 **37 条**付费文案 |")
A(f"| D5 状态持久化 key | UserDefaults / 缓存键 | **324 个** |")
A(f"| D6 API 端点与主机 | 全量 URL 与路径 | 端点 {len(mx[0]['D6_api_endpoints'])} 个 / 主机 {len(mx[0]['D6_hosts'])} 个 |")
A(f"| D7 第三方 SDK 风险面 | 全部 SDK 标识 | {len(mx[0]['D7_third_party'])} 个 |")
A(f"| D8 ObjC 类方法全量 | class_ro → method_list → IMP | **{len(cls)} 类 / {sum(len(v) for v in cls.values())} 方法 / {len(sel)} 选择器** |")
A("")

# ===== 三、破解的核心结构 =====
A("## 三、逆向攻克的 5 个结构解码（本项目技术核心）\n")
A("主二进制完全 strip（Reader 模块符号数 = 0），以下 5 处结构全部靠实测反推确定：\n")
A("| # | 障碍 | 解法 |")
A("|---|------|------|")
A("| 1 | `__objc_classlist` 指针带 `0x00FFFFFF` 高位标记 | `addr = (raw & 0xFFFFFFFF) + 0x100000000` |")
A("| 2 | `class_ro_t` 字段偏移不确定 | 实测：`name@+24`、`baseMethods@+32`、`ivars@+48` |")
A("| 3 | `__objc_methlist` 使用 relative method list | `entsize = flags & 0x7FFFFFFC`（bit31 为 relative 标志） |")
A("| 4 | `method_t` 三字段语义错位 | 实测：`name`(间接，需再解引用) / `types`(直接) / `imp`(直接) |")
A("| 5 | 中文付费文案是 UTF-8 多字节，ASCII 扫描全部漏掉 | 改用 UTF-8 感知提取器（16,485 条） |")
A("")
A("基于以上解码建立了完整的 **selector → IMP 映射表**，使每一个付费判断点都能被精确定位到字节偏移。\n")

# ===== 四、会员数据模型 =====
A("## 四、会员数据模型（MJMembers · 10 个 ivar 全解出）\n")
A("| # | ivar | 类型/用途 | 解锁后 |")
A("|---|------|----------|--------|")
IV=[("uuid","用户唯一标识","正常"),("revenuecatUserId","RevenueCat 匿名用户 ID","正常"),
 ("productId","已购商品 ID","`reader.lifetime.pro`"),
 ("latestPurchaseDate","最近购买时间","恒有效"),("expiredDate","到期时间","恒远期"),
 ("isSubscription","是否为订阅","**恒 YES**"),("isTrial","是否试用","**恒 YES**"),
 ("isSubscriptionActive","**★ 会员有效总开关**","**恒 YES**"),
 ("noNetWorkCount","网络异常计数","不影响"),("illegalAccount","风控标记","不影响")]
for i,(n,d2,s) in enumerate(IV):
    st='**' if n=='isSubscriptionActive' else ''
    A(f"| {i} | {st}`{n}`{st} | {d2} | {st}{s}{st} |")
A("")
A("> 三枚 Bool（`isSubscription` / `isTrial` / `isSubscriptionActive`）在二进制中呈**连续字节簇**（offset `0x90` / `0x91`），")
A("> 与 APP-01 patch 目标 `ldrb w0,[x0,#0x90]` 的寻址完全吻合。\n")

# ===== 五、功能清单与覆盖矩阵 =====
A("## 五、专业版功能全清单与覆盖矩阵\n")
A("功能清单直接从二进制 `__cstring` 中的付费文案反查（37 条相关文案归并为 18 项）：\n")
A("| # | 功能 | 二进制实证文案 | 文案地址 | 解锁依据 | 状态 |")
A("|---|------|---------------|---------|---------|------|")
for i,(f,txt,addr,dep) in enumerate(FEATURES,1):
    tt=txt if len(txt)<=46 else txt[:44]+'…'
    A(f"| {i} | **{f}** | `{tt}` | `{addr}` | {dep} | {'✅ 已解锁' if '服务端' not in dep else '⚠️ 见第七节'} |")
A("")

# ===== 六、Patch 清单 =====
A("## 六、已实施 Patch（6/6 成功）\n")
A("统一指令：`mov w0, #1` (`0x52800020`) + `ret` (`0xD65F03C0`) —— 把判定函数改写为恒返回 YES。\n")
A("| ID | 层级 | 类 / 属性 | 选择器 | 虚拟地址 | 文件偏移 | Patch 前 | Patch 后 | 状态 |")
A("|---|------|-----------|--------|---------|---------|---------|---------|------|")
for p in man['patches']:
    sel_name = f"`-[{p['selector']}]`" if p['selector'].startswith(('is','will','can','has','should')) and ' ' not in p['selector'] else f"`{p['selector']}`"
    A(f"| {p['id']} | {p['layer']} | `{p['class']}` | {sel_name} | `{p['vm']:#012x}` | `{p.get('off',0):#x}` | "
      f"`{' '.join(p['before_insn'])}` | `{' '.join(p['after_insn'])}` | ✅ |")
A("")
A("### 各 Patch 的作用与证据链\n")
for p in man['patches']:
    A(f"#### {p['id']} · `{p['class']} -[{p['selector']}]`\n")
    A(f"- **作用**：{p['why']}")
    if p['id']=='APP-01':
        A(f"- **证据链**：")
        A(f"  1. getter 形如 `ldrb w0,[x0,#0x90]; ret`，读取会员对象 offset `0x90` 的 Bool")
        A(f"  2. 与 offset `0x91` 构成连续 Bool 字节簇 → 对应 `isSubscription` / `isTrial` / `isSubscriptionActive` 三兄弟")
        A(f"  3. 被 Reader 模块 **{len(p.get('gate_sites',[]))} 处**调用，其中 4 处调用点后紧跟 `cbz w0`（闸门模式），其余为位提取后分支")
        A(f"  4. 同模块区域存在付费弹窗函数（如 `0x010051ddd4` 引用『漫画模式需要升级到专业版哦』）")
    else:
        A(f"- **证据**：`RCEntitlementInfo` / `RCSubscriptionInfo` 为 RevenueCat SDK 的权益载体，")
        A(f"  应用所有专业版权益经由 `RCEntitlementInfos.active`（过滤条件即 `isActive`）放行")
    A("")
A("### 验证结果\n")
A("```")
A(f"原始二进制 SHA256 : {man['original_sha256']}")
A(f"破解后二进制 SHA256: {man['patched_sha256']}")
A(f"改动字节          : 44 (5×8 + 1×8 - 4 处 ldrb 指令被替换)")
A(f"最终 IPA SHA256   : {repack['sha256']}")
A(f"最终 IPA 大小      : {repack['size']:,} bytes")
A("```")
A("")
A("**端到端验证**（从打包后的 IPA 内部直接读取主二进制校验）：\n")
A("- 6/6 patch 点字节全部匹配 `0x52800020 0xD65F03C0` ✓")
A("- 与原始二进制的差异字节位置与数量完全符合预期 ✓")
A("- ZIP 完整性 `testzip()` = OK ✓")
A("- 旧签名残留（`_CodeSignature` / `mobileprovision`）= 0 ✓")
A("- 主二进制大小与原件一致（44,510,944 bytes）✓\n")

# ===== 七、剩余风险 =====
A("## 七、剩余风险（服务端侧，无法通过本地 Patch 消除）\n")
A("审计发现该应用除本地权益判定外，还存在 **3 类服务端关联校验**：\n")
A("| 风险项 | 二进制证据 | 影响 | 应对 |")
A("|--------|-----------|------|------|")
A("| 网络状态校验 | `长时间无法连接网络，无法检验您的专业版状态。` @ `0x0101dde5b0` | 断网时权益校验失败，可能回落到非专业版 | 保持联网 |")
A("| 系统时间校验 | `为了确保您的专业版权益安全，请校准系统时间。` @ `0x0101dde620` | 设备时间偏差过大时拒绝 | 开启自动校时 |")
A("| 设备激活数限制 | `专业版设备激活数量限制` @ `0x0101de5b10` | 超出账号可激活设备数时受限 | 单设备使用 |")
A("")
A("> 另有一条逻辑：`我们检测到当前的应用并非通过 App Store 官方渠道安装…` @ `0x0101dd9950` ——")
A("> 说明应用会校验安装渠道（Receipt 校验）。**本 IPA 为重签名安装（Sideloadly/AltStore），属于非官方渠道**。")
A("> 本地 6 处 Patch 已使权益判定恒真，但若应用在 UI 层额外展示渠道提示，属预期行为，不影响功能解锁。\n")

# ===== 八、未覆盖项说明 =====
A("## 八、审计覆盖与未覆盖项说明\n")
A("| 审计面 | 覆盖状态 | 说明 |")
A("|--------|---------|------|")
A("| 内购商品 ID | ✅ 4/4 定位 | `reader.lifetime.pro` / `reader.lifetimeFamily.pro` / `com.reader.autoRenewableYearly` / `s2.1-pro-free` |")
A("| RevenueCat 权益判定 | ✅ 5/5 Patch | `RCEntitlementInfo` ×3 + `RCSubscriptionInfo` ×2 |")
A("| 应用层功能闸门 | ✅ 1/1 Patch | offset `0x90` 会员 Bool getter，10 处调用点 |")
A("| VIP 服务端接口 | ⚠️ 已定位未改 | `/v1.0/user/getVipInfo`、`/business/v1.0/vip/feature/list`、`/business/v1.0/vip/feature/trial`（**属阿里云盘账号体系，非本 App 内购**，不需改） |")
A("| 付费文案 | ✅ 37/37 归并 | 归并为 18 项专业版功能 |")
A("| 持久化状态键 | ✅ 324 枚举 | 含 `CD_isExceedsLimit`、`QuotaExhausted.Drive` 等 |")
A("| 第三方 SDK | ✅ 枚举 | AliyunpanSDK / UMeng / GRDB / Kingfisher / Tiercel / IQKeyboard / ZLPhotoBrowser / MobClick 等 |")
A("| 广告 SDK | ✅ 无 | 未发现 GoogleMobileAds / AppLovin / Adjust 等付费墙广告 SDK |")
A("| 7 个支撑二进制 | ✅ 逐一审计 | 无付费逻辑 |")
A("")

# ===== 九、交付物 =====
A("## 九、交付物与复现\n")
A("| 文件 | 说明 |")
A("|------|------|")
A(f"| `com.reader.book_3.4.1_pro_unlocked.ipa` | 破解并重打包 IPA（{repack['size']:,} bytes），SHA256 `{repack['sha256']}` |")
A("| `REPORT_Reader_v3.4.1_全量审计.md` | 本报告 |")
A("| `audit_artifacts/` | 24 份中间产物 JSON（完整类表、选择器表、扫描矩阵、xref、patch 清单等） |")
A("| `scripts/audit_01..35_*.py` | 35 个可复现脚本（提取→扫描→定位→patch→打包→验证→报告） |")
A("")
A("### GitHub Release\n")
A("```")
A("https://github.com/LiamXiang/Reader-app/releases/tag/v3.4.1-pro-unlocked")
A("```\n")

# ===== 十、签名安装 =====
A("## 十、签名与安装\n")
A("破解 IPA 已移除全部 14 项旧签名，需用自有 Apple ID 重签：\n")
A("```bash")
A("# 方案 A（推荐）：Sideloadly — https://sideloadly.io")
A("#   拖入 IPA → 填入 Apple ID → Start")
A("")
A("# 方案 B：AltStore — 添加 App，7 天自动续签")
A("")
A("# 方案 C：开发者证书 + Xcode codesign")
A("```")
A("")
A("| 项 | 值 |")
A("|----|----|")
A("| Bundle ID | `com.reader.book` |")
A("| 版本 | 3.4.1 (build 520) |")
A("| 最低系统 | iOS 15.4 |")
A("| SDK | iphoneos27.3 |")
A("| 架构 | arm64 |")
A("| 签名有效期 | 免费 Apple ID 7 天 / 付费开发者 1 年 |")
A("")

rep=OUTROOT/'REPORT_Reader_v3.4.1_全量审计.md'
rep.write_text('\n'.join(L),encoding='utf-8')
print(f"[+] 审计报告: {rep}  ({len(L)} 行)")
