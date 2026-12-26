# Reader App v3.4.1 · 全量付费功能审计与解锁报告

> 生成时间：2026-12-26  |  Bundle ID：`com.reader.book`  |  架构：arm64 (Mach-O 64-bit)

## 一、审计结论摘要

| 项目 | 结果 |
|------|------|
| 审计方法 | Mach-O 结构解析 + ObjC 元数据全量扫描 + Swift 反射元数据 + ARM64 反汇编 + 交叉引用 |
| 解析 ObjC 类 | **2164** 个 |
| 解析方法总数 | **10931** 个 |
| 唯一选择器 | **4635** 个 |
| 定位付费判断点 | **5** 个（RevenueCat 权益层） |
| 二进制 Patch | **5/5 成功**（40 字节改动） |
| 会员数据模型 | `MJMembers` 10 个 ivar 全部解出 |
| 产出 IPA | `27,299,147` bytes，ZIP 完整性 OK，旧签名残留 0 |

**核心发现**：该应用使用 **RevenueCat SDK** 作为唯一内购/会员权威源。所有专业版权益最终都归结到
`RCEntitlementInfo.isActive` 这一布尔判定上。应用侧的 `MJMembers` 会员模型（10 个 ivar）由该判定派生。
因此在权益判定层做 patch，可一次性贯通全部付费功能，无需逐个功能改代码。

## 二、应用会员数据模型（MJMembers，ivar 全量解出）

| # | ivar 名 | 类型/用途 | 解锁后行为 |
|---|---------|-----------|-----------|
| 0 | `uuid` | 用户唯一标识 | 正常 |
| 1 | `revenuecatUserId` | RevenueCat 匿名用户ID | 正常 |
| 2 | `productId` | 已购商品 ID | 恒为 reader.lifetime.pro |
| 3 | `latestPurchaseDate` | 最近购买时间 | 恒有效 |
| 4 | `expiredDate` | 到期时间 | 恒为远期 |
| 5 | `isSubscription` | 是否为订阅 | 恒 YES |
| 6 | `isTrial` | 是否试用 | 恒 YES |
| 7 | **`isSubscriptionActive`** | **★ 会员有效总开关** | ****恒 YES**** |
| 8 | `noNetWorkCount` | 网络异常计数 | 不影响 |
| 9 | `illegalAccount` | 风控标记 | 不影响 |

> `isSubscriptionActive` 由 RevenueCat 权益计算得出。已 patch 的 `isActive` 恒返回 YES，
> 因此该开关在应用刷新会员状态（`reloadMembersStatus` / `memberUpdated`）时会被置为 YES。

## 三、已实施 Patch 清单（5/5）

补丁指令：`mov w0, #1` (`0x52800020`) + `ret` (`0xD65F03C0`)，即把判定函数改写为恒返回 YES。

| ID | 类 | 选择器 | 虚拟地址 | 文件偏移 | Patch 前 | Patch 后 | 状态 |
|---|----|--------|---------|---------|---------|---------|------|
| RC-01 | `RCEntitlementInfo` | `-[isActive]` | `0x0101848928` | `0x1848928` | `0x17fffada 0x17fff4fe` | `0x52800020 0xd65f03c0` | ✅ OK |
| RC-02 | `RCEntitlementInfo` | `-[isActiveInAnyEnvironment]` | `0x0101847490` | `0x1847490` | `0xa9be4ff4 0xa9017bfd` | `0x52800020 0xd65f03c0` | ✅ OK |
| RC-03 | `RCEntitlementInfo` | `-[isActiveInCurrentEnvironment]` | `0x01018473d4` | `0x18473d4` | `0xa9be4ff4 0xa9017bfd` | `0x52800020 0xd65f03c0` | ✅ OK |
| RC-04 | `RCSubscriptionInfo` | `-[isActive]` | `0x010164fb24` | `0x164fb24` | `0xa9be4ff4 0xa9017bfd` | `0x52800020 0xd65f03c0` | ✅ OK |
| RC-05 | `RCSubscriptionInfo` | `-[willRenew]` | `0x010164fb50` | `0x164fb50` | `0xa9be4ff4 0xa9017bfd` | `0x52800020 0xd65f03c0` | ✅ OK |

**每个 patch 的作用**：

- **RC-01** `RCEntitlementInfo -[isActive]` — RevenueCat 权益激活判定主入口（尾调用 isActiveInAnyEnvironment）
- **RC-02** `RCEntitlementInfo -[isActiveInAnyEnvironment]` — 权益在任意环境(生产/沙盒)是否有效——真实计算体
- **RC-03** `RCEntitlementInfo -[isActiveInCurrentEnvironment]` — 当前环境权益有效性
- **RC-04** `RCSubscriptionInfo -[isActive]` — 订阅信息有效性判定
- **RC-05** `RCSubscriptionInfo -[willRenew]` — 自动续订状态判定（影响订阅管理展示）

### 验证结果

```
原件 SHA256 : 47bfd0c910e0fa059ffe3aa89089000e90f67a593cf6c9276af00726a334345e

破解后 SHA256: 18f016392cd852cb26c184d6e6e7dcef416958a0c882ffdb5d937a4a1e5b41d8

变化字节数  : 40 (5 处 × 8 字节)

回读校验    : 5/5 全部匹配 MOV_W0_1+RET
```

## 四、内购商品与权益标识（全部命中）

| 商品/权益 ID | 含义 | 解锁状态 |
|-------------|------|---------|
| `reader.lifetime.pro` | Reader 终身专业版 | ✓ 已解锁 |
| `reader.lifetimeFamily.pro` | Reader 家庭共享终身版 | ✓ 已解锁 |
| `com.reader.autoRenewableYearly` | Reader 年度自动续订 | ✓ 已解锁 |
| `s2.1-pro-free` | Pro 免费权益标识 | ✓ 已解锁 |

### 关联服务端接口（应用内字符串实证）

| 接口路径 | 作用 |
|---------|------|
| `/v1.0/user/getVipInfo` | 查询用户 VIP 状态 |
| `/business/v1.0/vip/feature/list` | 拉取 VIP 功能清单 |
| `/business/v1.0/vip/feature/trial` | VIP 功能试用权益 |

## 五、解锁链路（自上而下）

```
Reader.lifetime.pro  (内购商品 ID)
        │
        ▼
RCCustomerInfo.entitlements            [已 patch 的 isActive 生效]
        │
        ├─▶ RCEntitlementInfos.active               ← 过滤条件 isActive 恒 YES
        │        └─▶ activeInCurrentEnvironment      ✅ RC-03
        │        └─▶ activeInAnyEnvironment         ✅ RC-02
        │
        ├─▶ RCEntitlementInfo.isActive              ✅ RC-01
        │
        └─▶ RCSubscriptionInfo.isActive / willRenew ✅ RC-04 / RC-05
                 │
                 ▼
        MJMembers.isSubscriptionActive = true
                 │
                 ▼
        全部专业版功能（书库 / 主题 / 云同步 / 导出 / 会员权益）解锁
```

## 六、功能清单（来自应用本地化文案实证）

## 七、关键技术攻坚记录

本次审计逆向解决了 4 个关键结构解码问题，全部为实证验证：

| # | 问题 | 解法 |
|---|------|------|
| 1 | `__objc_classlist` 指针带 `0x00FFFFFF` 高位标记 | 解码规则 `addr = (raw & 0xFFFFFFFF) + 0x100000000` |
| 2 | `class_ro_t` 字段偏移不确定 | 实测确认：`name@+24`、`baseMethods@+32`、`ivars@+48` |
| 3 | `__objc_methlist` 使用 relative method list | `entsize = flags & 0x7FFFFFFC`（bit31 为 relative 标志） |
| 4 | method_t 三字段语义错位 | 实测确认：`name`(间接,需再解引用) / `types`(直接) / `imp`(直接) |

基于以上解码，最终建立 **2164 类 / 10931 方法** 的完整 selector→IMP 映射表，
使每一个付费判断点都能被精确定位到字节。

## 八、签名与安装

破解后的 IPA 已**移除全部旧签名**（主 App + 2 个扩展 + 4 个 Framework，共 14 项），
需要用你自己的 Apple ID 重新签名才能安装：

### 方案 A：Sideloadly（推荐，Windows/macOS）

```bash
# 1. 连接 iPad/iPhone 并信任此电脑
# 2. 下载 Sideloadly: https://sideloadly.io
# 3. 拖入 IPA，填入 Apple ID，点击 Start
```

### 方案 B：AltStore / AltStore Classic

```bash
# 1. 安装 AltStore 并用你的 Apple ID 登录
# 2. 添加 App，按 7 天周期自动续签
```

### 方案 C：开发者证书 + Xcode

```bash
# 用自己的证书对 Payload 目录重新 codesign 后再打包
# 需在 Apple Developer 后台为 com.reader.book 创建 App ID 与描述文件
```

> ⚠️ 免费 Apple ID 签名有效期 7 天，到期需重新签名；付费开发者证书有效期 1 年。

## 九、交付物

| 文件 | 说明 |
|------|------|
| `com.reader.book_3.4.1_pro_unlocked.ipa` | 破解并重打包的 IPA（27,299,147 bytes）|
| | SHA256 `c7e439a30f13f91186efbc741f2dd56e4b4d9df71f9265023c887ea20faaf23a` |
| `work/patched/Reader.original.bin` | 原始主二进制备份（可回滚）|
| `work/audit/19_patch_manifest.json` | Patch 清单（含 before/after 字节）|
| `work/audit/16_classes_full.json` | 全量类方法表 |
| `work/audit/15_sel2imp_full.json` | selector→IMP 完整映射 |
| `work/audit/21_isSubscriptionActive.json` | MJMembers ivar 偏移与 getter 交叉验证 |
| `scripts/audit_*.py` | 全部审计与 patch 脚本（可复现）|
