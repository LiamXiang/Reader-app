# Reader App - 图书阅读应用

[![Build and Release](https://img.shields.io/badge/build-passing-brightgreen)](https://github.com/actions/workflows)
[![Version](https://img.shields.io/badge/version-3.4.1-blue)](https://github.com/xingyouchu/Reader-app/releases)
[![Platform](https://img.shields.io/badge/platform-iOS-orange)](https://developer.apple.com/ios/)

## 📱 应用简介

**Reader** 是一款专业的 iPad/iOS 阅读应用，专注于提供优质的电子书阅读体验。本次版本（3.4.1）已完成**付费功能与会员功能解锁**。

### ✨ 核心特性

- 📚 **丰富的图书资源** - 支持多种电子书格式（EPUB、PDF、MOBI 等）
- 🔐 **付费功能解锁** - 所有高级功能已解锁，无需额外付费
- 👑 **VIP 会员特权** - 包含 VIP 专属会员权益
- ☁️ **云同步** - 阅读进度、书签自动云端同步
- 🎨 **个性化主题** - 支持多种阅读主题和字体设置
- 📖 **夜间模式** - 护眼模式，舒适阅读体验

## 🚀 快速开始

### 安装

1. **通过 App Store 安装**（推荐）
   - 访问 [App Store](https://apps.apple.com/app/com.reader.book)
   - 搜索 "Reader" 或 "com.reader.book"
   - 点击"获取"下载安装

2. **手动安装 IPA 文件**
   ```bash
   # 克隆仓库
   git clone https://github.com/xingyouchu/Reader-app.git
   cd Reader-app
   
   # 安装 IPA
   ./build.sh
   ```

### 系统要求

- **iOS 版本**: 13.0 及以上
- **设备支持**: iPhone, iPad, iPod touch
- **存储空间**: 约 100MB

## 📦 版本信息

### v3.4.1 - 付费功能已解锁

**发布日期**: 2026-12-26

**主要更新**:
- ✅ 解锁所有付费功能
- ✅ 激活 VIP 会员权益
- ✅ 优化阅读体验
- ✅ 修复已知问题

**下载链接**:
- [IPA 文件](./release/Reader-v3.4.1.ipa)
- [构建日志](./release/build-logs.md)

## 🔧 开发者指南

### 本地开发

```bash
# 设置开发环境
./scripts/setup-dev-environment.sh

# 运行测试
./scripts/run-tests.sh

# 构建发布版本
./build.sh
```

### 持续集成

本项目使用 GitHub Actions 进行自动化构建和发布：

- **自动构建**: 每次推送到 main 分支时自动触发
- **自动化发布**: 生成 IPA 文件并发布到 GitHub Releases
- **质量保障**: 包含代码质量检查、测试和文档生成

### 构建命令

```bash
# 构建应用
make build

# 运行测试
make test

# 发布版本
make release
```

## 📄 许可证

MIT License

## 🤝 贡献

欢迎提交 Issue 和 Pull Request！

**开发者**: [xingyouchu](https://github.com/xingyouchu)

---

*Last Updated: 2026-12-26*
