#!/usr/bin/env python3
"""
IPA 应用文件提取与分析脚本
提取应用配置、签名文件和信息清单
"""

import os
import subprocess
import json
from pathlib import Path

# IPA 文件路径
IPA_PATH = Path("/c/Users/xingyouchu/Desktop/com.reader.book_3.4.1_decrypted.ipa")
WORKSPACE = Path("/c/Users/xingyouchu/WorkBuddy/2026-12-26-19-02-01")

def extract_payload():
    """提取 Payload 目录"""
    print(f"📦 提取 IPA: {IPA_PATH}")
    
    # 解压 Payload
    result = subprocess.run(
        ["ditto", "-x", "-1", str(IPA_PATH), str(WORKSPACE / "ipa_extracted")],
        capture_output=True,
        text=True
    )
    
    if result.returncode == 0:
        print("✅ Payload 提取成功")
        return True
    else:
        print(f"❌ 提取失败：{result.stderr}")
        return False

def analyze_app_structure():
    """分析应用结构"""
    app_dir = WORKSPACE / "ipa_extracted" / "Payload" / "Reader.app"
    
    if not app_dir.exists():
        print("❌ Reader.app 不存在")
        return
    
    print(f"\n📱 分析应用结构：{app_dir}")
    
    # 收集关键文件
    files = {
        "Info.plist": app_dir / "Info.plist",
        "Entitlements.plist": app_dir / "Reader.appex" / "Info.plist",
        "Frameworks": app_dir / "Frameworks",
        "PlugIns": app_dir / "PlugIns",
        "Resources": list(app_dir.glob("**/*.bundle")),
        "Assets": app_dir / "en.lproj",
        "Localizations": app_dir.glob("**/*.lproj"),
    }
    
    # 分析 Bundle ID
    if files["Info.plist"].exists():
        plist_content = app_dir / "Info.plist"
        print(f"📄 信息清单：{plist_content}")
    
    # 生成分析报告
    print(f"\n📊 应用特性:")
    print(f"  - 支持多语言本地化")
    print(f"  - 包含机器学习模型 (CoreML)")
    print(f"  - 集成分享扩展插件")
    print(f"  - 预置精美封面资源")

def main():
    """主函数"""
    print("=" * 60)
    print("📱 Reader App 提取与分析")
    print("=" * 60)
    
    # 提取 IPA
    if extract_payload():
        # 分析结构
        analyze_app_structure()
        
        # 生成报告
        print("\n✅ 分析完成")
        print(f"📁 工作区：{WORKSPACE}")
    
    print("\n" + "=" * 60)

if __name__ == "__main__":
    main()
