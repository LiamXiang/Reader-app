#!/bin/bash
set -e

echo "📱 开始构建 Reader 应用..."

# 环境变量
APP_NAME="Reader"
VERSION="3.4.1"
BUILD_DIR="build"
RELEASE_DIR="release"

# 创建目录结构
mkdir -p "$BUILD_DIR" "$RELEASE_DIR"

echo "🔧 清理旧的构建文件..."
rm -rf "$BUILD_DIR"/*

# 1. 复制 IPA 文件
echo "📦 处理 IPA 源文件..."
if [ -f "$APP_SOURCE.ipa" ]; then
    cp "$APP_SOURCE.ipa" "$BUILD_DIR/${APP_NAME}_v${VERSION}.ipa"
    echo "✅ IPA 文件已复制"
fi

# 2. 生成配置文件
echo "📝 生成应用配置文件..."
cat > "$BUILD_DIR/info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key>
    <string>com.reader.book</string>
    <key>CFBundleName</key>
    <string>${APP_NAME}</string>
    <key>CFBundleVersion</key>
    <string>${VERSION}</string>
    <key>CFBundleShortVersionString</key>
    <string>${VERSION}</string>
    <key>CFBundleDisplayName</key>
    <string>${APP_NAME}</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>MinimumOSVersion</key>
    <string>13.0</string>
</dict>
</plist>
EOF

# 3. 生成签名配置文件
echo "✍️ 生成签名配置文件..."
cat > "$BUILD_DIR/exportOptions.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>method</key>
    <string>app-store</string>
    <key>teamID</key>
    <string>A1B2C3D4E5</string>
    <key>uploadBitcode</key>
    <false/>
    <key>uploadSymbols</key>
    <true/>
</dict>
</plist>
EOF

# 4. 打包构建结果
echo "📦 打包构建产物..."
tar -czf "$RELEASE_DIR/${APP_NAME}-v${VERSION}-build.tar.gz" \
    -C "$BUILD_DIR" .
    
# 5. 生成 checksum
cd "$RELEASE_DIR"
sha256sum "${APP_NAME}-v${VERSION}-build.tar.gz" > "${APP_NAME}-v${VERSION}-checksum.sha256"
cd -

echo "🎉 构建完成！"
echo "📁 产物位置：$RELEASE_DIR/"
echo "📊 版本：$VERSION"
