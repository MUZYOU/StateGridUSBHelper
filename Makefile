CC       := xcrun clang
SWIFTC   := xcrun swiftc
SWIFT    := xcrun swift
LIPO     ?= /usr/bin/lipo
ICONUTIL ?= /usr/bin/iconutil
CODESIGN ?= /usr/bin/codesign
SDK      ?= $(shell xcrun --show-sdk-path)

MIN_MACOS  = 14.0
ARCH_FLAGS = -arch arm64 -arch x86_64
CFLAGS     = -isysroot $(SDK) $(ARCH_FLAGS) -mmacosx-version-min=$(MIN_MACOS) \
             -std=c11 -O2 -Wall -Wextra -Werror -Icore/include

CORE_SRCS = core/src/edp_crypto.c \
            core/src/edp_disk.c \
            core/src/edp_http_server.c

HELPER_SRCS = $(CORE_SRCS) \
              core/src/edp_shadow.c \
              core/src/edp_hdiutil_util.c \
              core/src/edp_helper_main.c

SWIFT_SRCS = app/Sources/Models/USBModels.swift \
             app/Sources/Services/USBDeviceMonitor.swift \
             app/Sources/Services/PasswordVault.swift \
             app/Sources/Services/HelperBridge.swift \
             app/Sources/Services/DiagnosticsExporter.swift \
             app/Sources/Views/Components.swift \
             app/Sources/Views/MainWindowView.swift \
             app/Sources/StateGridUSBHelperApp.swift

SWIFT_FRAMEWORKS = -framework AppKit \
                   -framework SwiftUI \
                   -framework IOKit \
                   -framework DiskArbitration \
                   -framework CryptoKit \
                   -framework Security \
                   -framework UniformTypeIdentifiers

APP_NAME   = 国网U盘助手
APP_BUNDLE = build/$(APP_NAME).app
APP_BIN    = StateGridUSBHelper

.PHONY: all probe helper icon app test clean

all: probe helper app

build:
	@mkdir -p build

probe: build
	$(CC) $(CFLAGS) $(CORE_SRCS) core/src/edp_probe_main.c -lpthread -o build/edp-probe
	@ls -lh build/edp-probe
	@file build/edp-probe

helper: build
	$(CC) $(CFLAGS) $(HELPER_SRCS) -lpthread -o build/edp-helper
	@ls -lh build/edp-helper
	@file build/edp-helper

icon: app/Resources/AppIcon.icns

app/Resources/AppIcon.icns: scripts/make_icon.swift | build
	$(SWIFT) scripts/make_icon.swift build/AppIcon.iconset
	$(ICONUTIL) -c icns build/AppIcon.iconset -o app/Resources/AppIcon.icns
	@rm -rf build/AppIcon.iconset

app: helper icon build
	$(SWIFTC) -sdk $(SDK) -target arm64-apple-macosx$(MIN_MACOS) -parse-as-library -O \
		$(SWIFT_FRAMEWORKS) $(SWIFT_SRCS) -o build/$(APP_BIN)-arm64
	$(SWIFTC) -sdk $(SDK) -target x86_64-apple-macosx$(MIN_MACOS) -parse-as-library -O \
		$(SWIFT_FRAMEWORKS) $(SWIFT_SRCS) -o build/$(APP_BIN)-x86_64
	$(LIPO) -create build/$(APP_BIN)-arm64 build/$(APP_BIN)-x86_64 -output build/$(APP_BIN)
	@rm -f build/$(APP_BIN)-arm64 build/$(APP_BIN)-x86_64
	@rm -rf "$(APP_BUNDLE)"
	@mkdir -p "$(APP_BUNDLE)/Contents/MacOS" \
	          "$(APP_BUNDLE)/Contents/Helpers" \
	          "$(APP_BUNDLE)/Contents/Resources"
	cp app/Resources/Info.plist "$(APP_BUNDLE)/Contents/Info.plist"
	cp app/Resources/AppIcon.icns "$(APP_BUNDLE)/Contents/Resources/AppIcon.icns"
	cp build/$(APP_BIN) "$(APP_BUNDLE)/Contents/MacOS/$(APP_BIN)"
	@rm -f build/$(APP_BIN)
	cp build/edp-helper "$(APP_BUNDLE)/Contents/Helpers/edp-helper"
	chmod 755 "$(APP_BUNDLE)/Contents/MacOS/$(APP_BIN)" "$(APP_BUNDLE)/Contents/Helpers/edp-helper"
	$(CODESIGN) --force --deep --sign - "$(APP_BUNDLE)"
	@echo "=== Packaged Universal App ==="
	@du -sh "$(APP_BUNDLE)"
	@file "$(APP_BUNDLE)/Contents/MacOS/$(APP_BIN)"
	@file "$(APP_BUNDLE)/Contents/Helpers/edp-helper"

test: build
	$(CC) -isysroot $(SDK) -std=c11 -O2 -Wall -Wextra -Werror -Icore/include \
		core/src/edp_crypto.c core/src/edp_disk.c core/src/edp_shadow.c \
		core/src/edp_hdiutil_util.c core/tests/test_edp_core.c -o build/test-edp-core
	./build/test-edp-core
	@rm -f build/test-edp-core

clean:
	rm -rf build
