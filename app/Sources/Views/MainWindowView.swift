import AppKit
import SwiftUI

struct MainWindowView: View {
    @ObservedObject var monitor: USBDeviceMonitor
    @ObservedObject var bridge: HelperBridge

    @State private var selectedBSD: String = ""
    @State private var password: String = ""
    @State private var showPassword: Bool = false
    @State private var rememberPassword: Bool = true
    @State private var forceReadOnly: Bool = false
    @State private var hasSavedForSelected: Bool = false
    @State private var needsKeychainUnlock: Bool = false
    @State private var lastLoadedHardwareKey: String = ""
    @State private var showNTFSWriteGuide: Bool = false

    private var selectedDevice: USBDeviceInfo? {
        monitor.devices.first(where: { $0.bsdName == selectedBSD }) ?? monitor.devices.first
    }

    private var isMounted: Bool {
        if case .mounted = bridge.phase { return true }
        return false
    }

    private var isMountedReadOnly: Bool {
        if case .mounted(let ro) = bridge.phase { return ro }
        return bridge.status?.readOnly ?? false
    }

    private var repluggedMatchingDevice: USBDeviceInfo? {
        guard let hwKey = bridge.activeHardwareKey else { return nil }
        return monitor.devices.first(where: { $0.hardwareKey == hwKey })
    }

    private var pendingDirtyBytes: UInt64 {
        let st = bridge.status
        return max(st?.dirtyBytes ?? 0, st?.commitTotalBytes ?? 0, st?.writtenBytes ?? 0)
    }

    private var needsRecoveryAction: Bool {
        isMounted && (bridge.pendingCommitRetry ||
                      (bridge.lastError != nil && !bridge.lastError!.isEmpty) ||
                      bridge.status?.physicalMissing == true)
    }

    private var isBusy: Bool {
        switch bridge.phase {
        case .unlocking, .ejecting: return true
        default: return false
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            headerSection
            StepRailView(currentStep: bridge.phase.stepIndex)
            deviceAndPasswordCard
            statusDetailCard
            actionButtonsRow
            footerBar
        }
        .padding(20)
        .frame(width: 650)
        .background(Color(nsColor: .windowBackgroundColor))
        .onAppear {
            syncSelectionWithDevices()
        }
        .onChange(of: monitor.devices) { _, _ in
            syncSelectionWithDevices()
        }
        .onChange(of: selectedBSD) { _, _ in
            loadSavedPasswordIfAvailable()
        }
        .sheet(isPresented: $showNTFSWriteGuide) {
            NTFSWriteGuideSheet()
        }
    }

    // MARK: - Header

    private var headerSection: some View {
        HStack(spacing: 12) {
            AppEmblemView()
            VStack(alignment: .leading, spacing: 2) {
                Text("国网U盘助手")
                    .font(.system(size: 18, weight: .bold))
                Text("Swift + C 原生双架构 · 零虚拟机直通访达读写加密交换区")
                    .font(.system(size: 11.5))
                    .foregroundStyle(.secondary)
            }
            Spacer()
            StatusPillView(phase: bridge.phase)
        }
    }

    // MARK: - Device & Password Card

    private var deviceAndPasswordCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            // Row 1: USB Device
            HStack(alignment: .top, spacing: 12) {
                Text("U 盘设备")
                    .font(.system(size: 13, weight: .medium))
                    .frame(width: 76, alignment: .leading)
                    .padding(.top, 5)

                VStack(alignment: .leading, spacing: 5) {
                    HStack(spacing: 8) {
                        if monitor.devices.isEmpty {
                            HStack {
                                Text("未检测到外部 USB 存储设备")
                                    .foregroundStyle(.secondary)
                                Spacer()
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 6)
                            .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 7))
                            .overlay(RoundedRectangle(cornerRadius: 7).strokeBorder(Color.primary.opacity(0.12), lineWidth: 1))
                        } else {
                            Picker("", selection: $selectedBSD) {
                                ForEach(monitor.devices) { dev in
                                    Text(dev.pickerTitle).tag(dev.bsdName)
                                }
                            }
                            .labelsHidden()
                            .disabled(bridge.isMountedOrBusy)
                        }

                        Button {
                            monitor.refresh()
                        } label: {
                            Label("刷新", systemImage: "arrow.clockwise")
                                .font(.system(size: 12, weight: .medium))
                        }
                        .disabled(bridge.isMountedOrBusy)
                    }

                    if let dev = selectedDevice {
                        Text(dev.subtitleText)
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                    } else {
                        Text("未检测到 USB 设备，请插入安全 U 盘后点击刷新。")
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                    }
                }
            }

            Divider()

            // Row 2: Password
            HStack(alignment: .top, spacing: 12) {
                Text("交换区密码")
                    .font(.system(size: 13, weight: .medium))
                    .frame(width: 76, alignment: .leading)
                    .padding(.top, 5)

                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 6) {
                        Group {
                            if showPassword {
                                TextField("请输入交换区密码", text: $password)
                            } else {
                                SecureField("请输入交换区密码", text: $password)
                            }
                        }
                        .textFieldStyle(.roundedBorder)
                        .disabled(bridge.isMountedOrBusy || selectedDevice == nil)
                        .onSubmit {
                            triggerUnlock()
                        }

                        Button {
                            showPassword.toggle()
                        } label: {
                            Image(systemName: showPassword ? "eye.slash" : "eye")
                                .frame(width: 24)
                        }
                        .buttonStyle(.borderless)
                        .help(showPassword ? "隐藏密码" : "显示密码")
                        .disabled(bridge.isMountedOrBusy)
                    }

                    HStack(spacing: 16) {
                        Toggle(isOn: $rememberPassword) {
                            Text("记住密码（本机硬件 AES-GCM 加密保存，下次免输）")
                                .font(.system(size: 11.5))
                                .foregroundStyle(.secondary)
                        }
                        .toggleStyle(.checkbox)
                        .disabled(bridge.isMountedOrBusy)

                        Spacer()

                        Toggle(isOn: $forceReadOnly) {
                            Text("只读保护")
                                .font(.system(size: 11.5))
                                .foregroundStyle(.secondary)
                        }
                        .toggleStyle(.checkbox)
                        .disabled(bridge.isMountedOrBusy)
                        .help("强制以只读方式挂载，不向 U 盘写入任何内容")
                    }

                    if needsKeychainUnlock && password.isEmpty && !bridge.isMountedOrBusy {
                        HStack(spacing: 8) {
                            Image(systemName: "key.fill")
                                .font(.system(size: 11))
                                .foregroundStyle(Color.accentColor)
                            Text("检测到该 U 盘有已存密码，应用更新后需确认一次 Mac 钥匙串权限")
                                .font(.system(size: 11))
                                .foregroundStyle(.secondary)
                            Spacer()
                            Button("读取已存密码") {
                                loadSavedPasswordInteractively()
                            }
                            .font(.system(size: 11, weight: .medium))
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                        .padding(.horizontal, 9)
                        .padding(.vertical, 6)
                        .background(Color.accentColor.opacity(0.07), in: RoundedRectangle(cornerRadius: 7))
                    }
                }
            }
        }
        .padding(14)
        .background(Color(nsColor: .controlBackgroundColor).opacity(0.65), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(Color.primary.opacity(0.09), lineWidth: 1)
        )
    }

    // MARK: - Status Detail Card

    private var statusDetailCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            switch bridge.phase {
            case .waitingDevice:
                statusHeader(
                    title: "等待插入安全 U 盘",
                    subtitle: "请将国网安全 U 盘插入 Mac 的 USB / Type-C 接口（部分 U 盘建议经稳定拓展坞 USB-A 口接入）。",
                    rightTag: nil,
                    accent: .secondary
                )
                metricsRow(total: "--", free: "--", written: "--")

            case .readyToUnlock:
                statusHeader(
                    title: "当前设备待解锁",
                    subtitle: "输入交换区密码后点击「解锁并打开」，在弹出的系统授权框确认管理员权限即可挂载。",
                    rightTag: "等待解锁",
                    accent: Color.accentColor
                )
                metricsRow(total: "--", free: "--", written: "--")

            case .unlocking:
                HStack(spacing: 10) {
                    ProgressView()
                        .controlSize(.small)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("正在校验密码并挂载交换区...")
                            .font(.system(size: 13.5, weight: .semibold))
                        Text("正在解密分区元数据并建立原生访达卷，通常仅需 1~3 秒。")
                            .font(.system(size: 11.5))
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                }
                metricsRow(total: "--", free: "--", written: "--")

            case .mounted(let readOnly):
                let st = bridge.status
                let fsLabel = st?.fsType ?? "未知"
                let modeTag = bridge.pendingCommitRetry
                    ? "待重试同步落盘"
                    : (readOnly ? "当前模式：\(fsLabel)（只读）" : "当前模式：\(fsLabel)（可读写）")
                statusHeader(
                    title: bridge.pendingCommitRetry ? "等待重新同步落盘（修改尚未丢失）" : "交换区已挂载",
                    subtitle: bridge.pendingCommitRetry
                        ? "虚拟卷已安全卸载，您的改动仍保存在本地加密缓存中。处理下方提示后，请再次点击「重试同步落盘」写回 U 盘。"
                        : (readOnly
                            ? "已安全只读打开，可直接预览或拷贝文件到 Mac（不改动原盘数据）。"
                            : "已在访达打开，可直接拖放、编辑和保存文件；用完请务必点击「安全退出」同步落盘。"),
                    rightTag: modeTag,
                    accent: bridge.pendingCommitRetry
                        ? Color(red: 0.86, green: 0.42, blue: 0.06)
                        : (readOnly ? Color(red: 0.15, green: 0.52, blue: 0.85) : Color(red: 0.11, green: 0.62, blue: 0.36))
                )
                metricsRow(
                    total: ByteFormatter.binary(st?.totalBytes ?? 0),
                    free: ByteFormatter.binary(st?.freeBytes ?? 0),
                    written: readOnly
                        ? "只读模式"
                        : ByteFormatter.binary(bridge.pendingCommitRetry ? pendingDirtyBytes : (st?.writtenBytes ?? 0)),
                    writtenColor: (!readOnly && (bridge.pendingCommitRetry ? pendingDirtyBytes : (st?.writtenBytes ?? 0)) > 0)
                        ? Color(red: 0.10, green: 0.48, blue: 0.88)
                        : .primary
                )

                HStack {
                    let mntLabel: String = {
                        if let m = st?.mountPoint, !m.isEmpty { return m }
                        return bridge.pendingCommitRetry ? "虚拟卷已卸载（待同步落盘）" : "/Volumes/交换区"
                    }()
                    Text("挂载位置：\(mntLabel)")
                        .font(.system(size: 11.5, design: .monospaced))
                        .foregroundStyle(.secondary)
                    Spacer()
                    if let enc = st?.encryptMode, !enc.isEmpty {
                        Text("算法：\(enc)")
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                    }
                }

                if readOnly, let reason = st?.roReason, !reason.isEmpty {
                    let isManualRO = reason.contains("已开启只读保护")
                    let isExtensionDisabled = reason.contains("文件系统扩展")
                    let isNTFSNoDriver = (st?.fsType == "NTFS") && !isManualRO

                    VStack(alignment: .leading, spacing: 7) {
                        HStack(alignment: .top, spacing: 6) {
                            Image(systemName: "info.circle.fill")
                                .foregroundStyle(Color(red: 0.15, green: 0.52, blue: 0.85))
                                .font(.system(size: 12))
                                .padding(.top, 1)
                            if isManualRO {
                                Text("已开启只读保护模式：本次挂载不会向 U 盘写入任何数据。取消勾选「只读保护」后重新解锁即可恢复写入。")
                                    .font(.system(size: 11))
                                    .foregroundStyle(.secondary)
                            } else {
                                Text(reason)
                                    .font(.system(size: 11))
                                    .foregroundStyle(.secondary)
                            }
                        }

                        if isNTFSNoDriver {
                            HStack(spacing: 8) {
                                Button {
                                    showNTFSWriteGuide = true
                                } label: {
                                    Label("如何开启写入？（exFAT / NTFSTool 指引）", systemImage: "questionmark.circle")
                                        .font(.system(size: 11, weight: .medium))
                                }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.small)

                                if isExtensionDisabled {
                                    Button {
                                        if let url = URL(string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension") {
                                            NSWorkspace.shared.open(url)
                                        }
                                    } label: {
                                        Label("打开系统扩展设置", systemImage: "gearshape")
                                            .font(.system(size: 11))
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                }
                            }
                        }
                    }
                    .padding(9)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.accentColor.opacity(0.07), in: RoundedRectangle(cornerRadius: 7))
                }

                if bridge.pendingCommitRetry, let dev = repluggedMatchingDevice {
                    HStack(alignment: .top, spacing: 7) {
                        Image(systemName: "checkmark.circle.fill")
                            .foregroundStyle(Color(red: 0.11, green: 0.62, blue: 0.36))
                            .font(.system(size: 12))
                            .padding(.top, 1)
                        Text("已重新检测到原 U 盘（/dev/\(dev.bsdName)），现在可以点击「重试同步落盘」将修改安全写回 U 盘。")
                            .font(.system(size: 11.5, weight: .medium))
                            .foregroundStyle(Color(red: 0.09, green: 0.50, blue: 0.28))
                    }
                    .padding(9)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color(red: 0.11, green: 0.62, blue: 0.36).opacity(0.09), in: RoundedRectangle(cornerRadius: 7))
                } else if !bridge.pendingCommitRetry, st?.physicalMissing == true {
                    HStack(alignment: .top, spacing: 7) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(Color(red: 0.86, green: 0.42, blue: 0.06))
                            .font(.system(size: 12))
                            .padding(.top, 1)
                        Text("检测到物理 U 盘（启动区）已被提前推出或断开。若有未保存文件请先另存到本机；点击「安全退出」后如需同步改动可重新插拔 U 盘落盘。")
                            .font(.system(size: 11.5))
                            .foregroundStyle(Color(red: 0.72, green: 0.36, blue: 0.04))
                    }
                    .padding(9)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.orange.opacity(0.09), in: RoundedRectangle(cornerRadius: 7))
                }

                if let err = bridge.lastError, !err.isEmpty {
                    errorBanner(err)
                }

            case .ejecting(let committing):
                let st = bridge.status
                HStack(spacing: 10) {
                    ProgressView()
                        .controlSize(.small)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(committing ? "正在加密同步落盘，请切勿拔出 U 盘..." : "正在清理隐藏痕迹文件并安全卸载...")
                            .font(.system(size: 13.5, weight: .semibold))
                            .foregroundStyle(Color(red: 0.86, green: 0.42, blue: 0.06))
                        Text("系统正在清理 .DS_Store / ._* 痕迹并将修改扇区安全写入 U 盘。")
                            .font(.system(size: 11.5))
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                }
                if committing, let total = st?.commitTotalBytes, total > 0 {
                    let done = st?.commitDoneBytes ?? 0
                    ProgressView(value: Double(done), total: Double(total))
                        .tint(Color(red: 0.90, green: 0.46, blue: 0.10))
                    Text("已同步：\(ByteFormatter.binary(done)) / \(ByteFormatter.binary(total))")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                }

            case .safeToRemove:
                let st = bridge.status
                let autoEjected = (st?.externallyEjected == true)
                statusHeader(
                    title: autoEjected ? "已自动完成同步与安全退出" : "可以安全拔出 U 盘",
                    subtitle: autoEjected
                        ? "检测到交换区已在访达被手动推出，软件已自动完成数据同步落盘与安全清理。现在可以安全拔出 U 盘或直接关闭软件。"
                        : "所有数据已完整同步落盘并安全卸载。现在可以拔下 U 盘；如还要继续使用，无需拔插直接点击「解锁并打开」。",
                    rightTag: "已安全卸载",
                    accent: Color(red: 0.11, green: 0.62, blue: 0.36)
                )
                metricsRow(
                    total: ByteFormatter.binary(st?.totalBytes ?? 0),
                    free: st?.freeBytes == 0 ? "--" : ByteFormatter.binary(st?.freeBytes ?? 0),
                    written: ByteFormatter.binary(st?.committedBytes ?? 0),
                    writtenColor: Color(red: 0.11, green: 0.62, blue: 0.36)
                )

            case .error(let msg):
                statusHeader(
                    title: "解锁或操作未能完成",
                    subtitle: "请根据下方提示检查密码、设备状态或导出脱敏诊断包排查。",
                    rightTag: "需要处理",
                    accent: Color(red: 0.84, green: 0.22, blue: 0.22)
                )
                errorBanner(msg)
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color(nsColor: .controlBackgroundColor).opacity(0.65), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(cardBorderColor, lineWidth: 1)
        )
    }

    private var cardBorderColor: Color {
        switch bridge.phase {
        case .mounted(let ro):
            return ro ? Color.accentColor.opacity(0.32) : Color(red: 0.11, green: 0.62, blue: 0.36).opacity(0.35)
        case .ejecting:
            return Color(red: 0.90, green: 0.46, blue: 0.10).opacity(0.45)
        case .safeToRemove:
            return Color(red: 0.11, green: 0.62, blue: 0.36).opacity(0.45)
        case .error:
            return Color(red: 0.84, green: 0.22, blue: 0.22).opacity(0.4)
        default:
            return Color.primary.opacity(0.09)
        }
    }

    private func statusHeader(title: String, subtitle: String, rightTag: String?, accent: Color) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack {
                Text(title)
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(accent == .secondary ? .primary : accent)
                Spacer()
                if let tag = rightTag {
                    Text(tag)
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(.secondary)
                }
            }
            Text(subtitle)
                .font(.system(size: 11.5))
                .foregroundStyle(.secondary)
        }
    }

    private func metricsRow(total: String, free: String, written: String, writtenColor: Color = .primary) -> some View {
        HStack(spacing: 10) {
            MetricTileView(title: "总存储容量", value: total)
            MetricTileView(title: "当前可用空间", value: free)
            MetricTileView(title: "本次已写入", value: written, highlightColor: writtenColor)
        }
    }

    private func errorBanner(_ message: String) -> some View {
        let needsFDA = message.contains("完全磁盘访问权限") || message.contains("Operation not permitted")
        return VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .top, spacing: 8) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(Color(red: 0.84, green: 0.22, blue: 0.22))
                Text(message)
                    .font(.system(size: 12))
                    .foregroundStyle(Color(red: 0.84, green: 0.22, blue: 0.22))
                    .textSelection(.enabled)
            }
            if needsFDA {
                HStack(spacing: 8) {
                    Button {
                        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles") {
                            NSWorkspace.shared.open(url)
                        }
                    } label: {
                        Label("打开「完全磁盘访问权限」设置", systemImage: "lock.shield")
                            .font(.system(size: 11.5, weight: .medium))
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)

                    Button {
                        NSWorkspace.shared.activateFileViewerSelecting([Bundle.main.bundleURL])
                    } label: {
                        Label("在访达中显示应用（可拖入授权列表）", systemImage: "folder")
                            .font(.system(size: 11.5))
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.red.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
    }

    // MARK: - Action Buttons

    private var actionButtonsRow: some View {
        HStack(spacing: 10) {
            Button {
                triggerUnlock()
            } label: {
                Label("解锁并打开", systemImage: "lock.open.fill")
                    .font(.system(size: 13, weight: .semibold))
                    .frame(minWidth: 118)
                    .padding(.vertical, 4)
            }
            .buttonStyle(.borderedProminent)
            .disabled(selectedDevice == nil || password.isEmpty || isMounted || isBusy)

            Button {
                bridge.openInFinder()
            } label: {
                Label("在访达中打开", systemImage: "folder")
                    .font(.system(size: 13, weight: .medium))
                    .padding(.vertical, 4)
            }
            .buttonStyle(.bordered)
            .disabled(!isMounted || bridge.pendingCommitRetry)

            Spacer()

            if needsRecoveryAction {
                let ro = isMountedReadOnly
                let dirty = pendingDirtyBytes
                let labelTitle = (!ro && dirty > 0) ? "放弃缓存并结束" : "强制结束会话"
                Button {
                    confirmForceAbort(readOnly: ro, dirtyBytes: dirty)
                } label: {
                    Text(labelTitle)
                        .font(.system(size: 12.5, weight: .medium))
                        .padding(.vertical, 4)
                }
                .buttonStyle(.bordered)
                .tint(Color(red: 0.84, green: 0.22, blue: 0.22))
            }

            Button {
                bridge.safeEject(candidateDevices: monitor.devices)
            } label: {
                Label(bridge.pendingCommitRetry ? "重试同步落盘" : "安全退出", systemImage: "eject.fill")
                    .font(.system(size: 13, weight: .semibold))
                    .frame(minWidth: 104)
                    .padding(.vertical, 4)
            }
            .buttonStyle(.borderedProminent)
            .tint(Color(red: 0.92, green: 0.45, blue: 0.08))
            .disabled(!isMounted)
        }
    }

    // MARK: - Footer

    private var footerBar: some View {
        HStack(spacing: 8) {
            Text("使用完毕请务必点击“安全退出”，切勿直接拔除 U 盘。")
                .font(.system(size: 11))
                .foregroundStyle(.secondary)
            Spacer()
            if hasSavedForSelected, let dev = selectedDevice {
                Button("清除已存密码") {
                    PasswordVault.shared.delete(for: dev.hardwareKey)
                    hasSavedForSelected = false
                    needsKeychainUnlock = false
                    password = ""
                }
                .font(.system(size: 11))
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(bridge.isMountedOrBusy)
            }

            Button("日志目录") {
                NSWorkspace.shared.open(HelperBridge.logDirectoryURL)
            }
            .font(.system(size: 11))
            .buttonStyle(.bordered)
            .controlSize(.small)

            Button("导出诊断包") {
                DiagnosticsExporter.exportReport(
                    devices: monitor.devices,
                    phase: bridge.phase,
                    lastError: bridge.lastError,
                    status: bridge.status
                )
            }
            .font(.system(size: 11))
            .buttonStyle(.bordered)
            .controlSize(.small)
        }
    }

    // MARK: - Helpers

    private func syncSelectionWithDevices() {
        if let first = monitor.devices.first {
            if !monitor.devices.contains(where: { $0.bsdName == selectedBSD }) {
                selectedBSD = first.bsdName
            }
            if !bridge.isMountedOrBusy && bridge.phase != .safeToRemove {
                bridge.resetForDevice(selectedDevice)
            }
            loadSavedPasswordIfAvailable()
        } else {
            selectedBSD = ""
            hasSavedForSelected = false
            needsKeychainUnlock = false
            lastLoadedHardwareKey = ""
            if !bridge.isMountedOrBusy {
                bridge.resetForDevice(nil)
            }
        }
    }

    private func loadSavedPasswordIfAvailable() {
        guard let dev = selectedDevice else {
            hasSavedForSelected = false
            needsKeychainUnlock = false
            lastLoadedHardwareKey = ""
            return
        }
        let hwKey = dev.hardwareKey
        guard hwKey != lastLoadedHardwareKey else { return }
        lastLoadedHardwareKey = hwKey

        switch PasswordVault.shared.load(for: hwKey, allowInteraction: false) {
        case .loaded(let saved):
            hasSavedForSelected = true
            needsKeychainUnlock = false
            password = saved
        case .needsKeychainPermission:
            hasSavedForSelected = true
            needsKeychainUnlock = true
        case .notSaved, .failed:
            hasSavedForSelected = false
            needsKeychainUnlock = false
        }
    }

    private func loadSavedPasswordInteractively() {
        guard let dev = selectedDevice else { return }
        switch PasswordVault.shared.load(for: dev.hardwareKey, allowInteraction: true) {
        case .loaded(let saved):
            hasSavedForSelected = true
            needsKeychainUnlock = false
            password = saved
        case .needsKeychainPermission:
            hasSavedForSelected = true
            needsKeychainUnlock = true
        case .notSaved, .failed:
            hasSavedForSelected = false
            needsKeychainUnlock = false
        }
    }

    private func confirmForceAbort(readOnly: Bool, dirtyBytes: UInt64) {
        if readOnly || dirtyBytes == 0 {
            bridge.forceAbort(fallbackDevice: selectedDevice)
            return
        }
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "确认放弃本地缓存并结束会话？"
        alert.informativeText = "本地加密缓存中仍有约 \(ByteFormatter.binary(dirtyBytes)) 待同步数据（如果您未修改过文件，可能仅为 macOS 写入的系统元数据）。继续将安全擦除本地临时缓存，且未写入 U 盘的修改将无法恢复。"
        let discardBtn = alert.addButton(withTitle: "放弃缓存并结束")
        discardBtn.hasDestructiveAction = true
        alert.addButton(withTitle: "取消")

        if alert.runModal() == .alertFirstButtonReturn {
            bridge.forceAbort(fallbackDevice: selectedDevice)
        }
    }

    private func triggerUnlock() {
        guard let dev = selectedDevice, !password.isEmpty else { return }
        let pwdToSave = password
        let hwKey = dev.hardwareKey
        let shouldRemember = rememberPassword
        bridge.unlock(device: dev, password: pwdToSave, forceReadOnly: forceReadOnly) {
            if shouldRemember {
                if (try? PasswordVault.shared.save(password: pwdToSave, for: hwKey)) != nil {
                    hasSavedForSelected = true
                    needsKeychainUnlock = false
                }
            }
        }
    }
}
