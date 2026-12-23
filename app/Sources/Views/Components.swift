import AppKit
import SwiftUI

struct AppEmblemView: View {
    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .fill(
                    LinearGradient(
                        colors: [Color(red: 0.05, green: 0.48, blue: 0.44),
                                 Color(red: 0.04, green: 0.34, blue: 0.56)],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    )
                )
                .frame(width: 36, height: 36)
                .shadow(color: .black.opacity(0.12), radius: 3, y: 1)

            Image(systemName: "externaldrive.badge.checkmark")
                .font(.system(size: 17, weight: .semibold))
                .foregroundStyle(.white)
        }
    }
}

struct StatusPillView: View {
    let phase: SessionPhase

    private var tint: Color {
        switch phase {
        case .waitingDevice:
            return .secondary
        case .readyToUnlock:
            return Color(red: 0.10, green: 0.48, blue: 0.88)
        case .unlocking:
            return Color(red: 0.14, green: 0.50, blue: 0.92)
        case .mounted(let ro):
            return ro ? Color(red: 0.15, green: 0.52, blue: 0.85) : Color(red: 0.11, green: 0.62, blue: 0.36)
        case .ejecting:
            return Color(red: 0.90, green: 0.46, blue: 0.10)
        case .safeToRemove:
            return Color(red: 0.11, green: 0.62, blue: 0.36)
        case .error:
            return Color(red: 0.84, green: 0.22, blue: 0.22)
        }
    }

    var body: some View {
        HStack(spacing: 6) {
            Circle()
                .fill(tint)
                .frame(width: 7, height: 7)
            Text(phase.badgeText)
                .font(.system(size: 12, weight: .semibold))
                .foregroundStyle(tint)
        }
        .padding(.horizontal, 11)
        .padding(.vertical, 5)
        .background(tint.opacity(0.11), in: Capsule())
        .overlay(Capsule().strokeBorder(tint.opacity(0.24), lineWidth: 1))
    }
}

struct StepRailView: View {
    let currentStep: Int

    private let steps: [(Int, String)] = [
        (1, "插入 U 盘"),
        (2, "密码解锁"),
        (3, "访达读写"),
        (4, "安全退出")
    ]

    var body: some View {
        HStack(spacing: 8) {
            ForEach(steps, id: \.0) { idx, title in
                let isActive = idx == currentStep
                let isDone = idx < currentStep
                HStack(spacing: 5) {
                    Text(String(format: "%02d", idx))
                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                        .foregroundStyle(isActive ? .white : (isDone ? Color.accentColor : .secondary))
                        .padding(.horizontal, 5)
                        .padding(.vertical, 2)
                        .background(
                            isActive
                                ? AnyShapeStyle(Color.accentColor)
                                : AnyShapeStyle(Color.primary.opacity(0.06)),
                            in: Capsule()
                        )
                    Text(title)
                        .font(.system(size: 11.5, weight: isActive ? .semibold : .regular))
                        .foregroundStyle(isActive ? .primary : .secondary)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 6)
                .background(
                    isActive
                        ? Color.accentColor.opacity(0.09)
                        : Color.primary.opacity(0.03),
                    in: RoundedRectangle(cornerRadius: 8, style: .continuous)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .strokeBorder(isActive ? Color.accentColor.opacity(0.35) : Color.clear, lineWidth: 1)
                )
            }
        }
    }
}

struct MetricTileView: View {
    let title: String
    let value: String
    var highlightColor: Color = .primary

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(title)
                .font(.system(size: 11.5))
                .foregroundStyle(.secondary)
            Text(value)
                .font(.system(size: 16, weight: .semibold, design: .rounded))
                .foregroundStyle(highlightColor)
                .monospacedDigit()
                .lineLimit(1)
                .minimumScaleFactor(0.8)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 9, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 9, style: .continuous)
                .strokeBorder(Color.primary.opacity(0.08), lineWidth: 1)
        )
    }
}

struct NTFSWriteGuideSheet: View {
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                Image(systemName: "externaldrive.badge.plus")
                    .font(.system(size: 22, weight: .semibold))
                    .foregroundStyle(Color.accentColor)
                VStack(alignment: .leading, spacing: 2) {
                    Text("如何在 Mac 上开启交换区写入？")
                        .font(.system(size: 15.5, weight: .bold))
                    Text("macOS 原生仅支持 NTFS 只读，以下两种方式任选其一即可（纯本地，无需虚拟机）：")
                        .font(.system(size: 11.5))
                        .foregroundStyle(.secondary)
                }
                Spacer()
            }

            // Option 1: exFAT
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 6) {
                    Text("方式一")
                        .font(.system(size: 10.5, weight: .bold))
                        .foregroundStyle(.white)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color(red: 0.11, green: 0.62, blue: 0.36), in: Capsule())
                    Text("将交换区改为 exFAT（推荐 · 永久免费 · 零第三方驱动）")
                        .font(.system(size: 12.5, weight: .semibold))
                }
                Text("1. 在 Windows 电脑输入密码解锁出「交换区」，先把现有文件完整备份；\n2. 仅右键解锁出的「交换区」逻辑盘符 → 格式化 → 文件系统选 exFAT（快速格式化）；\n3. 拷回文件并安全退出，插回 Mac 解锁即自动进入原生高速可读写模式。")
                    .font(.system(size: 11.5))
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                HStack(alignment: .top, spacing: 5) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: 11))
                        .foregroundStyle(Color(red: 0.86, green: 0.44, blue: 0.06))
                        .padding(.top, 1)
                    Text("切勿格式化 10 MB「启动区」或抹掉整块物理 U 盘；只格式化解锁后的「交换区」不会改变底层 SM4 加密结构。")
                        .font(.system(size: 11))
                        .foregroundStyle(Color(red: 0.72, green: 0.36, blue: 0.04))
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(7)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.orange.opacity(0.08), in: RoundedRectangle(cornerRadius: 6))
            }
            .padding(12)
            .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(Color.primary.opacity(0.08), lineWidth: 1))

            // Option 2: NTFS Drivers
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 6) {
                    Text("方式二")
                        .font(.system(size: 10.5, weight: .bold))
                        .foregroundStyle(.white)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.accentColor, in: Capsule())
                    Text("保留 NTFS，安装 Mac NTFS 写入驱动（无需格式化 U 盘）")
                        .font(.system(size: 12.5, weight: .semibold))
                }
                Text("• macOS 15.4+ FSKit 原生扩展（免降级系统安全）：可在 App Store 安装 NTFSTool，安装后前往「系统设置 → 通用 → 登录项与扩展 → 文件系统扩展」开启扩展开关，重新解锁即自动接管可读写。\n• 传统商业驱动：安装 Paragon NTFS for Mac 或 Tuxera NTFS 后重新解锁即可自动识别。")
                    .font(.system(size: 11.5))
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                HStack(spacing: 8) {
                    Button {
                        if let url = URL(string: "macappstore://ax.search.itunes.apple.com/WebObjects/MZSearch.woa/wa/search?media=software&term=NTFSTool") {
                            NSWorkspace.shared.open(url)
                        }
                    } label: {
                        Label("在 App Store 搜索 NTFSTool", systemImage: "bag")
                            .font(.system(size: 11.5))
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)

                    Button {
                        if let url = URL(string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension") {
                            NSWorkspace.shared.open(url)
                        }
                    } label: {
                        Label("打开系统扩展设置", systemImage: "gearshape")
                            .font(.system(size: 11.5))
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
                .padding(.top, 2)
            }
            .padding(12)
            .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(Color.primary.opacity(0.08), lineWidth: 1))

            HStack {
                Text("注：本软件全程纯本地离线运行，不捆绑任何第三方驱动。")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                Spacer()
                Button("我知道了") {
                    dismiss()
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 540)
    }
}
