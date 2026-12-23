import AppKit
import CryptoKit
import Foundation
import UniformTypeIdentifiers

enum DiagnosticsExporter {
    @MainActor
    static func exportReport(devices: [USBDeviceInfo], phase: SessionPhase, lastError: String?, status: HelperStatus?) {
        let panel = NSSavePanel()
        panel.title = "导出脱敏诊断报告"
        panel.nameFieldStringValue = "国网U盘助手_脱敏诊断_\(timestampString()).txt"
        panel.allowedContentTypes = [.plainText]

        guard panel.runModal() == .OK, let dest = panel.url else { return }

        let report = buildSanitizedReport(devices: devices, phase: phase, lastError: lastError, status: status)
        try? report.write(to: dest, atomically: true, encoding: .utf8)
        NSWorkspace.shared.activateFileViewerSelecting([dest])
    }

    private static func buildSanitizedReport(devices: [USBDeviceInfo],
                                             phase: SessionPhase,
                                             lastError: String?,
                                             status: HelperStatus?) -> String {
        var lines: [String] = []
        lines.append("=== 国网U盘助手 · 脱敏诊断报告 ===")
        lines.append("生成时间: \(ISO8601DateFormatter().string(from: Date()))")
        lines.append("系统版本: \(ProcessInfo.processInfo.operatingSystemVersionString)")
        #if arch(arm64)
        lines.append("运行架构: Apple Silicon (arm64)")
        #else
        lines.append("运行架构: Intel (x86_64)")
        #endif

        // Installed filesystems (legacy .fs bundles + macOS FSKit extensions)
        let fsDir = "/Library/Filesystems"
        let thirdPartyFS = (try? FileManager.default.contentsOfDirectory(atPath: fsDir)) ?? []
        lines.append("第三方文件系统驱动 (/Library/Filesystems): \(thirdPartyFS.isEmpty ? "无" : thirdPartyFS.joined(separator: ", "))")
        let fskitMods = listFSKitModules()
        lines.append("FSKit 文件系统扩展: \(fskitMods.isEmpty ? "无" : fskitMods.joined(separator: ", "))")

        lines.append("\n--- 已检测外部 USB 设备（序列号已 SHA-256 脱敏） ---")
        if devices.isEmpty {
            lines.append("(当前未检测到外部 USB 存储设备)")
        } else {
            for d in devices {
                let hashedSerial = d.serialNumber.isEmpty ? "none" : sha256Short(d.serialNumber)
                lines.append("• \(d.displayName) | /dev/\(d.bsdName) | VID=\(d.vendorID) PID=\(d.productID) | 容量=\(d.physicalBytes)B | 启动区=\(d.hasBootPartition) | SerialHash=\(hashedSerial)")
            }
        }

        lines.append("\n--- 当前会话状态 ---")
        lines.append("界面阶段: \(phase.badgeText)")
        if let err = lastError, !err.isEmpty {
            lines.append("界面错误: \(err)")
        }
        if let st = status {
            lines.append("状态: \(st.state) | 文件系统: \(st.fsType) | 加密模式: \(st.encryptMode) | 格式版本: \(st.formatVersion)")
            lines.append("只读: \(st.readOnly) (\(st.roReason)) | 总容量: \(st.totalBytes) | 可用: \(st.freeBytes) | 写入: \(st.writtenBytes)")
            if !st.error.isEmpty {
                lines.append("底层错误: \(st.error)")
            }
        } else {
            lines.append("(当前无活动挂载会话)")
        }

        lines.append("\n--- 应用侧日志（最近 50 行，无密码/无用户文件名） ---")
        if let appRaw = try? String(contentsOf: HelperBridge.appLogFileURL, encoding: .utf8), !appRaw.isEmpty {
            let tail = appRaw.split(separator: "\n", omittingEmptySubsequences: false).suffix(50)
            lines.append(tail.joined(separator: "\n"))
        } else {
            lines.append("(暂无应用日志)")
        }

        lines.append("\n--- 底层日志（最近 80 行，无密码/无用户文件名） ---")
        if let raw = try? String(contentsOf: HelperBridge.logFileURL, encoding: .utf8), !raw.isEmpty {
            let tail = raw.split(separator: "\n", omittingEmptySubsequences: false).suffix(80)
            lines.append(tail.joined(separator: "\n"))
        } else {
            lines.append("(暂无日志文件)")
        }

        return lines.joined(separator: "\n") + "\n"
    }

    private static func listFSKitModules() -> [String] {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/pluginkit")
        proc.arguments = ["-m", "-p", "com.apple.fskit.fsmodule"]
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = FileHandle.nullDevice
        guard (try? proc.run()) != nil else { return [] }
        proc.waitUntilExit()
        let out = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        return out
            .split(separator: "\n")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty && !$0.hasPrefix("(") }
    }

    private static func sha256Short(_ s: String) -> String {
        let digest = SHA256.hash(data: Data(s.utf8))
        return digest.prefix(6).map { String(format: "%02x", $0) }.joined()
    }

    private static func timestampString() -> String {
        let f = DateFormatter()
        f.dateFormat = "yyyyMMdd_HHmmss"
        return f.string(from: Date())
    }
}
