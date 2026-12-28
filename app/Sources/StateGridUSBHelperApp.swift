import AppKit
import SwiftUI

@MainActor
final class AppController: NSObject, NSApplicationDelegate {
    let monitor = USBDeviceMonitor()
    let bridge = HelperBridge()

    private var pendingDirtyBytes: UInt64 {
        let st = bridge.status
        return max(st?.dirtyBytes ?? 0, st?.commitTotalBytes ?? 0, st?.writtenBytes ?? 0)
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard bridge.isMountedOrBusy else {
            return .terminateNow
        }

        switch bridge.phase {
        case .unlocking:
            let alert = NSAlert()
            alert.alertStyle = .warning
            alert.messageText = "正在解锁交换区"
            alert.informativeText = "当前尚未完成挂载。您可以取消解锁并立即关闭应用，或继续等待。"
            alert.addButton(withTitle: "取消解锁并关闭")
            alert.addButton(withTitle: "继续等待")
            if alert.runModal() == .alertFirstButtonReturn {
                bridge.cancelUnlock()
                return .terminateNow
            }
            return .terminateCancel

        case .ejecting(let committing):
            let alert = NSAlert()
            alert.alertStyle = .warning
            if committing {
                alert.messageText = "正在同步加密数据到 U 盘"
                alert.informativeText = "为防止 U 盘数据损坏，请勿强行中断写入。建议等待同步完成后自动关闭应用。"
                alert.addButton(withTitle: "等待完成后自动关闭")
                alert.addButton(withTitle: "取消")
                if alert.runModal() == .alertFirstButtonReturn {
                    bridge.waitForCurrentEject { ok in
                        sender.reply(toApplicationShouldTerminate: ok)
                    }
                    return .terminateLater
                }
                return .terminateCancel
            } else {
                alert.messageText = "正在安全卸载交换区"
                alert.informativeText = "您可以等待卸载及同步完成后自动关闭，或在卡住时强制终止会话并关闭应用。"
                alert.addButton(withTitle: "等待完成后自动关闭")
                alert.addButton(withTitle: "取消")
                let forceBtn = alert.addButton(withTitle: "强制终止并关闭")
                forceBtn.hasDestructiveAction = true
                let resp = alert.runModal()
                if resp == .alertFirstButtonReturn {
                    bridge.waitForCurrentEject { ok in
                        sender.reply(toApplicationShouldTerminate: ok)
                    }
                    return .terminateLater
                } else if resp == .alertThirdButtonReturn {
                    bridge.forceAbort { ok in
                        sender.reply(toApplicationShouldTerminate: ok)
                    }
                    return .terminateLater
                }
                return .terminateCancel
            }

        case .mounted(let readOnly):
            let hasProblem = bridge.pendingCommitRetry
                || (bridge.lastError != nil && !bridge.lastError!.isEmpty)
                || bridge.status?.physicalMissing == true

            let alert = NSAlert()
            alert.alertStyle = .warning
            if hasProblem {
                let dirty = pendingDirtyBytes
                let noLoss = readOnly || dirty == 0
                alert.messageText = bridge.pendingCommitRetry
                    ? "尚有未同步的修改保留在本地缓存"
                    : "交换区状态异常或物理 U 盘已断开"
                alert.informativeText = noLoss
                    ? "当前没有需要写回物理 U 盘的改动。您可以尝试安全退出，或直接强制关闭应用。"
                    : "本地缓存中仍有约 \(ByteFormatter.binary(dirty)) 待同步数据（若未改动文件可能仅为系统元数据）。您可以重试同步落盘并关闭，或放弃这些未同步修改并强制关闭应用。"
                alert.addButton(withTitle: bridge.pendingCommitRetry ? "重试同步落盘并关闭" : "安全退出并关闭")
                alert.addButton(withTitle: "取消")
                let forceBtn = alert.addButton(withTitle: noLoss ? "强制关闭应用" : "放弃未同步修改并强制关闭")
                forceBtn.hasDestructiveAction = !noLoss

                let resp = alert.runModal()
                if resp == .alertFirstButtonReturn {
                    bridge.safeEject(candidateDevices: monitor.devices) { ok in
                        sender.reply(toApplicationShouldTerminate: ok)
                    }
                    return .terminateLater
                } else if resp == .alertThirdButtonReturn {
                    bridge.forceAbort { ok in
                        sender.reply(toApplicationShouldTerminate: ok)
                    }
                    return .terminateLater
                }
                return .terminateCancel
            } else {
                alert.messageText = "交换区仍处于挂载状态"
                alert.informativeText = "直接退出可能导致尚未同步的写入数据丢失。是否先执行“安全退出”完成同步落盘再关闭应用？"
                alert.addButton(withTitle: "安全退出并关闭")
                alert.addButton(withTitle: "取消")

                if alert.runModal() == .alertFirstButtonReturn {
                    bridge.safeEject(candidateDevices: monitor.devices) { ok in
                        sender.reply(toApplicationShouldTerminate: ok)
                    }
                    return .terminateLater
                }
                return .terminateCancel
            }

        default:
            return .terminateNow
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        return true
    }
}

@main
struct StateGridUSBHelperApp: App {
    @NSApplicationDelegateAdaptor(AppController.self) private var controller

    var body: some Scene {
        WindowGroup("国网U盘助手") {
            MainWindowView(monitor: controller.monitor, bridge: controller.bridge)
        }
        .windowResizability(.contentSize)
        .commands {
            CommandGroup(replacing: .newItem) {}
        }
    }
}
