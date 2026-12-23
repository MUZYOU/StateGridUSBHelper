import AppKit
import SwiftUI

@MainActor
final class AppController: NSObject, NSApplicationDelegate {
    let monitor = USBDeviceMonitor()
    let bridge = HelperBridge()

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard bridge.isMountedOrBusy else {
            return .terminateNow
        }

        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "交换区仍处于挂载状态"
        alert.informativeText = "直接退出可能导致尚未同步的写入数据丢失。是否先执行“安全退出”完成同步落盘再关闭应用？"
        alert.addButton(withTitle: "安全退出并关闭")
        alert.addButton(withTitle: "取消")

        let resp = alert.runModal()
        if resp == .alertFirstButtonReturn {
            bridge.safeEject { ok in
                sender.reply(toApplicationShouldTerminate: ok)
            }
            return .terminateLater
        }
        return .terminateCancel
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
