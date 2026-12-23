import AppKit
import Foundation

private final class LockedDataBox: @unchecked Sendable {
    private let lock = NSLock()
    private var data = Data()

    func append(_ chunk: Data) {
        lock.lock()
        data.append(chunk)
        lock.unlock()
    }

    func snapshotString() -> String {
        lock.lock()
        let copy = data
        lock.unlock()
        return String(data: copy, encoding: .utf8) ?? ""
    }
}

@MainActor
final class HelperBridge: ObservableObject {
    @Published var phase: SessionPhase = .waitingDevice
    @Published var status: HelperStatus?
    @Published var lastError: String?

    private var activeSockPath: String?
    private var activeProcess: Process?
    private var pollTimer: Timer?
    private var activeDeviceBSD: String?
    private var missedPolls: Int = 0

    nonisolated static var logDirectoryURL: URL {
        let logs = FileManager.default.urls(for: .libraryDirectory, in: .userDomainMask).first!
            .appendingPathComponent("Logs/StateGridUSBHelper", isDirectory: true)
        try? FileManager.default.createDirectory(at: logs, withIntermediateDirectories: true)
        return logs
    }

    nonisolated static var logFileURL: URL {
        logDirectoryURL.appendingPathComponent("helper.log")
    }

    nonisolated static var appLogFileURL: URL {
        logDirectoryURL.appendingPathComponent("app.log")
    }

    nonisolated static func appendAppLog(_ message: String) {
        let ts = ISO8601DateFormatter().string(from: Date())
        let line = "[\(ts)] \(message)\n"
        let url = appLogFileURL
        if let data = line.data(using: .utf8) {
            if FileManager.default.fileExists(atPath: url.path),
               let fh = try? FileHandle(forWritingTo: url) {
                defer { try? fh.close() }
                _ = try? fh.seekToEnd()
                try? fh.write(contentsOf: data)
            } else {
                try? data.write(to: url, options: [.atomic])
            }
        }
    }

    var isMountedOrBusy: Bool {
        switch phase {
        case .unlocking, .mounted, .ejecting:
            return true
        default:
            return false
        }
    }

    private func helperBinaryPath() -> String? {
        let fm = FileManager.default
        let bundled = Bundle.main.bundleURL
            .appendingPathComponent("Contents/Helpers/edp-helper").path
        if fm.isExecutableFile(atPath: bundled) {
            return bundled
        }
        // Development fallback relative to working directory / executable
        let exeDir = Bundle.main.executableURL?.deletingLastPathComponent()
        if let dev = exeDir?.appendingPathComponent("edp-helper").path, fm.isExecutableFile(atPath: dev) {
            return dev
        }
        return nil
    }

    func unlock(device: USBDeviceInfo, password: String, forceReadOnly: Bool, onMounted: (() -> Void)? = nil) {
        guard let helperPath = helperBinaryPath() else {
            phase = .error("未找到底层核心组件 edp-helper，请重新编译安装包。")
            lastError = "Missing edp-helper"
            return
        }

        phase = .unlocking
        lastError = nil
        activeDeviceBSD = device.bsdName

        let uid = getuid()
        let gid = getgid()
        let nonce = UUID().uuidString.prefix(8)
        let pwdFile = "/tmp/edp-p-\(uid)-\(nonce).tmp"
        let sockPath = "/tmp/edp-ctl-\(uid)-\(nonce).sock"
        let readyFile = "/tmp/edp-rdy-\(uid)-\(nonce).json"
        let launchScript = "/tmp/edp-run-\(uid)-\(nonce).sh"
        let logFile = Self.logFileURL.path

        Self.appendAppLog("unlock start: dev=\(device.rawDevicePath) vid=\(device.vendorID) pid=\(device.productID) hasSerial=\(!device.serialNumber.isEmpty) forceRO=\(forceReadOnly)")

        // Write password into 0600 file (edp-helper reads, overwrites & unlinks immediately)
        do {
            try password.write(toFile: pwdFile, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: pwdFile)
        } catch {
            let msg = "写入临时授权凭证失败：\(error.localizedDescription)"
            Self.appendAppLog("unlock error: \(msg)")
            lastError = msg
            phase = .error(msg)
            return
        }

        try? FileManager.default.removeItem(atPath: sockPath)
        try? FileManager.default.removeItem(atPath: readyFile)
        try? FileManager.default.removeItem(atPath: launchScript)

        // Build UTF-8 shell launcher script at a pure-ASCII /tmp path so AppleScript
        // "with administrator privileges" never touches non-ASCII paths or swallows stderr.
        var helperArgs: [String] = [
            shellQuote(helperPath),
            "serve",
            "--disk", shellQuote(device.rawDevicePath),
            "--pwd-file", shellQuote(pwdFile),
            "--sock", shellQuote(sockPath),
            "--ready-file", shellQuote(readyFile),
            "--log-file", shellQuote(logFile),
            "--uid", "\(uid)",
            "--gid", "\(gid)"
        ]
        if !device.vendorID.isEmpty {
            helperArgs += ["--vid", shellQuote(device.vendorID)]
        }
        if !device.productID.isEmpty {
            helperArgs += ["--pid", shellQuote(device.productID)]
        }
        if !device.serialNumber.isEmpty {
            helperArgs += ["--serial", shellQuote(device.serialNumber)]
        }
        if forceReadOnly {
            helperArgs.append("--readonly")
        }

        let scriptBody = """
        #!/bin/sh
        HELPER=\(shellQuote(helperPath))
        LOG=\(shellQuote(logFile))
        READY=\(shellQuote(readyFile))
        touch "$LOG" 2>/dev/null || true
        chmod 0644 "$LOG" 2>/dev/null || true
        chown \(uid):\(gid) "$LOG" 2>/dev/null || true
        if [ ! -x "$HELPER" ]; then
            printf '{"ok":false,"error":"找不到底层核心组件 edp-helper"}\\n' > "${READY}.tmp"
            chown \(uid):\(gid) "${READY}.tmp" 2>/dev/null || true
            mv -f "${READY}.tmp" "$READY"
            rm -f "$0"
            exit 1
        fi
        rm -f "$0"
        exec \(helperArgs.joined(separator: " ")) >>"$LOG" 2>&1 </dev/null
        """

        do {
            try scriptBody.write(toFile: launchScript, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: launchScript)
        } catch {
            try? FileManager.default.removeItem(atPath: pwdFile)
            let msg = "创建提权启动脚本失败：\(error.localizedDescription)"
            Self.appendAppLog("unlock error: \(msg)")
            lastError = msg
            phase = .error(msg)
            return
        }

        let appleScript = """
        with timeout of 86400 seconds
            do shell script "/bin/sh \(launchScript)" with prompt "国网U盘助手需要管理员权限以安全读取加密 U 盘交换区" with administrator privileges
        end timeout
        """

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            proc.arguments = ["-"]

            let inPipe = Pipe()
            let outPipe = Pipe()
            let errPipe = Pipe()
            proc.standardInput = inPipe
            proc.standardOutput = outPipe
            proc.standardError = errPipe

            let stderrBox = LockedDataBox()
            outPipe.fileHandleForReading.readabilityHandler = { fh in
                _ = fh.availableData
            }
            errPipe.fileHandleForReading.readabilityHandler = { fh in
                let chunk = fh.availableData
                if !chunk.isEmpty {
                    stderrBox.append(chunk)
                }
            }

            do {
                try proc.run()
            } catch {
                try? FileManager.default.removeItem(atPath: pwdFile)
                try? FileManager.default.removeItem(atPath: launchScript)
                let msg = "无法启动系统授权进程：\(error.localizedDescription)"
                Self.appendAppLog("osascript launch failed: \(msg)")
                Task { @MainActor in
                    self?.lastError = msg
                    self?.phase = .error(msg)
                }
                return
            }

            if let data = appleScript.data(using: .utf8) {
                inPipe.fileHandleForWriting.write(data)
            }
            try? inPipe.fileHandleForWriting.close()

            Task { @MainActor in
                self?.activeProcess = proc
            }

            // Poll readyFile concurrently while osascript/edp-helper runs in foreground.
            // Allow up to 120s so user has ample time to enter admin password / Touch ID.
            let deadline = Date().addingTimeInterval(120.0)
            var readyData: Data?
            while Date() < deadline {
                if let d = try? Data(contentsOf: URL(fileURLWithPath: readyFile)), !d.isEmpty {
                    readyData = d
                    break
                }
                if !proc.isRunning {
                    Thread.sleep(forTimeInterval: 0.15)
                    if let d = try? Data(contentsOf: URL(fileURLWithPath: readyFile)), !d.isEmpty {
                        readyData = d
                    }
                    break
                }
                Thread.sleep(forTimeInterval: 0.15)
            }

            try? FileManager.default.removeItem(atPath: readyFile)
            try? FileManager.default.removeItem(atPath: pwdFile)
            try? FileManager.default.removeItem(atPath: launchScript)

            if let data = readyData {
                if let st = try? JSONDecoder().decode(HelperStatus.self, from: data), st.ok {
                    Self.appendAppLog("unlock mounted: dev=\(st.virtualDev) mnt=\(st.mountPoint) fs=\(st.fsType) ro=\(st.readOnly)")
                    Task { @MainActor in
                        guard let self else { return }
                        self.activeSockPath = sockPath
                        self.missedPolls = 0
                        self.status = st
                        self.lastError = nil
                        self.phase = .mounted(readOnly: st.readOnly)
                        onMounted?()
                        self.startPolling()
                        self.openInFinder()
                    }
                    return
                } else if let fail = try? JSONDecoder().decode(HelperReadyFailure.self, from: data) {
                    let msg = fail.error.isEmpty ? "解锁失败" : fail.error
                    Self.appendAppLog("unlock failed from helper: \(msg)")
                    Task { @MainActor in
                        self?.activeProcess = nil
                        self?.lastError = msg
                        self?.phase = .error(msg)
                    }
                    return
                } else {
                    let raw = String(data: data, encoding: .utf8) ?? "未知返回"
                    let msg = "解析解锁状态失败：\(raw)"
                    Self.appendAppLog("unlock decode failed: \(raw)")
                    Task { @MainActor in
                        self?.activeProcess = nil
                        self?.lastError = msg
                        self?.phase = .error(msg)
                    }
                    return
                }
            }

            outPipe.fileHandleForReading.readabilityHandler = nil
            errPipe.fileHandleForReading.readabilityHandler = nil
            if proc.isRunning {
                proc.terminate()
                let msg = "等待管理员授权或加密卷挂载超时，请重试或导出诊断包查看日志。"
                Self.appendAppLog("unlock timeout while osascript still running")
                Task { @MainActor in
                    self?.activeProcess = nil
                    self?.lastError = msg
                    self?.phase = .error(msg)
                }
                return
            }

            let errText = stderrBox.snapshotString().trimmingCharacters(in: .whitespacesAndNewlines)
            Self.appendAppLog("osascript exited early without readyFile: rc=\(proc.terminationStatus) stderr=\(errText)")

            let isCancelled = errText.contains("(-128)") || errText.localizedCaseInsensitiveContains("User canceled")
            let msg = isCancelled
                ? "已取消管理员授权"
                : (errText.isEmpty ? "底层服务启动失败 (退出码 \(proc.terminationStatus))，请点击「导出诊断包」查看日志。" : "管理员授权或启动失败：\(errText)")
            Task { @MainActor in
                guard let self else { return }
                self.activeProcess = nil
                self.phase = isCancelled ? .readyToUnlock : .error(msg)
                self.lastError = isCancelled ? nil : msg
            }
        }
    }

    func openInFinder() {
        guard let mnt = status?.mountPoint, !mnt.isEmpty else { return }
        NSWorkspace.shared.open(URL(fileURLWithPath: mnt))
    }

    func safeEject(completion: ((Bool) -> Void)? = nil) {
        guard let sock = activeSockPath else {
            phase = .safeToRemove
            completion?(true)
            return
        }
        phase = .ejecting(committing: false)
        lastError = nil

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let resp = Self.sendUnixCommand(socketPath: sock, command: "eject\n", timeoutSeconds: 300)
            Task { @MainActor in
                guard let self else { return }
                guard let data = resp else {
                    self.stopPolling()
                    self.activeSockPath = nil
                    self.phase = .safeToRemove
                    completion?(true)
                    return
                }
                if let st = try? JSONDecoder().decode(HelperStatus.self, from: data) {
                    self.status = st
                    if st.ok && st.state == "ejected" {
                        self.stopPolling()
                        self.activeSockPath = nil
                        self.activeProcess = nil
                        self.phase = .safeToRemove
                        completion?(true)
                    } else {
                        let msg = st.error.isEmpty ? "安全退出失败，请确认访达与办公软件已关闭该盘文件" : st.error
                        self.lastError = msg
                        self.phase = .mounted(readOnly: st.readOnly)
                        completion?(false)
                    }
                } else if let fail = try? JSONDecoder().decode(HelperReadyFailure.self, from: data) {
                    self.lastError = fail.error
                    self.phase = .mounted(readOnly: self.status?.readOnly ?? false)
                    completion?(false)
                } else {
                    self.lastError = "安全退出返回异常"
                    self.phase = .mounted(readOnly: self.status?.readOnly ?? false)
                    completion?(false)
                }
            }
        }
    }

    func resetForDevice(_ device: USBDeviceInfo?) {
        guard !isMountedOrBusy else { return }
        status = nil
        lastError = nil
        phase = (device == nil) ? .waitingDevice : .readyToUnlock
    }

    private func startPolling() {
        stopPolling()
        pollTimer = Timer.scheduledTimer(withTimeInterval: 0.75, repeats: true) { [weak self] _ in
            Task { @MainActor in
                self?.pollOnce()
            }
        }
    }

    private func stopPolling() {
        pollTimer?.invalidate()
        pollTimer = nil
    }

    private func pollOnce() {
        guard let sock = activeSockPath else { return }
        DispatchQueue.global(qos: .utility).async { [weak self] in
            let rawData = Self.sendUnixCommand(socketPath: sock, command: "status\n", timeoutSeconds: 3)
            guard let data = rawData,
                  let st = try? JSONDecoder().decode(HelperStatus.self, from: data) else {
                Task { @MainActor in
                    guard let self else { return }
                    self.missedPolls += 1
                    if self.missedPolls >= 4 {
                        self.stopPolling()
                        self.activeSockPath = nil
                        if case .ejecting = self.phase {
                            self.phase = .safeToRemove
                        } else {
                            self.phase = .error("底层挂载服务已意外退出，请确认 U 盘连接是否稳定。")
                        }
                    }
                }
                return
            }
            Task { @MainActor in
                guard let self else { return }
                self.missedPolls = 0
                self.status = st
                switch st.state {
                case "mounted":
                    if case .ejecting = self.phase {
                        // Ignore stale poll while ejecting
                    } else {
                        self.phase = .mounted(readOnly: st.readOnly)
                    }
                case "ejecting":
                    self.phase = .ejecting(committing: false)
                case "committing":
                    self.phase = .ejecting(committing: true)
                case "ejected":
                    self.stopPolling()
                    self.activeSockPath = nil
                    self.phase = .safeToRemove
                default:
                    break
                }
            }
        }
    }

    private nonisolated static func sendUnixCommand(socketPath: String, command: String, timeoutSeconds: Int) -> Data? {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }

        var tv = timeval(tv_sec: timeoutSeconds, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(socketPath.utf8)
        guard pathBytes.count < MemoryLayout.size(ofValue: addr.sun_path) else { return nil }
        withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            ptr.withMemoryRebound(to: UInt8.self, capacity: pathBytes.count + 1) { dst in
                for i in 0..<pathBytes.count { dst[i] = pathBytes[i] }
                dst[pathBytes.count] = 0
            }
        }

        let res = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard res == 0 else { return nil }

        let sendBytes = Array(command.utf8)
        let sent = sendBytes.withUnsafeBytes { buf in
            Darwin.send(fd, buf.baseAddress, buf.count, 0)
        }
        guard sent == sendBytes.count else { return nil }

        var out = Data()
        var chunk = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = Darwin.recv(fd, &chunk, chunk.count, 0)
            if n > 0 {
                out.append(contentsOf: chunk[0..<n])
                if chunk[0..<n].contains(0x0A) { break }
            } else {
                break
            }
        }
        return out.isEmpty ? nil : out
    }

    private func shellQuote(_ s: String) -> String {
        "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }
}
