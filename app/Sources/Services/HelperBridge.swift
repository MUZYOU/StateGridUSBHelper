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
    @Published var pendingCommitRetry: Bool = false
    @Published private(set) var activeHardwareKey: String?

    private var activeSockPath: String?
    private var activeCancelFile: String?
    private var activeProcess: Process?
    private var pollTimer: Timer?
    private var activeDeviceBSD: String?
    private var missedPolls: Int = 0
    private var inFlightSafeEject: Bool = false
    private var sessionGeneration: UInt64 = 0
    private var ejectWaiters: [(Bool) -> Void] = []

    private func notifyEjectWaiters(_ ok: Bool) {
        let waiters = ejectWaiters
        ejectWaiters.removeAll()
        for waiter in waiters {
            waiter(ok)
        }
    }

    private func clearActiveSession() {
        stopPolling()
        sessionGeneration &+= 1
        activeSockPath = nil
        activeCancelFile = nil
        activeProcess = nil
        activeDeviceBSD = nil
        activeHardwareKey = nil
        missedPolls = 0
        pendingCommitRetry = false
        inFlightSafeEject = false
    }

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

        sessionGeneration &+= 1
        phase = .unlocking
        lastError = nil
        pendingCommitRetry = false
        activeDeviceBSD = device.bsdName
        activeHardwareKey = device.hardwareKey

        let uid = getuid()
        let gid = getgid()
        let appPID = getpid()
        let nonce = UUID().uuidString.prefix(8)
        let pwdFile = "/tmp/edp-p-\(uid)-\(nonce).tmp"
        let sockPath = "/tmp/edp-ctl-\(uid)-\(nonce).sock"
        let readyFile = "/tmp/edp-rdy-\(uid)-\(nonce).json"
        let cancelFile = "/tmp/edp-cxl-\(uid)-\(nonce).flag"
        let launchScript = "/tmp/edp-run-\(uid)-\(nonce).sh"
        let logFile = Self.logFileURL.path
        activeCancelFile = cancelFile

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
        try? FileManager.default.removeItem(atPath: cancelFile)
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
            "--cancel-file", shellQuote(cancelFile),
            "--parent-pid", "\(appPID)",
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
                    self?.clearActiveSession()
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
                        self?.clearActiveSession()
                        self?.lastError = msg
                        self?.phase = .error(msg)
                    }
                    return
                } else {
                    let raw = String(data: data, encoding: .utf8) ?? "未知返回"
                    let msg = "解析解锁状态失败：\(raw)"
                    Self.appendAppLog("unlock decode failed: \(raw)")
                    Task { @MainActor in
                        self?.clearActiveSession()
                        self?.lastError = msg
                        self?.phase = .error(msg)
                    }
                    return
                }
            }

            outPipe.fileHandleForReading.readabilityHandler = nil
            errPipe.fileHandleForReading.readabilityHandler = nil
            if proc.isRunning {
                // Signal root edp-helper to abort any in-flight hdiutil child and exit cleanly
                // before terminating osascript, preventing orphaned background root helpers.
                try? "1".write(toFile: cancelFile, atomically: true, encoding: .utf8)
                proc.terminate()
                let msg = "等待管理员授权或加密卷挂载超时，请重试或导出诊断包查看日志。"
                Self.appendAppLog("unlock timeout while osascript still running (cancel signal written)")
                Task { @MainActor in
                    self?.clearActiveSession()
                    self?.lastError = msg
                    self?.phase = .error(msg)
                }
                return
            }
            try? FileManager.default.removeItem(atPath: cancelFile)

            let errText = stderrBox.snapshotString().trimmingCharacters(in: .whitespacesAndNewlines)
            Self.appendAppLog("osascript exited early without readyFile: rc=\(proc.terminationStatus) stderr=\(errText)")

            let isCancelled = errText.contains("(-128)") || errText.localizedCaseInsensitiveContains("User canceled")
            let msg = isCancelled
                ? "已取消管理员授权"
                : (errText.isEmpty ? "底层服务启动失败 (退出码 \(proc.terminationStatus))，请点击「导出诊断包」查看日志。" : "管理员授权或启动失败：\(errText)")
            Task { @MainActor in
                guard let self else { return }
                self.clearActiveSession()
                self.phase = isCancelled ? .readyToUnlock : .error(msg)
                self.lastError = isCancelled ? nil : msg
            }
        }
    }

    func openInFinder() {
        guard let mnt = status?.mountPoint, !mnt.isEmpty else { return }
        NSWorkspace.shared.open(URL(fileURLWithPath: mnt))
    }

    func cancelUnlock() {
        if let cxl = activeCancelFile {
            try? "1".write(toFile: cxl, atomically: true, encoding: .utf8)
        }
        if let proc = activeProcess, proc.isRunning {
            proc.terminate()
        }
        Self.appendAppLog("unlock canceled by user")
        clearActiveSession()
        lastError = nil
        phase = .readyToUnlock
    }

    func waitForCurrentEject(completion: @escaping (Bool) -> Void) {
        switch phase {
        case .ejecting:
            ejectWaiters.append(completion)
        case .safeToRemove:
            DispatchQueue.main.async { completion(true) }
        default:
            let allow = !isMountedOrBusy
            DispatchQueue.main.async { completion(allow) }
        }
    }

    func safeEject(candidateDevices: [USBDeviceInfo] = [], completion: ((Bool) -> Void)? = nil) {
        if case .ejecting = phase {
            if let completion {
                ejectWaiters.append(completion)
            }
            return
        }
        guard let sock = activeSockPath else {
            clearActiveSession()
            phase = .safeToRemove
            DispatchQueue.main.async { [weak self] in
                completion?(true)
                self?.notifyEjectWaiters(true)
            }
            return
        }
        let gen = sessionGeneration
        let capturedProc = activeProcess
        let isRetryCommit = pendingCommitRetry
        inFlightSafeEject = true
        phase = .ejecting(committing: isRetryCommit)
        lastError = nil

        // Build candidate list: devices matching activeHardwareKey first, then others (deduped, max 8)
        var orderedPaths: [String] = []
        if let hwKey = activeHardwareKey {
            for dev in candidateDevices where dev.hardwareKey == hwKey {
                if !orderedPaths.contains(dev.rawDevicePath) {
                    orderedPaths.append(dev.rawDevicePath)
                }
            }
        }
        for dev in candidateDevices where !orderedPaths.contains(dev.rawDevicePath) {
            orderedPaths.append(dev.rawDevicePath)
            if orderedPaths.count >= 8 { break }
        }
        let command = orderedPaths.isEmpty
            ? "eject\n"
            : "eject \(orderedPaths.prefix(8).joined(separator: " "))\n"

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            // Allow up to 30 minutes for large multi-GB encrypted write-backs over USB 2.0.
            let resp = Self.sendUnixCommand(socketPath: sock, command: command, timeoutSeconds: 1800)
            let probeAfterNil: Data? = (resp == nil)
                ? Self.sendUnixCommand(socketPath: sock, command: "status\n", timeoutSeconds: 3)
                : nil

            Task { @MainActor in
                guard let self else { return }
                guard self.sessionGeneration == gen else {
                    completion?(self.phase == .safeToRemove)
                    return
                }
                self.inFlightSafeEject = false
                let finish: (Bool) -> Void = { ok in
                    completion?(ok)
                    self.notifyEjectWaiters(ok)
                }
                guard let data = resp else {
                    // Never assume safeToRemove blindly on socket timeout/EOF; verify helper state first.
                    if let probe = probeAfterNil,
                       let st = try? JSONDecoder().decode(HelperStatus.self, from: probe) {
                        self.status = st
                        if st.state == "ejected" {
                            self.clearActiveSession()
                            self.phase = .safeToRemove
                            finish(true)
                        } else if st.state == "aborted" {
                            self.clearActiveSession()
                            self.phase = st.physicalMissing ? .waitingDevice : .readyToUnlock
                            finish(false)
                        } else if st.state == "ejecting" || st.state == "committing" {
                            self.phase = .ejecting(committing: st.state == "committing")
                            finish(false)
                        } else if st.state == "commit_failed" {
                            self.pendingCommitRetry = true
                            self.lastError = st.error.isEmpty ? "写入物理 U 盘失败，请重试同步落盘" : st.error
                            self.phase = .mounted(readOnly: st.readOnly)
                            finish(false)
                        } else {
                            self.lastError = st.error.isEmpty ? "安全退出未完成，请重试" : st.error
                            self.phase = .mounted(readOnly: st.readOnly)
                            finish(false)
                        }
                        return
                    }

                    if let proc = capturedProc, proc.isRunning {
                        let msg = "与后台落盘服务通信超时，请暂勿拔出 U 盘，等待同步完成后再操作。"
                        Self.appendAppLog("safeEject socket ended while helper process still running")
                        self.lastError = msg
                        self.phase = .mounted(readOnly: self.status?.readOnly ?? false)
                        finish(false)
                        return
                    }

                    let exitCode = capturedProc?.terminationStatus ?? 0
                    let cleanExit = (capturedProc == nil || exitCode == 0)
                    self.clearActiveSession()
                    if cleanExit {
                        self.phase = .safeToRemove
                        finish(true)
                    } else {
                        let msg = "后台挂载服务在退出前异常终止，请勿立即信任落盘结果并导出诊断包查看日志。"
                        Self.appendAppLog("safeEject helper exited unexpectedly rc=\(exitCode)")
                        self.lastError = msg
                        self.phase = .error(msg)
                        finish(false)
                    }
                    return
                }
                if let st = try? JSONDecoder().decode(HelperStatus.self, from: data) {
                    self.status = st
                    if st.ok && st.state == "ejected" {
                        self.clearActiveSession()
                        self.phase = .safeToRemove
                        finish(true)
                    } else if st.state == "aborted" {
                        self.clearActiveSession()
                        self.phase = st.physicalMissing ? .waitingDevice : .readyToUnlock
                        finish(false)
                    } else {
                        let msg = st.error.isEmpty ? "安全退出失败，请确认访达与办公软件已关闭该盘文件" : st.error
                        self.pendingCommitRetry = (st.state == "commit_failed")
                        self.lastError = msg
                        self.phase = .mounted(readOnly: st.readOnly)
                        finish(false)
                    }
                } else if let fail = try? JSONDecoder().decode(HelperReadyFailure.self, from: data) {
                    self.pendingCommitRetry = (fail.state == "commit_failed")
                    self.lastError = fail.error
                    self.phase = .mounted(readOnly: self.status?.readOnly ?? false)
                    finish(false)
                } else {
                    self.lastError = "安全退出返回异常"
                    self.phase = .mounted(readOnly: self.status?.readOnly ?? false)
                    finish(false)
                }
            }
        }
    }

    func forceAbort(fallbackDevice: USBDeviceInfo? = nil, completion: ((Bool) -> Void)? = nil) {
        if case .ejecting(committing: true) = phase {
            lastError = "当前正在向物理 U 盘同步落盘，请等待完成后再退出。"
            DispatchQueue.main.async { completion?(false) }
            return
        }

        stopPolling()
        guard let sock = activeSockPath else {
            if let proc = activeProcess, proc.isRunning {
                proc.terminate()
            }
            Self.appendAppLog("forceAbort with no socket; clearing local state")
            status = nil
            lastError = nil
            clearActiveSession()
            phase = (fallbackDevice == nil) ? .waitingDevice : .readyToUnlock
            DispatchQueue.main.async { [weak self] in
                self?.notifyEjectWaiters(false)
                completion?(true)
            }
            return
        }

        let procToStop = activeProcess
        Self.appendAppLog("forceAbort requested")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let resp = Self.sendUnixCommand(socketPath: sock, command: "abort\n", timeoutSeconds: 10)
            let probeAfterNil: Data? = (resp == nil)
                ? Self.sendUnixCommand(socketPath: sock, command: "status\n", timeoutSeconds: 3)
                : nil
            Task { @MainActor in
                guard let self else { return }
                if let data = resp {
                    if let st = try? JSONDecoder().decode(HelperStatus.self, from: data),
                       !st.ok,
                       st.state == "committing" {
                        self.status = st
                        self.lastError = st.error.isEmpty ? "当前正在向物理 U 盘同步落盘，请等待完成后再退出。" : st.error
                        self.phase = .ejecting(committing: true)
                        self.startPolling()
                        completion?(false)
                        return
                    }
                    if let fail = try? JSONDecoder().decode(HelperReadyFailure.self, from: data),
                       !fail.ok,
                       fail.state == "committing" {
                        self.lastError = fail.error.isEmpty ? "当前正在向物理 U 盘同步落盘，请等待完成后再退出。" : fail.error
                        self.phase = .ejecting(committing: true)
                        self.startPolling()
                        completion?(false)
                        return
                    }
                } else if let probe = probeAfterNil,
                          let st = try? JSONDecoder().decode(HelperStatus.self, from: probe),
                          st.state == "committing" {
                    self.status = st
                    self.lastError = "当前正在向物理 U 盘同步落盘，请等待完成后再退出。"
                    self.phase = .ejecting(committing: true)
                    self.startPolling()
                    completion?(false)
                    return
                }
                if let proc = procToStop, proc.isRunning {
                    proc.terminate()
                }
                self.status = nil
                self.lastError = nil
                self.clearActiveSession()
                self.notifyEjectWaiters(false)
                self.phase = (fallbackDevice == nil) ? .waitingDevice : .readyToUnlock
                completion?(true)
            }
        }
    }

    func resetForDevice(_ device: USBDeviceInfo?) {
        guard !isMountedOrBusy else { return }
        status = nil
        lastError = nil
        pendingCommitRetry = false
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
                    // While ejecting/committing, do not treat transient poll timeouts as finished
                    // while the helper process is still actively writing encrypted sectors to USB.
                    if case .ejecting = self.phase, self.activeProcess?.isRunning == true {
                        return
                    }
                    if self.missedPolls >= 4 {
                        let wasEjecting: Bool = {
                            if case .ejecting = self.phase { return true }
                            return false
                        }()
                        let cleanExit = (self.activeProcess == nil ||
                                         (self.activeProcess?.isRunning == false && self.activeProcess?.terminationStatus == 0))
                        let wasExternal = (self.status?.externallyEjected == true)
                        self.clearActiveSession()
                        if cleanExit && (wasEjecting || wasExternal) {
                            self.phase = .safeToRemove
                            self.notifyEjectWaiters(true)
                        } else if wasEjecting {
                            self.phase = .error("底层落盘服务异常退出，请勿盲目拔盘并导出诊断包排查。")
                            self.notifyEjectWaiters(false)
                        } else {
                            self.phase = .error("底层挂载服务已意外退出，请确认 U 盘连接是否稳定。")
                            self.notifyEjectWaiters(false)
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
                    self.pendingCommitRetry = false
                    if case .ejecting = self.phase {
                        // Ignore stale poll while ejecting
                    } else {
                        self.phase = .mounted(readOnly: st.readOnly)
                    }
                case "ejecting":
                    self.phase = .ejecting(committing: false)
                case "committing":
                    self.phase = .ejecting(committing: true)
                case "commit_failed":
                    self.pendingCommitRetry = true
                    if !st.error.isEmpty {
                        self.lastError = st.error
                    }
                    if !self.inFlightSafeEject {
                        self.phase = .mounted(readOnly: st.readOnly)
                        self.notifyEjectWaiters(false)
                    }
                case "ejected":
                    self.clearActiveSession()
                    self.phase = .safeToRemove
                    self.notifyEjectWaiters(true)
                case "aborted":
                    self.clearActiveSession()
                    self.lastError = nil
                    self.phase = st.physicalMissing ? .waitingDevice : .readyToUnlock
                    self.notifyEjectWaiters(false)
                case "error":
                    self.clearActiveSession()
                    let msg = st.error.isEmpty ? "底层服务发生异常" : st.error
                    self.lastError = msg
                    self.phase = .error(msg)
                    self.notifyEjectWaiters(false)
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
