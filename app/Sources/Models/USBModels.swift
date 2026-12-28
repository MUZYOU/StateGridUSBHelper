import Foundation

struct USBDeviceInfo: Identifiable, Hashable {
    let bsdName: String          // e.g. "disk5"
    let rawDevicePath: String    // e.g. "/dev/rdisk5"
    let displayName: String      // e.g. "USB DISK 3.2"
    let vendorID: String         // 4-char hex e.g. "325d"
    let productID: String        // 4-char hex e.g. "6410"
    let serialNumber: String     // e.g. "0123456789ABCDEF"
    let physicalBytes: UInt64
    let hasBootPartition: Bool   // True if a FAT "启动区" partition with EDPEDISK.EXE is detected
    let bootVolumePath: String?

    var id: String { bsdName }

    var pickerTitle: String {
        if hasBootPartition {
            return "\(displayName) — \(bsdName)（已检测到国网启动区）"
        }
        return "\(displayName) — \(bsdName)"
    }

    var subtitleText: String {
        let cap = ByteFormatter.decimalCapacity(physicalBytes)
        return "物理设备：\(displayName) · /dev/\(bsdName) · 物理容量：\(cap)"
    }

    var hardwareKey: String {
        let s = serialNumber.isEmpty ? bsdName : serialNumber
        return "\(vendorID.lowercased()):\(productID.lowercased()):\(s)"
    }
}

enum SessionPhase: Equatable {
    case waitingDevice
    case readyToUnlock
    case unlocking
    case mounted(readOnly: Bool)
    case ejecting(committing: Bool)
    case safeToRemove
    case error(String)

    var badgeText: String {
        switch self {
        case .waitingDevice:
            return "准备就绪"
        case .readyToUnlock:
            return "待解锁"
        case .unlocking:
            return "正在解锁"
        case .mounted(let ro):
            return ro ? "已挂载 · 只读" : "已挂载 · 可读写"
        case .ejecting(let committing):
            return committing ? "同步落盘中" : "安全退出中"
        case .safeToRemove:
            return "可安全拔出"
        case .error:
            return "操作异常"
        }
    }

    var stepIndex: Int {
        switch self {
        case .waitingDevice: return 1
        case .readyToUnlock, .unlocking, .error: return 2
        case .mounted: return 3
        case .ejecting, .safeToRemove: return 4
        }
    }
}

struct HelperStatus: Decodable {
    let ok: Bool
    let state: String
    let disk: String
    let virtualDev: String
    let mountPoint: String
    let fsType: String
    let encryptMode: String
    let formatVersion: String
    let readOnly: Bool
    let roReason: String
    let externallyEjected: Bool
    let physicalMissing: Bool
    let dirtyBytes: UInt64
    let totalBytes: UInt64
    let freeBytes: UInt64
    let writtenBytes: UInt64
    let readBytes: UInt64
    let commitDoneBytes: UInt64
    let commitTotalBytes: UInt64
    let committedBytes: UInt64
    let error: String

    enum CodingKeys: String, CodingKey {
        case ok, state, disk, error
        case virtualDev = "virtual_dev"
        case mountPoint = "mount_point"
        case fsType = "fs_type"
        case encryptMode = "encrypt_mode"
        case formatVersion = "format_version"
        case readOnly = "read_only"
        case roReason = "ro_reason"
        case externallyEjected = "externally_ejected"
        case physicalMissing = "physical_missing"
        case dirtyBytes = "dirty_bytes"
        case totalBytes = "total_bytes"
        case freeBytes = "free_bytes"
        case writtenBytes = "written_bytes"
        case readBytes = "read_bytes"
        case commitDoneBytes = "commit_done_bytes"
        case commitTotalBytes = "commit_total_bytes"
        case committedBytes = "committed_bytes"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        ok = try c.decode(Bool.self, forKey: .ok)
        state = try c.decode(String.self, forKey: .state)
        disk = try c.decode(String.self, forKey: .disk)
        virtualDev = try c.decode(String.self, forKey: .virtualDev)
        mountPoint = try c.decode(String.self, forKey: .mountPoint)
        fsType = try c.decode(String.self, forKey: .fsType)
        encryptMode = try c.decode(String.self, forKey: .encryptMode)
        formatVersion = try c.decode(String.self, forKey: .formatVersion)
        readOnly = try c.decode(Bool.self, forKey: .readOnly)
        roReason = try c.decode(String.self, forKey: .roReason)
        externallyEjected = try c.decodeIfPresent(Bool.self, forKey: .externallyEjected) ?? false
        physicalMissing = try c.decodeIfPresent(Bool.self, forKey: .physicalMissing) ?? false
        dirtyBytes = try c.decodeIfPresent(UInt64.self, forKey: .dirtyBytes) ?? 0
        totalBytes = try c.decode(UInt64.self, forKey: .totalBytes)
        freeBytes = try c.decode(UInt64.self, forKey: .freeBytes)
        writtenBytes = try c.decode(UInt64.self, forKey: .writtenBytes)
        readBytes = try c.decode(UInt64.self, forKey: .readBytes)
        commitDoneBytes = try c.decode(UInt64.self, forKey: .commitDoneBytes)
        commitTotalBytes = try c.decode(UInt64.self, forKey: .commitTotalBytes)
        committedBytes = try c.decode(UInt64.self, forKey: .committedBytes)
        error = try c.decode(String.self, forKey: .error)
    }
}

struct HelperReadyFailure: Decodable {
    let ok: Bool
    let state: String?
    let error: String
}

enum ByteFormatter {
    static func binary(_ bytes: UInt64) -> String {
        if bytes == 0 { return "0 B" }
        let units = ["B", "KB", "MB", "GB", "TB"]
        var v = Double(bytes)
        var idx = 0
        while v >= 1024.0 && idx < units.count - 1 {
            v /= 1024.0
            idx += 1
        }
        if idx == 0 {
            return "\(bytes) B"
        }
        return String(format: "%.1f %@", v, units[idx])
    }

    static func decimalCapacity(_ bytes: UInt64) -> String {
        if bytes == 0 { return "0 GB" }
        let gb = Double(bytes) / 1_000_000_000.0
        return String(format: "%.1f GB", gb)
    }
}
