import Foundation
import DiskArbitration
import IOKit
import IOKit.storage
import IOKit.usb

@MainActor
final class USBDeviceMonitor: ObservableObject {
    @Published private(set) var devices: [USBDeviceInfo] = []

    private var daSession: DASession?
    private let daQueue = DispatchQueue(label: "com.stategrid.usbhelper.da")
    private var refreshDebounceWork: DispatchWorkItem?

    init() {
        startMonitoring()
        refresh()
    }

    deinit {
        if let session = daSession {
            DASessionSetDispatchQueue(session, nil)
        }
    }

    private func startMonitoring() {
        guard let session = DASessionCreate(kCFAllocatorDefault) else { return }
        daSession = session

        let ctx = Unmanaged.passUnretained(self).toOpaque()
        let onChange: @convention(c) (DADisk, UnsafeMutableRawPointer?) -> Void = { _, rawCtx in
            guard let rawCtx else { return }
            let monitor = Unmanaged<USBDeviceMonitor>.fromOpaque(rawCtx).takeUnretainedValue()
            Task { @MainActor in
                monitor.scheduleRefresh()
            }
        }
        let onDescChange: @convention(c) (DADisk, CFArray, UnsafeMutableRawPointer?) -> Void = { _, _, rawCtx in
            guard let rawCtx else { return }
            let monitor = Unmanaged<USBDeviceMonitor>.fromOpaque(rawCtx).takeUnretainedValue()
            Task { @MainActor in
                monitor.scheduleRefresh()
            }
        }

        DARegisterDiskAppearedCallback(session, nil, onChange, ctx)
        DARegisterDiskDisappearedCallback(session, nil, onChange, ctx)
        DARegisterDiskDescriptionChangedCallback(session, nil, nil, onDescChange, ctx)
        DASessionSetDispatchQueue(session, daQueue)
    }

    private func scheduleRefresh() {
        refreshDebounceWork?.cancel()
        let work = DispatchWorkItem { [weak self] in
            self?.refresh()
        }
        refreshDebounceWork = work
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.35, execute: work)
    }

    func refresh() {
        let scanned = Self.scanExternalUSBDisks()
        self.devices = scanned
    }

    private static func scanExternalUSBDisks() -> [USBDeviceInfo] {
        guard let session = DASessionCreate(kCFAllocatorDefault) else { return [] }

        var result: [USBDeviceInfo] = []
        guard let matching: NSMutableDictionary = IOServiceMatching(kIOMediaClass) else {
            return []
        }
        matching[kIOMediaWholeKey] = kCFBooleanTrue

        var iterator: io_iterator_t = 0
        guard IOServiceGetMatchingServices(kIOMainPortDefault, matching, &iterator) == KERN_SUCCESS else {
            return []
        }
        defer { IOObjectRelease(iterator) }

        let mountedBootMap = findBootPartitionSlices(session: session)

        while case let media = IOIteratorNext(iterator), media != 0 {
            defer { IOObjectRelease(media) }

            guard let bsdName = IORegistryEntryCreateCFProperty(
                media, kIOBSDNameKey as CFString, kCFAllocatorDefault, 0
            )?.takeRetainedValue() as? String else { continue }

            // Check DiskArbitration properties to filter external physical USB disks
            guard let disk = DADiskCreateFromBSDName(kCFAllocatorDefault, session, bsdName),
                  let desc = DADiskCopyDescription(disk) as? [String: Any] else { continue }

            let isInternal = (desc[kDADiskDescriptionDeviceInternalKey as String] as? Bool) ?? false
            let isWhole = (desc[kDADiskDescriptionMediaWholeKey as String] as? Bool) ?? false
            let protocolName = (desc[kDADiskDescriptionDeviceProtocolKey as String] as? String) ?? ""
            let modelName = (desc[kDADiskDescriptionDeviceModelKey as String] as? String) ?? ""

            if isInternal || !isWhole { continue }
            if protocolName.localizedCaseInsensitiveContains("Disk Image") ||
               modelName.localizedCaseInsensitiveContains("Disk Image") {
                continue
            }

            // Walk IORegistry parents to extract USB VID, PID, Serial, Product Name
            let usbMeta = extractUSBProperties(from: media)
            let isUSB = protocolName.localizedCaseInsensitiveContains("USB") || usbMeta.foundUSB
            if !isUSB { continue }

            let mediaSize = (desc[kDADiskDescriptionMediaSizeKey as String] as? NSNumber)?.uint64Value ?? 0
            if mediaSize == 0 { continue }

            let productName: String = {
                if !usbMeta.productName.isEmpty { return usbMeta.productName }
                let trimmed = modelName.trimmingCharacters(in: .whitespacesAndNewlines)
                return trimmed.isEmpty ? "USB 存储设备" : trimmed
            }()

            let bootPath = mountedBootMap[bsdName]
            let info = USBDeviceInfo(
                bsdName: bsdName,
                rawDevicePath: "/dev/r\(bsdName)",
                displayName: productName,
                vendorID: usbMeta.vidHex,
                productID: usbMeta.pidHex,
                serialNumber: usbMeta.serial,
                physicalBytes: mediaSize,
                hasBootPartition: bootPath != nil,
                bootVolumePath: bootPath
            )
            result.append(info)
        }

        // Prioritize devices with detected State Grid boot partition, then by BSD name
        result.sort { a, b in
            if a.hasBootPartition != b.hasBootPartition {
                return a.hasBootPartition && !b.hasBootPartition
            }
            return a.bsdName < b.bsdName
        }
        return result
    }

    private struct USBAncestorMeta {
        var foundUSB = false
        var vidHex = ""
        var pidHex = ""
        var serial = ""
        var productName = ""
    }

    private static func extractUSBProperties(from entry: io_registry_entry_t) -> USBAncestorMeta {
        var meta = USBAncestorMeta()
        var cur: io_registry_entry_t = entry
        IOObjectRetain(cur)

        for _ in 0..<20 {
            let isUSBDeviceNode: Bool
            if !meta.foundUSB, let vid = intProperty(cur, "idVendor"), let pid = intProperty(cur, "idProduct") {
                meta.foundUSB = true
                meta.vidHex = String(format: "%04x", vid & 0xFFFF)
                meta.pidHex = String(format: "%04x", pid & 0xFFFF)
                isUSBDeviceNode = true
            } else {
                isUSBDeviceNode = false
            }

            if meta.serial.isEmpty {
                if let s = stringProperty(cur, "USB Serial Number")
                    ?? stringProperty(cur, "kUSBSerialNumberString")
                    ?? (isUSBDeviceNode ? stringProperty(cur, "Serial Number") : nil) {
                    meta.serial = s.trimmingCharacters(in: .whitespacesAndNewlines)
                } else if let info = dictProperty(cur, "USB Device Info"),
                          let s = (info["kUSBSerialNumberString"] as? String) ?? (info["USB Serial Number"] as? String) {
                    meta.serial = s.trimmingCharacters(in: .whitespacesAndNewlines)
                }
            }
            if meta.productName.isEmpty {
                if let p = stringProperty(cur, "USB Product Name") ?? stringProperty(cur, "kUSBProductString") {
                    meta.productName = p.trimmingCharacters(in: .whitespacesAndNewlines)
                } else if let info = dictProperty(cur, "USB Device Info"),
                          let p = (info["USB Product Name"] as? String) ?? (info["kUSBProductString"] as? String) {
                    meta.productName = p.trimmingCharacters(in: .whitespacesAndNewlines)
                }
            }
            // Stop at the USB device's own IOUSBHostDevice/IOUSBDevice node so we never climb
            // up to a parent USB Hub / dock and mistakenly inherit the dock's serial number.
            if isUSBDeviceNode {
                IOObjectRelease(cur)
                return meta
            }
            var parent: io_registry_entry_t = 0
            let kr = IORegistryEntryGetParentEntry(cur, kIOServicePlane, &parent)
            IOObjectRelease(cur)
            if kr != KERN_SUCCESS || parent == 0 {
                return meta
            }
            cur = parent
        }
        IOObjectRelease(cur)
        return meta
    }

    private static func intProperty(_ entry: io_registry_entry_t, _ key: String) -> Int? {
        guard let cf = IORegistryEntryCreateCFProperty(entry, key as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue(),
              let num = cf as? NSNumber else { return nil }
        return num.intValue
    }

    private static func stringProperty(_ entry: io_registry_entry_t, _ key: String) -> String? {
        guard let cf = IORegistryEntryCreateCFProperty(entry, key as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue(),
              let str = cf as? String else { return nil }
        return str
    }

    private static func dictProperty(_ entry: io_registry_entry_t, _ key: String) -> [String: Any]? {
        guard let cf = IORegistryEntryCreateCFProperty(entry, key as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue(),
              let dict = cf as? [String: Any] else { return nil }
        return dict
    }

    /// Maps whole disk BSD name (e.g. "disk5") to mounted boot volume path if EDPEDISK.EXE is present.
    private static func findBootPartitionSlices(session: DASession) -> [String: String] {
        var map: [String: String] = [:]
        let fm = FileManager.default
        guard let volURLs = fm.mountedVolumeURLs(includingResourceValuesForKeys: nil, options: []) else {
            return map
        }
        for url in volURLs {
            let exeURL = url.appendingPathComponent("EDPEDISK.EXE")
            let altExeURL = url.appendingPathComponent("edpedisk.exe")
            guard fm.fileExists(atPath: exeURL.path) || fm.fileExists(atPath: altExeURL.path) else {
                continue
            }
            if let disk = DADiskCreateFromVolumePath(kCFAllocatorDefault, session, url as CFURL),
               let sliceBSD = DADiskGetBSDName(disk).map({ String(cString: $0) }) {
                // Convert "disk5s1" -> "disk5"
                let whole = sliceBSD.replacingOccurrences(of: #"s\d+$"#, with: "", options: .regularExpression)
                map[whole] = url.path
            }
        }
        return map
    }
}
