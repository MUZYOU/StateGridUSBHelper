import CryptoKit
import Foundation
import Security

enum VaultLoadResult: Equatable {
    case loaded(String)
    case notSaved
    case needsKeychainPermission
    case failed
}

/// Hardware-backed local AES-GCM password vault.
/// Master 256-bit key lives in macOS Keychain (this-device-only); per-USB ciphertexts
/// live in ~/Library/Application Support/StateGridUSBHelper/vault.json.
///
/// Keychain accesses are cached in memory for the current app session so clicking
/// either "Allow" (once) or "Always Allow" works on the very first click without
/// repeated prompts, and cold launch probes silently without ambushing the user.
final class PasswordVault: @unchecked Sendable {
    static let shared = PasswordVault()

    private let keychainService = "com.stategrid.usbhelper.vaultkey"
    private let keychainAccount = "master-aes256-key"

    private let lock = NSLock()
    private var cachedMasterKey: SymmetricKey?
    private var cachedPasswords: [String: String] = [:]

    private var vaultFileURL: URL {
        let appSup = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        let dir = appSup.appendingPathComponent("StateGridUSBHelper", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        return dir.appendingPathComponent("vault.json")
    }

    private init() {}

    func hasSavedPassword(for hardwareKey: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return readStore()[hardwareKey] != nil
    }

    func save(password: String, for hardwareKey: String) throws {
        lock.lock()
        defer { lock.unlock() }

        if cachedPasswords[hardwareKey] == password && readStore()[hardwareKey] != nil {
            return
        }

        let key: SymmetricKey
        if let existing = cachedMasterKey {
            key = existing
        } else {
            // Try silent lookup/create first; only prompt once if an older build owns the Keychain item.
            switch fetchMasterKey(allowInteraction: false, createIfMissing: true) {
            case .success(let k):
                cachedMasterKey = k
                key = k
            case .needsPermission:
                switch fetchMasterKey(allowInteraction: true, createIfMissing: true) {
                case .success(let k):
                    cachedMasterKey = k
                    key = k
                case .needsPermission, .notFound, .error:
                    throw NSError(domain: "PasswordVault", code: Int(errSecAuthFailed),
                                  userInfo: [NSLocalizedDescriptionKey: "未获得钥匙串访问权限，本次未保存密码"])
                }
            case .notFound:
                throw NSError(domain: "PasswordVault", code: Int(errSecItemNotFound),
                              userInfo: [NSLocalizedDescriptionKey: "钥匙串密钥初始化失败"])
            case .error(let st):
                throw NSError(domain: "PasswordVault", code: Int(st),
                              userInfo: [NSLocalizedDescriptionKey: "钥匙串密钥初始化失败 (OSStatus \(st))"])
            }
        }

        guard let plain = password.data(using: .utf8) else { return }
        let sealed = try AES.GCM.seal(plain, using: key)
        guard let combined = sealed.combined else { return }

        var store = readStore()
        store[hardwareKey] = combined.base64EncodedString()
        try writeStore(store)
        cachedPasswords[hardwareKey] = password
    }

    func load(for hardwareKey: String, allowInteraction: Bool) -> VaultLoadResult {
        lock.lock()
        defer { lock.unlock() }

        guard let b64 = readStore()[hardwareKey] else {
            return .notSaved
        }
        if let cached = cachedPasswords[hardwareKey] {
            return .loaded(cached)
        }
        guard let combined = Data(base64Encoded: b64) else {
            return .failed
        }

        let key: SymmetricKey
        if let existing = cachedMasterKey {
            key = existing
        } else {
            switch fetchMasterKey(allowInteraction: allowInteraction, createIfMissing: false) {
            case .success(let k):
                cachedMasterKey = k
                key = k
            case .needsPermission:
                return .needsKeychainPermission
            case .notFound, .error:
                return .failed
            }
        }

        guard let box = try? AES.GCM.SealedBox(combined: combined),
              let plain = try? AES.GCM.open(box, using: key),
              let str = String(data: plain, encoding: .utf8) else {
            return .failed
        }
        cachedPasswords[hardwareKey] = str
        return .loaded(str)
    }

    func delete(for hardwareKey: String) {
        lock.lock()
        defer { lock.unlock() }
        cachedPasswords.removeValue(forKey: hardwareKey)
        var store = readStore()
        store.removeValue(forKey: hardwareKey)
        try? writeStore(store)
    }

    private func readStore() -> [String: String] {
        guard let data = try? Data(contentsOf: vaultFileURL),
              let dict = try? JSONDecoder().decode([String: String].self, from: data) else {
            return [:]
        }
        return dict
    }

    private func writeStore(_ store: [String: String]) throws {
        let data = try JSONEncoder().encode(store)
        try data.write(to: vaultFileURL, options: [.atomic])
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: vaultFileURL.path)
    }

    private enum MasterKeyFetchResult {
        case success(SymmetricKey)
        case needsPermission
        case notFound
        case error(OSStatus)
    }

    private typealias SetInteractionFn = @convention(c) (DarwinBoolean) -> OSStatus

    private static let setKeychainInteraction: SetInteractionFn? = {
        guard let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "SecKeychainSetUserInteractionAllowed") else {
            return nil
        }
        return unsafeBitCast(sym, to: SetInteractionFn.self)
    }()

    private func runKeychainCopy(query: CFDictionary, allowInteraction: Bool, outItem: inout CFTypeRef?) -> OSStatus {
        if !allowInteraction, let setFn = Self.setKeychainInteraction {
            _ = setFn(false)
            defer { _ = setFn(true) }
            return SecItemCopyMatching(query, &outItem)
        }
        return SecItemCopyMatching(query, &outItem)
    }

    private func fetchMasterKey(allowInteraction: Bool, createIfMissing: Bool) -> MasterKeyFetchResult {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: keychainAccount,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var item: CFTypeRef?
        let status = runKeychainCopy(query: query as CFDictionary, allowInteraction: allowInteraction, outItem: &item)
        if status == errSecSuccess, let keyData = item as? Data, keyData.count == 32 {
            return .success(SymmetricKey(data: keyData))
        }
        if status == errSecAuthFailed || status == errSecInteractionNotAllowed || status == errSecUserCanceled {
            return .needsPermission
        }
        if status != errSecItemNotFound && status != errSecSuccess {
            return .error(status)
        }
        guard createIfMissing else {
            return .notFound
        }

        let newKey = SymmetricKey(size: .bits256)
        let keyData = newKey.withUnsafeBytes { Data($0) }
        let addQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: keychainAccount,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecValueData as String: keyData
        ]
        SecItemDelete(query as CFDictionary)
        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            return .error(addStatus)
        }
        return .success(newKey)
    }
}
