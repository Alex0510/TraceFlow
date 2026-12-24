//
//  NoCAEngineController.swift
//  TraceVPN
//
//  Swift facade over the embedded MitmCat Go engine (ThirdParty/MitmCatGo),
//  which provides HTTPS MITM without installing Trace's root CA.
//  See Docs/no-ca-mode.md for the mechanism and its limits.
//

import Darwin
import Foundation

#if TRACE_NO_CA_ENGINE
// The Go engine is linked only into the Xcode TraceVPN target, which defines
// TRACE_NO_CA_ENGINE and links libmitmcat_go.a (see the "Build MitmCat Go
// Engine" script phase in Trace.xcodeproj). SwiftPM / LogicTests builds have
// no Go static library, so they compile the stub below instead of failing to
// link. The C declarations are mirrored in TraceVPN-Bridging-Header.h; the
// Swift side binds directly via @_silgen_name so it does not depend on the
// bridging header being imported.
@_silgen_name("mitmcat_start_with_config")
private func mitmcat_start_with_config(_ port: Int32, _ configJSON: UnsafePointer<CChar>) -> Int32

@_silgen_name("mitmcat_stop")
private func mitmcat_stop()

@_silgen_name("mitmcat_captures_since_json")
private func mitmcat_captures_since_json(_ afterID: Int64) -> UnsafeMutablePointer<CChar>?

@_silgen_name("mitmcat_clear_captures")
private func mitmcat_clear_captures()

@_silgen_name("mitmcat_free_string")
private func mitmcat_free_string(_ pointer: UnsafeMutablePointer<CChar>)
#endif

enum NoCAEngineError: LocalizedError {
    /// The Go engine is not linked into this build (SwiftPM / tests).
    case engineUnavailable
    /// `mitmcat_start_with_config` returned a non-zero (negative) code.
    case startFailed(code: Int32)
    /// The engine configuration could not be encoded as JSON.
    case invalidConfiguration

    var errorDescription: String? {
        switch self {
        case .engineUnavailable:
            "No-CA engine is not linked into this build; build the TraceVPN target in Xcode so libmitmcat_go.a is compiled and linked"
        case let .startFailed(code):
            "No-CA engine failed to start (code \(code)); see mitmcat-go.log in the extension container"
        case .invalidConfiguration:
            "No-CA engine configuration could not be encoded"
        }
    }
}

/// Serializes access to the process-wide MitmCat Go engine.
///
/// The C API is global state in the extension process, so every entry point
/// is funneled through one lock; `start` replaces any running instance.
final class NoCAEngineController: @unchecked Sendable {
    private let lock = NSLock()
    private var running = false

    var isRunning: Bool {
        lock.lock()
        defer { lock.unlock() }
        return running
    }

    /// Starts (or restarts) the engine listening on `127.0.0.1:port`.
    ///
    /// - Parameters:
    ///   - upstreamURL: Optional upstream proxy (`socks5://…`, `http://…`);
    ///     empty means direct egress.
    ///   - directSuffixes: Host suffixes dialed directly, bypassing upstream.
    ///   - logPath: File the Go engine appends its log to.
    func start(port: UInt16, upstreamURL: String, directSuffixes: [String], logPath: String) throws {
        lock.lock()
        defer { lock.unlock() }

        #if TRACE_NO_CA_ENGINE
        if running {
            mitmcat_stop()
            running = false
        }

        let config: [String: Any] = [
            "upstreamURL": upstreamURL,
            "directSuffixes": directSuffixes,
            "logPath": logPath
        ]
        guard let configData = try? JSONSerialization.data(withJSONObject: config),
              let configJSON = String(data: configData, encoding: .utf8) else {
            throw NoCAEngineError.invalidConfiguration
        }

        let result = configJSON.withCString { pointer in
            mitmcat_start_with_config(Int32(port), pointer)
        }
        guard result == 0 else {
            throw NoCAEngineError.startFailed(code: result)
        }
        running = true
        #else
        _ = (port, upstreamURL, directSuffixes, logPath)
        throw NoCAEngineError.engineUnavailable
        #endif
    }

    func stop() {
        lock.lock()
        defer { lock.unlock() }

        #if TRACE_NO_CA_ENGINE
        if running {
            mitmcat_stop()
            running = false
        }
        #endif
    }

    /// Returns the engine's capture records with `id > afterID` as a JSON
    /// array, or `nil` when the engine is not running / has nothing new.
    /// The C string is copied into `Data` and freed before returning.
    func capturesSince(_ afterID: Int64) -> Data? {
        lock.lock()
        defer { lock.unlock() }

        #if TRACE_NO_CA_ENGINE
        guard running, let pointer = mitmcat_captures_since_json(afterID) else {
            return nil
        }
        defer { mitmcat_free_string(pointer) }
        let length = strlen(pointer)
        guard length > 0 else { return nil }
        return Data(bytes: pointer, count: length)
        #else
        return nil
        #endif
    }

    func clearCaptures() {
        lock.lock()
        defer { lock.unlock() }

        #if TRACE_NO_CA_ENGINE
        if running {
            mitmcat_clear_captures()
        }
        #endif
    }
}
