//
//  NoCACaptureBridge.swift
//  TraceVPN
//
//  Polls the MitmCat Go engine for captured exchanges and writes them into
//  the shared App Group store, the same channel the NIOSSL MITM server uses
//  (AppGroupStorage.saveRequest + Darwin notification), so the main app UI
//  shows no-CA captures with no extra plumbing. See Docs/no-ca-mode.md.
//

import Foundation
import OSLog
import TraceCore

/// One capture record as emitted by `mitmcat_captures_since_json`.
/// Body previews are capped by the engine (16 KB); binary bodies arrive as
/// `[binary N bytes] base64:...` text.
private struct NoCACaptureRecord: Decodable {
    let id: Int64
    let time: String?
    let method: String?
    let scheme: String?
    let host: String?
    let path: String?
    let status: Int?
    let durationMs: Double?
    let reqSize: Int?
    let respSize: Int?
    let reqHeaders: [String: [String]]?
    let respHeaders: [String: [String]]?
    let reqPreview: String?
    let respPreview: String?
    let error: String?
}

/// Bridges engine captures into `AppGroupStorage` on a 1-second poll.
///
/// `start()` resets the cursor to 0 and is always paired with an engine
/// (re)start plus `clearCaptures()`, so records from a previous engine
/// session are never re-saved. `stop()` cancels polling and performs one
/// final drain; call it before stopping the engine.
final class NoCACaptureBridge: @unchecked Sendable {
    private let engine: NoCAEngineController
    private let stateLock = NSLock()
    private let drainLock = NSLock()
    private var pollTask: Task<Void, Never>?
    private var lastID: Int64 = 0
    /// Bumped on every start/stop so a poll drain from a previous session
    /// that was already in flight cannot save records after a restart
    /// (which would duplicate them once the cursor resets).
    private var generation = 0

    init(engine: NoCAEngineController) {
        self.engine = engine
    }

    func start() {
        // Lock order is drainLock -> stateLock everywhere both are held.
        drainLock.lock()
        stateLock.lock()
        guard pollTask == nil else {
            stateLock.unlock()
            drainLock.unlock()
            return
        }
        generation += 1
        let currentGeneration = generation
        lastID = 0
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                self?.drain(generation: currentGeneration)
                try? await Task.sleep(nanoseconds: 1_000_000_000)
            }
        }
        stateLock.unlock()
        drainLock.unlock()
    }

    func stop() {
        stateLock.lock()
        generation += 1
        let task = pollTask
        pollTask = nil
        stateLock.unlock()

        task?.cancel()
        // Final drain so captures from the last poll interval are not lost.
        // Serialized with any in-flight poll drain via drainLock; a poll
        // drain that starts after this point is rejected by generation.
        drain(generation: nil)
    }

    private func drain(generation expectedGeneration: Int?) {
        drainLock.lock()
        defer { drainLock.unlock() }

        if let expectedGeneration {
            stateLock.lock()
            let isCurrent = expectedGeneration == generation
            stateLock.unlock()
            guard isCurrent else { return }
        }

        guard let data = engine.capturesSince(lastID), !data.isEmpty else {
            return
        }

        let records: [NoCACaptureRecord]
        do {
            records = try JSONDecoder().decode([NoCACaptureRecord].self, from: data)
        } catch {
            VPNLog.proxy.error(
                "event=vpn.no_ca_bridge outcome=decode_failure bytes=\(data.count) error=\(String(describing: error), privacy: .public)"
            )
            return
        }

        let fractionalFormatter = ISO8601DateFormatter()
        fractionalFormatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let plainFormatter = ISO8601DateFormatter()
        plainFormatter.formatOptions = [.withInternetDateTime]

        var saved = 0
        for record in records.sorted(by: { $0.id < $1.id }) {
            // Advance the cursor even if saving fails, so one bad record
            // cannot poison every later poll.
            lastID = max(lastID, record.id)
            let request = Self.makeNetworkRequest(
                from: record,
                fractionalFormatter: fractionalFormatter,
                plainFormatter: plainFormatter
            )
            do {
                try AppGroupStorage.shared.saveRequest(request)
                saved += 1
            } catch {
                VPNLog.proxy.error(
                    "event=vpn.no_ca_bridge outcome=save_failure record_id=\(record.id) error=\(String(describing: error), privacy: .public)"
                )
            }
        }
        if saved > 0 {
            VPNLog.proxy.debug("event=vpn.no_ca_bridge outcome=saved count=\(saved) last_id=\(self.lastID)")
        }
    }

    private static func makeNetworkRequest(
        from record: NoCACaptureRecord,
        fractionalFormatter: ISO8601DateFormatter,
        plainFormatter: ISO8601DateFormatter
    ) -> NetworkRequest {
        let rawMethod = (record.method ?? "GET").trimmingCharacters(in: .whitespacesAndNewlines)
        let mappedMethod = HTTPMethod(rawValue: rawMethod.uppercased())
        let errorMessage = record.error?.trimmingCharacters(in: .whitespacesAndNewlines)
        let hasError = !(errorMessage ?? "").isEmpty

        var request = NetworkRequest(
            url: makeURL(from: record, method: rawMethod.uppercased()),
            method: mappedMethod ?? .get,
            requestMethodRaw: mappedMethod == nil ? rawMethod : nil,
            statusCode: (record.status ?? 0) > 0 ? record.status : nil,
            statusMessage: nil,
            timestamp: parseTimestamp(
                record.time,
                fractionalFormatter: fractionalFormatter,
                plainFormatter: plainFormatter
            ),
            duration: max(0, (record.durationMs ?? 0) / 1000),
            requestHeaders: traceHeaders(from: record.reqHeaders),
            responseHeaders: traceHeaders(from: record.respHeaders),
            requestBody: bodyStorage(preview: record.reqPreview, totalSize: record.reqSize),
            responseBody: bodyStorage(preview: record.respPreview, totalSize: record.respSize),
            protocolVersion: .http11,
            capturePath: .proxy,
            initiatorDisplayName: "No-CA (MitmCat)",
            executionLog: [
                ExecutionLogEntry(
                    phase: .sendRequest,
                    outcome: hasError ? .error : .matched,
                    message: "Captured via No-CA (MitmCat) engine"
                )
            ],
            executionErrors: hasError ? [ExecutionError(message: errorMessage ?? "")] : []
        )
        request.isProxyConnection = true
        return request
    }

    private static func makeURL(from record: NoCACaptureRecord, method: String) -> String {
        let host = (record.host ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let path = record.path ?? ""
        let scheme = (record.scheme ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

        // CONNECT passthrough (certificate pinning / non-TLS): the engine
        // reports path as ":port" (or the authority itself) with no decrypted
        // request line, so synthesize the tunnel target URL.
        if path.hasPrefix(":") {
            return host.contains(":") ? "https://\(host)/" : "https://\(host)\(path)/"
        }
        if method == "CONNECT", !path.hasPrefix("/") {
            if host.isEmpty, path.contains(":") {
                return "https://\(path)/"
            }
            return "https://\(host)/"
        }

        let effectiveScheme = scheme.isEmpty ? "http" : scheme
        if path.isEmpty {
            return "\(effectiveScheme)://\(host)/"
        }
        if path.hasPrefix("/") {
            return "\(effectiveScheme)://\(host)\(path)"
        }
        return "\(effectiveScheme)://\(host)/\(path)"
    }

    private static func traceHeaders(from headers: [String: [String]]?) -> [TraceHTTPHeader] {
        guard let headers else { return [] }
        // Header order is lost in the engine's JSON map; sort by name so the
        // stored record is deterministic, expanding multi-value headers.
        return headers.keys
            .sorted { $0.lowercased() < $1.lowercased() }
            .flatMap { key in
                (headers[key] ?? []).map { TraceHTTPHeader(key: key, value: $0) }
            }
    }

    private static func bodyStorage(preview: String?, totalSize: Int?) -> BodyStorage {
        let data = Data((preview ?? "").utf8)
        let total = totalSize ?? data.count
        if data.isEmpty {
            return total > 0 ? .truncated(data, totalSize: total) : .empty
        }
        if total > data.count {
            return .truncated(data, totalSize: total)
        }
        return .inline(data)
    }

    private static func parseTimestamp(
        _ value: String?,
        fractionalFormatter: ISO8601DateFormatter,
        plainFormatter: ISO8601DateFormatter
    ) -> Date {
        guard let value, !value.isEmpty else { return Date() }
        // Engine timestamps are RFC3339Nano, e.g. 2026-12-24T14:00:00.123456789+08:00.
        // ISO8601DateFormatter accepts fractional seconds beyond milliseconds
        // on current OS versions; fall back to trimming the fraction.
        if let date = fractionalFormatter.date(from: value) {
            return date
        }
        if let date = plainFormatter.date(from: value) {
            return date
        }
        if let dotIndex = value.firstIndex(of: "."),
           let zoneIndex = value[dotIndex...].firstIndex(where: { $0 == "+" || $0 == "-" || $0 == "Z" }) {
            let trimmed = String(value[..<dotIndex]) + String(value[zoneIndex...])
            if let date = plainFormatter.date(from: trimmed) {
                return date
            }
        }
        return Date()
    }
}
