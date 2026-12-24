//
//  TraceVPN-Bridging-Header.h
//  TraceVPN
//
//  C API of the embedded MitmCat Go engine (ThirdParty/MitmCatGo), built as
//  libmitmcat_go.a by the "Build MitmCat Go Engine" script phase and linked
//  into the TraceVPN target only. The Swift side binds these symbols via
//  @_silgen_name (see NoCAEngineController.swift) so SwiftPM builds without
//  the Go library still compile; this header documents the ABI for the Xcode
//  project and any future Objective-C use. See Docs/no-ca-mode.md.
//

#ifndef TraceVPN_Bridging_Header_h
#define TraceVPN_Bridging_Header_h

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/// Starts the engine listening on 127.0.0.1:<port>.
/// configJSON: {"upstreamURL": "...", "directSuffixes": ["..."], "logPath": "..."}
/// Returns 0 on success, a negative code on failure.
int32_t mitmcat_start_with_config(int32_t port, const char *configJSON);

/// Stops the engine. Safe to call when not running.
void mitmcat_stop(void);

/// Returns a malloc'd JSON array string of capture records with id > afterID,
/// or NULL when there is nothing new. Free the result with mitmcat_free_string.
char *mitmcat_captures_since_json(int64_t afterID);

/// Drops all buffered capture records.
void mitmcat_clear_captures(void);

/// Frees a string returned by mitmcat_captures_since_json.
void mitmcat_free_string(char *pointer);

#ifdef __cplusplus
}
#endif

#endif /* TraceVPN_Bridging_Header_h */
