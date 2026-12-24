package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"runtime/debug"
	"sync"
	"unsafe"
)

var (
	cAPIMu  sync.Mutex
	memOnce sync.Once
)

func configureExtensionMemory() {
	memOnce.Do(func() {
		// iOS Network Extensions have a strict ~50 MiB Jetsam limit.
		debug.SetGCPercent(25)
		debug.SetMemoryLimit(24 << 20)
	})
}

// startLocked starts the proxy; caller must hold cAPIMu. Returns 0 on
// success, -1 on failure.
func startLocked(port C.int, cfg engineConfig) C.int {
	configureExtensionMemory()
	if cfg.LogPath != "" {
		setLogPath(cfg.LogPath)
	}
	if port <= 0 || port > 65535 {
		logf("start failed: invalid port %d", int(port))
		return -1
	}
	if err := startMitm(int(port), cfg); err != nil {
		logf("start failed: %v", err)
		return -1
	}
	logf("proxy started on 127.0.0.1:%d", int(port))
	return 0
}

//export mitmcat_start
func mitmcat_start(port C.int, logPath *C.char) C.int {
	cAPIMu.Lock()
	defer cAPIMu.Unlock()
	var cfg engineConfig
	if logPath != nil && *logPath != 0 {
		cfg.LogPath = C.GoString(logPath)
	}
	return startLocked(port, cfg)
}

// mitmcat_start_with_config starts the proxy with a JSON engineConfig:
// {"upstreamURL":"socks5://user:pass@host:port","directSuffixes":["example.com"],"logPath":"/path/to/log"}
// upstreamURL may be socks5://, http:// or https://, or empty for direct
// dialing. Returns 0 on success, -2 if the config JSON is invalid, -1 if
// starting fails. Config errors are logged with credentials redacted.
//
//export mitmcat_start_with_config
func mitmcat_start_with_config(port C.int, configJSON *C.char) C.int {
	cAPIMu.Lock()
	defer cAPIMu.Unlock()
	raw := ""
	if configJSON != nil {
		raw = C.GoString(configJSON)
	}
	cfg, err := parseEngineConfig(raw)
	if cfg.LogPath != "" {
		setLogPath(cfg.LogPath)
	}
	if err != nil {
		// parseEngineConfig errors never contain upstream credentials.
		logf("start failed: %v", err)
		return -2
	}
	return startLocked(port, cfg)
}

//export mitmcat_stop
func mitmcat_stop() {
	cAPIMu.Lock()
	defer cAPIMu.Unlock()
	stopMitm()
	logf("proxy stopped")
}

//export mitmcat_captures_json
func mitmcat_captures_json() *C.char {
	return C.CString(capturesJSON())
}

//export mitmcat_captures_since_json
func mitmcat_captures_since_json(afterID C.longlong) *C.char {
	return C.CString(capturesSinceJSON(int64(afterID)))
}

//export mitmcat_clear_captures
func mitmcat_clear_captures() {
	captures.clear()
}

//export mitmcat_log_tail
func mitmcat_log_tail() *C.char {
	return C.CString(readLogTail(64 * 1024))
}

//export mitmcat_clear_log
func mitmcat_clear_log() {
	clearLog()
}

//export mitmcat_free_string
func mitmcat_free_string(p *C.char) {
	C.free(unsafe.Pointer(p))
}

func main() {}
