package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

var (
	logMu       sync.Mutex
	logFilePath string
	logFile     *os.File
)

func setLogPath(path string) {
	logMu.Lock()
	defer logMu.Unlock()
	if logFile != nil {
		_ = logFile.Close()
		logFile = nil
	}
	logFilePath = path
	if path == "" {
		return
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err == nil {
		logFile = f
	}
}

func logf(format string, args ...any) {
	line := fmt.Sprintf("[%s] ", time.Now().UTC().Format("15:04:05.000")) + fmt.Sprintf(format, args...) + "\n"
	logMu.Lock()
	if logFile != nil {
		_, _ = logFile.WriteString(line)
	}
	logMu.Unlock()
}

func readLogTail(maxBytes int64) string {
	logMu.Lock()
	path := logFilePath
	logMu.Unlock()
	if path == "" {
		return ""
	}
	stat, err := os.Stat(path)
	if err != nil {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	if stat.Size() > maxBytes {
		if _, err := f.Seek(-maxBytes, io.SeekEnd); err != nil {
			return ""
		}
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return ""
	}
	text := string(data)
	if stat.Size() > maxBytes {
		if idx := strings.IndexByte(text, '\n'); idx >= 0 && idx+1 < len(text) {
			text = text[idx+1:]
		}
	}
	return text
}

func clearLog() {
	logMu.Lock()
	path := logFilePath
	logMu.Unlock()
	if path != "" {
		_ = os.Truncate(path, 0)
	}
}
