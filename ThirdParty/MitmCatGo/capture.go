package main

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"sync"
	"time"
)

type Capture struct {
	ID          int64               `json:"id"`
	Time        string              `json:"time"`
	Method      string              `json:"method"`
	Scheme      string              `json:"scheme"`
	Host        string              `json:"host"`
	Path        string              `json:"path"`
	Status      int                 `json:"status"`
	DurationMS  int64               `json:"durationMs"`
	ReqSize     int64               `json:"reqSize"`
	RespSize    int64               `json:"respSize"`
	ReqHeaders  map[string][]string `json:"reqHeaders"`
	RespHeaders map[string][]string `json:"respHeaders"`
	ReqPreview  string              `json:"reqPreview"`
	RespPreview string              `json:"respPreview"`
	Error       string              `json:"error,omitempty"`
}

type captureStore struct {
	mu    sync.Mutex
	items []Capture
	next  int64
	max   int
}

func newCaptureStore(max int) *captureStore {
	return &captureStore{max: max}
}

func (s *captureStore) add(c Capture) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.next++
	c.ID = s.next
	if c.Time == "" {
		c.Time = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if c.ReqHeaders == nil {
		c.ReqHeaders = map[string][]string{}
	}
	if c.RespHeaders == nil {
		c.RespHeaders = map[string][]string{}
	}
	s.items = append(s.items, c)
	if len(s.items) > s.max {
		// Copy into a fresh slice so evicted captures are eligible for GC.
		trimmed := make([]Capture, s.max)
		copy(trimmed, s.items[len(s.items)-s.max:])
		s.items = trimmed
	}
}

func (s *captureStore) snapshot() []Capture {
	return s.snapshotSince(0)
}

func (s *captureStore) snapshotSince(afterID int64) []Capture {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.items) == 0 || s.next <= afterID {
		return []Capture{}
	}
	out := make([]Capture, 0, len(s.items))
	for i := len(s.items) - 1; i >= 0; i-- {
		if s.items[i].ID <= afterID {
			break
		}
		out = append(out, s.items[i])
	}
	return out
}

func (s *captureStore) clear() {
	s.mu.Lock()
	s.items = nil
	s.mu.Unlock()
}

var captures = newCaptureStore(200)

func capturesJSON() string {
	return capturesSinceJSON(0)
}

func capturesSinceJSON(afterID int64) string {
	items := captures.snapshotSince(afterID)
	if len(items) == 0 {
		return "[]"
	}
	data, err := json.Marshal(items)
	if err != nil {
		return "[]"
	}
	return string(data)
}

const maxPreviewBytes = 16 * 1024

func makePreview(data []byte, totalLen int64) string {
	if len(data) == 0 {
		return ""
	}
	fullLen := int(totalLen)
	if fullLen < len(data) {
		fullLen = len(data)
	}
	if len(data) > maxPreviewBytes {
		data = data[:maxPreviewBytes]
	}
	if strings.IndexByte(string(data), 0) >= 0 {
		limit := len(data)
		if limit > 4096 {
			limit = 4096
		}
		return "[binary " + itoa(fullLen) + " bytes] base64:" + base64.StdEncoding.EncodeToString(data[:limit])
	}
	text := strings.ToValidUTF8(string(data), "\uFFFD")
	if fullLen > len(data) {
		text += "\n...[truncated]"
	}
	return text
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [32]byte
	i := len(buf)
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

type limitedBuffer struct {
	buf   []byte
	limit int
	total int64
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.total += int64(len(p))
	if len(b.buf) < b.limit {
		remain := b.limit - len(b.buf)
		if len(p) > remain {
			b.buf = append(b.buf, p[:remain]...)
		} else {
			b.buf = append(b.buf, p...)
		}
	}
	return len(p), nil
}
