package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestProxyHTTPMethodsAndIncrementalCaptures(t *testing.T) {
	captures.clear()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/get":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/post":
			body, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write(body)
		case "/nocontent":
			w.WriteHeader(http.StatusNoContent)
		case "/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			flusher, _ := w.(http.Flusher)
			for i := 0; i < 3; i++ {
				_, _ = w.Write([]byte("data: chunk\n\n"))
				if flusher != nil {
					flusher.Flush()
				}
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	const testPort = 18453
	if err := startMitm(testPort, engineConfig{}); err != nil {
		t.Fatalf("startMitm: %v", err)
	}
	defer stopMitm()

	proxyURL, _ := url.Parse("http://127.0.0.1:18453")
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
		},
	}

	// 1. GET
	r1, err := client.Get(upstream.URL + "/get")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	b1, _ := io.ReadAll(r1.Body)
	r1.Body.Close()
	if r1.StatusCode != 200 || string(b1) != `{"ok":true}` {
		t.Fatalf("unexpected GET response: %d %q", r1.StatusCode, string(b1))
	}

	// 2. POST with Content-Length
	payload := `{"msg":"hello post"}`
	r2, err := client.Post(upstream.URL+"/post", "application/json", strings.NewReader(payload))
	if err != nil {
		t.Fatalf("POST CL: %v", err)
	}
	b2, _ := io.ReadAll(r2.Body)
	r2.Body.Close()
	if r2.StatusCode != 201 || string(b2) != payload {
		t.Fatalf("unexpected POST CL response: %d %q", r2.StatusCode, string(b2))
	}

	// 3. POST with chunked Transfer-Encoding and Expect header
	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write([]byte(`{"chunked":123}`))
		_ = pw.Close()
	}()
	req3, _ := http.NewRequest(http.MethodPost, upstream.URL+"/post", pr)
	req3.Header.Set("Content-Type", "application/json")
	req3.Header.Set("Expect", "100-continue")
	r3, err := client.Do(req3)
	if err != nil {
		t.Fatalf("POST chunked: %v", err)
	}
	b3, _ := io.ReadAll(r3.Body)
	r3.Body.Close()
	if r3.StatusCode != 201 || string(b3) != `{"chunked":123}` {
		t.Fatalf("unexpected POST chunked response: %d %q", r3.StatusCode, string(b3))
	}

	// 4. 204 No Content followed by another POST on the same keep-alive connection
	r4, err := client.Get(upstream.URL + "/nocontent")
	if err != nil {
		t.Fatalf("GET 204: %v", err)
	}
	_, _ = io.ReadAll(r4.Body)
	r4.Body.Close()
	if r4.StatusCode != 204 {
		t.Fatalf("expected 204, got %d", r4.StatusCode)
	}

	r5, err := client.Post(upstream.URL+"/stream", "application/json", strings.NewReader(`{"stream":true}`))
	if err != nil {
		t.Fatalf("POST stream: %v", err)
	}
	b5, _ := io.ReadAll(r5.Body)
	r5.Body.Close()
	if r5.StatusCode != 200 || !strings.Contains(string(b5), "data: chunk") {
		t.Fatalf("unexpected stream response: %d %q", r5.StatusCode, string(b5))
	}

	// Verify incremental capture fetching
	all := captures.snapshot()
	if len(all) != 5 {
		t.Fatalf("expected 5 captures, got %d", len(all))
	}
	midID := all[2].ID // 3rd newest -> 2 captures are newer
	rawSince := capturesSinceJSON(midID)
	var since []Capture
	if err := json.Unmarshal([]byte(rawSince), &since); err != nil {
		t.Fatalf("unmarshal since: %v", err)
	}
	if len(since) != 2 {
		t.Fatalf("expected 2 incremental captures after id %d, got %d", midID, len(since))
	}
	if capturesSinceJSON(all[0].ID) != "[]" {
		t.Fatalf("expected empty incremental array, got %s", capturesSinceJSON(all[0].ID))
	}
}
