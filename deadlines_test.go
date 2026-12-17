// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-authn/oidc"
)

// A /dav transfer is a stream: a download that takes longer than the
// server-wide WriteTimeout must not be cut mid-body. The test injects a short
// WriteTimeout through listenWithTimeouts so it does not need two minutes.
func TestDAVDownloadOutlivesServerWriteTimeout(t *testing.T) {
	idp := newTestIdP(t)
	idp.redirect = publicURL + "/callback"
	payload := []byte(strings.Repeat("0123456789", 1000))
	const writeTimeout = 100 * time.Millisecond
	const chunks = 5
	const pause = 60 * time.Millisecond

	var slow *httptest.Server
	w := newWorld(t, func(w *world, b *strings.Builder) {
		v, err := oidc.New(context.Background(), oidc.Config{Issuer: w.idp.issuer, Audience: davAudience})
		if err != nil {
			t.Fatal(err)
		}
		slow = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if _, err := v.Verify(r.Context(), raw); err != nil {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if r.Method != http.MethodGet {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			size := len(payload) / chunks
			for i := 0; i < chunks; i++ {
				end := min((i+1)*size, len(payload))
				_, _ = w.Write(payload[i*size : end])
				if fl != nil {
					fl.Flush()
				}
				if i+1 < chunks {
					time.Sleep(pause)
				}
			}
		}))
		t.Cleanup(slow.Close)
		w.idp.resources = append(w.idp.resources, davAdmin, davAudience)
		fmt.Fprintf(b, "server \"d\" {\n url = %q\n issuer = %q\n resource = %q\n dav_url = %q\n dav_resource = %q\n}\n",
			w.a.srv.URL, w.idp.issuer, davAdmin, slow.URL, davAudience)
	})
	b := w.browser()
	b.login(w)
	if res := b.do("POST", "/session/refresh", `{"servers":["d"]}`, true); res.StatusCode != http.StatusOK {
		t.Fatalf("refresh: %s %s", res.Status, body(res))
	}

	srv, ln, err := listenWithTimeouts(context.Background(), w.cfg, http.DefaultClient, 60*time.Second, writeTimeout)
	if err != nil {
		t.Fatal(err)
	}
	if srv.WriteTimeout != writeTimeout || srv.ReadTimeout != 60*time.Second {
		t.Fatalf("server deadlines: read %v write %v, want 60s and %v", srv.ReadTimeout, srv.WriteTimeout, writeTimeout)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	req, err := http.NewRequest("GET", "http://"+ln.Addr().String()+"/dav/d/photos/big.bin", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range b.cookies {
		req.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
	}
	client := &http.Client{Timeout: 10 * time.Second}
	res, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET /dav: %v", err)
	}
	got, readErr := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /dav: %s: %s", res.Status, got)
	}
	if readErr != nil {
		t.Fatalf("download was cut after %d of %d bytes: %v", len(got), len(payload), readErr)
	}
	if string(got) != string(payload) {
		t.Fatalf("download returned %d bytes, want %d", len(got), len(payload))
	}
}
