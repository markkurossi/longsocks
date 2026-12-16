//
// Copyright (c) 2026 Markku Rossi
//
// All rights reserved.
//

package main

import (
	"bytes"
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/markkurossi/longsocks/log"
)

//go:embed templates static
var webFS embed.FS

var (
	funcMap = template.FuncMap{
		"bytes": formatBytes,
	}

	tmpl = template.Must(template.New("index.html").Funcs(funcMap).
		ParseFS(webFS, "templates/index.html"))
)

type DialdX struct {
	ID             string
	Address        string
	Version        string
	ConnectedSince time.Time
	LastSeen       time.Time
	Healthy        bool
	Connections    int
	BytesIn        uint64
	BytesOut       uint64
}

type Connection struct {
	ID          string
	Diald       string
	Client      string
	Destination string
	Started     time.Time
	BytesIn     uint64
	BytesOut    uint64
	State       string
}

type StatsPage struct {
	GeneratedAt time.Time
	Dialds      []*Diald
	Connections []Connection
	NumHealthy  int
}

type HTTPD struct {
	server   *http.Server
	webAuthn *webauthn.WebAuthn
	origin   string

	// Authentication state.
	m             sync.Mutex
	pendingLogins map[[32]byte]loginCeremony
	sessions      map[[32]byte]browserSession
}

func NewHTTPD() (*HTTPD, error) {
	wa, err := newWebAuthn()
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()

	h := &HTTPD{
		server: &http.Server{
			Addr:              config.Longsocksd.HTTP.Listen,
			Handler:           logging(mux),
			ReadHeaderTimeout: 5 * time.Second,
		},
		webAuthn:      wa,
		origin:        config.WebAuthnOrigin(),
		pendingLogins: make(map[[32]byte]loginCeremony),
		sessions:      make(map[[32]byte]browserSession),
	}

	mux.HandleFunc("GET /enroll", h.enrollPage)
	mux.HandleFunc("POST /api/enroll/start", h.enrollStart)
	mux.HandleFunc("POST /api/enroll/finish", h.enrollFinish)

	mux.HandleFunc("GET /login", h.loginPage)
	mux.HandleFunc("POST /api/login/start", h.loginStart)
	mux.HandleFunc("POST /api/login/finish", h.loginFinish)

	staticFS, err := fs.Sub(webFS, "static")
	if err != nil {
		log.Fatal(err)
	}
	mux.Handle("/static/", http.StripPrefix("/static/",
		http.FileServer(http.FS(staticFS))))
	mux.Handle("/stats", h.requireSession(http.HandlerFunc(h.statsHandler)))
	mux.Handle("/api/stats", h.requireSession(http.HandlerFunc(h.statsAPI)))

	return h, nil
}

func (h *HTTPD) statsHandler(w http.ResponseWriter, r *http.Request) {
	user, ok := UserFromContext(r.Context())
	if !ok {
		http.Error(w, "missing user context", http.StatusInternalServerError)
		return
	}
	_ = user

	var buf bytes.Buffer
	err := tmpl.Execute(&buf, getStats())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		log.Errorf("HTTP template execution failed: %v", err)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = buf.WriteTo(w)
}

func (h *HTTPD) statsAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = buf.WriteTo("<html><body><h1>stats</h1></body></html>")
}

func getStats() *StatsPage {
	// Replace these demo values with your actual Longsocks registry/metrics.
	now := time.Now()

	fmt.Printf("dialds: %v\n", dialds)

	var dialds []*Diald
	var numHealthy int

	m.Lock()
	for _, diald := range dialds {
		dialds = append(dialds, diald)
		if diald.Healthy {
			numHealthy++
		}
	}
	m.Unlock()

	dialdsX := []DialdX{
		{
			ID:             "builder",
			Address:        "192.0.2.41:48321",
			Version:        "0.1.0",
			ConnectedSince: now.Add(-18 * time.Hour),
			LastSeen:       now.Add(-2 * time.Second),
			Healthy:        true,
			Connections:    2,
			BytesIn:        184 * 1024 * 1024,
			BytesOut:       91 * 1024 * 1024,
		},
		{
			ID:             "nas",
			Address:        "192.0.2.77:39112",
			Version:        "0.1.0",
			ConnectedSince: now.Add(-6 * 24 * time.Hour),
			LastSeen:       now.Add(-4 * time.Second),
			Healthy:        true,
			Connections:    1,
			BytesIn:        4 * 1024 * 1024,
			BytesOut:       12 * 1024 * 1024,
		},
		{
			ID:             "riscv",
			Address:        "192.0.2.91:44701",
			Version:        "0.1.0",
			ConnectedSince: now.Add(-3 * time.Minute),
			LastSeen:       now.Add(-45 * time.Second),
			Healthy:        false,
			Connections:    0,
			BytesIn:        0,
			BytesOut:       0,
		},
	}
	_ = dialdsX

	connections := []Connection{
		{
			ID:          "c-1042",
			Diald:       "builder",
			Client:      "10.10.0.15:53218",
			Destination: "builder.lab.ephemelier.com:22",
			Started:     now.Add(-27 * time.Minute),
			BytesIn:     83 * 1024 * 1024,
			BytesOut:    21 * 1024 * 1024,
			State:       "active",
		},
		{
			ID:          "c-1041",
			Diald:       "builder",
			Client:      "10.10.0.15:53174",
			Destination: "builder.lab.ephemelier.com:22",
			Started:     now.Add(-2 * time.Hour),
			BytesIn:     101 * 1024 * 1024,
			BytesOut:    70 * 1024 * 1024,
			State:       "active",
		},
		{
			ID:          "c-1040",
			Diald:       "nas",
			Client:      "10.10.0.20:49822",
			Destination: "nas.lab.ephemelier.com:22",
			Started:     now.Add(-11 * time.Minute),
			BytesIn:     4 * 1024 * 1024,
			BytesOut:    12 * 1024 * 1024,
			State:       "active",
		},
	}

	return &StatsPage{
		GeneratedAt: time.Now(),
		Dialds:      dialds,
		Connections: connections,
		NumHealthy:  numHealthy,
	}
}

func (httpd *HTTPD) Run() {
	log.Infof("Longsocks statistics: http://localhost%s", httpd.server.Addr)
	log.Fatal(httpd.server.ListenAndServe())
}

func logging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		log.Debugf("%s %s %s", r.Method, r.URL.Path, time.Since(start))
	})
}

func formatBytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for n >= div*unit && exp < 5 {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
