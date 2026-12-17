//
// Copyright (c) 2026 Markku Rossi
//
// All rights reserved.
//

package main

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"sort"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/markkurossi/longsocks"
	"github.com/markkurossi/longsocks/acme"
	"github.com/markkurossi/longsocks/log"
	"github.com/markkurossi/longsocks/sysinfo"
)

//go:embed templates static
var webFS embed.FS

var (
	funcMap = template.FuncMap{
		"bytes": formatBytes,
	}

	statsTemplate = template.Must(template.New("stats.html").Funcs(funcMap).
			ParseFS(webFS, "templates/stats.html"))
)

type HTTPD struct {
	server   *http.Server
	webAuthn *webauthn.WebAuthn
	origin   string

	acme *acme.Manager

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

	origin, err := url.Parse(config.WebAuthnOrigin())
	if err != nil {
		return nil, err
	}

	acmeManager, err := acme.New(origin.Hostname(),
		config.Longsocksd.HTTP.ACME.Email,
		longsocks.Dirs.State,
		config.Longsocksd.HTTP.ACME.Listen,
		config.Longsocksd.HTTP.ACME.Staging)
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()

	h := &HTTPD{
		server: &http.Server{
			Addr:              config.Longsocksd.HTTP.Listen,
			Handler:           logging(mux),
			ReadHeaderTimeout: 5 * time.Second,
			TLSConfig:         acmeManager.TLSConfig(),
		},
		webAuthn:      wa,
		origin:        config.WebAuthnOrigin(),
		acme:          acmeManager,
		pendingLogins: make(map[[32]byte]loginCeremony),
		sessions:      make(map[[32]byte]browserSession),
	}

	mux.HandleFunc("GET /enroll", h.enrollPage)
	mux.HandleFunc("POST /api/enroll/start", h.enrollStart)
	mux.HandleFunc("POST /api/enroll/finish", h.enrollFinish)

	mux.HandleFunc("GET /login", h.loginPage)
	mux.HandleFunc("POST /api/login/start", h.loginStart)
	mux.HandleFunc("POST /api/login/finish", h.loginFinish)

	mux.HandleFunc("POST /logout", h.logout)

	staticFS, err := fs.Sub(webFS, "static")
	if err != nil {
		log.Fatal(err)
	}
	mux.Handle("/static/", http.StripPrefix("/static/",
		http.FileServer(http.FS(staticFS))))

	mux.Handle("/api/stats", h.requireSession(http.HandlerFunc(h.statsAPI)))

	mux.Handle("GET /{$}", h.requireSession(http.HandlerFunc(h.statsPage)))

	return h, nil
}

func (h *HTTPD) Run() {
	// Bind port 80 before starting ACME management.
	ln, err := net.Listen("tcp", ":80")
	if err != nil {
		log.Fatalf("ACME HTTP listener: %v", err)
	}

	challengeServer := &http.Server{
		Handler:           h.acme.HTTPHandler(http.NotFoundHandler()),
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		err := challengeServer.Serve(ln)
		if err != nil && err != http.ErrServerClosed {
			log.Errorf("ACME HTTP server: %v", err)
		}
	}()

	// Start certificate acquisition and background renewal.
	if err := h.acme.Manage(context.Background()); err != nil {
		log.Errorf("ACME certificate management: %v", err)
	}

	log.Infof("Longsocks statistics: %v", config.WebAuthnOrigin())
	log.Fatal(h.server.ListenAndServeTLS("", ""))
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

func (h *HTTPD) statsPage(w http.ResponseWriter, r *http.Request) {
	user, ok := UserFromContext(r.Context())
	if !ok {
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set(
		"Content-Security-Policy",
		"default-src 'none'; "+
			"script-src 'self'; "+
			"style-src 'self'; "+
			"connect-src 'self'; "+
			"base-uri 'none'; "+
			"form-action 'self'; "+
			"frame-ancestors 'none'",
	)

	data := struct {
		DisplayName string
	}{
		DisplayName: user.DisplayName,
	}

	var buf bytes.Buffer
	if err := statsTemplate.Execute(&buf, data); err != nil {
		log.Errorf("render statistics page: %v", err)
		http.Error(w, "Internal server error",
			http.StatusInternalServerError)
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = buf.WriteTo(w)

}

// DialdStats is the public representation of a connected diald.
type DialdStats struct {
	Names        []string     `json:"names"`
	ID           string       `json:"id"`
	AllowedPorts map[int]bool `json:"allowed_ports"`

	AgentInfo   sysinfo.AgentInfo        `json:"agent_info"`
	HostInfo    sysinfo.HostInfo         `json:"host_info"`
	MemInfo     sysinfo.MemInfo          `json:"mem_info"`
	SwapInfo    sysinfo.SwapInfo         `json:"swap_info"`
	Temperature *sysinfo.TemperatureInfo `json:"temperature,omitempty"`

	ConnectedSince time.Time `json:"connected_since"`
	LastSeen       time.Time `json:"last_seen"`
	Healthy        bool      `json:"healthy"`

	Connections int    `json:"connections"`
	BytesIn     uint64 `json:"bytes_in"`
	BytesOut    uint64 `json:"bytes_out"`
}

type StatsResponse struct {
	GeneratedAt time.Time    `json:"generated_at"`
	Hosts       []DialdStats `json:"hosts"`
}

// dialdStatsSnapshot returns one snapshot per connected diald.
// A diald may be registered under multiple DNS names.
func dialdStatsSnapshot() []DialdStats {
	dialdsM.Lock()
	defer dialdsM.Unlock()

	seen := make(map[*Diald]bool)
	result := make([]DialdStats, 0, len(dialds))

	for _, d := range dialds {
		if seen[d] {
			continue
		}
		seen[d] = true

		// Names and AllowedPorts are immutable after registration.
		names := append([]string(nil), d.Names...)

		ports := make(map[int]bool, len(d.AllowedPorts))
		for port, allowed := range d.AllowedPorts {
			ports[port] = allowed
		}

		host := DialdStats{
			Names:          names,
			ID:             d.ID,
			AllowedPorts:   ports,
			AgentInfo:      d.AgentInfo,
			HostInfo:       d.HostInfo,
			MemInfo:        d.MemInfo,
			SwapInfo:       d.SwapInfo,
			ConnectedSince: d.ConnectedSince,
			LastSeen:       d.LastSeen,
			Healthy:        d.Healthy,
			Connections:    d.Connections,
			BytesIn:        d.BytesIn,
			BytesOut:       d.BytesOut,
		}

		// An empty sensor name represents unavailable temperature.
		if d.Temperature.Sensor != "" {
			t := d.Temperature
			host.Temperature = &t
		}

		result = append(result, host)
	}

	sort.Slice(result, func(i, j int) bool {
		return result[i].ID < result[j].ID
	})

	return result
}

// statsAPI returns the current connected diald hosts.
func (h *HTTPD) statsAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	response := StatsResponse{
		GeneratedAt: time.Now().UTC(),
		Hosts:       dialdStatsSnapshot(),
	}

	if err := json.NewEncoder(w).Encode(response); err != nil {
		log.Errorf("failed to encode statistics response: %v", err)
	}
}
