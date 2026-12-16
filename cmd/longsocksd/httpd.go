//
// Copyright (c) 2026 Markku Rossi
//
// All rights reserved.
//

package main

import (
	"bytes"
	"crypto/tls"
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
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

	httpsCert, err := identity.HTTPSCertificate(config)
	if err != nil {
		return nil, err
	}

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{httpsCert},
		MinVersion:   tls.VersionTLS12,
	}

	mux := http.NewServeMux()

	h := &HTTPD{
		server: &http.Server{
			Addr:              config.Longsocksd.HTTP.Listen,
			Handler:           logging(mux),
			ReadHeaderTimeout: 5 * time.Second,
			TLSConfig:         tlsConfig,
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

func (httpd *HTTPD) Run() {
	log.Infof("Longsocks statistics: %v", config.WebAuthnOrigin())
	log.Fatal(httpd.server.ListenAndServeTLS("", ""))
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
