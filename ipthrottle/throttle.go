//
// Copyright (c) 2026 Markku Rossi
//
// All rights reserved.
//

// Package ipthrottle implements IP address based connection
// throttling.
package ipthrottle

import (
	"net/netip"
	"sync"
	"time"
)

// entry tracks the accumulated penalty and expiration time for a
// single IP.
type entry struct {
	penalty   int
	expiresAt time.Time
}

// Throttler manages IP penalty scores and blocks IPs that exceed a
// threshold.
type Throttler struct {
	mu              sync.RWMutex
	threshold       int
	timeout         time.Duration
	entries         map[netip.Addr]entry
	cleanupInterval time.Duration
	stopCh          chan struct{}
	once            sync.Once
}

// Config holds the initialization parameters for a Throttler.
type Config struct {
	// Threshold is the penalty limit. Once an IP's penalty is
	// strictly greater than this value, IsBlocked returns true.
	Threshold int

	// Timeout is how long a penalty entry remains active before
	// expiring.
	Timeout time.Duration

	// CleanupInterval determines how often expired entries are purged
	// from memory.  Defaults to Timeout (capped between 1s and 5m) if
	// zero or negative.
	CleanupInterval time.Duration
}

// New creates and initializes a new Throttler and starts its
// background cleanup loop.  Call Close() during program shutdown to
// release the background goroutine.
func New(cfg Config) *Throttler {
	interval := cfg.CleanupInterval
	if interval <= 0 {
		interval = cfg.Timeout
		if interval < time.Second {
			interval = time.Second
		} else if interval > 5*time.Minute {
			interval = 5 * time.Minute
		}
	}

	t := &Throttler{
		threshold:       cfg.Threshold,
		timeout:         cfg.Timeout,
		entries:         make(map[netip.Addr]entry),
		cleanupInterval: interval,
		stopCh:          make(chan struct{}),
	}

	go t.cleanupLoop()
	return t
}

// AddPenalty increases the penalty score for the given IP address and
// resets its expiration timer to now + timeout.
func (t *Throttler) AddPenalty(ip netip.Addr, amount int) {
	if !ip.IsValid() || amount <= 0 {
		return
	}
	// Normalize IPv4-mapped IPv6 addresses (e.g., ::ffff:192.0.2.1 ->
	// 192.0.2.1)
	ip = ip.Unmap()
	now := time.Now()

	t.mu.Lock()
	defer t.mu.Unlock()

	e, exists := t.entries[ip]
	if !exists || now.After(e.expiresAt) {
		t.entries[ip] = entry{
			penalty:   amount,
			expiresAt: now.Add(t.timeout),
		}
		return
	}

	e.penalty += amount
	e.expiresAt = now.Add(t.timeout)
	t.entries[ip] = e
}

// IsBlocked returns true if the IP currently has an unexpired penalty
// strictly greater than the configured threshold.
func (t *Throttler) IsBlocked(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	now := time.Now()

	t.mu.RLock()
	e, exists := t.entries[ip]
	t.mu.RUnlock()

	if !exists || now.After(e.expiresAt) {
		return false
	}
	return e.penalty > t.threshold
}

// Penalty returns the current unexpired penalty score for the given
// IP.
func (t *Throttler) Penalty(ip netip.Addr) int {
	if !ip.IsValid() {
		return 0
	}
	ip = ip.Unmap()
	now := time.Now()

	t.mu.RLock()
	e, exists := t.entries[ip]
	t.mu.RUnlock()

	if !exists || now.After(e.expiresAt) {
		return 0
	}
	return e.penalty
}

// Reset immediately removes any penalty record for the given IP.
func (t *Throttler) Reset(ip netip.Addr) {
	if !ip.IsValid() {
		return
	}
	t.mu.Lock()
	delete(t.entries, ip.Unmap())
	t.mu.Unlock()
}

// Close stops the background cleanup goroutine. It is safe to call
// multiple times.
func (t *Throttler) Close() {
	t.once.Do(func() {
		close(t.stopCh)
	})
}

// cleanupLoop periodically sweeps expired entries to prevent
// unbounded memory growth.
func (t *Throttler) cleanupLoop() {
	ticker := time.NewTicker(t.cleanupInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			t.purgeExpired()
		case <-t.stopCh:
			return
		}
	}
}

func (t *Throttler) purgeExpired() {
	now := time.Now()
	t.mu.Lock()
	for ip, e := range t.entries {
		if now.After(e.expiresAt) {
			delete(t.entries, ip)
		}
	}
	t.mu.Unlock()
}

// ExtractIP is a helper to safely parse a net.Addr (from
// net.Conn.RemoteAddr) into a netip.Addr, handling *net.TCPAddr,
// *net.UDPAddr, and *net.IPAddr.
func ExtractIP(addr interface{ String() string }) (netip.Addr, bool) {
	if ap, err := netip.ParseAddrPort(addr.String()); err == nil {
		return ap.Addr().Unmap(), true
	}
	if a, err := netip.ParseAddr(addr.String()); err == nil {
		return a.Unmap(), true
	}
	return netip.Addr{}, false
}
