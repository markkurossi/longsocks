//
// Copyright (c) 2026 Markku Rossi
//
// All rights reserved.
//

package ipthrottle

import (
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestAddPenaltyAndThreshold(t *testing.T) {
	th := New(Config{
		Threshold: 100,
		Timeout:   time.Minute,
	})
	defer th.Close()

	ip := netip.MustParseAddr("192.0.2.1")

	if th.IsBlocked(ip) {
		t.Fatal("expected fresh IP not to be blocked")
	}
	if got := th.Penalty(ip); got != 0 {
		t.Fatalf("expected initial penalty 0, got %d", got)
	}

	// Below threshold
	th.AddPenalty(ip, 60)
	if th.IsBlocked(ip) {
		t.Fatal("expected IP with penalty 60 not to be blocked (threshold 100)")
	}

	// Exactly at threshold (strictly greater than triggers block)
	th.AddPenalty(ip, 40)
	if th.IsBlocked(ip) {
		t.Fatal("expected IP with penalty exactly at threshold (100) not to be blocked")
	}
	if got := th.Penalty(ip); got != 100 {
		t.Fatalf("expected penalty 100, got %d", got)
	}

	// Over threshold
	th.AddPenalty(ip, 1)
	if !th.IsBlocked(ip) {
		t.Fatal("expected IP with penalty 101 to be blocked")
	}
}

func TestInvalidAndNonPositiveInputs(t *testing.T) {
	th := New(Config{
		Threshold: 10,
		Timeout:   time.Minute,
	})
	defer th.Close()

	var invalidIP netip.Addr
	th.AddPenalty(invalidIP, 100)
	if th.IsBlocked(invalidIP) {
		t.Fatal("invalid IP should never be blocked")
	}
	if got := th.Penalty(invalidIP); got != 0 {
		t.Fatalf("invalid IP should have 0 penalty, got %d", got)
	}

	ip := netip.MustParseAddr("198.51.100.5")
	th.AddPenalty(ip, 0)
	th.AddPenalty(ip, -50)
	if got := th.Penalty(ip); got != 0 {
		t.Fatalf("non-positive penalties should be ignored, got %d", got)
	}
}

func TestIPv4MappedIPv6Normalization(t *testing.T) {
	th := New(Config{
		Threshold: 50,
		Timeout:   time.Minute,
	})
	defer th.Close()

	v4 := netip.MustParseAddr("203.0.113.10")
	v4Mapped := netip.MustParseAddr("::ffff:203.0.113.10")

	th.AddPenalty(v4Mapped, 30)
	th.AddPenalty(v4, 25)

	if got := th.Penalty(v4); got != 55 {
		t.Fatalf("expected normalized penalty 55 for v4, got %d", got)
	}
	if got := th.Penalty(v4Mapped); got != 55 {
		t.Fatalf("expected normalized penalty 55 for v4-mapped v6, got %d", got)
	}
	if !th.IsBlocked(v4) || !th.IsBlocked(v4Mapped) {
		t.Fatal("expected both v4 and v4-mapped v6 representations to be blocked")
	}
}

func TestExpirationAndReset(t *testing.T) {
	timeout := 80 * time.Millisecond
	th := New(Config{
		Threshold:       10,
		Timeout:         timeout,
		CleanupInterval: 50 * time.Millisecond,
	})
	defer th.Close()

	ip := netip.MustParseAddr("192.0.2.42")
	th.AddPenalty(ip, 20)

	if !th.IsBlocked(ip) {
		t.Fatal("expected IP to be blocked immediately after exceeding threshold")
	}

	// Wait for entry to expire naturally
	time.Sleep(timeout + 30*time.Millisecond)

	if th.IsBlocked(ip) {
		t.Fatal("expected IP to be unblocked after timeout expiration")
	}
	if got := th.Penalty(ip); got != 0 {
		t.Fatalf("expected expired IP penalty to be 0, got %d", got)
	}

	// Adding penalty again starts a fresh entry
	th.AddPenalty(ip, 5)
	if got := th.Penalty(ip); got != 5 {
		t.Fatalf("expected fresh penalty 5 after expiration, got %d", got)
	}

	// Manual Reset
	th.AddPenalty(ip, 50)
	if !th.IsBlocked(ip) {
		t.Fatal("expected IP to be blocked before Reset")
	}
	th.Reset(ip)
	if th.IsBlocked(ip) || th.Penalty(ip) != 0 {
		t.Fatal("expected IP to be cleared after Reset")
	}
}

func TestBackgroundPurge(t *testing.T) {
	th := New(Config{
		Threshold:       10,
		Timeout:         40 * time.Millisecond,
		CleanupInterval: 30 * time.Millisecond,
	})
	defer th.Close()

	ip := netip.MustParseAddr("192.0.2.99")
	th.AddPenalty(ip, 15)

	time.Sleep(110 * time.Millisecond)

	th.mu.RLock()
	_, exists := th.entries[ip]
	th.mu.RUnlock()

	if exists {
		t.Fatal("expected background cleanupLoop to purge expired entry from map")
	}
}

func TestExtractIP(t *testing.T) {
	tests := []struct {
		name   string
		addr   interface{ String() string }
		wantIP string
		wantOK bool
	}{
		{
			name:   "TCPAddr IPv4",
			addr:   &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 44321},
			wantIP: "192.0.2.1",
			wantOK: true,
		},
		{
			name:   "UDPAddr IPv6",
			addr:   &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 53},
			wantIP: "2001:db8::1",
			wantOK: true,
		},
		{
			name:   "TCPAddr IPv4-mapped IPv6",
			addr:   &net.TCPAddr{IP: net.ParseIP("::ffff:192.0.2.1"), Port: 8080},
			wantIP: "192.0.2.1",
			wantOK: true,
		},
		{
			name:   "IPAddr",
			addr:   &net.IPAddr{IP: net.ParseIP("198.51.100.7")},
			wantIP: "198.51.100.7",
			wantOK: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := ExtractIP(tc.addr)
			if ok != tc.wantOK {
				t.Fatalf("ExtractIP ok = %v, want %v", ok, tc.wantOK)
			}
			if ok && got.String() != tc.wantIP {
				t.Fatalf("ExtractIP = %s, want %s", got.String(), tc.wantIP)
			}
		})
	}
}

func TestConcurrency(t *testing.T) {
	th := New(Config{
		Threshold:       500,
		Timeout:         200 * time.Millisecond,
		CleanupInterval: 50 * time.Millisecond,
	})
	defer th.Close()

	const workers = 20
	const opsPerWorker = 500
	var wg sync.WaitGroup

	// Pre-generate a pool of IPs
	ips := make([]netip.Addr, 50)
	for i := range ips {
		ips[i] = netip.MustParseAddr(fmt.Sprintf("10.0.0.%d", i+1))
	}

	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func(id int) {
			defer wg.Done()
			for i := 0; i < opsPerWorker; i++ {
				ip := ips[(id+i)%len(ips)]
				switch i % 4 {
				case 0:
					th.AddPenalty(ip, 10)
				case 1:
					_ = th.IsBlocked(ip)
				case 2:
					_ = th.Penalty(ip)
				case 3:
					if i%20 == 3 {
						th.Reset(ip)
					}
				}
			}
		}(w)
	}
	wg.Wait()

	// Verify Close is idempotent and safe to call multiple times
	th.Close()
	th.Close()
}

// --- Benchmarks ---

func BenchmarkIsBlocked_Allowed(b *testing.B) {
	th := New(Config{Threshold: 100, Timeout: time.Minute})
	defer th.Close()

	ip := netip.MustParseAddr("192.0.2.10")
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_ = th.IsBlocked(ip)
		}
	})
}

func BenchmarkIsBlocked_Blocked(b *testing.B) {
	th := New(Config{Threshold: 100, Timeout: time.Minute})
	defer th.Close()

	ip := netip.MustParseAddr("192.0.2.10")
	th.AddPenalty(ip, 150)

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			_ = th.IsBlocked(ip)
		}
	})
}

func BenchmarkAddPenalty(b *testing.B) {
	th := New(Config{Threshold: 1000, Timeout: time.Minute})
	defer th.Close()

	ips := make([]netip.Addr, 256)
	for i := range ips {
		ips[i] = netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", i))
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		th.AddPenalty(ips[i&255], 5)
	}
}
