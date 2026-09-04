/*
   Copyright The containerd Authors.

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/

package callscreen

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"testing"
)

// dialerKey identifies a test dial in its ControlContext.
type dialerKey struct{}

// stopDialer returns a dialer that resolves through srv and returns
// errStopDial from ControlContext.
func stopDialer(srv *dnsServer) *net.Dialer {
	return &net.Dialer{
		Resolver: srv.resolver(),
		ControlContext: func(context.Context, string, string, syscall.RawConn) error {
			return errStopDial
		},
	}
}

// wantReachedDial checks that stopDialer stopped the dial before connect.
func wantReachedDial(t *testing.T, desc string, conn net.Conn, err error) {
	t.Helper()
	if conn != nil {
		conn.Close()
		t.Fatalf("%s returned a connection, want error %v", desc, errStopDial)
	}
	if !errors.Is(err, errStopDial) {
		t.Fatalf("%s error = %v, want %v", desc, err, errStopDial)
	}
}

// classesOf lists the classes in s, for a failure message.
func classesOf(s classSet) []Class {
	var cs []Class
	for c := ClassPublic; c <= ClassReserved; c++ {
		if s.has(c) {
			cs = append(cs, c)
		}
	}
	return cs
}

// recordedClasses returns the recorded target classes.
func recordedClasses(p *Policy) classSet {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.recorded
}

func TestPolicyTargetAddressLiteralRecordsAtConstruction(t *testing.T) {
	ln := listen(t, "127.0.0.1:0")
	port := ln.port(t)
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	other := netip.MustParseAddr("127.0.0.2")
	metadata := netip.MustParseAddr("169.254.169.254")
	p := mustPolicy(t, WithTarget("http://127.0.0.1:5000"))

	if got, want := recordedClasses(p), bit(ClassLoopback); got != want {
		t.Errorf(`New(WithTarget("http://127.0.0.1:5000")) recorded %v, want %v at construction`, classesOf(got), classesOf(want))
	}

	conn, err := p.dialContext(context.Background(), "tcp", address)

	if err != nil {
		t.Fatalf(`dialContext("tcp", %q) with target "http://127.0.0.1:5000" = _, %v, want a connection`, address, err)
	}
	conn.Close()
	if got := ln.accepted(t); len(got) != 1 {
		t.Errorf("%s: the listener accepted connections from %q, want one connection", describeDial(address), got)
	}
	if d := p.check(nil, other, 443); d != nil {
		t.Errorf(`check(nil, %v, 443) with target "http://127.0.0.1:5000" = %v, want nil`, other, d)
	}
	if d := p.check(nil, metadata, 443); d == nil {
		t.Errorf(`check(nil, %v, 443) with target "http://127.0.0.1:5000" = nil, want a denial`, metadata)
	}
}

// A zero Policy permits no address class and refuses a public address before
// connect.
func TestZeroPolicyRefusesPublicAddress(t *testing.T) {
	var p Policy
	address := "1.1.1.1:443"

	conn, err := p.dialContext(context.Background(), "tcp", address)

	if conn != nil {
		conn.Close()
		t.Fatalf(`dialContext("tcp", %q) on a zero Policy returned a connection, want a denial`, address)
	}
	d := denial(t, `dialContext("tcp", "`+address+`") on a zero Policy`, err)
	if got, want := d.Reason, ReasonClass; got != want {
		t.Errorf(`dialContext("tcp", %q) on a zero Policy denial reason = %v, want %v`, address, got, want)
	}
}

// The second host exercises access to the recorded class.
func TestPolicyTargetRecordsClassOnFirstAttempt(t *testing.T) {
	srv := newDNSServer(t, dnsScript{
		"registry.callscreen.test.": {{"10.0.0.1"}},
		"other.callscreen.test.":    {{"10.0.0.2"}},
	})
	p := mustPolicy(t, WithTarget("https://registry.callscreen.test."), WithDialer(stopDialer(srv)))
	target := net.JoinHostPort("registry.callscreen.test.", "443")
	metadata := netip.MustParseAddr("169.254.169.254")
	other := net.JoinHostPort("other.callscreen.test.", "443")

	if d := p.check(nil, netip.MustParseAddr("10.0.0.2"), 443); d == nil {
		t.Fatalf("check(nil, 10.0.0.2, 443) before the target resolved = nil, want a denial")
	}

	conn, err := p.dialContext(context.Background(), "tcp", target)

	wantReachedDial(t, `dialContext("tcp", "`+target+`")`, conn, err)
	if got, want := recordedClasses(p), bit(ClassPrivate); got != want {
		t.Errorf(`dialContext("tcp", %q) resolving to 10.0.0.1 recorded %v, want %v`, target, classesOf(got), classesOf(want))
	}
	if d := p.check(nil, metadata, 443); d == nil {
		t.Errorf("check(nil, %v, 443) after recording private = nil, want a denial", metadata)
	}

	conn, err = p.dialContext(context.Background(), "tcp", other)

	wantReachedDial(t, `dialContext("tcp", "`+other+`") after the target recorded private`, conn, err)
}

func TestPolicyTargetRedirectBeforeRecordingDenied(t *testing.T) {
	srv := newDNSServer(t, dnsScript{
		"registry.callscreen.test.": {{"10.0.0.1"}},
		"other.callscreen.test.":    {{"10.0.0.2"}},
	})
	p := mustPolicy(t, WithTarget("https://registry.callscreen.test."), WithDialer(stopDialer(srv)))
	other := net.JoinHostPort("other.callscreen.test.", "443")

	conn, err := p.dialContext(context.Background(), "tcp", other)

	if conn != nil {
		conn.Close()
		t.Fatalf(`dialContext("tcp", %q) before the target resolved returned a connection, want none`, other)
	}
	d := denial(t, `dialContext("tcp", "`+other+`") before the target resolved`, err)
	if got, want := d.Addr, netip.MustParseAddr("10.0.0.2"); got != want {
		t.Errorf(`dialContext("tcp", %q) before the target resolved denial Addr = %v, want %v`, other, got, want)
	}
	if got, want := d.Class, ClassPrivate; got != want {
		t.Errorf(`dialContext("tcp", %q) before the target resolved denial Class = %v, want %v`, other, got, want)
	}
	if got, want := d.Reason, ReasonClass; got != want {
		t.Errorf(`dialContext("tcp", %q) before the target resolved denial reason = %v, want %v`, other, got, want)
	}
	if got := recordedClasses(p); got != 0 {
		t.Errorf(`dialContext("tcp", %q) before the target resolved recorded %v, want nothing`, other, classesOf(got))
	}
}

// The target resolves to 127.0.0.1 and 10.0.0.1. net.Dialer tries 127.0.0.1
// first: RFC 6724 rule 8 sorts its smaller scope ahead of 10.0.0.1. The policy
// records loopback, the class of that first attempted address, before connect.
// net.Dialer then tries 10.0.0.1, which is outside public and loopback.
func TestPolicyTargetRecordsTheFirstAttemptedAddress(t *testing.T) {
	srv := newDNSServer(t, dnsScript{"registry.callscreen.test.": {{"127.0.0.1", "10.0.0.1"}}})
	var rec hookRecorder
	d := &net.Dialer{
		Resolver: srv.resolver(),
		ControlContext: func(_ context.Context, network, address string, _ syscall.RawConn) error {
			rec.record(network, address)
			return errStopDial
		},
	}
	p := mustPolicy(t, WithTarget("https://registry.callscreen.test."), WithDialer(d))
	target := net.JoinHostPort("registry.callscreen.test.", "443")
	desc := `dialContext("tcp", "` + target + `") resolving to [127.0.0.1 10.0.0.1]`

	conn, _ := p.dialContext(context.Background(), "tcp", target)

	if conn != nil {
		conn.Close()
		t.Fatalf("%s returned a connection, want none", desc)
	}
	if got, want := recordedClasses(p), bit(ClassLoopback); got != want {
		t.Errorf("%s recorded %v, want %v", desc, classesOf(got), classesOf(want))
	}
	want := []string{"tcp4 127.0.0.1:443"}
	if got := rec.seen(); !slices.Equal(got, want) {
		t.Errorf("%s called the caller's ControlContext with %q, want %q", desc, got, want)
	}
}

// The second dial's answer is outside the permitted classes and must fail the
// address class rule.
func TestPolicyTargetLaterResolutionEntirelyOutsideRecordedClassesDenied(t *testing.T) {
	srv := newDNSServer(t, dnsScript{
		"registry.callscreen.test.": {
			{"10.0.0.1"},
			{"169.254.169.254"},
		},
	})
	p := mustPolicy(t, WithTarget("https://registry.callscreen.test."), WithDialer(stopDialer(srv)))
	target := net.JoinHostPort("registry.callscreen.test.", "443")

	conn, err := p.dialContext(context.Background(), "tcp", target)

	wantReachedDial(t, `dialContext("tcp", "`+target+`")`, conn, err)

	conn, err = p.dialContext(context.Background(), "tcp", target)

	if conn != nil {
		conn.Close()
		t.Fatalf(`dialContext("tcp", %q) resolving to [169.254.169.254] after recording private returned a connection, want none`, target)
	}
	d := denial(t, `dialContext("tcp", "`+target+`") resolving entirely outside its recorded classes`, err)
	if got, want := d.Reason, ReasonClass; got != want {
		t.Errorf(`dialContext("tcp", %q) resolving to [169.254.169.254] after recording private denial reason = %v, want %v`, target, got, want)
	}
	if got, want := d.Addr, netip.MustParseAddr("169.254.169.254"); got != want {
		t.Errorf(`dialContext("tcp", %q) resolving to [169.254.169.254] after recording private denial Addr = %v, want %v`, target, got, want)
	}
	if got, want := d.Class, ClassMetadata; got != want {
		t.Errorf(`dialContext("tcp", %q) resolving to [169.254.169.254] after recording private denial Class = %v, want %v`, target, got, want)
	}
	if got, want := recordedClasses(p), bit(ClassPrivate); got != want {
		t.Errorf(`dialContext("tcp", %q) resolving to [169.254.169.254] after recording private: recorded classes = %v, want %v`, target, classesOf(got), classesOf(want))
	}
}

func TestPolicyTargetFailedFirstResolutionRecordsNothing(t *testing.T) {
	srv := newDNSServer(t, dnsScript{
		"registry.callscreen.test.": {{}, {"10.0.0.1"}},
	})
	p := mustPolicy(t, WithTarget("https://registry.callscreen.test."), WithDialer(stopDialer(srv)))
	target := net.JoinHostPort("registry.callscreen.test.", "443")

	conn, err := p.dialContext(context.Background(), "tcp", target)

	if conn != nil {
		conn.Close()
		t.Fatalf(`dialContext("tcp", %q) on an empty answer returned a connection, want none`, target)
	}
	if err == nil {
		t.Fatalf(`dialContext("tcp", %q) on an empty answer = _, nil, want the resolution error`, target)
	}
	var d *Denial
	if errors.As(err, &d) {
		t.Errorf(`dialContext("tcp", %q) on an empty answer = _, %v, want an error that is not a *Denial`, target, err)
	}
	if got := recordedClasses(p); got != 0 {
		t.Errorf(`dialContext("tcp", %q) on an empty answer recorded %v, want nothing`, target, classesOf(got))
	}

	conn, err = p.dialContext(context.Background(), "tcp", target)

	wantReachedDial(t, `dialContext("tcp", "`+target+`") after a failed first resolution`, conn, err)
	if got, want := recordedClasses(p), bit(ClassPrivate); got != want {
		t.Errorf(`dialContext("tcp", %q) after a failed first resolution recorded %v, want %v`, target, classesOf(got), classesOf(want))
	}
}

// Only a dial to the target may record classes.
func TestPolicyIsTarget(t *testing.T) {
	tests := []struct {
		name   string
		target string
		host   string
		want   bool
	}{
		{"same name", "https://registry.example.com", "registry.example.com", true},
		{"ascii case", "https://registry.example.com", "Registry.Example.COM", true},
		{"target in mixed case", "https://Registry.Example.COM", "registry.example.com", true},
		{"trailing dot on the host", "https://registry.example.com", "registry.example.com.", true},
		{"trailing dot on the target", "https://registry.example.com.", "registry.example.com", true},
		{"port on the target", "https://registry.example.com:5000", "registry.example.com", true},
		{"another name", "https://registry.example.com", "evil.example.com", false},
		{"a longer name", "https://registry.example.com", "registry.example.com.evil.test", false},
		{"a suffix of the name", "https://registry.example.com", "example.com", false},
		// Subdomains and names with matching suffixes are distinct
		// targets.
		{"the target as a subdomain suffix", "https://registry.example.com", "evil.registry.example.com", false},
		{"the target as a suffix with no label boundary", "https://registry.example.com", "xregistry.example.com", false},
		{"the target as a subdomain suffix, host rooted", "https://registry.example.com", "evil.registry.example.com.", false},
		{"two trailing dots", "https://registry.example.com", "registry.example.com..", false},
		{"unicode target against punycode", "https://münchen.example.com", "xn--mnchen-3ya.example.com", true},
		// idna.Lookup rejects "_", so the host keeps U+212A and must not match.
		{"a non-ascii letter that lowercases to ascii", "http://kelvin_x.example.com", "\u212Aelvin_x.example.com", false},
		// Address literals are compared after normalization.
		{"the same literal", "http://127.0.0.1:5000", "127.0.0.1", true},
		{"the ipv4-mapped spelling", "http://127.0.0.1:5000", "::ffff:127.0.0.1", true},
		{"the 6to4 spelling", "http://127.0.0.1:5000", "2002:7f00:1::", true},
		{"a full-width spelling of the target", "http://１２７.０.０.１:5000", "127.0.0.1", true},
		{"another loopback address", "http://127.0.0.1:5000", "127.0.0.2", false},
		{"a name against a literal target", "http://127.0.0.1:5000", "registry.example.com", false},
		{"a literal against a name target", "https://registry.example.com", "127.0.0.1", false},
		{"an empty host against a literal target", "http://127.0.0.1:5000", "", false},
		{"a zone on the host", "https://[fe80::1]:443", "fe80::1%eth0", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := mustPolicy(t, WithTarget(tt.target))

			if got := p.isTarget(tt.host); got != tt.want {
				t.Errorf("isTarget(%q) with target %q = %v, want %v", tt.host, tt.target, got, tt.want)
			}
		})
	}
}

// Each goroutine submits an address of a different class after the start
// channel closes. Exactly one address must supply the recorded class.
func TestPolicyRecordFirstRecordsOnceUnderConcurrentCalls(t *testing.T) {
	// Each address has a distinct class, identifying the call that
	// recorded it.
	addrs := []string{
		"93.184.216.34",   // public
		"10.0.0.1",        // private
		"127.0.0.1",       // loopback
		"169.254.0.1",     // link-local
		"100.64.0.1",      // carrier-nat
		"169.254.169.254", // metadata
		"192.0.2.1",       // testing
		"240.0.0.1",       // reserved
	}
	p := mustPolicy(t, WithTarget("https://registry.callscreen.test."))
	var classes classSet
	for _, raw := range addrs {
		classes |= bit(Classify(netip.MustParseAddr(raw)))
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	for _, raw := range addrs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			addr := netip.MustParseAddr(raw)
			<-start
			p.recordFirst(addr)
		}()
	}

	close(start)
	wg.Wait()

	got := recordedClasses(p)
	if len(classesOf(got)) != 1 || got&classes != got {
		t.Errorf("%d concurrent recordFirst calls, one address each from %v, recorded %v, want the class of exactly one of them", len(addrs), addrs, classesOf(got))
	}
}

// The dials use different capitalization to prevent net.Resolver from combining
// concurrent lookups. isTarget treats both names as the same target.
//
// Each answer holds one address of a distinct class. This identifies which
// dial recorded. The recording dial reaches the caller's ControlContext, where
// errStopDial stops it before connect.
func TestPolicyTargetRecordsOnceUnderConcurrentDials(t *testing.T) {
	const host = "registry.callscreen.test."
	spellings := []string{"registry.callscreen.test.", "Registry.Callscreen.Test."}
	srv := newDNSServer(t, dnsScript{
		host: {
			{"10.0.0.1"},
			{"169.254.169.254"},
		},
	})
	var mu sync.Mutex
	reached := make(map[int]bool)
	d := &net.Dialer{
		Resolver: srv.resolver(),
		ControlContext: func(ctx context.Context, _, _ string, _ syscall.RawConn) error {
			if id, ok := ctx.Value(dialerKey{}).(int); ok {
				mu.Lock()
				reached[id] = true
				mu.Unlock()
			}
			return errStopDial
		},
	}
	p := mustPolicy(t, WithTarget("https://"+host), WithDialer(d))
	first := bit(ClassPrivate)
	second := bit(ClassMetadata)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, spelling := range spellings {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx := context.WithValue(context.Background(), dialerKey{}, i)
			address := net.JoinHostPort(spelling, "443")
			<-start
			// The assertions below use the recorded classes and
			// ControlContext calls.
			conn, _ := p.dialContext(ctx, "tcp", address)
			if conn != nil {
				conn.Close()
			}
		}()
	}

	close(start)
	wg.Wait()

	got := recordedClasses(p)
	if got != first && got != second {
		t.Errorf("%d concurrent dials to %v recorded %v, want %v or %v",
			len(spellings), spellings, classesOf(got), classesOf(first), classesOf(second))
	}
	// Only the recording dial can pass: the other address has a class
	// outside the recorded set.
	mu.Lock()
	n := len(reached)
	mu.Unlock()
	if n != 1 {
		t.Errorf("%d concurrent dials to %v: %d reached the caller's ControlContext, want 1", len(spellings), spellings, n)
	}
}
