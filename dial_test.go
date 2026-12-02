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
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"
)

// The dial tests in this file call Policy.dialContext, which passes the address
// to net.Dialer. net.Dialer looks up a hostname in a dnsServer from
// dnstest_test.go and, before each connect, calls the policy's ControlContext
// hook, which checks the address with veto. The TestVeto tests call veto
// directly.
//
// A testListener records each connection it accepts, and a test calls
// testListener.accepted after the dial to see whether the dial reached it.

// testListener is a TCP listener that records the remote address of each
// connection it accepts and then closes the connection.
type testListener struct {
	ln net.Listener

	mu sync.Mutex
	// remotes holds the remote address of each accepted connection, in
	// the order of acceptance.
	remotes []string
	// changed lets accepted wait for the next recorded connection. Each
	// accept closes it to wake every waiter and then replaces it.
	changed chan struct{}
}

// listen listens on addr and records accepted connections until the test
// ends.
func listen(t *testing.T, addr string) *testListener {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf(`net.Listen("tcp", %q) = _, %v, want a listening socket`, addr, err)
	}
	l := &testListener{ln: ln, changed: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			l.mu.Lock()
			l.remotes = append(l.remotes, c.RemoteAddr().String())
			close(l.changed)
			l.changed = make(chan struct{})
			l.mu.Unlock()
			c.Close()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		<-done
	})
	return l
}

// port returns the listener's port.
func (l *testListener) port(t *testing.T) int {
	t.Helper()
	ap, err := netip.ParseAddrPort(l.ln.Addr().String())
	if err != nil {
		t.Fatalf("netip.ParseAddrPort(%q) = _, %v, want an address and port", l.ln.Addr(), err)
	}
	return int(ap.Port())
}

// accepted returns the remote addresses of the connections accepted before
// the call. Call it after the dial under test returns. A dial that races
// addresses (RFC 6555) can return before its losing attempt connects. That
// connection can be missing from the result.
func (l *testListener) accepted(t *testing.T) []string {
	t.Helper()
	addr := l.ln.Addr().String()
	// Accept returns connections in order of completion. Once the listener
	// records this probe, it has recorded every connection that completed
	// before the probe.
	probe, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf(`net.Dial("tcp", %q) = _, %v, want a probe connection`, addr, err)
	}
	defer probe.Close()
	probeAddr := probe.LocalAddr().String()
	timeout := time.After(time.Second)
	for {
		l.mu.Lock()
		if i := slices.Index(l.remotes, probeAddr); i >= 0 {
			// The probe is not part of the result.
			l.remotes = slices.Delete(l.remotes, i, i+1)
			got := slices.Clone(l.remotes)
			l.mu.Unlock()
			return got
		}
		changed := l.changed
		l.mu.Unlock()
		select {
		case <-changed:
		case <-timeout:
			t.Fatalf("the listener on %v did not accept the probe from %v within 1s", addr, probeAddr)
		}
	}
}

// errStopDial stops a test dial in the caller's ControlContext, after the
// policy check and before connect. It lets tests check permitted addresses
// without connecting to them.
var errStopDial = errors.New("callscreen test: dial stopped before connect")

func mustPolicy(t *testing.T, opts ...Option) *Policy {
	t.Helper()
	p, err := New(opts...)
	if err != nil {
		t.Fatalf("New(...) = _, %v, want a policy", err)
	}
	return p
}

// denial extracts a *Denial from err and checks that it matches ErrDenied.
// desc describes the call that returned err.
func denial(t *testing.T, desc string, err error) *Denial {
	t.Helper()
	var d *Denial
	if !errors.As(err, &d) {
		t.Fatalf("%s = _, %v (%T), want a *Denial", desc, err, err)
	}
	if !errors.Is(err, ErrDenied) {
		t.Errorf("errors.Is(%v, ErrDenied) = false, want true", err)
	}
	return d
}

func hostPort(host string, port int) string {
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func describeDial(address string) string {
	return fmt.Sprintf(`dialContext("tcp", %q)`, address)
}

// freeDualStackPort finds a TCP port available on 127.0.0.1 and ::1.
// It skips the test when IPv6 loopback is unavailable.
func freeDualStackPort(t *testing.T) int {
	t.Helper()
	for range 20 {
		v4, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf(`net.Listen("tcp4", "127.0.0.1:0") = _, %v, want a listening socket`, err)
		}
		ap, err := netip.ParseAddrPort(v4.Addr().String())
		if err != nil {
			v4.Close()
			t.Fatalf("netip.ParseAddrPort(%q) = _, %v, want an address and port", v4.Addr(), err)
		}
		port := int(ap.Port())
		v6, err := net.Listen("tcp6", hostPort("::1", port))
		v4.Close()
		if err != nil {
			if !usableIPv6Loopback(t) {
				t.Skip("no usable IPv6 loopback on this machine")
			}
			continue
		}
		v6.Close()
		return port
	}
	t.Fatalf("freeDualStackPort: found no port free on both 127.0.0.1 and ::1 in 20 tries")
	return 0
}

// usableIPv6Loopback reports whether the machine can listen on ::1.
func usableIPv6Loopback(t *testing.T) bool {
	t.Helper()
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		return false
	}
	ln.Close()
	return true
}

// A name with an answer in a permitted class passes the check and connects.
func TestDialContextConnectsToPermittedName(t *testing.T) {
	ln := listen(t, "127.0.0.1:0")
	srv := newDNSServer(t, dnsScript{"permitted.callscreen.test.": {{"127.0.0.1"}}})
	p := mustPolicy(t, WithTarget("https://127.0.0.1"), WithDialer(&net.Dialer{Resolver: srv.resolver()}))
	address := hostPort("permitted.callscreen.test.", ln.port(t))
	desc := describeDial(address) + " with ClassLoopback permitted"

	conn, err := p.dialContext(context.Background(), "tcp", address)

	if err != nil {
		t.Fatalf("%s = _, %v, want a connection", desc, err)
	}
	conn.Close()
	if got := ln.accepted(t); len(got) != 1 {
		t.Errorf("%s: the listener accepted connections from %q, want one connection", desc, got)
	}
}

// A dial to a name that resolves to loopback fails when the policy permits only
// public addresses, as it does for a hostname target. The dial returns a
// *net.OpError that wraps a *Denial reporting the address class rule, the
// refused address, its class, and the port from the dial address. The listener
// accepts no connection.
func TestDialContextDeniesNameOutsidePermittedClasses(t *testing.T) {
	ln := listen(t, "127.0.0.1:0")
	port := ln.port(t)
	srv := newDNSServer(t, dnsScript{"denied.callscreen.test.": {{"127.0.0.1"}}})
	p := mustPolicy(t, WithTarget("https://registry.example.com"), WithDialer(&net.Dialer{Resolver: srv.resolver()}))
	address := hostPort("denied.callscreen.test.", port)
	desc := describeDial(address) + " with only the public class permitted"

	conn, err := p.dialContext(context.Background(), "tcp", address)

	if conn != nil {
		conn.Close()
		t.Fatalf("%s returned a connection, want none", desc)
	}
	var opErr *net.OpError
	if !errors.As(err, &opErr) {
		t.Errorf("%s = _, %v (%T), want a *net.OpError from the dialer", desc, err, err)
	}
	d := denial(t, desc, err)
	if got, want := d.Addr, netip.MustParseAddr("127.0.0.1"); got != want {
		t.Errorf("%s denial Addr = %v, want %v", desc, got, want)
	}
	if got, want := d.Class, ClassLoopback; got != want {
		t.Errorf("%s denial Class = %v, want %v", desc, got, want)
	}
	if got, want := d.Reason, ReasonClass; got != want {
		t.Errorf("%s denial Reason = %v, want %v", desc, got, want)
	}
	if got, want := d.Port, port; got != want {
		t.Errorf("%s denial Port = %d, want %d", desc, got, want)
	}
	if got := ln.accepted(t); len(got) != 0 {
		t.Errorf("%s: the listener accepted connections from %q, want none", desc, got)
	}
}

// A dial to a name that resolves to both 127.0.0.1, which the policy permits,
// and 10.1.2.3, a private address it refuses, connects to 127.0.0.1.
func TestDialContextConnectsToPermittedAddressInMixedAnswer(t *testing.T) {
	ln := listen(t, "127.0.0.1:0")
	srv := newDNSServer(t, dnsScript{"mixed.callscreen.test.": {{"127.0.0.1", "10.1.2.3"}}})
	p := mustPolicy(t, WithTarget("https://127.0.0.1"), WithDialer(&net.Dialer{Resolver: srv.resolver()}))
	address := hostPort("mixed.callscreen.test.", ln.port(t))
	desc := describeDial(address) + " on an answer of 127.0.0.1 and 10.1.2.3"

	conn, err := p.dialContext(context.Background(), "tcp", address)

	if err != nil {
		t.Fatalf("%s = _, %v, want a connection to 127.0.0.1", desc, err)
	}
	conn.Close()
	if got := ln.accepted(t); len(got) != 1 {
		t.Errorf("%s: the listener on 127.0.0.1 accepted connections from %q, want one connection", desc, got)
	}
}

// A dial to a name that resolves to 127.0.0.1, a loopback address the policy
// refuses, and 10.0.0.1, a private address it permits, goes on to 10.0.0.1
// after the pre-connect check refuses 127.0.0.1. net.Dialer tries 127.0.0.1
// first because RFC 6724 rule 8 sorts its smaller scope ahead of 10.0.0.1. The
// caller's hook sees only 10.0.0.1 and stops the dial before connect.
func TestDialContextTriesNextAddressAfterRefusal(t *testing.T) {
	srv := newDNSServer(t, dnsScript{"mixed.callscreen.test.": {{"127.0.0.1", "10.0.0.1"}}})
	var rec hookRecorder
	d := &net.Dialer{
		Resolver: srv.resolver(),
		ControlContext: func(_ context.Context, network, address string, _ syscall.RawConn) error {
			rec.record(network, address)
			return errStopDial
		},
	}
	p := mustPolicy(t, WithTarget("https://10.0.0.9"), WithDialer(d))
	address := hostPort("mixed.callscreen.test.", 443)
	desc := describeDial(address) + " on an answer of 127.0.0.1 and 10.0.0.1 with ClassPrivate permitted"

	conn, _ := p.dialContext(context.Background(), "tcp", address)

	if conn != nil {
		conn.Close()
		t.Fatalf("%s returned a connection, want none", desc)
	}
	want := []string{"tcp4 " + hostPort("10.0.0.1", 443)}
	if got := rec.seen(); !slices.Equal(got, want) {
		t.Errorf("%s called the caller's ControlContext with %q, want %q", desc, got, want)
	}
}

// A dial to the loopback address literal 127.0.0.1 fails without a DNS lookup
// when the policy permits only public addresses. The dial returns a
// *net.OpError that wraps a *Denial for 127.0.0.1 under the address class rule,
// and the listener accepts no connection.
func TestDialContextDeniesAddressLiteralOutsidePermittedClasses(t *testing.T) {
	ln := listen(t, "127.0.0.1:0")
	p := mustPolicy(t, WithTarget("https://registry.example.com"))
	address := hostPort("127.0.0.1", ln.port(t))
	desc := describeDial(address) + " with only the public class permitted"

	conn, err := p.dialContext(context.Background(), "tcp", address)

	if conn != nil {
		conn.Close()
		t.Fatalf("%s returned a connection, want none", desc)
	}
	var opErr *net.OpError
	if !errors.As(err, &opErr) {
		t.Errorf("%s = _, %v (%T), want a *net.OpError from the dialer", desc, err, err)
	}
	d := denial(t, desc, err)
	if got, want := d.Reason, ReasonClass; got != want {
		t.Errorf("%s denial Reason = %v, want %v", desc, got, want)
	}
	if got, want := d.Addr, netip.MustParseAddr("127.0.0.1"); got != want {
		t.Errorf("%s denial Addr = %v, want %v", desc, got, want)
	}
	if got := ln.accepted(t); len(got) != 0 {
		t.Errorf("%s: the listener accepted connections from %q, want none", desc, got)
	}
}

// veto permits each representation of a permitted address: with target
// 127.0.0.1, the dotted quad, IPv4-mapped [::ffff:127.0.0.1], NAT64
// [64:ff9b::7f00:1], and 6to4 [2002:7f00:1::]; with target [fe80::1], the zoned
// form [fe80::1%eth0].
func TestVetoPermitsEachFormOfPermittedAddress(t *testing.T) {
	tests := []struct {
		name    string
		target  string
		address string
	}{
		{name: "dotted quad", target: "https://127.0.0.1", address: "127.0.0.1:443"},
		{name: "IPv4-mapped", target: "https://127.0.0.1", address: "[::ffff:127.0.0.1]:443"},
		{name: "NAT64", target: "https://127.0.0.1", address: "[64:ff9b::7f00:1]:443"},
		{name: "6to4", target: "https://127.0.0.1", address: "[2002:7f00:1::]:443"},
		{name: "zoned", target: "https://[fe80::1]", address: "[fe80::1%eth0]:443"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := mustPolicy(t, WithTarget(tt.target))

			got, err := p.veto(context.Background(), tt.address)

			if err != nil {
				t.Fatalf("veto(%q) = _, %v, want nil error", tt.address, err)
			}
			if got != nil {
				t.Errorf("veto(%q) = %v, want nil", tt.address, got)
			}
		})
	}
}

// veto refuses the private address 10.1.2.3 under the address class rule when
// the target is 127.0.0.1, in both its dotted quad and NAT64 forms, and refuses
// a zoned IPv4 metadata address under ClassMetadata.
func TestVetoDeniesEachFormOfRefusedAddress(t *testing.T) {
	p := mustPolicy(t, WithTarget("https://127.0.0.1"))
	tests := []struct {
		name       string
		address    string
		wantReason Reason
		wantClass  Class
		wantAddr   netip.Addr
	}{
		{
			name:       "another class, dotted quad",
			address:    "10.1.2.3:443",
			wantReason: ReasonClass,
			wantClass:  ClassPrivate,
			wantAddr:   netip.MustParseAddr("10.1.2.3"),
		},
		{
			name:       "another class, NAT64",
			address:    "[64:ff9b::a01:203]:443",
			wantReason: ReasonClass,
			wantClass:  ClassPrivate,
			wantAddr:   netip.MustParseAddr("64:ff9b::a01:203"),
		},
		{
			name:       "zoned IPv4 metadata",
			address:    "169.254.169.254%x:80",
			wantReason: ReasonClass,
			wantClass:  ClassMetadata,
			wantAddr:   netip.MustParseAddr("169.254.169.254"),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := p.veto(context.Background(), tt.address)

			if err != nil {
				t.Fatalf("veto(%q) = _, %v, want nil error", tt.address, err)
			}
			if got == nil {
				t.Fatalf("veto(%q) = nil, want a denial with Reason %v", tt.address, tt.wantReason)
			}
			if got.Reason != tt.wantReason {
				t.Errorf("veto(%q) denial Reason = %v, want %v", tt.address, got.Reason, tt.wantReason)
			}
			if got.Class != tt.wantClass {
				t.Errorf("veto(%q) denial Class = %v, want %v", tt.address, got.Class, tt.wantClass)
			}
			if got.Addr != tt.wantAddr {
				t.Errorf("veto(%q) denial Addr = %v, want %v", tt.address, got.Addr, tt.wantAddr)
			}
		})
	}
}

// hookRecorder records the calls to a Control or ControlContext hook. A test
// passes the hook to WithDialer.
type hookRecorder struct {
	mu    sync.Mutex
	calls []string
}

func (r *hookRecorder) record(network, address string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, network+" "+address)
}

func (r *hookRecorder) seen() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.calls...)
}

// A dial to a name that resolves to ::1 and 127.0.0.1, both permitted, runs the
// caller's hook once for each address. Nothing listens on the port, so the
// first connect fails and net.Dialer tries the second address.
func TestDialContextRunsCallerHookForEachAddress(t *testing.T) {
	port := freeDualStackPort(t)
	srv := newDNSServer(t, dnsScript{"dual.callscreen.test.": {{"::1", "127.0.0.1"}}})
	var rec hookRecorder
	d := &net.Dialer{
		Resolver: srv.resolver(),
		Timeout:  10 * time.Second,
		ControlContext: func(_ context.Context, network, address string, _ syscall.RawConn) error {
			rec.record(network, address)
			return nil
		},
	}
	p := mustPolicy(t, WithTarget("https://127.0.0.1"), WithDialer(d))
	address := hostPort("dual.callscreen.test.", port)
	desc := describeDial(address) + " with nothing listening"

	conn, err := p.dialContext(context.Background(), "tcp", address)

	if conn != nil {
		conn.Close()
		t.Fatalf("%s returned a connection, want none", desc)
	}
	var denied *Denial
	if errors.As(err, &denied) {
		t.Fatalf("%s = _, %v, want a connection failure", desc, err)
	}
	// net.Dialer may try the addresses in either order.
	got := rec.seen()
	slices.Sort(got)
	want := []string{"tcp4 " + hostPort("127.0.0.1", port), "tcp6 " + hostPort("::1", port)}
	if !slices.Equal(got, want) {
		t.Errorf("%s called the caller's ControlContext with %q, want %q in any order", desc, got, want)
	}
}

// New copies the caller's dialer, and the policy's copy has the caller's dial
// settings and resolver. New also sets callerControlContext from the caller's
// ControlContext hook and leaves that hook on the caller's dialer.
func TestWithDialerCopiesDialer(t *testing.T) {
	callerHook := func(context.Context, string, string, syscall.RawConn) error { return nil }
	resolver := &net.Resolver{PreferGo: true}
	caller := &net.Dialer{
		Timeout:        7 * time.Second,
		KeepAlive:      11 * time.Second,
		FallbackDelay:  13 * time.Millisecond,
		Resolver:       resolver,
		ControlContext: callerHook,
	}

	p := mustPolicy(t, WithTarget("https://registry.example.com"), WithDialer(caller))

	if p.dialer == caller {
		t.Fatalf("New(WithDialer(d)) kept the caller's dialer, want a copy")
	}
	if got, want := p.dialer.Timeout, 7*time.Second; got != want {
		t.Errorf("New(WithDialer(d)) dialer Timeout = %v, want %v", got, want)
	}
	if got, want := p.dialer.KeepAlive, 11*time.Second; got != want {
		t.Errorf("New(WithDialer(d)) dialer KeepAlive = %v, want %v", got, want)
	}
	if got, want := p.dialer.FallbackDelay, 13*time.Millisecond; got != want {
		t.Errorf("New(WithDialer(d)) dialer FallbackDelay = %v, want %v", got, want)
	}
	if got, want := p.dialer.Resolver, resolver; got != want {
		t.Errorf("New(WithDialer(d)) dialer Resolver = %p, want %p", got, want)
	}
	if caller.ControlContext == nil {
		t.Errorf("New(WithDialer(d)) cleared ControlContext on the caller's dialer, want it unchanged")
	}
	if p.callerControlContext == nil {
		t.Errorf("New(WithDialer(d)) left callerControlContext nil, want the caller's ControlContext")
	}
}

func TestNewRejectsNilDialer(t *testing.T) {
	p, err := New(WithTarget("https://registry.example.com"), WithDialer(nil))

	if err == nil {
		t.Fatalf("New(WithTarget(%q), WithDialer(nil)) = %v, nil, want an error", "https://registry.example.com", p)
	}
}

// callerHooks lists the two hook fields of net.Dialer. Each set function
// installs a hook that records its calls in rec.
var callerHooks = []struct {
	name string
	set  func(d *net.Dialer, rec *hookRecorder)
}{
	{
		name: "ControlContext",
		set: func(d *net.Dialer, rec *hookRecorder) {
			d.ControlContext = func(_ context.Context, network, address string, _ syscall.RawConn) error {
				rec.record(network, address)
				return nil
			}
		},
	},
	{
		name: "Control",
		set: func(d *net.Dialer, rec *hookRecorder) {
			d.Control = func(network, address string, _ syscall.RawConn) error {
				rec.record(network, address)
				return nil
			}
		},
	},
}

// The caller's hook runs once for a permitted address, after the pre-connect
// check.
func TestDialContextRunsCallerHookForPermittedAddress(t *testing.T) {
	for _, hook := range callerHooks {
		t.Run(hook.name, func(t *testing.T) {
			ln := listen(t, "127.0.0.1:0")
			port := ln.port(t)
			srv := newDNSServer(t, dnsScript{"permitted.callscreen.test.": {{"127.0.0.1"}}})
			var rec hookRecorder
			d := &net.Dialer{Resolver: srv.resolver()}
			hook.set(d, &rec)
			p := mustPolicy(t, WithTarget("https://127.0.0.1"), WithDialer(d))
			address := hostPort("permitted.callscreen.test.", port)
			desc := describeDial(address)

			conn, err := p.dialContext(context.Background(), "tcp", address)

			if err != nil {
				t.Fatalf("%s = _, %v, want a connection", desc, err)
			}
			conn.Close()
			want := []string{"tcp4 " + hostPort("127.0.0.1", port)}
			if got := rec.seen(); !slices.Equal(got, want) {
				t.Errorf("%s called the caller's %s with %q, want %q", desc, hook.name, got, want)
			}
		})
	}
}

// A dial to a name that resolves to 10.1.2.3, an address the policy refuses,
// fails with an error that wraps a *Denial, and the caller's hook does not run.
func TestDialContextSkipsCallerHookForDeniedAddress(t *testing.T) {
	for _, hook := range callerHooks {
		t.Run(hook.name, func(t *testing.T) {
			srv := newDNSServer(t, dnsScript{"denied.callscreen.test.": {{"10.1.2.3"}}})
			var rec hookRecorder
			d := &net.Dialer{Resolver: srv.resolver()}
			hook.set(d, &rec)
			p := mustPolicy(t, WithTarget("https://127.0.0.1"), WithDialer(d))
			address := hostPort("denied.callscreen.test.", 443)
			desc := describeDial(address)

			conn, err := p.dialContext(context.Background(), "tcp", address)

			if conn != nil {
				conn.Close()
			}
			denial(t, desc, err)
			if got := rec.seen(); len(got) != 0 {
				t.Errorf("%s called the caller's %s with %q, want no calls", desc, hook.name, got)
			}
		})
	}
}

// dialContext returns a plain error for an address that is not host:port, such
// as a Unix socket path, and does not call the dialer.
func TestDialContextRefusesAnAddressThatIsNotHostPort(t *testing.T) {
	path := t.TempDir() + "/sock"
	var rec hookRecorder
	p := mustPolicy(t, WithTarget("https://registry.example.com"), WithDialer(&net.Dialer{
		Control: func(network, address string, _ syscall.RawConn) error {
			rec.record(network, address)
			return nil
		},
	}))
	desc := fmt.Sprintf(`dialContext("unix", %q)`, path)

	conn, err := p.dialContext(context.Background(), "unix", path)

	if err == nil {
		conn.Close()
		t.Fatalf("%s = a connection, nil, want an error", desc)
	}
	want := fmt.Sprintf("callscreen: DialContext: address %q is not host:port", path)
	if err.Error() != want {
		t.Errorf("%s = _, %q, want %q", desc, err, want)
	}
	var d *Denial
	if errors.As(err, &d) {
		t.Errorf("%s = _, %v (a *Denial), want an error that is not a *Denial", desc, err)
	}
	if got := rec.seen(); len(got) != 0 {
		t.Errorf("%s: the dialer's hook saw %q, want no dial", desc, got)
	}
}

// dialContext rejects addresses with an empty host (such as ":5000") before
// calling net.Dialer, in both enforcing and report-only modes.
func TestDialContextRejectsEmptyHost(t *testing.T) {
	tests := []struct {
		name       string
		reportOnly bool
	}{
		{name: "enforcing", reportOnly: false},
		{name: "report-only", reportOnly: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ln := listen(t, "127.0.0.1:0")
			address := ":" + strconv.Itoa(ln.port(t))
			var denialRec denialRecorder
			var hookRec hookRecorder
			d := &net.Dialer{
				ControlContext: func(_ context.Context, network, addr string, _ syscall.RawConn) error {
					hookRec.record(network, addr)
					return nil
				},
			}
			p := mustPolicy(t, reportOnlyOpts(tt.reportOnly, WithTarget("https://127.0.0.1"), WithDialer(d), denialRec.option())...)
			desc := describeDial(address)

			conn, err := p.dialContext(context.Background(), "tcp", address)

			if conn != nil {
				conn.Close()
				t.Fatalf("%s returned a connection, want none", desc)
			}
			if err == nil {
				t.Fatalf("%s = _, nil, want an error", desc)
			}
			want := fmt.Sprintf("callscreen: DialContext: address %q is not host:port", address)
			if err.Error() != want {
				t.Errorf("%s = _, %q, want %q", desc, err, want)
			}
			var den *Denial
			if errors.As(err, &den) {
				t.Errorf("%s = _, %v (*Denial), want non-Denial error", desc, err)
			}
			denialRec.wantNone(t, desc)
			if got := hookRec.seen(); len(got) != 0 {
				t.Errorf("%s: dialer hook saw %q, want no dial", desc, got)
			}
			if got := ln.accepted(t); len(got) != 0 {
				t.Errorf("%s: listener accepted %q, want none", desc, got)
			}
		})
	}
}

// controlContext classifies a zoned dotted-quad IPv4 address (produced by
// net.TCPAddr.String for a zoned IPv4-mapped IPv6 literal) by its IPv4 address.
func TestControlContextZonedIPv4(t *testing.T) {
	const address = "169.254.169.254%x:80"
	tests := []struct {
		name       string
		reportOnly bool
	}{
		{name: "enforcing", reportOnly: false},
		{name: "report-only", reportOnly: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var denialRec denialRecorder
			var hookRec hookRecorder
			d := &net.Dialer{
				ControlContext: func(_ context.Context, network, addr string, _ syscall.RawConn) error {
					hookRec.record(network, addr)
					return nil
				},
			}
			opts := reportOnlyOpts(tt.reportOnly, WithTarget("https://93.184.216.34"), WithDialer(d), denialRec.option())
			p := mustPolicy(t, opts...)
			ctrl := p.controlContext()

			err := ctrl(context.Background(), "tcp4", address, nil)

			if tt.reportOnly {
				if err != nil {
					t.Fatalf("controlContext(%q) = %v, want nil in report-only mode", address, err)
				}
				if got, want := hookRec.seen(), []string{"tcp4 " + address}; !slices.Equal(got, want) {
					t.Errorf("controlContext(%q) called caller hook with %q, want %q", address, got, want)
				}
			} else {
				got := denial(t, fmt.Sprintf("controlContext(%q)", address), err)
				if got.Class != ClassMetadata {
					t.Errorf("denial Class = %v, want %v", got.Class, ClassMetadata)
				}
				if got.Addr != netip.MustParseAddr("169.254.169.254") {
					t.Errorf("denial Addr = %v, want 169.254.169.254", got.Addr)
				}
				if got.Port != 80 {
					t.Errorf("denial Port = %d, want 80", got.Port)
				}
				if got := hookRec.seen(); len(got) != 0 {
					t.Errorf("controlContext(%q) called caller hook with %q, want none", address, got)
				}
			}
			rep := denialRec.only(t, fmt.Sprintf("controlContext(%q)", address))
			if rep.Class != ClassMetadata {
				t.Errorf("OnDenial Class = %v, want %v", rep.Class, ClassMetadata)
			}
			if rep.Addr != netip.MustParseAddr("169.254.169.254") {
				t.Errorf("OnDenial Addr = %v, want 169.254.169.254", rep.Addr)
			}
			if rep.Port != 80 {
				t.Errorf("OnDenial Port = %d, want 80", rep.Port)
			}
			if rep.Reason != ReasonClass {
				t.Errorf("OnDenial Reason = %v, want %v", rep.Reason, ReasonClass)
			}
		})
	}
}

// controlContext fails closed when the address is not a valid IP address and
// port, without calling OnDenial or the caller's control hooks, even in
// report-only mode.
func TestControlContextRejectsInvalidAddresses(t *testing.T) {
	invalid := []string{
		"not-an-ip:80",
		":80",
		"invalid",
		"169.254.169.254%:80",
		"[fe80::1%]:80",
		"169.254.169.254%x:99999",
	}
	modes := []struct {
		name       string
		reportOnly bool
	}{
		{name: "enforcing", reportOnly: false},
		{name: "report-only", reportOnly: true},
	}
	for _, mode := range modes {
		for _, address := range invalid {
			t.Run(mode.name+"/"+address, func(t *testing.T) {
				var denialRec denialRecorder
				var hookRec hookRecorder
				d := &net.Dialer{
					ControlContext: func(_ context.Context, network, addr string, _ syscall.RawConn) error {
						hookRec.record(network, addr)
						return nil
					},
				}
				opts := reportOnlyOpts(mode.reportOnly, WithTarget("https://93.184.216.34"), WithDialer(d), denialRec.option())
				p := mustPolicy(t, opts...)

				if _, vetoErr := p.veto(context.Background(), address); vetoErr == nil {
					t.Errorf("veto(%q) = _, nil, want an error", address)
				}

				err := p.controlContext()(context.Background(), "tcp", address, nil)
				if err == nil {
					t.Fatalf("controlContext(%q) = nil, want an error", address)
				}
				var dErr *Denial
				if errors.As(err, &dErr) {
					t.Errorf("controlContext(%q) = %v (*Denial), want non-Denial error", address, err)
				}
				denialRec.wantNone(t, fmt.Sprintf("controlContext(%q)", address))
				if got := hookRec.seen(); len(got) != 0 {
					t.Errorf("controlContext(%q) called caller hook with %q, want none", address, got)
				}
			})
		}
	}
}

// peerAddrPort extracts valid AddrPort values from zoned IPv4 and IPv4-mapped
// *net.TCPAddr values.
func TestPeerAddrPort(t *testing.T) {
	tests := []struct {
		name     string
		addr     net.Addr
		wantOK   bool
		wantAddr netip.Addr
		wantPort uint16
	}{
		{
			name:     "zoned IPv4-mapped TCPAddr",
			addr:     &net.TCPAddr{IP: net.ParseIP("::ffff:127.0.0.1"), Port: 80, Zone: "x"},
			wantOK:   true,
			wantAddr: netip.MustParseAddr("::ffff:127.0.0.1%x"),
			wantPort: 80,
		},
		{
			name:     "zoned 4-byte IPv4 TCPAddr",
			addr:     &net.TCPAddr{IP: net.IP{127, 0, 0, 1}, Port: 8080, Zone: "x"},
			wantOK:   true,
			wantAddr: netip.MustParseAddr("127.0.0.1"),
			wantPort: 8080,
		},
		{
			name:   "nil addr",
			addr:   nil,
			wantOK: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ap, ok := peerAddrPort(tt.addr)
			if ok != tt.wantOK {
				t.Fatalf("peerAddrPort(%v) ok = %v, want %v", tt.addr, ok, tt.wantOK)
			}
			if !ok {
				return
			}
			if ap.Addr() != tt.wantAddr {
				t.Errorf("peerAddrPort(%v) Addr = %v, want %v", tt.addr, ap.Addr(), tt.wantAddr)
			}
			if ap.Port() != tt.wantPort {
				t.Errorf("peerAddrPort(%v) Port = %d, want %d", tt.addr, ap.Port(), tt.wantPort)
			}
		})
	}
}

// A dial to a zoned IPv4-mapped loopback literal is blocked by ControlContext
// before connecting to the listener.
func TestDialContextDeniesZonedIPv4MappedLiteral(t *testing.T) {
	ln := listen(t, "127.0.0.1:0")
	port := ln.port(t)
	var rec denialRecorder
	p := mustPolicy(t, WithTarget("https://registry.example.com"), rec.option())
	address := hostPort("::ffff:127.0.0.1%x", port)
	desc := describeDial(address)

	conn, err := p.dialContext(context.Background(), "tcp", address)

	if conn != nil {
		conn.Close()
		t.Fatalf("%s returned a connection, want none", desc)
	}
	d := denial(t, desc, err)
	if got, want := d.Class, ClassLoopback; got != want {
		t.Errorf("%s denial Class = %v, want %v", desc, got, want)
	}
	if got, want := d.Addr, netip.MustParseAddr("127.0.0.1"); got != want {
		t.Errorf("%s denial Addr = %v, want %v", desc, got, want)
	}
	if got, want := d.Port, port; got != want {
		t.Errorf("%s denial Port = %d, want %d", desc, got, want)
	}
	rep := rec.only(t, desc)
	if rep.Class != ClassLoopback || rep.Addr != netip.MustParseAddr("127.0.0.1") || rep.Port != port {
		t.Errorf("%s OnDenial = %+v, want Loopback 127.0.0.1:%d", desc, rep, port)
	}
	if got := ln.accepted(t); len(got) != 0 {
		t.Errorf("%s: listener accepted %q, want none", desc, got)
	}
}
