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
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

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

// stubConn is a net.Conn that returns a fixed remote address and records
// Close calls.
type stubConn struct {
	net.Conn
	remote net.Addr
	closed atomic.Bool
}

func (c *stubConn) RemoteAddr() net.Addr { return c.remote }
func (c *stubConn) LocalAddr() net.Addr  { return nil }
func (c *stubConn) Close() error {
	c.closed.Store(true)
	return nil
}

// newStubConn returns a stubConn whose RemoteAddr is addr:443.
func newStubConn(addr netip.Addr) *stubConn {
	return &stubConn{
		remote: net.TCPAddrFromAddrPort(netip.AddrPortFrom(addr, 443)),
	}
}

// stubBody is an io.ReadCloser that records Close calls.
type stubBody struct {
	closed  atomic.Bool
	onClose func()
}

func (b *stubBody) Read([]byte) (int, error) { return 0, io.EOF }
func (b *stubBody) Close() error {
	if b.onClose != nil {
		b.onClose()
	}
	b.closed.Store(true)
	return nil
}

// recordTargetConnect finishes a target request to addr on p.
func recordTargetConnect(t *testing.T, p *Policy, addr string) {
	t.Helper()
	sc := newStubConn(netip.MustParseAddr(addr))
	wantResp := &http.Response{Body: http.NoBody}
	resp, err := p.finishTargetRequest(context.Background(), sc, wantResp)
	if err != nil {
		t.Errorf("finishTargetRequest(%s) = _, %v, want a response", addr, err)
	}
	if resp != wantResp || sc.closed.Load() {
		t.Errorf("finishTargetRequest(%s) = %v (closed=%v), want response and stubConn open", addr, resp, sc.closed.Load())
	}
}

// closedLoopbackPort returns a TCP port on 127.0.0.1 without a listener.
func closedLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf(`net.Listen("tcp4", "127.0.0.1:0") = _, %v, want a listening socket`, err)
	}
	addr := ln.Addr().String()
	ln.Close()
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		t.Fatalf("netip.ParseAddrPort(%q) = _, %v, want an address and port", addr, err)
	}
	return int(ap.Port())
}

// listenIPv4WithClosedIPv6 serves HTTP on 127.0.0.1 on a TCP port where ::1 is
// closed. It skips the test when IPv6 loopback is unavailable.
func listenIPv4WithClosedIPv6(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	if !usableIPv6Loopback(t) {
		t.Skip("no usable IPv6 loopback on this machine")
	}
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
		v6, err := net.Listen("tcp6", hostPort("::1", int(ap.Port())))
		if err != nil {
			v4.Close()
			continue
		}
		v6.Close()
		srv := httptest.NewUnstartedServer(handler)
		srv.Listener = v4
		srv.Start()
		t.Cleanup(srv.Close)
		return srv
	}
	t.Fatalf("listenIPv4WithClosedIPv6: every candidate port was busy on ::1 across 20 tries")
	return nil
}

// skipUnlessConnectSupported skips t when dialing dialHost cannot reach a
// listener on listenAddr or when the platform rewrites dialHost before
// ControlContext sees it.
func skipUnlessConnectSupported(t *testing.T, listenNet, listenAddr, dialNet, dialHost string) {
	t.Helper()
	ln, err := net.Listen(listenNet, listenAddr)
	if err != nil {
		t.Skipf("net.Listen(%q, %q) unsupported on this machine: %v", listenNet, listenAddr, err)
	}
	defer ln.Close()
	ap, err := netip.ParseAddrPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("netip.ParseAddrPort(%q) = _, %v, want an address and port", ln.Addr(), err)
	}
	wantAddr := netip.MustParseAddr(dialHost)
	var gotAddr netip.Addr
	d := net.Dialer{
		ControlContext: func(_ context.Context, _, address string, _ syscall.RawConn) error {
			if capAddr, parseErr := netip.ParseAddrPort(address); parseErr == nil {
				gotAddr = capAddr.Addr()
			}
			return nil
		},
	}
	conn, err := d.Dial(dialNet, hostPort(dialHost, int(ap.Port())))
	if err != nil {
		t.Skipf("connecting to %s unsupported on this machine: %v", dialHost, err)
	}
	conn.Close()
	if gotAddr != wantAddr {
		t.Skipf("dialing %s presented %v to ControlContext, want %v", dialHost, gotAddr, wantAddr)
	}
}

// listenDualLoopback serves HTTP on 127.0.0.1 and ::1 on the same TCP port
// until the test ends. It skips the test when IPv6 loopback is unavailable.
func listenDualLoopback(t *testing.T) int {
	t.Helper()
	if !usableIPv6Loopback(t) {
		t.Skip("no usable IPv6 loopback on this machine")
	}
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
		if err != nil {
			v4.Close()
			continue
		}
		srv := &http.Server{
			ReadHeaderTimeout: time.Second,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				io.WriteString(w, lastHopBody)
			}),
		}
		var wg sync.WaitGroup
		for _, ln := range []net.Listener{v4, v6} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_ = srv.Serve(ln)
			}()
		}
		t.Cleanup(func() {
			_ = srv.Close()
			wg.Wait()
		})
		return port
	}
	t.Fatalf("listenDualLoopback: every candidate port was busy on ::1 across 20 tries")
	return 0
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
func TestPolicyTargetRecordsClassOnFirstConnection(t *testing.T) {
	var hits hitCounter
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.hit()
		io.WriteString(w, lastHopBody)
	}))
	t.Cleanup(httpSrv.Close)
	port := serverPort(t, httpSrv)
	srv := newDNSServer(t, dnsScript{
		"registry.callscreen.test.": {{"127.0.0.1"}},
		"other.callscreen.test.":    {{"127.0.0.1"}},
	})
	p := mustPolicy(t, WithTarget("http://registry.callscreen.test."), WithDialer(&net.Dialer{Resolver: srv.resolver()}))
	rt, err := p.Wrap(&http.Transport{})
	if err != nil {
		t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
	}
	target := "http://" + hostPort("registry.callscreen.test.", port) + "/v2/"
	metadata := netip.MustParseAddr("169.254.169.254")
	other := "http://" + hostPort("other.callscreen.test.", port) + "/v2/"

	if d := p.check(nil, netip.MustParseAddr("127.0.0.2"), 443); d == nil {
		t.Fatalf("check(nil, 127.0.0.2, 443) before the target responded = nil, want a denial")
	}

	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v, want a request`, target, err)
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip(GET %s) = _, %v, want a response", target, err)
	}
	resp.Body.Close()

	if got, want := recordedClasses(p), bit(ClassLoopback); got != want {
		t.Errorf("RoundTrip(GET %s) connecting to 127.0.0.1 recorded %v, want %v", target, classesOf(got), classesOf(want))
	}
	if d := p.check(nil, metadata, 443); d == nil {
		t.Errorf("check(nil, %v, 443) after recording loopback = nil, want a denial", metadata)
	}

	otherReq, err := http.NewRequest("GET", other, nil)
	if err != nil {
		t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v, want a request`, other, err)
	}
	resp, err = rt.RoundTrip(otherReq)
	if err != nil {
		t.Fatalf("RoundTrip(GET %s) after the target recorded loopback = _, %v, want a response", other, err)
	}
	resp.Body.Close()

	hits.wantHits(t, "RoundTrip to target and other", "server", 2)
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

func TestPolicyTargetFailedConnectRecordsNothing(t *testing.T) {
	closedPort := closedLoopbackPort(t)
	ln := listen(t, "127.0.0.1:0")
	srv := newDNSServer(t, dnsScript{
		"registry.callscreen.test.": {{"127.0.0.1"}},
		"other.callscreen.test.":    {{"127.0.0.1"}},
	})
	p := mustPolicy(t, WithTarget("https://registry.callscreen.test."), WithDialer(&net.Dialer{Resolver: srv.resolver()}))
	target := hostPort("registry.callscreen.test.", closedPort)
	other := hostPort("other.callscreen.test.", ln.port(t))

	conn, err := p.dialContext(context.Background(), "tcp", target)

	if conn != nil {
		conn.Close()
		t.Fatalf(`dialContext("tcp", %q) on a closed port returned a connection, want none`, target)
	}
	if err == nil {
		t.Fatalf(`dialContext("tcp", %q) on a closed port = _, nil, want a connection error`, target)
	}
	var denied *Denial
	if errors.As(err, &denied) {
		t.Errorf(`dialContext("tcp", %q) on a closed port = _, %v, want an error that is not a *Denial`, target, err)
	}
	if got := recordedClasses(p); got != 0 {
		t.Errorf(`dialContext("tcp", %q) on a closed port recorded %v, want nothing`, target, classesOf(got))
	}

	conn, err = p.dialContext(context.Background(), "tcp", other)

	if conn != nil {
		conn.Close()
		t.Fatalf(`dialContext("tcp", %q) after a failed target connect returned a connection, want none`, other)
	}
	d := denial(t, `dialContext("tcp", "`+other+`") after a failed target connect`, err)
	if got, want := d.Reason, ReasonClass; got != want {
		t.Errorf(`dialContext("tcp", %q) denial reason = %v, want %v`, other, got, want)
	}
	if got, want := d.Class, ClassLoopback; got != want {
		t.Errorf(`dialContext("tcp", %q) denial Class = %v, want %v`, other, got, want)
	}
	if got := ln.accepted(t); len(got) != 0 {
		t.Errorf(`dialContext("tcp", %q): the listener accepted connections from %q, want none`, other, got)
	}
}

// RFC 6724 rule 8 sorts 127.0.0.1 ahead of 10.0.0.1.
func TestPolicyTargetFallsBackAcrossClassesAfterFailedConnect(t *testing.T) {
	closedPort := closedLoopbackPort(t)
	srv := newDNSServer(t, dnsScript{"registry.callscreen.test.": {{"127.0.0.1", "10.0.0.1"}}})
	var rec hookRecorder
	d := &net.Dialer{
		Resolver: srv.resolver(),
		ControlContext: func(_ context.Context, network, address string, _ syscall.RawConn) error {
			rec.record(network, address)
			ap, err := netip.ParseAddrPort(address)
			if err == nil && ap.Addr() == netip.MustParseAddr("127.0.0.1") {
				return nil
			}
			return errStopDial
		},
	}
	p := mustPolicy(t, WithTarget("https://registry.callscreen.test."), WithDialer(d))
	target := hostPort("registry.callscreen.test.", closedPort)
	desc := `dialContext("tcp", "` + target + `") resolving to [127.0.0.1 10.0.0.1]`

	conn, err := p.dialContext(context.Background(), "tcp", target)

	if conn != nil {
		conn.Close()
		t.Fatalf("%s returned a connection, want none", desc)
	}
	if err == nil {
		t.Fatalf("%s = _, nil, want an error", desc)
	}
	want := []string{
		"tcp4 " + hostPort("127.0.0.1", closedPort),
		"tcp4 " + hostPort("10.0.0.1", closedPort),
	}
	if got := rec.seen(); !slices.Equal(got, want) {
		t.Errorf("%s called the caller's ControlContext with %q, want %q", desc, got, want)
	}
	if got := recordedClasses(p); got != 0 {
		t.Errorf("%s recorded %v, want nothing", desc, classesOf(got))
	}
}

func TestPolicyTargetDualStackFallbackRecordsConnectedAddress(t *testing.T) {
	var hits hitCounter
	var localAddr atomic.Value
	httpSrv := listenIPv4WithClosedIPv6(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.hit()
		if addr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
			localAddr.Store(addr.String())
		}
		io.WriteString(w, lastHopBody)
	}))
	port := serverPort(t, httpSrv)
	srv := newDNSServer(t, dnsScript{"registry.callscreen.test.": {{"::1", "127.0.0.1"}}})
	p := mustPolicy(t, WithTarget("http://registry.callscreen.test."), WithDialer(&net.Dialer{Resolver: srv.resolver()}))
	rt, err := p.Wrap(&http.Transport{})
	if err != nil {
		t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
	}
	target := "http://" + hostPort("registry.callscreen.test.", port) + "/v2/"
	desc := "RoundTrip(GET " + target + ") resolving to [::1 127.0.0.1]"
	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v, want a request`, target, err)
	}

	resp, err := rt.RoundTrip(req)

	if err != nil {
		t.Fatalf("%s = _, %v, want a response on 127.0.0.1", desc, err)
	}
	resp.Body.Close()
	if got, want := localAddr.Load(), hostPort("127.0.0.1", port); got != want {
		t.Errorf("%s connected to %q, want %q", desc, got, want)
	}
	hits.wantHits(t, desc, "server", 1)
	if got, want := recordedClasses(p), bit(ClassLoopback); got != want {
		t.Errorf("%s recorded %v, want %v", desc, classesOf(got), classesOf(want))
	}
}

// The second dial's answer is outside the permitted classes and must fail the
// address class rule.
func TestPolicyTargetLaterResolutionEntirelyOutsideRecordedClassesDenied(t *testing.T) {
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, lastHopBody)
	}))
	t.Cleanup(httpSrv.Close)
	port := serverPort(t, httpSrv)
	srv := newDNSServer(t, dnsScript{
		"registry.callscreen.test.": {
			{"127.0.0.1"},
			{"169.254.169.254"},
		},
	})
	var rec hookRecorder
	d := &net.Dialer{
		Resolver: srv.resolver(),
		ControlContext: func(_ context.Context, network, address string, _ syscall.RawConn) error {
			rec.record(network, address)
			ap, err := netip.ParseAddrPort(address)
			if err == nil && ap.Addr() == netip.MustParseAddr("127.0.0.1") {
				return nil
			}
			return errStopDial
		},
	}
	p := mustPolicy(t, WithTarget("http://registry.callscreen.test."), WithDialer(d))
	rt, err := p.Wrap(&http.Transport{DisableKeepAlives: true})
	if err != nil {
		t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
	}
	target := "http://" + hostPort("registry.callscreen.test.", port) + "/v2/"

	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v, want a request`, target, err)
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip(GET %s) = _, %v, want a response", target, err)
	}
	resp.Body.Close()

	req2, err := http.NewRequest("GET", target, nil)
	if err != nil {
		t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v, want a request`, target, err)
	}
	resp, err = rt.RoundTrip(req2)

	if resp != nil {
		resp.Body.Close()
		t.Fatalf("RoundTrip(GET %s) resolving to [169.254.169.254] after recording loopback returned a response, want none", target)
	}
	denied := denial(t, "RoundTrip(GET "+target+") resolving entirely outside its recorded classes", err)
	if got, want := denied.Reason, ReasonClass; got != want {
		t.Errorf("RoundTrip(GET %s) resolving to [169.254.169.254] after recording loopback denial reason = %v, want %v", target, got, want)
	}
	if got, want := denied.Addr, netip.MustParseAddr("169.254.169.254"); got != want {
		t.Errorf("RoundTrip(GET %s) resolving to [169.254.169.254] after recording loopback denial Addr = %v, want %v", target, got, want)
	}
	if got, want := denied.Class, ClassMetadata; got != want {
		t.Errorf("RoundTrip(GET %s) resolving to [169.254.169.254] after recording loopback denial Class = %v, want %v", target, got, want)
	}
	wantHook := []string{"tcp4 " + hostPort("127.0.0.1", port)}
	if got := rec.seen(); !slices.Equal(got, wantHook) {
		t.Errorf("RoundTrip(GET %s) called the caller's ControlContext with %q, want %q", target, got, wantHook)
	}
	if got, want := recordedClasses(p), bit(ClassLoopback); got != want {
		t.Errorf("RoundTrip(GET %s) resolving to [169.254.169.254] after recording loopback: recorded classes = %v, want %v", target, classesOf(got), classesOf(want))
	}
}

func TestPolicyTargetFailedFirstResolutionRecordsNothing(t *testing.T) {
	var hits hitCounter
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.hit()
		io.WriteString(w, lastHopBody)
	}))
	t.Cleanup(httpSrv.Close)
	port := serverPort(t, httpSrv)
	srv := newDNSServer(t, dnsScript{
		"registry.callscreen.test.": {{}, {"127.0.0.1"}},
	})
	p := mustPolicy(t, WithTarget("http://registry.callscreen.test."), WithDialer(&net.Dialer{Resolver: srv.resolver()}))
	rt, err := p.Wrap(&http.Transport{})
	if err != nil {
		t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
	}
	target := "http://" + hostPort("registry.callscreen.test.", port) + "/v2/"

	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v, want a request`, target, err)
	}
	resp, err := rt.RoundTrip(req)

	if resp != nil {
		resp.Body.Close()
		t.Fatalf("RoundTrip(GET %s) on an empty answer returned a response, want none", target)
	}
	if err == nil {
		t.Fatalf("RoundTrip(GET %s) on an empty answer = _, nil, want the resolution error", target)
	}
	var d *Denial
	if errors.As(err, &d) {
		t.Errorf("RoundTrip(GET %s) on an empty answer = _, %v, want an error that is not a *Denial", target, err)
	}
	if got := recordedClasses(p); got != 0 {
		t.Errorf("RoundTrip(GET %s) on an empty answer recorded %v, want nothing", target, classesOf(got))
	}

	req2, err := http.NewRequest("GET", target, nil)
	if err != nil {
		t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v, want a request`, target, err)
	}
	resp, err = rt.RoundTrip(req2)

	if err != nil {
		t.Fatalf("RoundTrip(GET %s) after a failed first resolution = _, %v, want a response", target, err)
	}
	resp.Body.Close()
	hits.wantHits(t, "RoundTrip(GET "+target+") after a failed first resolution", "server", 1)
	if got, want := recordedClasses(p), bit(ClassLoopback); got != want {
		t.Errorf("RoundTrip(GET %s) after a failed first resolution recorded %v, want %v", target, classesOf(got), classesOf(want))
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
		{"same rooted name", "https://registry.example.com.", "registry.example.com.", true},
		{"rooted ascii case", "https://registry.example.com.", "Registry.Example.COM.", true},
		{"rooted target in mixed case", "https://Registry.Example.COM.", "registry.example.com.", true},
		{"trailing dot on the host", "https://registry.example.com", "registry.example.com.", false},
		{"trailing dot on the target", "https://registry.example.com.", "registry.example.com", false},
		{"port on the target", "https://registry.example.com:5000", "registry.example.com", true},
		{"port on rooted target", "https://registry.example.com.:5000", "registry.example.com.", true},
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
		{"unicode rooted target against rooted punycode", "https://münchen.example.com.", "xn--mnchen-3ya.example.com.", true},
		{"unicode rooted target against unrooted punycode", "https://münchen.example.com.", "xn--mnchen-3ya.example.com", false},
		{"unicode unrooted target against rooted punycode", "https://münchen.example.com", "xn--mnchen-3ya.example.com.", false},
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

func TestPolicyTargetTrailingDotSpellingCannotEstablishBaseline(t *testing.T) {
	tests := []struct {
		name      string
		target    string
		alternate string
		matching  string
	}{
		{
			name:      "unrooted target rejects rooted spelling",
			target:    "http://registry.callscreen.test",
			alternate: "registry.callscreen.test.",
			matching:  "registry.callscreen.test",
		},
		{
			name:      "rooted target rejects unrooted spelling",
			target:    "http://registry.callscreen.test.",
			alternate: "registry.callscreen.test",
			matching:  "registry.callscreen.test.",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var hits hitCounter
			httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				hits.hit()
				io.WriteString(w, lastHopBody)
			}))
			t.Cleanup(httpSrv.Close)
			port := serverPort(t, httpSrv)
			srv := newDNSServer(t, dnsScript{
				"registry.callscreen.test.": {{"127.0.0.1"}},
			})
			p := mustPolicy(t, WithTarget(tt.target), WithDialer(&net.Dialer{Resolver: srv.resolver()}))
			rt, err := p.Wrap(&http.Transport{})
			if err != nil {
				t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
			}

			altURL := "http://" + hostPort(tt.alternate, port) + "/v2/"
			altReq, err := http.NewRequest("GET", altURL, nil)
			if err != nil {
				t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v, want a request`, altURL, err)
			}
			resp, err := rt.RoundTrip(altReq)
			if resp != nil {
				resp.Body.Close()
				t.Fatalf("RoundTrip(GET %s) with target %q returned a response, want a denial", altURL, tt.target)
			}
			d := denial(t, "RoundTrip(GET "+altURL+") with target "+tt.target, err)
			if got, want := d.Reason, ReasonClass; got != want {
				t.Errorf("RoundTrip(GET %s) denial reason = %v, want %v", altURL, got, want)
			}
			if got, want := d.Class, ClassLoopback; got != want {
				t.Errorf("RoundTrip(GET %s) denial Class = %v, want %v", altURL, got, want)
			}
			if got := recordedClasses(p); got != 0 {
				t.Errorf("RoundTrip(GET %s) recorded %v, want nothing", altURL, classesOf(got))
			}
			hits.wantHits(t, "RoundTrip to alternate spelling", "server", 0)

			matchURL := "http://" + hostPort(tt.matching, port) + "/v2/"
			matchReq, err := http.NewRequest("GET", matchURL, nil)
			if err != nil {
				t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v, want a request`, matchURL, err)
			}
			resp, err = rt.RoundTrip(matchReq)
			if err != nil {
				t.Fatalf("RoundTrip(GET %s) with target %q = _, %v, want a response", matchURL, tt.target, err)
			}
			resp.Body.Close()
			if got, want := recordedClasses(p), bit(ClassLoopback); got != want {
				t.Errorf("RoundTrip(GET %s) recorded %v, want %v", matchURL, classesOf(got), classesOf(want))
			}
			hits.wantHits(t, "RoundTrip to matching spelling", "server", 1)
		})
	}
}

// Each goroutine finishes a request to an address of a different class after
// the start channel closes. Exactly one address must supply the recorded class.
func TestPolicyFinishTargetRequestRecordsOnceUnderConcurrentCalls(t *testing.T) {
	var zero Policy
	zeroConn := newStubConn(netip.MustParseAddr("127.0.0.1"))
	var connClosedBeforeBody atomic.Bool
	zeroBody := &stubBody{
		onClose: func() {
			connClosedBeforeBody.Store(zeroConn.closed.Load())
		},
	}
	resp, err := zero.finishTargetRequest(context.Background(), zeroConn, &http.Response{Body: zeroBody})
	if resp != nil || !zeroBody.closed.Load() || !zeroConn.closed.Load() {
		t.Fatalf("finishTargetRequest(127.0.0.1) on a zero Policy = %v (bodyClosed=%v, connClosed=%v), want nil and both closed",
			resp, zeroBody.closed.Load(), zeroConn.closed.Load())
	}
	if !connClosedBeforeBody.Load() {
		t.Fatalf("finishTargetRequest(127.0.0.1) on a zero Policy closed resp.Body before closing conn")
	}
	if got, want := denial(t, "finishTargetRequest(127.0.0.1) on a zero Policy", err).Reason, ReasonClass; got != want {
		t.Fatalf("finishTargetRequest(127.0.0.1) on a zero Policy denial reason = %v, want %v", got, want)
	}
	if got := recordedClasses(&zero); got != 0 {
		t.Fatalf("finishTargetRequest(127.0.0.1) on a zero Policy recorded %v, want nothing", classesOf(got))
	}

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
	{
		body := &stubBody{}
		wantResp := &http.Response{Body: body}
		gotResp, gotErr := p.finishTargetRequest(context.Background(), nil, wantResp)
		var d *Denial
		if gotResp != nil || gotErr == nil || errors.As(gotErr, &d) || !body.closed.Load() {
			t.Fatalf("finishTargetRequest(conn=nil) = (%v, %v) (bodyClosed=%v), want (nil, non-Denial error) and body closed",
				gotResp, gotErr, body.closed.Load())
		}
		if got := recordedClasses(p); got != 0 {
			t.Fatalf("finishTargetRequest(conn=nil) recorded %v, want nothing", classesOf(got))
		}
	}
	for _, remote := range []net.Addr{nil, &net.UnixAddr{Name: "sock", Net: "unix"}} {
		sc := &stubConn{remote: remote}
		var closedBeforeBody atomic.Bool
		body := &stubBody{
			onClose: func() {
				closedBeforeBody.Store(sc.closed.Load())
			},
		}
		wantResp := &http.Response{Body: body}
		gotResp, gotErr := p.finishTargetRequest(context.Background(), sc, wantResp)
		var d *Denial
		if gotResp != nil || gotErr == nil || errors.As(gotErr, &d) || !sc.closed.Load() || !body.closed.Load() {
			t.Fatalf("finishTargetRequest(remote=%v) = (%v, %v) (connClosed=%v, bodyClosed=%v), want (nil, non-Denial error) and both closed",
				remote, gotResp, gotErr, sc.closed.Load(), body.closed.Load())
		}
		if !closedBeforeBody.Load() {
			t.Fatalf("finishTargetRequest(remote=%v) closed resp.Body before closing conn", remote)
		}
		if got := recordedClasses(p); got != 0 {
			t.Fatalf("finishTargetRequest(remote=%v) recorded %v, want nothing", remote, classesOf(got))
		}
	}
	rp := mustPolicy(t, WithTarget("https://registry.callscreen.test."), ReportOnly())
	{
		body := &stubBody{}
		wantResp := &http.Response{Body: body}
		gotResp, gotErr := rp.finishTargetRequest(context.Background(), nil, wantResp)
		if gotErr != nil || gotResp != wantResp || body.closed.Load() {
			t.Fatalf("report-only finishTargetRequest(conn=nil) = (%v, %v) (bodyClosed=%v), want (resp, nil) and open",
				gotResp, gotErr, body.closed.Load())
		}
		if got := recordedClasses(rp); got != 0 {
			t.Fatalf("report-only finishTargetRequest(conn=nil) recorded %v, want nothing", classesOf(got))
		}
	}
	for _, remote := range []net.Addr{nil, &net.UnixAddr{Name: "sock", Net: "unix"}} {
		sc := &stubConn{remote: remote}
		body := &stubBody{}
		wantResp := &http.Response{Body: body}
		gotResp, gotErr := rp.finishTargetRequest(context.Background(), sc, wantResp)
		if gotErr != nil || gotResp != wantResp || sc.closed.Load() || body.closed.Load() {
			t.Fatalf("report-only finishTargetRequest(remote=%v) = (%v, %v) (connClosed=%v, bodyClosed=%v), want (resp, nil) and open",
				remote, gotResp, gotErr, sc.closed.Load(), body.closed.Load())
		}
		if got := recordedClasses(rp); got != 0 {
			t.Fatalf("report-only finishTargetRequest(remote=%v) recorded %v, want nothing", remote, classesOf(got))
		}
	}

	resps := make([]*http.Response, len(addrs))
	wantResps := make([]*http.Response, len(addrs))
	errs := make([]error, len(addrs))
	stubs := make([]*stubConn, len(addrs))
	bodies := make([]*stubBody, len(addrs))
	var classes classSet
	for i, raw := range addrs {
		addr := netip.MustParseAddr(raw)
		classes |= bit(Classify(addr))
		stubs[i] = newStubConn(addr)
		bodies[i] = &stubBody{}
		wantResps[i] = &http.Response{Body: bodies[i]}
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, raw := range addrs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			addr := netip.MustParseAddr(raw)
			tc := &targetConn{Conn: stubs[i], dialAddr: addr}
			<-start
			resps[i], errs[i] = p.finishTargetRequest(context.Background(), tc, wantResps[i])
		}()
	}

	close(start)
	wg.Wait()

	got := recordedClasses(p)
	if len(classesOf(got)) != 1 || got&classes != got {
		t.Fatalf("%d concurrent finishTargetRequest calls, one address each from %v, recorded %v, want the class of exactly one of them", len(addrs), addrs, classesOf(got))
	}
	perm := bit(ClassPublic) | got
	for i, raw := range addrs {
		addr := netip.MustParseAddr(raw)
		class := Classify(addr)
		if perm.has(class) {
			if errs[i] != nil {
				t.Errorf("finishTargetRequest(%s) with permitted %v = _, %v, want a response", raw, classesOf(perm), errs[i])
			}
			if resps[i] != wantResps[i] || stubs[i].closed.Load() || bodies[i].closed.Load() {
				t.Errorf("finishTargetRequest(%s) with permitted %v = %v (connClosed=%v, bodyClosed=%v), want response and conn open",
					raw, classesOf(perm), resps[i], stubs[i].closed.Load(), bodies[i].closed.Load())
			}
		} else {
			if resps[i] != nil || !stubs[i].closed.Load() || !bodies[i].closed.Load() {
				t.Errorf("finishTargetRequest(%s) with permitted %v = %v (connClosed=%v, bodyClosed=%v), want nil and both closed",
					raw, classesOf(perm), resps[i], stubs[i].closed.Load(), bodies[i].closed.Load())
			}
			d := denial(t, "finishTargetRequest("+raw+")", errs[i])
			if d.Reason != ReasonClass || d.Class != class || d.Addr != addr {
				t.Errorf("finishTargetRequest(%s) denial = {Addr:%v Class:%v Reason:%v}, want {Addr:%v Class:%v Reason:%v}", raw, d.Addr, d.Class, d.Reason, addr, class, ReasonClass)
			}
		}
	}
}

// The requests use different capitalization to prevent net.Resolver from
// combining concurrent lookups. isTarget treats both names as the same target.
func TestPolicyTargetRecordsOnceUnderConcurrentDials(t *testing.T) {
	const host = "registry.callscreen.test."
	spellings := []string{"registry.callscreen.test.", "Registry.Callscreen.Test."}
	var hits hitCounter
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.hit()
		io.WriteString(w, lastHopBody)
	}))
	t.Cleanup(httpSrv.Close)
	port := serverPort(t, httpSrv)
	srv := newDNSServer(t, dnsScript{
		host: {{"127.0.0.1"}},
	})
	p := mustPolicy(t, WithTarget("http://"+host), WithDialer(&net.Dialer{Resolver: srv.resolver()}))
	rt, err := p.Wrap(&http.Transport{DisableKeepAlives: true})
	if err != nil {
		t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
	}
	errs := make([]error, len(spellings))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, spelling := range spellings {
		wg.Add(1)
		go func() {
			defer wg.Done()
			target := "http://" + hostPort(spelling, port) + "/v2/"
			req, err := http.NewRequest("GET", target, nil)
			if err != nil {
				errs[i] = err
				return
			}
			<-start
			resp, err := rt.RoundTrip(req)
			if resp != nil {
				resp.Body.Close()
			}
			errs[i] = err
		}()
	}

	close(start)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Errorf("concurrent request %d (%q) = _, %v, want a response", i, spellings[i], err)
		}
	}
	hits.wantHits(t, "concurrent requests to target", "server", len(spellings))
	if got, want := recordedClasses(p), bit(ClassLoopback); got != want {
		t.Errorf("%d concurrent requests to %v recorded %v, want %v",
			len(spellings), spellings, classesOf(got), classesOf(want))
	}
}

func TestPolicyTargetConcurrentDialClassRace(t *testing.T) {
	tests := []struct {
		name       string
		answer     string
		reportOnly bool
	}{
		{name: "enforcing", answer: "127.0.0.1", reportOnly: false},
		{name: "report-only", answer: "127.0.0.1", reportOnly: true},
		{name: "enforcing unspecified", answer: "0.0.0.0", reportOnly: false},
		{name: "report-only unspecified", answer: "0.0.0.0", reportOnly: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.answer == "0.0.0.0" {
				skipUnlessConnectSupported(t, "tcp4", "127.0.0.1:0", "tcp4", "0.0.0.0")
			}
			httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				io.WriteString(w, lastHopBody)
			}))
			t.Cleanup(httpSrv.Close)
			port := serverPort(t, httpSrv)
			srv := newDNSServer(t, dnsScript{"registry.callscreen.test.": {{tt.answer}}})
			entered := make(chan struct{})
			release := make(chan struct{})
			var once sync.Once
			d := &net.Dialer{
				Resolver: srv.resolver(),
				ControlContext: func(context.Context, string, string, syscall.RawConn) error {
					once.Do(func() { close(entered) })
					<-release
					return nil
				},
			}
			var p *Policy
			var rec denialRecorder
			onDenial := OnDenial(func(ctx context.Context, denied *Denial) {
				p.permitted()
				rec.mu.Lock()
				rec.denials = append(rec.denials, denied)
				rec.contexts = append(rec.contexts, ctx)
				rec.mu.Unlock()
			})
			p = mustPolicy(t, reportOnlyOpts(tt.reportOnly,
				WithTarget("http://registry.callscreen.test."),
				WithDialer(d),
				onDenial,
			)...)
			rt, err := p.Wrap(&http.Transport{})
			if err != nil {
				t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
			}
			target := "http://" + hostPort("registry.callscreen.test.", port) + "/v2/"
			desc := "RoundTrip(GET " + target + ") resolving to " + tt.answer + " after concurrent private recording, " + tt.name

			type rtResult struct {
				resp *http.Response
				err  error
			}
			resCh := make(chan rtResult, 1)
			go func() {
				req, err := http.NewRequest("GET", target, nil)
				if err != nil {
					resCh <- rtResult{err: err}
					return
				}
				resp, err := rt.RoundTrip(req)
				resCh <- rtResult{resp: resp, err: err}
			}()

			<-entered
			if got := recordedClasses(p); got != 0 {
				close(release)
				res := <-resCh
				if res.resp != nil {
					res.resp.Body.Close()
				}
				t.Fatalf("%s recorded %v before response completed, want nothing", desc, classesOf(got))
			}
			recordTargetConnect(t, p, "10.0.0.1")
			close(release)

			res := <-resCh
			wantAddr := netip.MustParseAddr(tt.answer)
			if tt.reportOnly {
				if res.err != nil {
					t.Fatalf("%s = _, %v, want a response", desc, res.err)
				}
				if res.resp == nil {
					t.Fatalf("%s returned a nil response without an error, want a response", desc)
				}
				res.resp.Body.Close()
			} else {
				if res.resp != nil {
					res.resp.Body.Close()
					t.Fatalf("%s returned a response, want none", desc)
				}
				gotDenial := denial(t, desc, res.err)
				if got, want := gotDenial.Addr, wantAddr; got != want {
					t.Errorf("%s denial Addr = %v, want %v", desc, got, want)
				}
				if got, want := gotDenial.Port, port; got != want {
					t.Errorf("%s denial Port = %d, want %d", desc, got, want)
				}
				if got, want := gotDenial.Class, ClassLoopback; got != want {
					t.Errorf("%s denial Class = %v, want %v", desc, got, want)
				}
				if got, want := gotDenial.Reason, ReasonClass; got != want {
					t.Errorf("%s denial Reason = %v, want %v", desc, got, want)
				}
			}
			cbDenial := rec.only(t, desc)
			if got, want := cbDenial.Addr, wantAddr; got != want {
				t.Errorf("%s OnDenial Addr = %v, want %v", desc, got, want)
			}
			if got, want := cbDenial.Port, port; got != want {
				t.Errorf("%s OnDenial Port = %d, want %d", desc, got, want)
			}
			if got, want := cbDenial.Class, ClassLoopback; got != want {
				t.Errorf("%s OnDenial Class = %v, want %v", desc, got, want)
			}
			if got, want := cbDenial.Reason, ReasonClass; got != want {
				t.Errorf("%s OnDenial Reason = %v, want %v", desc, got, want)
			}
			if got, want := recordedClasses(p), bit(ClassPrivate); got != want {
				t.Errorf("%s recorded %v, want %v", desc, classesOf(got), classesOf(want))
			}
		})
	}
}

func TestPolicyTargetHappyEyeballsConcurrentClassRace(t *testing.T) {
	for _, reportOnly := range []bool{false, true} {
		mode := "enforcing"
		if reportOnly {
			mode = "report-only"
		}

		// :: passes veto while recorded is empty and waits in ControlContext.
		// The IPv4 fallback then records ClassPrivate on the first 0.0.0.0
		// candidate and checks the second in veto.
		t.Run("unspecified cross-family, "+mode, func(t *testing.T) {
			port := listenDualLoopback(t)
			skipUnlessConnectSupported(t, "tcp4", "127.0.0.1:0", "tcp4", "0.0.0.0")
			skipUnlessConnectSupported(t, "tcp6", "[::1]:0", "tcp6", "::")
			srv := newDNSServer(t, dnsScript{
				"registry.callscreen.test.": {{"::", "0.0.0.0", "0.0.0.0"}},
			})

			var p *Policy
			var rec denialRecorder
			v6Entered := make(chan struct{})
			v4Checked := make(chan struct{})
			var v4Once sync.Once
			var mu sync.Mutex
			var v4Calls int

			d := &net.Dialer{
				Resolver:      srv.resolver(),
				FallbackDelay: time.Millisecond,
				ControlContext: func(_ context.Context, _, address string, _ syscall.RawConn) error {
					ap, err := netip.ParseAddrPort(address)
					if err != nil {
						return err
					}
					if ap.Addr() == netip.MustParseAddr("::") {
						close(v6Entered)
						<-v4Checked
						return nil
					}
					mu.Lock()
					v4Calls++
					n := v4Calls
					mu.Unlock()
					if n == 1 {
						<-v6Entered
						recordTargetConnect(t, p, "10.0.0.1")
					}
					return errStopDial
				},
			}
			onDenial := OnDenial(func(ctx context.Context, denied *Denial) {
				p.permitted()
				rec.mu.Lock()
				rec.denials = append(rec.denials, denied)
				rec.contexts = append(rec.contexts, ctx)
				rec.mu.Unlock()
				if denied.Addr == netip.MustParseAddr("0.0.0.0") {
					v4Once.Do(func() { close(v4Checked) })
				}
			})
			p = mustPolicy(t, reportOnlyOpts(reportOnly,
				WithTarget("http://registry.callscreen.test."),
				WithDialer(d),
				onDenial,
			)...)
			rt, err := p.Wrap(&http.Transport{})
			if err != nil {
				t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
			}
			target := "http://" + hostPort("registry.callscreen.test.", port) + "/v2/"
			desc := "RoundTrip(GET " + target + ") on [:: 0.0.0.0 0.0.0.0], " + mode
			wantPrimary := netip.MustParseAddr("::")
			req, err := http.NewRequest("GET", target, nil)
			if err != nil {
				t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v, want a request`, target, err)
			}

			resp, err := rt.RoundTrip(req)

			if reportOnly {
				if err != nil {
					t.Fatalf("%s = _, %v, want a response", desc, err)
				}
				resp.Body.Close()
			} else {
				if resp != nil {
					resp.Body.Close()
					t.Fatalf("%s returned a response, want none", desc)
				}
				gotDenial := denial(t, desc, err)
				if got, want := gotDenial.Addr, wantPrimary; got != want {
					t.Errorf("%s denial Addr = %v, want %v", desc, got, want)
				}
				if got, want := gotDenial.Reason, ReasonClass; got != want {
					t.Errorf("%s denial Reason = %v, want %v", desc, got, want)
				}
			}
			// OnDenial receives the veto denial on the second 0.0.0.0, then the
			// finishTargetRequest denial on ::.
			rec.wantReasons(t, desc, ReasonClass, ReasonClass)
			if got := rec.all(); len(got) == 2 {
				if got[1].Addr != wantPrimary {
					t.Errorf("%s post-response OnDenial Addr = %v, want %v", desc, got[1].Addr, wantPrimary)
				}
			}
		})

		// 127.0.0.1 passes veto while recorded is empty and waits in
		// ControlContext. The IPv6 dial then records ClassPrivate on ::1 and
		// checks 64:ff9b::7f00:1 in veto.
		t.Run("embedded-IPv4 cross-family, "+mode, func(t *testing.T) {
			if !usableIPv6Loopback(t) {
				t.Skip("no usable IPv6 loopback on this machine")
			}
			httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				io.WriteString(w, lastHopBody)
			}))
			t.Cleanup(httpSrv.Close)
			port := serverPort(t, httpSrv)
			srv := newDNSServer(t, dnsScript{
				"registry.callscreen.test.": {{"::1", "64:ff9b::7f00:1", "127.0.0.1"}},
			})

			var p *Policy
			var rec denialRecorder
			v4Entered := make(chan struct{})
			v6Checked := make(chan struct{})
			var v6Once sync.Once

			d := &net.Dialer{
				Resolver:      srv.resolver(),
				FallbackDelay: time.Millisecond,
				ControlContext: func(_ context.Context, _, address string, _ syscall.RawConn) error {
					ap, err := netip.ParseAddrPort(address)
					if err != nil {
						return err
					}
					switch ap.Addr() {
					case netip.MustParseAddr("127.0.0.1"):
						close(v4Entered)
						<-v6Checked
						return nil
					case netip.MustParseAddr("::1"):
						<-v4Entered
						recordTargetConnect(t, p, "10.0.0.1")
						return errStopDial
					default:
						return errStopDial
					}
				},
			}
			onDenial := OnDenial(func(ctx context.Context, denied *Denial) {
				p.permitted()
				rec.mu.Lock()
				rec.denials = append(rec.denials, denied)
				rec.contexts = append(rec.contexts, ctx)
				rec.mu.Unlock()
				if denied.Addr == netip.MustParseAddr("64:ff9b::7f00:1") {
					v6Once.Do(func() { close(v6Checked) })
				}
			})
			p = mustPolicy(t, reportOnlyOpts(reportOnly,
				WithTarget("http://registry.callscreen.test."),
				WithDialer(d),
				onDenial,
			)...)
			rt, err := p.Wrap(&http.Transport{})
			if err != nil {
				t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
			}
			target := "http://" + hostPort("registry.callscreen.test.", port) + "/v2/"
			desc := "RoundTrip(GET " + target + ") on [::1 64:ff9b::7f00:1 127.0.0.1], " + mode
			req, err := http.NewRequest("GET", target, nil)
			if err != nil {
				t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v, want a request`, target, err)
			}

			resp, err := rt.RoundTrip(req)

			if reportOnly {
				if err != nil {
					t.Fatalf("%s = _, %v, want a response", desc, err)
				}
				resp.Body.Close()
			} else {
				if resp != nil {
					resp.Body.Close()
					t.Fatalf("%s returned a response, want none", desc)
				}
				gotDenial := denial(t, desc, err)
				if got, want := gotDenial.Addr, netip.MustParseAddr("127.0.0.1"); got != want {
					t.Errorf("%s denial Addr = %v, want %v", desc, got, want)
				}
				if got, want := gotDenial.Reason, ReasonClass; got != want {
					t.Errorf("%s denial Reason = %v, want %v", desc, got, want)
				}
			}
			rec.wantReasons(t, desc, ReasonClass, ReasonClass)
			if got := rec.all(); len(got) == 2 {
				if want := netip.MustParseAddr("127.0.0.1"); got[1].Addr != want {
					t.Errorf("%s post-response OnDenial Addr = %v, want %v", desc, got[1].Addr, want)
				}
			}
		})
	}
}

// listenRawTCP starts a TCP listener on 127.0.0.1:0 that writes payload (if
// non-empty) and closes each accepted connection.
func listenRawTCP(t *testing.T, payload string) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf(`net.Listen("tcp4", "127.0.0.1:0") = _, %v, want a listening socket`, err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			if payload != "" {
				var buf [4096]byte
				_, _ = conn.Read(buf[:])
				_, _ = io.WriteString(conn, payload)
			}
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	ap, err := netip.ParseAddrPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("netip.ParseAddrPort(%q) = _, %v, want an address and port", ln.Addr(), err)
	}
	return int(ap.Port())
}

// newHTTP2Destination starts an HTTPS server offering HTTP/2 with a certificate
// valid only for name and returns the server and a TLSClientConfig trusting it.
func newHTTP2Destination(t *testing.T, name string, handler http.Handler) (*httptest.Server, *tls.Config) {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{nameCert(t, name)},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	tr, ok := srv.Client().Transport.(*http.Transport)
	if !ok {
		t.Fatalf("srv.Client().Transport is %T, want an *http.Transport", srv.Client().Transport)
	}
	return srv, tr.TLSClientConfig.Clone()
}

func TestPolicyTargetTLSFailureRecordsNothing(t *testing.T) {
	t.Run("wrong-hostname cert", func(t *testing.T) {
		dest := newTLSDestination(t, "wrong.callscreen.test", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			io.WriteString(w, lastHopBody)
		}))
		var otherHits hitCounter
		otherSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			otherHits.hit()
			io.WriteString(w, lastHopBody)
		}))
		t.Cleanup(otherSrv.Close)
		srv := newDNSServer(t, dnsScript{
			"registry.callscreen.test.": {{"127.0.0.1"}},
			"other.callscreen.test.":    {{"127.0.0.1"}},
		})
		p := mustPolicy(t, WithTarget("https://registry.callscreen.test."), WithDialer(&net.Dialer{Resolver: srv.resolver()}))
		rt, err := p.Wrap(&http.Transport{
			TLSClientConfig: dest.transport(t).TLSClientConfig.Clone(),
		})
		if err != nil {
			t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
		}
		target := "https://registry.callscreen.test.:" + dest.port(t) + "/v2/"
		req, err := http.NewRequest("GET", target, nil)
		if err != nil {
			t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v, want a request`, target, err)
		}

		resp, err := rt.RoundTrip(req)

		if resp != nil {
			resp.Body.Close()
			t.Fatalf("RoundTrip(GET %s) with wrong-hostname cert returned a response, want a TLS error", target)
		}
		if err == nil {
			t.Fatalf("RoundTrip(GET %s) with wrong-hostname cert = _, nil, want a TLS error", target)
		}
		var d *Denial
		if errors.As(err, &d) {
			t.Errorf("RoundTrip(GET %s) with wrong-hostname cert = _, %v, want a TLS error, not *Denial", target, err)
		}
		var hostErr x509.HostnameError
		if !errors.As(err, &hostErr) {
			t.Errorf("RoundTrip(GET %s) error = %T (%v), want x509.HostnameError", target, err, err)
		}
		if got := recordedClasses(p); got != 0 {
			t.Errorf("RoundTrip(GET %s) after TLS failure recorded %v, want nothing", target, classesOf(got))
		}

		other := "https://" + hostPort("other.callscreen.test.", serverPort(t, otherSrv)) + "/v2/"
		otherReq, err := http.NewRequest("GET", other, nil)
		if err != nil {
			t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v, want a request`, other, err)
		}
		resp, err = rt.RoundTrip(otherReq)
		if resp != nil {
			resp.Body.Close()
			t.Fatalf("RoundTrip(GET %s) after TLS failure returned a response, want a denial", other)
		}
		gotDenial := denial(t, "RoundTrip(GET "+other+") after TLS failure", err)
		if got, want := gotDenial.Reason, ReasonClass; got != want {
			t.Errorf("RoundTrip(GET %s) denial Reason = %v, want %v", other, got, want)
		}
		if got, want := gotDenial.Class, ClassLoopback; got != want {
			t.Errorf("RoundTrip(GET %s) denial Class = %v, want %v", other, got, want)
		}
		otherHits.wantHits(t, "RoundTrip(GET "+other+") after TLS failure", "other server", 0)
	})

	t.Run("non-TLS TCP listener", func(t *testing.T) {
		rawPort := listenRawTCP(t, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
		var otherHits hitCounter
		otherSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			otherHits.hit()
			io.WriteString(w, lastHopBody)
		}))
		t.Cleanup(otherSrv.Close)
		srv := newDNSServer(t, dnsScript{
			"registry.callscreen.test.": {{"127.0.0.1"}},
			"other.callscreen.test.":    {{"127.0.0.1"}},
		})
		p := mustPolicy(t, WithTarget("https://registry.callscreen.test."), WithDialer(&net.Dialer{Resolver: srv.resolver()}))
		rt, err := p.Wrap(&http.Transport{})
		if err != nil {
			t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
		}
		target := "https://" + hostPort("registry.callscreen.test.", rawPort) + "/v2/"
		req, err := http.NewRequest("GET", target, nil)
		if err != nil {
			t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v, want a request`, target, err)
		}

		resp, err := rt.RoundTrip(req)

		if resp != nil {
			resp.Body.Close()
			t.Fatalf("RoundTrip(GET %s) against non-TLS listener returned a response, want a TLS error", target)
		}
		if err == nil {
			t.Fatalf("RoundTrip(GET %s) against non-TLS listener = _, nil, want a TLS error", target)
		}
		var d *Denial
		if errors.As(err, &d) {
			t.Errorf("RoundTrip(GET %s) against non-TLS listener = _, %v, want a TLS error, not *Denial", target, err)
		}
		var recErr tls.RecordHeaderError
		if !errors.As(err, &recErr) {
			t.Errorf("RoundTrip(GET %s) error = %T (%v), want tls.RecordHeaderError", target, err, err)
		}
		if got := recordedClasses(p); got != 0 {
			t.Errorf("RoundTrip(GET %s) after non-TLS failure recorded %v, want nothing", target, classesOf(got))
		}

		other := "https://" + hostPort("other.callscreen.test.", serverPort(t, otherSrv)) + "/v2/"
		otherReq, err := http.NewRequest("GET", other, nil)
		if err != nil {
			t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v, want a request`, other, err)
		}
		resp, err = rt.RoundTrip(otherReq)
		if resp != nil {
			resp.Body.Close()
			t.Fatalf("RoundTrip(GET %s) after non-TLS failure returned a response, want a denial", other)
		}
		gotDenial := denial(t, "RoundTrip(GET "+other+") after non-TLS failure", err)
		if got, want := gotDenial.Reason, ReasonClass; got != want {
			t.Errorf("RoundTrip(GET %s) denial Reason = %v, want %v", other, got, want)
		}
		if got, want := gotDenial.Class, ClassLoopback; got != want {
			t.Errorf("RoundTrip(GET %s) denial Class = %v, want %v", other, got, want)
		}
		otherHits.wantHits(t, "RoundTrip(GET "+other+") after non-TLS failure", "other server", 0)
	})
}

func TestPolicyTargetTLSFailureThenRedirectDenied(t *testing.T) {
	dest := newTLSDestination(t, "wrong.callscreen.test", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, lastHopBody)
	}))
	var loopbackHits, redirectHits hitCounter
	loopbackSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		loopbackHits.hit()
		io.WriteString(w, lastHopBody)
	}))
	t.Cleanup(loopbackSrv.Close)
	loopbackURL := "https://" + hostPort("loopback.callscreen.test.", serverPort(t, loopbackSrv)) + "/secret"
	redirectSrv := httptest.NewTLSServer(redirectTo(&redirectHits, loopbackURL))
	t.Cleanup(redirectSrv.Close)
	redirectURL, err := url.Parse(redirectSrv.URL)
	if err != nil {
		t.Fatalf("url.Parse(%q) = _, %v, want a URL", redirectSrv.URL, err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(dest.srv.Certificate())
	roots.AddCert(redirectSrv.Certificate())
	proxy := newFakeProxy(t)
	srv := newDNSServer(t, dnsScript{
		"registry.callscreen.test.": {{"127.0.0.1"}},
		"loopback.callscreen.test.": {{"127.0.0.1"}},
	})
	p := mustPolicy(t, WithTarget("https://registry.callscreen.test."), WithDialer(&net.Dialer{Resolver: srv.resolver()}))
	rt, err := p.Wrap(&http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots},
		Proxy: func(req *http.Request) (*url.URL, error) {
			if req.URL.Host == redirectURL.Host {
				return proxy.url(), nil
			}
			return nil, nil
		},
	})
	if err != nil {
		t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
	}

	target := "https://registry.callscreen.test.:" + dest.port(t) + "/v2/"
	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v, want a request`, target, err)
	}
	resp, err := rt.RoundTrip(req)
	if resp != nil {
		resp.Body.Close()
		t.Fatalf("RoundTrip(GET %s) returned a response, want a TLS error", target)
	}
	if err == nil {
		t.Fatalf("RoundTrip(GET %s) = _, nil, want a TLS error", target)
	}
	if got := recordedClasses(p); got != 0 {
		t.Fatalf("RoundTrip(GET %s) after TLS failure recorded %v, want nothing", target, classesOf(got))
	}

	recordTargetConnect(t, p, "10.0.0.1")
	if got, want := recordedClasses(p), bit(ClassPrivate); got != want {
		t.Fatalf("recorded classes = %v, want %v", classesOf(got), classesOf(want))
	}

	client := &http.Client{Transport: rt}
	resp, err = client.Get(redirectSrv.URL + "/start")
	if resp != nil {
		resp.Body.Close()
		t.Fatalf("redirect to %s succeeded, want a denial", loopbackURL)
	}
	gotDenial := denial(t, "redirect to "+loopbackURL+" after TLS failure and recording private class", err)
	if got, want := gotDenial.Reason, ReasonClass; got != want {
		t.Errorf("redirect denial Reason = %v, want %v", got, want)
	}
	if got, want := gotDenial.Class, ClassLoopback; got != want {
		t.Errorf("redirect denial Class = %v, want %v", got, want)
	}
	redirectHits.wantHits(t, "redirect to "+loopbackURL, "redirect server", 1)
	loopbackHits.wantHits(t, "redirect to "+loopbackURL, "loopback server", 0)
}

func TestPolicyTargetHTTPFramingFailureRecordsNothing(t *testing.T) {
	tests := []struct {
		name    string
		payload string
	}{
		{name: "garbage bytes", payload: "NOT-HTTP\r\n\r\n"},
		{name: "immediate EOF", payload: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			port := listenRawTCP(t, tt.payload)
			srv := newDNSServer(t, dnsScript{
				"registry.callscreen.test.": {{"127.0.0.1"}},
			})
			p := mustPolicy(t, WithTarget("http://registry.callscreen.test."), WithDialer(&net.Dialer{Resolver: srv.resolver()}))
			rt, err := p.Wrap(&http.Transport{})
			if err != nil {
				t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
			}
			target := "http://" + hostPort("registry.callscreen.test.", port) + "/v2/"
			req, err := http.NewRequest("GET", target, nil)
			if err != nil {
				t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v, want a request`, target, err)
			}

			resp, err := rt.RoundTrip(req)

			if resp != nil {
				resp.Body.Close()
				t.Fatalf("RoundTrip(GET %s) on %s returned a response, want an error", target, tt.name)
			}
			if err == nil {
				t.Fatalf("RoundTrip(GET %s) on %s = _, nil, want an error", target, tt.name)
			}
			var d *Denial
			if errors.As(err, &d) {
				t.Errorf("RoundTrip(GET %s) on %s = _, %v, want an HTTP error, not *Denial", target, tt.name, err)
			}
			if got := recordedClasses(p); got != 0 {
				t.Errorf("RoundTrip(GET %s) on %s recorded %v, want nothing", target, tt.name, classesOf(got))
			}
		})
	}
}

func TestPolicyTargetStatusCodesRecordBeforeReturning(t *testing.T) {
	for _, code := range []int{http.StatusOK, http.StatusFound, http.StatusNotFound, http.StatusInternalServerError} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if code == http.StatusFound {
					w.Header().Set("Location", "/other")
				}
				w.WriteHeader(code)
			}))
			t.Cleanup(httpSrv.Close)
			srv := newDNSServer(t, dnsScript{
				"registry.callscreen.test.": {{"127.0.0.1"}},
			})
			p := mustPolicy(t, WithTarget("http://registry.callscreen.test."), WithDialer(&net.Dialer{Resolver: srv.resolver()}))
			rt, err := p.Wrap(&http.Transport{})
			if err != nil {
				t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
			}
			target := "http://" + hostPort("registry.callscreen.test.", serverPort(t, httpSrv)) + "/v2/"
			req, err := http.NewRequest("GET", target, nil)
			if err != nil {
				t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v, want a request`, target, err)
			}

			resp, err := rt.RoundTrip(req)

			if err != nil {
				t.Fatalf("RoundTrip(GET %s) status %d = _, %v, want a response", target, code, err)
			}
			resp.Body.Close()
			if got := resp.StatusCode; got != code {
				t.Errorf("RoundTrip(GET %s) status = %d, want %d", target, got, code)
			}
			if got, want := recordedClasses(p), bit(ClassLoopback); got != want {
				t.Errorf("RoundTrip(GET %s) status %d recorded %v, want %v", target, code, classesOf(got), classesOf(want))
			}
		})
	}

	t.Run("302 records before following redirect", func(t *testing.T) {
		var targetHits, destHits hitCounter
		destSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			destHits.hit()
			io.WriteString(w, lastHopBody)
		}))
		t.Cleanup(destSrv.Close)
		destURL := "http://" + hostPort("other.callscreen.test.", serverPort(t, destSrv)) + "/blob"
		targetSrv := httptest.NewServer(redirectTo(&targetHits, destURL))
		t.Cleanup(targetSrv.Close)
		srv := newDNSServer(t, dnsScript{
			"registry.callscreen.test.": {{"127.0.0.1"}},
			"other.callscreen.test.":    {{"127.0.0.1"}},
		})
		p := mustPolicy(t, WithTarget("http://registry.callscreen.test."), WithDialer(&net.Dialer{Resolver: srv.resolver()}))
		rt, err := p.Wrap(&http.Transport{})
		if err != nil {
			t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
		}
		target := "http://" + hostPort("registry.callscreen.test.", serverPort(t, targetSrv)) + "/v2/"
		client := &http.Client{Transport: rt}

		resp, err := client.Get(target)

		if err != nil {
			t.Fatalf("Get(%s) following 302 to %s = _, %v, want a response", target, destURL, err)
		}
		body, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr != nil {
			t.Fatalf("reading response body = %v, want nil", readErr)
		}
		if got := resp.StatusCode; got != http.StatusOK {
			t.Errorf("Get(%s) final status = %d, want %d", target, got, http.StatusOK)
		}
		if got := string(body); got != lastHopBody {
			t.Errorf("Get(%s) body = %q, want %q", target, got, lastHopBody)
		}
		targetHits.wantHits(t, "Get("+target+")", "target server", 1)
		destHits.wantHits(t, "Get("+target+")", "redirect destination", 1)
		if got, want := recordedClasses(p), bit(ClassLoopback); got != want {
			t.Errorf("Get(%s) recorded %v, want %v", target, classesOf(got), classesOf(want))
		}
	})
}

func TestPolicyTargetProxiedRequestRecordsNothing(t *testing.T) {
	proxy := newFakeProxy(t)
	var otherHits hitCounter
	otherSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		otherHits.hit()
		io.WriteString(w, lastHopBody)
	}))
	t.Cleanup(otherSrv.Close)
	srv := newDNSServer(t, dnsScript{
		"registry.callscreen.test.": {{"127.0.0.1"}},
		"other.callscreen.test.":    {{"127.0.0.1"}},
	})
	p := mustPolicy(t, WithTarget("http://registry.callscreen.test."), WithDialer(&net.Dialer{Resolver: srv.resolver()}))
	rt, err := p.Wrap(&http.Transport{
		Proxy: func(req *http.Request) (*url.URL, error) {
			if req.URL.Hostname() == "registry.callscreen.test." {
				return proxy.url(), nil
			}
			return nil, nil
		},
	})
	if err != nil {
		t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
	}

	target := "http://registry.callscreen.test./v2/"
	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v, want a request`, target, err)
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("proxied RoundTrip(GET %s) = _, %v, want a response", target, err)
	}
	resp.Body.Close()
	proxy.wantRequests(t, "proxied RoundTrip(GET "+target+")", "GET "+target)
	if got := recordedClasses(p); got != 0 {
		t.Errorf("proxied RoundTrip(GET %s) recorded %v, want nothing", target, classesOf(got))
	}

	other := "http://" + hostPort("other.callscreen.test.", serverPort(t, otherSrv)) + "/v2/"
	otherReq, err := http.NewRequest("GET", other, nil)
	if err != nil {
		t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v, want a request`, other, err)
	}
	resp, err = rt.RoundTrip(otherReq)
	if resp != nil {
		resp.Body.Close()
		t.Fatalf("direct RoundTrip(GET %s) after proxied target request returned a response, want a denial", other)
	}
	gotDenial := denial(t, "direct RoundTrip(GET "+other+") after proxied target request", err)
	if got, want := gotDenial.Reason, ReasonClass; got != want {
		t.Errorf("direct RoundTrip(GET %s) denial Reason = %v, want %v", other, got, want)
	}
	if got, want := gotDenial.Class, ClassLoopback; got != want {
		t.Errorf("direct RoundTrip(GET %s) denial Class = %v, want %v", other, got, want)
	}
	otherHits.wantHits(t, "direct RoundTrip(GET "+other+")", "other server", 0)
}

func TestPolicyTargetZeroLengthBodyRaceEvictsIdleConn(t *testing.T) {
	tests := []struct {
		name    string
		handler http.HandlerFunc
	}{
		{
			name: "200 Content-Length 0",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Length", "0")
				w.WriteHeader(http.StatusOK)
			},
		},
		{
			name: "204 No Content",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var hits hitCounter
			entered := make(chan struct{})
			release := make(chan struct{})
			var once sync.Once
			httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.hit()
				once.Do(func() { close(entered) })
				<-release
				tt.handler(w, r)
			}))
			t.Cleanup(httpSrv.Close)
			port := serverPort(t, httpSrv)
			srv := newDNSServer(t, dnsScript{
				"registry.callscreen.test.": {{"127.0.0.1"}},
			})
			d := &net.Dialer{Resolver: srv.resolver()}
			p := mustPolicy(t, WithTarget("http://registry.callscreen.test."), WithDialer(d))
			rt, err := p.Wrap(&http.Transport{})
			if err != nil {
				t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
			}
			target := "http://" + hostPort("registry.callscreen.test.", port) + "/v2/"

			type rtResult struct {
				resp *http.Response
				err  error
			}
			resCh := make(chan rtResult, 1)
			go func() {
				req, err := http.NewRequest("GET", target, nil)
				if err != nil {
					resCh <- rtResult{err: err}
					return
				}
				resp, err := rt.RoundTrip(req)
				resCh <- rtResult{resp: resp, err: err}
			}()

			<-entered
			recordTargetConnect(t, p, "10.0.0.1")
			close(release)

			res := <-resCh
			if res.resp != nil {
				res.resp.Body.Close()
				t.Fatalf("first RoundTrip(GET %s) returned a response, want a denial", target)
			}
			d1 := denial(t, "first RoundTrip(GET "+target+")", res.err)
			if got, want := d1.Reason, ReasonClass; got != want {
				t.Errorf("first RoundTrip denial Reason = %v, want %v", got, want)
			}
			if got, want := d1.Class, ClassLoopback; got != want {
				t.Errorf("first RoundTrip denial Class = %v, want %v", got, want)
			}
			hits.wantHits(t, "first RoundTrip", "server", 1)

			req2, err := http.NewRequest("GET", target, nil)
			if err != nil {
				t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v, want a request`, target, err)
			}
			resp2, err := rt.RoundTrip(req2)
			if resp2 != nil {
				resp2.Body.Close()
				t.Fatalf("second RoundTrip(GET %s) returned a response, want a denial", target)
			}
			d2 := denial(t, "second RoundTrip(GET "+target+")", err)
			if got, want := d2.Reason, ReasonClass; got != want {
				t.Errorf("second RoundTrip denial Reason = %v, want %v", got, want)
			}
			if got, want := d2.Class, ClassLoopback; got != want {
				t.Errorf("second RoundTrip denial Class = %v, want %v", got, want)
			}
			hits.wantHits(t, "second RoundTrip after eviction", "server", 1)
		})
	}
}

func TestPolicyTargetHTTP2RecordsAndEvictsOnRace(t *testing.T) {
	t.Run("records on first response", func(t *testing.T) {
		var protoMajor atomic.Int64
		httpSrv, tlsCfg := newHTTP2Destination(t, "registry.callscreen.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			protoMajor.Store(int64(r.ProtoMajor))
			io.WriteString(w, lastHopBody)
		}))
		port := serverPort(t, httpSrv)
		srv := newDNSServer(t, dnsScript{
			"registry.callscreen.test.": {{"127.0.0.1"}},
		})
		p := mustPolicy(t, WithTarget("https://registry.callscreen.test"), WithDialer(&net.Dialer{Resolver: srv.resolver()}))
		rt, err := p.Wrap(&http.Transport{
			TLSClientConfig:   tlsCfg,
			ForceAttemptHTTP2: true,
		})
		if err != nil {
			t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
		}
		target := "https://" + hostPort("registry.callscreen.test", port) + "/v2/"
		req, err := http.NewRequest("GET", target, nil)
		if err != nil {
			t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v, want a request`, target, err)
		}

		resp, err := rt.RoundTrip(req)

		if err != nil {
			t.Fatalf("RoundTrip(GET %s) = _, %v, want a response", target, err)
		}
		resp.Body.Close()
		if got := resp.ProtoMajor; got != 2 {
			t.Errorf("RoundTrip(GET %s) ProtoMajor = %d, want 2", target, got)
		}
		if got := protoMajor.Load(); got != 2 {
			t.Errorf("server saw ProtoMajor = %d, want 2", got)
		}
		if got, want := recordedClasses(p), bit(ClassLoopback); got != want {
			t.Errorf("RoundTrip(GET %s) recorded %v, want %v", target, classesOf(got), classesOf(want))
		}
	})

	t.Run("concurrent race eviction", func(t *testing.T) {
		var hits hitCounter
		var protoMajor atomic.Int64
		entered := make(chan struct{})
		release := make(chan struct{})
		var once sync.Once
		httpSrv, tlsCfg := newHTTP2Destination(t, "registry.callscreen.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.hit()
			protoMajor.Store(int64(r.ProtoMajor))
			once.Do(func() { close(entered) })
			<-release
			io.WriteString(w, lastHopBody)
		}))
		port := serverPort(t, httpSrv)
		srv := newDNSServer(t, dnsScript{
			"registry.callscreen.test.": {{"127.0.0.1"}},
		})
		d := &net.Dialer{Resolver: srv.resolver()}
		p := mustPolicy(t, WithTarget("https://registry.callscreen.test"), WithDialer(d))
		rt, err := p.Wrap(&http.Transport{
			TLSClientConfig:   tlsCfg,
			ForceAttemptHTTP2: true,
		})
		if err != nil {
			t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
		}
		target := "https://" + hostPort("registry.callscreen.test", port) + "/v2/"

		type rtResult struct {
			resp *http.Response
			err  error
		}
		resCh := make(chan rtResult, 1)
		go func() {
			req, err := http.NewRequest("GET", target, nil)
			if err != nil {
				resCh <- rtResult{err: err}
				return
			}
			resp, err := rt.RoundTrip(req)
			resCh <- rtResult{resp: resp, err: err}
		}()

		<-entered
		recordTargetConnect(t, p, "10.0.0.1")
		close(release)

		res := <-resCh
		if res.resp != nil {
			res.resp.Body.Close()
			t.Fatalf("first HTTP/2 RoundTrip(GET %s) returned a response, want a denial", target)
		}
		d1 := denial(t, "first HTTP/2 RoundTrip(GET "+target+")", res.err)
		if got, want := d1.Reason, ReasonClass; got != want {
			t.Errorf("first HTTP/2 RoundTrip denial Reason = %v, want %v", got, want)
		}
		if got, want := d1.Class, ClassLoopback; got != want {
			t.Errorf("first HTTP/2 RoundTrip denial Class = %v, want %v", got, want)
		}
		if got := protoMajor.Load(); got != 2 {
			t.Errorf("server saw ProtoMajor = %d, want 2", got)
		}
		hits.wantHits(t, "first HTTP/2 RoundTrip", "server", 1)

		req2, err := http.NewRequest("GET", target, nil)
		if err != nil {
			t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v, want a request`, target, err)
		}
		resp2, err := rt.RoundTrip(req2)
		if resp2 != nil {
			resp2.Body.Close()
			t.Fatalf("second HTTP/2 RoundTrip(GET %s) returned a response, want a denial", target)
		}
		d2 := denial(t, "second HTTP/2 RoundTrip(GET "+target+")", err)
		if got, want := d2.Reason, ReasonClass; got != want {
			t.Errorf("second HTTP/2 RoundTrip denial Reason = %v, want %v", got, want)
		}
		if got, want := d2.Class, ClassLoopback; got != want {
			t.Errorf("second HTTP/2 RoundTrip denial Class = %v, want %v", got, want)
		}
		hits.wantHits(t, "second HTTP/2 RoundTrip after eviction", "server", 1)
	})
}

func TestPolicyTargetPreservesCallerClientTrace(t *testing.T) {
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, lastHopBody)
	}))
	t.Cleanup(httpSrv.Close)
	port := serverPort(t, httpSrv)
	srv := newDNSServer(t, dnsScript{
		"registry.callscreen.test.": {{"127.0.0.1"}},
	})
	p := mustPolicy(t, WithTarget("http://registry.callscreen.test."), WithDialer(&net.Dialer{Resolver: srv.resolver()}))
	rt, err := p.Wrap(&http.Transport{})
	if err != nil {
		t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
	}
	target := "http://" + hostPort("registry.callscreen.test.", port) + "/v2/"

	var callerGotConn atomic.Int32
	baseCtx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) {
			callerGotConn.Add(1)
		},
	})
	req, err := http.NewRequestWithContext(baseCtx, "GET", target, nil)
	if err != nil {
		t.Fatalf(`http.NewRequestWithContext("GET", %q, nil) = _, %v, want a request`, target, err)
	}

	resp, err := rt.RoundTrip(req)

	if err != nil {
		t.Fatalf("RoundTrip(GET %s) = _, %v, want a response", target, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	if got := callerGotConn.Load(); got != 1 {
		t.Errorf("caller GotConn called %d times, want 1", got)
	}
	if got, want := recordedClasses(p), bit(ClassLoopback); got != want {
		t.Errorf("RoundTrip(GET %s) recorded %v, want %v", target, classesOf(got), classesOf(want))
	}
	if req.Context() != baseCtx {
		t.Errorf("RoundTrip modified req.Context(), want caller context unchanged")
	}
	if resp.Request != req {
		t.Errorf("resp.Request = %p, want caller request %p", resp.Request, req)
	}

	const followUps = 4
	var wg sync.WaitGroup
	errs := make([]error, followUps)
	for i := range followUps {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req2, err := http.NewRequestWithContext(resp.Request.Context(), "GET", target, nil)
			if err != nil {
				errs[i] = err
				return
			}
			resp2, err := rt.RoundTrip(req2)
			if resp2 != nil {
				_, _ = io.Copy(io.Discard, resp2.Body)
				resp2.Body.Close()
			}
			errs[i] = err
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("follow-up request %d derived from resp.Request.Context() = _, %v, want a response", i, err)
		}
	}
	if got, want := callerGotConn.Load(), int32(1+followUps); got != want {
		t.Errorf("caller GotConn called %d times across initial and follow-up requests, want %d", got, want)
	}
}

func TestPolicyTargetMixedDNSClosedAddressThenRedirectDenied(t *testing.T) {
	closedPort := closedLoopbackPort(t)
	var loopbackHits hitCounter
	loopbackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		loopbackHits.hit()
		io.WriteString(w, lastHopBody)
	}))
	t.Cleanup(loopbackSrv.Close)
	loopbackURL := "http://" + hostPort("loopback.callscreen.test.", serverPort(t, loopbackSrv)) + "/secret"
	proxy := newFakeProxy(t)
	proxy.setRespond(redirectResponder(loopbackURL))
	srv := newDNSServer(t, dnsScript{
		"registry.callscreen.test.": {{"127.0.0.1", "10.0.0.1"}},
		"loopback.callscreen.test.": {{"127.0.0.1"}},
	})
	var rec hookRecorder
	dialer := &net.Dialer{
		Resolver: srv.resolver(),
		ControlContext: func(_ context.Context, network, address string, _ syscall.RawConn) error {
			rec.record(network, address)
			ap, err := netip.ParseAddrPort(address)
			if err == nil && ap.Addr() == netip.MustParseAddr("127.0.0.1") {
				return nil
			}
			return errStopDial
		},
	}
	p := mustPolicy(t, WithTarget("http://registry.callscreen.test."), WithDialer(dialer))
	rt, err := p.Wrap(&http.Transport{
		Proxy: func(req *http.Request) (*url.URL, error) {
			if req.URL.Hostname() == "redirector.callscreen.test." {
				return proxy.url(), nil
			}
			return nil, nil
		},
	})
	if err != nil {
		t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
	}

	target := "http://" + hostPort("registry.callscreen.test.", closedPort) + "/v2/"
	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v, want a request`, target, err)
	}
	resp, err := rt.RoundTrip(req)
	if resp != nil {
		resp.Body.Close()
		t.Fatalf("RoundTrip(GET %s) on closed port returned a response, want a connect error", target)
	}
	if err == nil {
		t.Fatalf("RoundTrip(GET %s) on closed port = _, nil, want a connect error", target)
	}
	var d *Denial
	if errors.As(err, &d) {
		t.Errorf("RoundTrip(GET %s) on closed port = _, %v, want a connect error, not *Denial", target, err)
	}
	wantHook := []string{
		"tcp4 " + hostPort("127.0.0.1", closedPort),
		"tcp4 " + hostPort("10.0.0.1", closedPort),
	}
	if got := rec.seen(); !slices.Equal(got, wantHook) {
		t.Errorf("RoundTrip(GET %s) called the caller's ControlContext with %q, want %q", target, got, wantHook)
	}
	if got := recordedClasses(p); got != 0 {
		t.Fatalf("RoundTrip(GET %s) on closed port recorded %v, want nothing", target, classesOf(got))
	}

	recordTargetConnect(t, p, "10.0.0.1")
	if got, want := recordedClasses(p), bit(ClassPrivate); got != want {
		t.Fatalf("recorded classes = %v, want %v", classesOf(got), classesOf(want))
	}

	client := &http.Client{Transport: rt}
	resp, err = client.Get("http://redirector.callscreen.test./start")
	if resp != nil {
		resp.Body.Close()
		t.Fatalf("redirect to %s succeeded, want a denial", loopbackURL)
	}
	gotDenial := denial(t, "redirect to "+loopbackURL+" after closed-port failure and recording private class", err)
	if got, want := gotDenial.Reason, ReasonClass; got != want {
		t.Errorf("redirect denial Reason = %v, want %v", got, want)
	}
	if got, want := gotDenial.Class, ClassLoopback; got != want {
		t.Errorf("redirect denial Class = %v, want %v", got, want)
	}
	loopbackHits.wantHits(t, "redirect to "+loopbackURL, "loopback server", 0)
}

func TestPolicyTargetCanceledInitialDialIdleConnDenied(t *testing.T) {
	for _, method := range []string{"GET", "POST"} {
		t.Run(method, func(t *testing.T) {
			var hits hitCounter
			accepted := make(chan struct{})
			var acceptOnce sync.Once
			httpSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				hits.hit()
				io.WriteString(w, lastHopBody)
			}))
			httpSrv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateNew {
					acceptOnce.Do(func() { close(accepted) })
				}
			}
			httpSrv.Start()
			t.Cleanup(httpSrv.Close)
			port := serverPort(t, httpSrv)

			srv := newDNSServer(t, dnsScript{
				"registry.callscreen.test.": {{"127.0.0.1"}},
			})
			dialEntered := make(chan struct{})
			dialRelease := make(chan struct{})
			var dialOnce sync.Once
			d := &net.Dialer{
				Resolver: srv.resolver(),
				ControlContext: func(context.Context, string, string, syscall.RawConn) error {
					dialOnce.Do(func() {
						close(dialEntered)
						<-dialRelease
					})
					return nil
				},
			}
			var rec denialRecorder
			p := mustPolicy(t,
				WithTarget("http://registry.callscreen.test."),
				WithDialer(d),
				rec.option(),
			)
			rt, err := p.Wrap(&http.Transport{MaxConnsPerHost: 1})
			if err != nil {
				t.Fatalf("Wrap(&http.Transport{MaxConnsPerHost: 1}) = _, %v, want a RoundTripper", err)
			}
			target := "http://" + hostPort("registry.callscreen.test.", port) + "/v2/"

			// Start an initial request and cancel it while its dial is blocked
			// in ControlContext. When the dial is released, net/http places the
			// bypassed *targetConn into the idle pool.
			ctx1, cancel1 := context.WithCancel(context.Background())
			defer cancel1()
			req1, err := http.NewRequestWithContext(ctx1, "GET", target, nil)
			if err != nil {
				t.Fatalf(`http.NewRequestWithContext("GET", %q, nil) = _, %v, want a request`, target, err)
			}
			errCh := make(chan error, 1)
			go func() {
				resp, err := rt.RoundTrip(req1)
				if resp != nil {
					resp.Body.Close()
				}
				errCh <- err
			}()

			<-dialEntered
			cancel1()
			if err := <-errCh; !errors.Is(err, context.Canceled) {
				t.Fatalf("canceled initial RoundTrip = %v, want context.Canceled", err)
			}
			close(dialRelease)
			<-accepted
			recordTargetConnect(t, p, "10.0.0.1")

			// MaxConnsPerHost: 1 prevents net/http from starting a competing
			// dial while req1's canceled dial finishes placing its bypassed
			// connection into the idle pool. req2 then reuses that connection.
			const wantCtxVal = "follow-up-request"
			desc := "RoundTrip(" + method + " " + target + ") on idle bypassed conn"
			var reused atomic.Bool
			reqCtx := context.WithValue(context.Background(), reportCtxKey{}, wantCtxVal)
			traceCtx := httptrace.WithClientTrace(reqCtx, &httptrace.ClientTrace{
				GotConn: func(info httptrace.GotConnInfo) {
					if info.Reused {
						reused.Store(true)
					}
				},
			})
			var body io.Reader
			if method == "POST" {
				body = io.NopCloser(strings.NewReader("payload"))
			}
			req2, err := http.NewRequestWithContext(traceCtx, method, target, body)
			if err != nil {
				t.Fatalf("http.NewRequestWithContext(%q, %q) = _, %v, want a request", method, target, err)
			}
			resp, err := rt.RoundTrip(req2)
			if resp != nil {
				resp.Body.Close()
				t.Fatalf("RoundTrip(%s %s) returned a response, want a denial", method, target)
			}
			if !reused.Load() {
				t.Fatalf("%s: GotConn.Reused = false, want true", desc)
			}

			d2 := denial(t, desc, err)
			if got, want := d2.Reason, ReasonClass; got != want {
				t.Errorf("%s denial Reason = %v, want %v", desc, got, want)
			}
			if got, want := d2.Class, ClassLoopback; got != want {
				t.Errorf("%s denial Class = %v, want %v", desc, got, want)
			}
			wantDenials := 1
			if method == "GET" {
				// GET retries on a fresh dial after the reused connection
				// rejects the write, reporting both the rejected write and the
				// refused retry dial.
				wantDenials = 2
			}
			cbDenials := rec.all()
			if len(cbDenials) != wantDenials {
				t.Fatalf("%s reported %d denials (%v), want %d", desc, len(cbDenials), cbDenials, wantDenials)
			}
			for i, cbDenial := range cbDenials {
				if got, want := cbDenial.Reason, ReasonClass; got != want {
					t.Errorf("%s OnDenial[%d] Reason = %v, want %v", desc, i, got, want)
				}
				if got, want := cbDenial.Class, ClassLoopback; got != want {
					t.Errorf("%s OnDenial[%d] Class = %v, want %v", desc, i, got, want)
				}
			}
			ctxs := rec.contextsSeen()
			if len(ctxs) != wantDenials {
				t.Fatalf("%s recorded %d OnDenial contexts, want %d", desc, len(ctxs), wantDenials)
			}
			for i, ctx := range ctxs {
				if got, _ := ctx.Value(reportCtxKey{}).(string); got != wantCtxVal {
					t.Errorf("%s OnDenial[%d] context value = %q, want %q", desc, i, got, wantCtxVal)
				}
			}
			hits.wantHits(t, desc, "loopback server", 0)
		})
	}
}

// A synchronous reentrant request inside OnDenial to the same host must not
// deadlock when MaxConnsPerHost is 1 and the rejected response has an unread
// nonempty body.
func TestPolicyTargetReentrantOnDenialReleasesMaxConnsPerHost(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		once.Do(func() { close(entered) })
		<-release
		io.WriteString(w, lastHopBody)
	}))
	t.Cleanup(httpSrv.Close)
	port := serverPort(t, httpSrv)

	srv := newDNSServer(t, dnsScript{
		"registry.callscreen.test.": {{"127.0.0.1"}},
	})
	target := "http://" + hostPort("registry.callscreen.test.", port) + "/v2/"

	var (
		rt            http.RoundTripper
		nestedStarted atomic.Bool
		nestedDone    = make(chan struct{})
		nestedErr     error
		nestedGotResp bool
	)
	p := mustPolicy(t,
		WithTarget("http://registry.callscreen.test."),
		WithDialer(&net.Dialer{Resolver: srv.resolver()}),
		OnDenial(func(ctx context.Context, _ *Denial) {
			if !nestedStarted.CompareAndSwap(false, true) {
				return
			}
			defer close(nestedDone)
			nestedCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			nestedReq, reqErr := http.NewRequestWithContext(nestedCtx, "GET", target, nil)
			if reqErr != nil {
				nestedErr = reqErr
				return
			}
			resp, err := rt.RoundTrip(nestedReq)
			if resp != nil {
				resp.Body.Close()
				nestedGotResp = true
			}
			nestedErr = err
		}),
	)
	var err error
	rt, err = p.Wrap(&http.Transport{MaxConnsPerHost: 1})
	if err != nil {
		t.Fatalf("Wrap(&http.Transport{MaxConnsPerHost: 1}) = _, %v, want a RoundTripper", err)
	}

	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v, want a request`, target, err)
	}
	type rtResult struct {
		resp *http.Response
		err  error
	}
	resCh := make(chan rtResult, 1)
	go func() {
		resp, err := rt.RoundTrip(req)
		resCh <- rtResult{resp: resp, err: err}
	}()

	<-entered
	recordTargetConnect(t, p, "10.0.0.1")
	close(release)

	res := <-resCh
	if res.resp != nil {
		res.resp.Body.Close()
		t.Fatalf("outer RoundTrip(%s) returned a response, want a denial", target)
	}
	denial(t, "outer RoundTrip("+target+")", res.err)
	<-nestedDone
	if nestedGotResp {
		t.Fatalf("nested RoundTrip(%s) inside OnDenial returned a response, want a denial", target)
	}
	d := denial(t, "nested RoundTrip("+target+") inside OnDenial", nestedErr)
	if got, want := d.Reason, ReasonClass; got != want {
		t.Errorf("nested RoundTrip denial Reason = %v, want %v", got, want)
	}
	if got, want := d.Class, ClassLoopback; got != want {
		t.Errorf("nested RoundTrip denial Class = %v, want %v", got, want)
	}
}

// When targetConn.Write rejects a reused connection and net/http retries on a
// permitted address and succeeds, OnDenial still receives the rejected write's
// denial with the request context without failing the response.
func TestPolicyTargetWriteDenialReportedOnSuccessfulRetry(t *testing.T) {
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, lastHopBody)
	}))
	t.Cleanup(httpSrv.Close)
	port := serverPort(t, httpSrv)

	srv := newDNSServer(t, dnsScript{
		"registry.callscreen.test.": {{"127.0.0.1"}},
	})
	var rec denialRecorder
	p := mustPolicy(t,
		WithTarget("http://registry.callscreen.test."),
		WithDialer(&net.Dialer{Resolver: srv.resolver()}),
		rec.option(),
	)
	rt, err := p.Wrap(&http.Transport{})
	if err != nil {
		t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
	}
	wrapped := rt.(*roundTripper)
	var dialCount atomic.Int64
	wrapped.direct.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if dialCount.Add(1) == 1 {
			conn, dialErr := net.Dial(network, hostPort("127.0.0.1", port))
			if dialErr != nil {
				return nil, dialErr
			}
			return &targetConn{
				Conn:     conn,
				policy:   p,
				peerAddr: netip.MustParseAddr("10.0.0.1"),
				port:     port,
				class:    ClassPrivate,
			}, nil
		}
		return p.dialContext(ctx, network, address)
	}

	target := "http://" + hostPort("registry.callscreen.test.", port) + "/v2/"

	// First request records ClassLoopback from conn.RemoteAddr() and returns
	// the synthetic ClassPrivate *targetConn to the idle pool.
	req1, err := http.NewRequest("GET", target, nil)
	if err != nil {
		t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v, want a request`, target, err)
	}
	resp1, err := rt.RoundTrip(req1)
	if err != nil {
		t.Fatalf("first RoundTrip(GET %s) = _, %v, want a response", target, err)
	}
	_, _ = io.Copy(io.Discard, resp1.Body)
	resp1.Body.Close()

	// Second request reuses the idle ClassPrivate *targetConn, fails in
	// targetConn.Write, and retries on dial 2 (127.0.0.1, ClassLoopback).
	const wantCtxVal = "retry-request"
	reqCtx := context.WithValue(context.Background(), reportCtxKey{}, wantCtxVal)
	req2, err := http.NewRequestWithContext(reqCtx, "GET", target, nil)
	if err != nil {
		t.Fatalf(`http.NewRequestWithContext("GET", %q, nil) = _, %v, want a request`, target, err)
	}
	resp2, err := rt.RoundTrip(req2)
	if err != nil {
		t.Fatalf("second RoundTrip(GET %s) = _, %v, want a successful retry response", target, err)
	}
	body, err := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if err != nil {
		t.Fatalf("reading retry response body = _, %v, want %q", err, lastHopBody)
	}
	if got := string(body); got != lastHopBody {
		t.Errorf("retry response body = %q, want %q", got, lastHopBody)
	}
	if got := dialCount.Load(); got != 2 {
		t.Errorf("dial count = %d, want 2 (idle conn rejected, retry dialed)", got)
	}
	desc := "RoundTrip(GET " + target + ") with rejected idle conn and successful retry"
	d := rec.only(t, desc)
	if got, want := d.Reason, ReasonClass; got != want {
		t.Errorf("%s OnDenial Reason = %v, want %v", desc, got, want)
	}
	if got, want := d.Class, ClassPrivate; got != want {
		t.Errorf("%s OnDenial Class = %v, want %v", desc, got, want)
	}
	if got, want := d.Addr, netip.MustParseAddr("10.0.0.1"); got != want {
		t.Errorf("%s OnDenial Addr = %v, want %v", desc, got, want)
	}
	ctxs := rec.contextsSeen()
	if len(ctxs) != 1 {
		t.Fatalf("%s recorded %d OnDenial contexts, want 1", desc, len(ctxs))
	}
	if got, _ := ctxs[0].Value(reportCtxKey{}).(string); got != wantCtxVal {
		t.Errorf("%s OnDenial context value = %q, want %q", desc, got, wantCtxVal)
	}
}

func TestTargetlessIsTarget(t *testing.T) {
	p := mustPolicy(t)
	for _, host := range []string{
		"registry.example.com",
		"registry.example.com.",
		"",
		".",
		"127.0.0.1",
		"::1",
		"93.184.216.34",
	} {
		if p.isTarget(host) {
			t.Errorf("isTarget(%q) on a targetless Policy = true, want false", host)
		}
	}
}

func TestTargetlessDialContext(t *testing.T) {
	ln := listen(t, "127.0.0.1:0")
	loopPort := ln.port(t)
	srv := newDNSServer(t, dnsScript{
		"loop.callscreen.test.":    {{"127.0.0.1"}},
		"private.callscreen.test.": {{"10.0.0.1"}},
		"meta.callscreen.test.":    {{"169.254.169.254"}},
		"public.callscreen.test.":  {{"93.184.216.34"}},
	})

	var sawTargetDial atomic.Bool
	d := &net.Dialer{
		Resolver: srv.resolver(),
		ControlContext: func(ctx context.Context, _, _ string, _ syscall.RawConn) error {
			if targetDialFromContext(ctx) != nil {
				sawTargetDial.Store(true)
			}
			return errStopDial
		},
	}
	p := mustPolicy(t, WithDialer(d))

	deniedCases := []struct {
		name      string
		address   string
		wantAddr  string
		wantClass Class
	}{
		{"loopback hostname", hostPort("loop.callscreen.test.", loopPort), "127.0.0.1", ClassLoopback},
		{"loopback literal", hostPort("127.0.0.1", loopPort), "127.0.0.1", ClassLoopback},
		{"private hostname", "private.callscreen.test.:443", "10.0.0.1", ClassPrivate},
		{"private literal", "10.0.0.1:443", "10.0.0.1", ClassPrivate},
		{"metadata hostname", "meta.callscreen.test.:443", "169.254.169.254", ClassMetadata},
		{"metadata literal", "169.254.169.254:443", "169.254.169.254", ClassMetadata},
	}
	for _, tt := range deniedCases {
		t.Run("denies "+tt.name, func(t *testing.T) {
			conn, err := p.dialContext(context.Background(), "tcp", tt.address)
			if conn != nil {
				conn.Close()
				t.Fatalf(`dialContext("tcp", %q) returned a connection, want a denial`, tt.address)
			}
			den := denial(t, `dialContext("tcp", "`+tt.address+`")`, err)
			if den.Reason != ReasonClass || den.Class != tt.wantClass || den.Addr != netip.MustParseAddr(tt.wantAddr) {
				t.Errorf(`dialContext("tcp", %q) = Denial{Addr: %v, Class: %v, Reason: %v}, want Addr=%s Class=%v Reason=%v`,
					tt.address, den.Addr, den.Class, den.Reason, tt.wantAddr, tt.wantClass, ReasonClass)
			}
			if got := recordedClasses(p); got != 0 {
				t.Errorf(`dialContext("tcp", %q) recorded %v, want nothing`, tt.address, classesOf(got))
			}
			if got, want := p.permitted(), bit(ClassPublic); got != want {
				t.Errorf(`dialContext("tcp", %q) permitted = %v, want %v`, tt.address, classesOf(got), classesOf(want))
			}
		})
	}
	if got := ln.accepted(t); len(got) != 0 {
		t.Errorf("loopback listener accepted %q during denied dials, want none", got)
	}

	for _, address := range []string{"public.callscreen.test.:443", "93.184.216.34:443"} {
		t.Run("permits "+address, func(t *testing.T) {
			conn, err := p.dialContext(context.Background(), "tcp", address)
			if conn != nil {
				conn.Close()
				t.Fatalf(`dialContext("tcp", %q) returned a connection, want errStopDial`, address)
			}
			if !errors.Is(err, errStopDial) {
				t.Fatalf(`dialContext("tcp", %q) = _, %v, want errStopDial`, address, err)
			}
		})
	}
	if sawTargetDial.Load() {
		t.Errorf("targetless dialContext attached a targetDial to the dial context")
	}

	t.Run("report-only does not wrap conn in targetConn", func(t *testing.T) {
		var rec denialRecorder
		rp := mustPolicy(t,
			WithDialer(&net.Dialer{Resolver: srv.resolver()}),
			ReportOnly(),
			rec.option(),
		)
		address := hostPort("loop.callscreen.test.", loopPort)
		conn, err := rp.dialContext(context.Background(), "tcp", address)
		if err != nil {
			t.Fatalf(`report-only dialContext("tcp", %q) = _, %v, want a connection`, address, err)
		}
		defer conn.Close()
		if unwrapTargetConn(conn) != nil {
			t.Errorf(`report-only dialContext("tcp", %q) wrapped connection in *targetConn`, address)
		}
		den := rec.only(t, `report-only dialContext("tcp", "`+address+`")`)
		if den.Reason != ReasonClass || den.Class != ClassLoopback {
			t.Errorf("OnDenial = Denial{Class: %v, Reason: %v}, want Class=%v Reason=%v", den.Class, den.Reason, ClassLoopback, ReasonClass)
		}
		if got := recordedClasses(rp); got != 0 {
			t.Errorf("report-only dialContext recorded %v, want nothing", classesOf(got))
		}
		if got, want := rp.permitted(), bit(ClassPublic); got != want {
			t.Errorf("report-only dialContext permitted = %v, want %v", classesOf(got), classesOf(want))
		}
	})
}

func TestTargetlessRoundTrip(t *testing.T) {
	var hits hitCounter
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.hit()
		io.WriteString(w, lastHopBody)
	}))
	t.Cleanup(tlsSrv.Close)
	tlsPort := serverPort(t, tlsSrv)

	srv := newDNSServer(t, dnsScript{
		"loop.callscreen.test.":    {{"127.0.0.1"}},
		"private.callscreen.test.": {{"10.0.0.1"}},
		"meta.callscreen.test.":    {{"169.254.169.254"}},
	})

	t.Run("enforcing denies http without dialing", func(t *testing.T) {
		var hookCalls atomic.Int64
		d := &net.Dialer{
			Resolver: srv.resolver(),
			ControlContext: func(context.Context, string, string, syscall.RawConn) error {
				hookCalls.Add(1)
				return errStopDial
			},
		}
		p := mustPolicy(t, WithDialer(d))
		rt, err := p.Wrap(&http.Transport{})
		if err != nil {
			t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
		}
		req, err := http.NewRequest("GET", "http://example.com/v2/", nil)
		if err != nil {
			t.Fatalf(`http.NewRequest("GET", "http://example.com/v2/", nil) = _, %v`, err)
		}
		resp, err := rt.RoundTrip(req)
		if resp != nil {
			resp.Body.Close()
			t.Fatalf("RoundTrip(GET http://example.com/v2/) returned a response, want a denial")
		}
		den := denial(t, "RoundTrip(GET http://example.com/v2/)", err)
		if den.Reason != ReasonScheme {
			t.Errorf("denial reason = %v, want %v", den.Reason, ReasonScheme)
		}
		if got := hookCalls.Load(); got != 0 {
			t.Errorf("dialer hook ran %d times on scheme denial, want 0", got)
		}
	})

	t.Run("enforcing denies https to non-public addresses pre-connect", func(t *testing.T) {
		base, ok := tlsSrv.Client().Transport.(*http.Transport)
		if !ok {
			t.Fatalf("tlsSrv.Client().Transport is %T, want *http.Transport", tlsSrv.Client().Transport)
		}
		base = base.Clone()
		base.DialContext = nil

		p := mustPolicy(t, WithDialer(&net.Dialer{Resolver: srv.resolver()}))
		rt, err := p.Wrap(base)
		if err != nil {
			t.Fatalf("Wrap(base) = _, %v, want a RoundTripper", err)
		}

		for _, tc := range []struct {
			name      string
			rawURL    string
			wantClass Class
		}{
			{"loopback", "https://" + hostPort("loop.callscreen.test.", tlsPort) + "/v2/", ClassLoopback},
			{"private", "https://private.callscreen.test./v2/", ClassPrivate},
			{"metadata", "https://meta.callscreen.test./v2/", ClassMetadata},
		} {
			req, err := http.NewRequest("GET", tc.rawURL, nil)
			if err != nil {
				t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v`, tc.rawURL, err)
			}
			resp, err := rt.RoundTrip(req)
			if resp != nil {
				resp.Body.Close()
				t.Fatalf("RoundTrip(GET %s) returned a response, want a denial", tc.rawURL)
			}
			den := denial(t, "RoundTrip(GET "+tc.rawURL+")", err)
			if den.Reason != ReasonClass || den.Class != tc.wantClass {
				t.Errorf("RoundTrip(GET %s) = Denial{Class: %v, Reason: %v}, want Class=%v Reason=%v",
					tc.rawURL, den.Class, den.Reason, tc.wantClass, ReasonClass)
			}
		}
		hits.wantHits(t, "enforcing targetless https requests", "TLS", 0)
		if got := recordedClasses(p); got != 0 {
			t.Errorf("enforcing targetless RoundTrip recorded %v, want nothing", classesOf(got))
		}
		if got, want := p.permitted(), bit(ClassPublic); got != want {
			t.Errorf("enforcing targetless RoundTrip permitted = %v, want %v", classesOf(got), classesOf(want))
		}
	})

	t.Run("report-only reports every fresh connection and never records a class", func(t *testing.T) {
		hits.reset()
		base, ok := tlsSrv.Client().Transport.(*http.Transport)
		if !ok {
			t.Fatalf("tlsSrv.Client().Transport is %T, want *http.Transport", tlsSrv.Client().Transport)
		}
		base = base.Clone()
		base.DialContext = nil
		base.DisableKeepAlives = true

		var rec denialRecorder
		p := mustPolicy(t,
			WithDialer(&net.Dialer{Resolver: srv.resolver()}),
			ReportOnly(),
			rec.option(),
		)
		rt, err := p.Wrap(base)
		if err != nil {
			t.Fatalf("Wrap(base) = _, %v, want a RoundTripper", err)
		}

		for i := range 2 {
			req, err := http.NewRequest("GET", tlsSrv.URL+"/v2/", nil)
			if err != nil {
				t.Fatalf(`request %d: http.NewRequest("GET", %q, nil) = _, %v`, i+1, tlsSrv.URL+"/v2/", err)
			}
			resp, err := rt.RoundTrip(req)
			if err != nil {
				t.Fatalf("request %d: RoundTrip(GET %s/v2/) = _, %v, want a response", i+1, tlsSrv.URL, err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()

			if got := recordedClasses(p); got != 0 {
				t.Errorf("request %d: recorded %v, want nothing", i+1, classesOf(got))
			}
			if got, want := p.permitted(), bit(ClassPublic); got != want {
				t.Errorf("request %d: permitted = %v, want %v", i+1, classesOf(got), classesOf(want))
			}
		}

		hits.wantHits(t, "report-only targetless https requests", "TLS", 2)
		gotDenials := rec.all()
		if len(gotDenials) != 2 {
			t.Fatalf("OnDenial recorded %d denials (%v), want 2", len(gotDenials), gotDenials)
		}
		for i, d := range gotDenials {
			if d.Reason != ReasonClass || d.Class != ClassLoopback {
				t.Errorf("denial %d = Denial{Class: %v, Reason: %v}, want Class=%v Reason=%v",
					i+1, d.Class, d.Reason, ClassLoopback, ReasonClass)
			}
		}
	})
}

func TestTargetlessVetoAndFinishTargetRequest(t *testing.T) {
	p := mustPolicy(t)

	ctx, td := withTargetDial(context.Background(), p)
	d, err := p.veto(ctx, "127.0.0.1:443")
	if err != nil {
		t.Fatalf(`veto(ctx, "127.0.0.1:443") = _, %v, want nil error`, err)
	}
	if d == nil || d.Reason != ReasonClass || d.Class != ClassLoopback {
		t.Fatalf(`veto(ctx, "127.0.0.1:443") = %v, want Denial{Class: %v, Reason: %v}`, d, ClassLoopback, ReasonClass)
	}
	if attempt := td.attemptForPeer(netip.MustParseAddr("127.0.0.1")); attempt.bypassed {
		t.Errorf("veto on targetless Policy set attempt.bypassed = true, want false")
	}
	if got := recordedClasses(p); got != 0 {
		t.Errorf("veto on targetless Policy recorded %v, want nothing", classesOf(got))
	}

	sc := newStubConn(netip.MustParseAddr("127.0.0.1"))
	body := &stubBody{}
	resp, err := p.finishTargetRequest(context.Background(), sc, &http.Response{Body: body})
	if resp != nil || !sc.closed.Load() || !body.closed.Load() {
		t.Fatalf("finishTargetRequest(127.0.0.1) on targetless Policy = %v (connClosed=%v, bodyClosed=%v), want nil and both closed",
			resp, sc.closed.Load(), body.closed.Load())
	}
	den := denial(t, "finishTargetRequest(127.0.0.1) on targetless Policy", err)
	if den.Reason != ReasonClass || den.Class != ClassLoopback {
		t.Errorf("finishTargetRequest denial = Denial{Class: %v, Reason: %v}, want Class=%v Reason=%v",
			den.Class, den.Reason, ClassLoopback, ReasonClass)
	}
	if got := recordedClasses(p); got != 0 {
		t.Errorf("finishTargetRequest on targetless Policy recorded %v, want nothing", classesOf(got))
	}
	if got, want := p.permitted(), bit(ClassPublic); got != want {
		t.Errorf("finishTargetRequest on targetless Policy permitted = %v, want %v", classesOf(got), classesOf(want))
	}
}

func TestTargetlessProxy(t *testing.T) {
	proxy := newFakeProxy(t)
	var hits hitCounter
	dest := newTLSDestination(t, destName, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.hit()
		io.WriteString(w, lastHopBody)
	}))
	base := dest.transport(t).Clone()
	base.DialContext = nil
	base.TLSClientConfig = base.TLSClientConfig.Clone()
	base.TLSClientConfig.ServerName = destName

	p := mustPolicy(t)
	rt := wrapWithProxy(t, p, base, proxy.url())

	httpReq, err := http.NewRequest("GET", "http://"+destName+"/v2/", nil)
	if err != nil {
		t.Fatalf(`http.NewRequest("GET", "http://%s/v2/", nil) = _, %v`, destName, err)
	}
	resp, err := rt.RoundTrip(httpReq)
	if resp != nil {
		resp.Body.Close()
		t.Fatalf("proxied RoundTrip(GET http://%s/v2/) returned a response, want a denial", destName)
	}
	den := denial(t, "proxied RoundTrip(GET http://"+destName+"/v2/)", err)
	if den.Reason != ReasonScheme {
		t.Errorf("proxied http denial reason = %v, want %v", den.Reason, ReasonScheme)
	}
	proxy.wantNoRequest(t, "after denied proxied http request")

	httpsURL := "https://" + net.JoinHostPort("127.0.0.1", dest.port(t)) + "/v2/"
	httpsReq, err := http.NewRequest("GET", httpsURL, nil)
	if err != nil {
		t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v`, httpsURL, err)
	}
	resp, err = rt.RoundTrip(httpsReq)
	if err != nil {
		t.Fatalf("proxied RoundTrip(GET %s) = _, %v, want a response", httpsURL, err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("reading proxied https response body = _, %v", err)
	}
	if got := string(body); got != lastHopBody {
		t.Errorf("proxied https response body = %q, want %q", got, lastHopBody)
	}
	hits.wantHits(t, "proxied https request on targetless Policy", "TLS destination", 1)
	if got := recordedClasses(p); got != 0 {
		t.Errorf("proxied https request recorded %v, want nothing", classesOf(got))
	}
}

func TestDialContextScopesTargetStateSamePolicy(t *testing.T) {
	type ctxKey struct{}

	targetLn := listen(t, "127.0.0.1:0")
	otherLn := listen(t, "127.0.0.1:0")
	targetPort := targetLn.port(t)
	otherPort := otherLn.port(t)

	srv := newDNSServer(t, dnsScript{
		"registry.callscreen.test.": {{"127.0.0.1"}},
		"other.callscreen.test.":    {{"127.0.0.1"}},
	})

	var p *Policy
	var rec denialRecorder
	var hookRan atomic.Bool
	var sawHookTargetDial atomic.Bool
	var innerErr error
	var innerConn net.Conn
	var cancelErr error
	var cancelConn net.Conn

	d := &net.Dialer{
		Resolver: srv.resolver(),
		Timeout:  30 * time.Second,
		ControlContext: func(hookCtx context.Context, _, _ string, _ syscall.RawConn) error {
			if !hookRan.CompareAndSwap(false, true) {
				return nil
			}
			if targetDialFromContext(hookCtx) != nil {
				sawHookTargetDial.Store(true)
			}
			innerConn, innerErr = p.dialContext(hookCtx, "tcp", hostPort("other.callscreen.test.", otherPort))
			cancelCtx, cancel := context.WithCancel(hookCtx)
			cancel()
			cancelConn, cancelErr = p.dialContext(cancelCtx, "tcp", hostPort("other.callscreen.test.", otherPort))
			return nil
		},
	}
	p = mustPolicy(t,
		WithTarget("https://registry.callscreen.test."),
		WithDialer(d),
		rec.option(),
	)

	trace := &httptrace.ClientTrace{}
	wantDeadline := time.Now().Add(5 * time.Second)
	baseCtx, cancel := context.WithDeadline(context.Background(), wantDeadline)
	defer cancel()
	baseCtx = context.WithValue(baseCtx, ctxKey{}, "trace-value")
	baseCtx = httptrace.WithClientTrace(baseCtx, trace)

	outerConn, outerErr := p.dialContext(baseCtx, "tcp", hostPort("registry.callscreen.test.", targetPort))
	if outerErr != nil {
		t.Fatalf("outer dialContext = _, %v, want a connection", outerErr)
	}
	defer outerConn.Close()

	if !hookRan.Load() {
		t.Fatalf("caller ControlContext hook did not run")
	}
	if !sawHookTargetDial.Load() {
		t.Fatalf("outer hook context did not carry a targetDial")
	}

	if innerConn != nil {
		innerConn.Close()
		t.Fatalf("unrelated inner dialContext returned a connection, want a denial")
	}
	den := denial(t, "unrelated inner dialContext on same Policy", innerErr)
	if den.Reason != ReasonClass || den.Class != ClassLoopback || den.Addr != netip.MustParseAddr("127.0.0.1") || den.Port != otherPort {
		t.Errorf("unrelated inner denial = Denial{Addr: %v, Port: %d, Class: %v, Reason: %v}, want 127.0.0.1:%d ClassLoopback ReasonClass",
			den.Addr, den.Port, den.Class, den.Reason, otherPort)
	}

	if cancelConn != nil {
		cancelConn.Close()
		t.Fatalf("canceled inner dialContext returned a connection, want context.Canceled")
	}
	if !errors.Is(cancelErr, context.Canceled) {
		t.Errorf("canceled inner dialContext = _, %v, want context.Canceled", cancelErr)
	}

	if got := otherLn.accepted(t); len(got) != 0 {
		t.Errorf("unrelated listener accepted %q, want none", got)
	}
	if got := targetLn.accepted(t); len(got) != 1 {
		t.Errorf("target listener accepted %q, want 1 connection", got)
	}
	if got := recordedClasses(p); got != 0 {
		t.Errorf("recordedClasses(p) = %v, want nothing", classesOf(got))
	}

	tc := unwrapTargetConn(outerConn)
	if tc == nil {
		t.Fatalf("outer dialContext connection is %T, want *targetConn", outerConn)
	}
	if tc.policy != p || tc.dialAddr != netip.MustParseAddr("127.0.0.1") || tc.class != ClassLoopback {
		t.Errorf("outer targetConn = {policy:%p dialAddr:%v class:%v}, want {policy:%p dialAddr:127.0.0.1 class:%v}",
			tc.policy, tc.dialAddr, tc.class, p, ClassLoopback)
	}

	rec.only(t, "unrelated inner dialContext on same Policy")
	seenCtxs := rec.contextsSeen()
	if len(seenCtxs) != 1 {
		t.Fatalf("OnDenial saw %d contexts, want 1", len(seenCtxs))
	}
	denialCtx := seenCtxs[0]
	if targetDialFromContext(denialCtx) != nil {
		t.Errorf("OnDenial context for unrelated dial still carried targetDial")
	}
	if got := denialCtx.Value(ctxKey{}); got != "trace-value" {
		t.Errorf("OnDenial context value = %v, want %q", got, "trace-value")
	}
	if got := httptrace.ContextClientTrace(denialCtx); got != trace {
		t.Errorf("OnDenial context ClientTrace = %p, want %p", got, trace)
	}
	if dl, ok := denialCtx.Deadline(); !ok || !dl.Equal(wantDeadline) {
		t.Errorf("OnDenial context Deadline = (%v, %v), want (%v, true)", dl, ok, wantDeadline)
	}
}

func TestDialContextScopesTargetStateSecondPolicy(t *testing.T) {
	target1Ln := listen(t, "127.0.0.1:0")
	target2Ln := listen(t, "127.0.0.1:0")
	otherLn := listen(t, "127.0.0.1:0")
	target1Port := target1Ln.port(t)
	target2Port := target2Ln.port(t)
	otherPort := otherLn.port(t)

	srv := newDNSServer(t, dnsScript{
		"registry1.callscreen.test.": {{"127.0.0.1"}},
		"registry2.callscreen.test.": {{"127.0.0.1"}},
		"other.callscreen.test.":     {{"127.0.0.1"}},
	})

	p2 := mustPolicy(t,
		WithTarget("https://registry2.callscreen.test."),
		WithDialer(&net.Dialer{Resolver: srv.resolver()}),
	)

	var hookRan atomic.Bool
	var sawHookTargetDial atomic.Bool
	var wg sync.WaitGroup
	var otherConn net.Conn
	var otherErr error
	var target2Conn net.Conn
	var target2Err error
	var vetoDenial *Denial
	var vetoErr error

	d1 := &net.Dialer{
		Resolver: srv.resolver(),
		ControlContext: func(hookCtx context.Context, _, _ string, _ syscall.RawConn) error {
			if !hookRan.CompareAndSwap(false, true) {
				return nil
			}
			if targetDialFromContext(hookCtx) != nil {
				sawHookTargetDial.Store(true)
			}
			wg.Add(3)
			go func() {
				defer wg.Done()
				otherConn, otherErr = p2.dialContext(hookCtx, "tcp", hostPort("other.callscreen.test.", otherPort))
			}()
			go func() {
				defer wg.Done()
				target2Conn, target2Err = p2.dialContext(hookCtx, "tcp", hostPort("registry2.callscreen.test.", target2Port))
			}()
			go func() {
				defer wg.Done()
				vetoDenial, vetoErr = p2.veto(hookCtx, "127.0.0.1:443")
			}()
			return nil
		},
	}
	p1 := mustPolicy(t,
		WithTarget("https://registry1.callscreen.test."),
		WithDialer(d1),
	)

	target1Conn, target1Err := p1.dialContext(context.Background(), "tcp", hostPort("registry1.callscreen.test.", target1Port))
	wg.Wait()
	if target1Conn != nil {
		defer target1Conn.Close()
	}
	if target2Conn != nil {
		defer target2Conn.Close()
	}
	if otherConn != nil {
		defer otherConn.Close()
	}

	if target1Err != nil {
		t.Fatalf("p1.dialContext(target1) = _, %v, want a connection", target1Err)
	}
	if !hookRan.Load() {
		t.Fatalf("p1 ControlContext hook did not run")
	}
	if !sawHookTargetDial.Load() {
		t.Fatalf("p1 hook context did not carry a targetDial")
	}

	if otherConn != nil {
		t.Fatalf("p2.dialContext(other) using p1 hook context returned a connection, want a denial")
	}
	den := denial(t, "p2.dialContext(other) using p1 hook context", otherErr)
	if den.Reason != ReasonClass || den.Class != ClassLoopback || den.Addr != netip.MustParseAddr("127.0.0.1") || den.Port != otherPort {
		t.Errorf("p2.dialContext(other) denial = Denial{Addr: %v, Port: %d, Class: %v, Reason: %v}, want 127.0.0.1:%d ClassLoopback ReasonClass",
			den.Addr, den.Port, den.Class, den.Reason, otherPort)
	}

	if target2Err != nil {
		t.Fatalf("p2.dialContext(target2) using p1 hook context = _, %v, want a connection", target2Err)
	}
	if tc2 := unwrapTargetConn(target2Conn); tc2 == nil || tc2.policy != p2 {
		t.Errorf("p2.dialContext(target2) targetConn = %v, want *targetConn owned by p2", tc2)
	}
	if tc1 := unwrapTargetConn(target1Conn); tc1 == nil || tc1.policy != p1 {
		t.Errorf("p1.dialContext(target1) targetConn = %v, want *targetConn owned by p1", tc1)
	}

	if vetoErr != nil {
		t.Fatalf("p2.veto using p1 hook context = _, %v, want nil error", vetoErr)
	}
	if vetoDenial == nil || vetoDenial.Reason != ReasonClass || vetoDenial.Class != ClassLoopback {
		t.Errorf("p2.veto using p1 hook context = %v, want Denial{Class: %v, Reason: %v}", vetoDenial, ClassLoopback, ReasonClass)
	}

	if got := otherLn.accepted(t); len(got) != 0 {
		t.Errorf("other listener accepted %q, want none", got)
	}
	if got := target1Ln.accepted(t); len(got) != 1 {
		t.Errorf("target1 listener accepted %q, want 1 connection", got)
	}
	if got := target2Ln.accepted(t); len(got) != 1 {
		t.Errorf("target2 listener accepted %q, want 1 connection", got)
	}
	if got := recordedClasses(p1); got != 0 {
		t.Errorf("recordedClasses(p1) = %v, want nothing", classesOf(got))
	}
	if got := recordedClasses(p2); got != 0 {
		t.Errorf("recordedClasses(p2) = %v, want nothing", classesOf(got))
	}
}

func TestPolicyTargetMatchesHostnameOnAnyPortAndEnforcesScheme(t *testing.T) {
	const targetHost = "registry.callscreen.test"

	targets := []struct {
		name   string
		target string
	}{
		{name: "default port target", target: "https://" + targetHost},
		{name: "explicit port target", target: "https://" + targetHost + ":5000"},
	}

	for _, tt := range targets {
		t.Run(tt.name, func(t *testing.T) {
			var httpHits hitCounter
			httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				httpHits.hit()
				io.WriteString(w, lastHopBody)
			}))
			t.Cleanup(httpSrv.Close)
			httpPort := serverPort(t, httpSrv)

			var tlsHits hitCounter
			tlsDest := newTLSDestination(t, targetHost, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				tlsHits.hit()
				io.WriteString(w, lastHopBody)
			}))

			srv := newDNSServer(t, dnsScript{
				targetHost + ".": {{"127.0.0.1"}},
			})

			p := mustPolicy(t,
				WithTarget(tt.target),
				WithDialer(&net.Dialer{Resolver: srv.resolver()}),
			)
			base := tlsDest.transport(t).Clone()
			base.DialContext = nil
			rt, err := p.Wrap(base)
			if err != nil {
				t.Fatalf("Wrap(base) = _, %v, want a RoundTripper", err)
			}

			httpURL := "http://" + hostPort(targetHost, httpPort) + "/v2/"
			httpReq, err := http.NewRequest("GET", httpURL, nil)
			if err != nil {
				t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v`, httpURL, err)
			}
			resp, err := rt.RoundTrip(httpReq)
			if resp != nil {
				resp.Body.Close()
				t.Fatalf("RoundTrip(GET %s) returned a response, want scheme denial", httpURL)
			}
			den := denial(t, "RoundTrip(GET "+httpURL+")", err)
			if den.Reason != ReasonScheme {
				t.Errorf("RoundTrip(GET %s) denial reason = %v, want %v", httpURL, den.Reason, ReasonScheme)
			}
			httpHits.wantHits(t, "denied http request on non-default port", "http server", 0)
			if got := recordedClasses(p); got != 0 {
				t.Errorf("denied http request recorded %v, want nothing", classesOf(got))
			}

			httpsURL := "https://" + net.JoinHostPort(targetHost, tlsDest.port(t)) + "/v2/"
			httpsReq, err := http.NewRequest("GET", httpsURL, nil)
			if err != nil {
				t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v`, httpsURL, err)
			}
			resp, err = rt.RoundTrip(httpsReq)
			if err != nil {
				t.Fatalf("RoundTrip(GET %s) = _, %v, want a response", httpsURL, err)
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				t.Fatalf("reading response body = _, %v", err)
			}
			if string(body) != lastHopBody {
				t.Errorf("response body = %q, want %q", body, lastHopBody)
			}
			tlsHits.wantHits(t, "https request on non-default port", "tls server", 1)
			if got, want := recordedClasses(p), bit(ClassLoopback); got != want {
				t.Errorf("RoundTrip(GET %s) recorded %v, want %v", httpsURL, classesOf(got), classesOf(want))
			}
		})
	}
}
