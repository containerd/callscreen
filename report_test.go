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
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// denialRecorder records denials and contexts from concurrent OnDenial calls.
type denialRecorder struct {
	mu       sync.Mutex
	denials  []*Denial
	contexts []context.Context
}

// option returns an OnDenial option that records callbacks in r.
func (r *denialRecorder) option() Option {
	return OnDenial(func(ctx context.Context, d *Denial) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.denials = append(r.denials, d)
		r.contexts = append(r.contexts, ctx)
	})
}

// all returns the recorded denials in callback order.
func (r *denialRecorder) all() []*Denial {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*Denial(nil), r.denials...)
}

// contextsSeen returns the recorded contexts in callback order.
func (r *denialRecorder) contextsSeen() []context.Context {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]context.Context(nil), r.contexts...)
}

// summary lists what was recorded, for a failure message.
func (r *denialRecorder) summary() string {
	got := r.all()
	parts := make([]string, len(got))
	for i, d := range got {
		parts[i] = fmt.Sprintf("{%v %v}", d.Reason, d.Addr)
	}
	return "[" + strings.Join(parts, " ") + "]"
}

// wantReasons fails the test unless the callback was called for exactly these
// reasons, in this order.
func (r *denialRecorder) wantReasons(t *testing.T, desc string, want ...Reason) {
	t.Helper()
	got := r.all()
	same := len(got) == len(want)
	for i := 0; same && i < len(got); i++ {
		same = got[i].Reason == want[i]
	}
	if !same {
		t.Errorf("%s: OnDenial was called with %s, want %v", desc, r.summary(), want)
	}
}

// wantNone fails the test unless the callback was never called.
func (r *denialRecorder) wantNone(t *testing.T, desc string) {
	t.Helper()
	if got := r.all(); len(got) != 0 {
		t.Errorf("%s: OnDenial was called %d times with %s, want no call", desc, len(got), r.summary())
	}
}

// only returns the callback's single denial. It fails the test unless the
// callback ran exactly once.
func (r *denialRecorder) only(t *testing.T, desc string) *Denial {
	t.Helper()
	got := r.all()
	if len(got) != 1 {
		t.Fatalf("%s: OnDenial was called %d times with %s, want exactly one call", desc, len(got), r.summary())
	}
	return got[0]
}

// serverPort is the listening port of a test server.
func serverPort(t *testing.T, srv *httptest.Server) int {
	t.Helper()
	tcp, ok := srv.Listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("srv.Listener.Addr() is a %T, want a *net.TCPAddr to read the port from", srv.Listener.Addr())
	}
	return tcp.Port
}

// reportOnlyOpts appends ReportOnly when reportOnly is true.
func reportOnlyOpts(reportOnly bool, opts ...Option) []Option {
	if reportOnly {
		return append(opts, ReportOnly())
	}
	return opts
}

// Report-only mode reports the refused address at the pre-connect check, then
// permits the connection.
func TestReportOnlyClassRuleInDirectMode(t *testing.T) {
	tests := []struct {
		name        string
		reportOnly  bool
		wantConnect bool
		wantReasons []Reason
	}{
		{
			name:        "enforcing",
			wantReasons: []Reason{ReasonClass},
		},
		{
			name:        "report-only",
			reportOnly:  true,
			wantConnect: true,
			wantReasons: []Reason{ReasonClass},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ln := listen(t, "127.0.0.1:0")
			port := ln.port(t)
			srv := newDNSServer(t, dnsScript{"denied.callscreen.test.": {{"127.0.0.1"}}})
			var rec denialRecorder
			// The public target permits only Public. Loopback is
			// outside that class.
			p := mustPolicy(t, reportOnlyOpts(tt.reportOnly,
				WithTarget("https://93.184.216.34"),
				WithDialer(&net.Dialer{Resolver: srv.resolver()}),
				rec.option(),
			)...)
			address := net.JoinHostPort("denied.callscreen.test.", strconv.Itoa(port))
			desc := `dialContext("tcp", "` + address + `") under a public baseline, ` + tt.name

			conn, err := p.dialContext(context.Background(), "tcp", address)

			if conn != nil {
				conn.Close()
			}
			if tt.wantConnect {
				if err != nil {
					t.Fatalf("%s = _, %v, want a connection", desc, err)
				}
				if got := ln.accepted(t); len(got) != 1 {
					t.Errorf("%s: the listener accepted connections from %q, want one connection", desc, got)
				}
			} else {
				if err == nil {
					t.Fatalf("%s = a connection, nil, want the loopback answer denied", desc)
				}
				d := denial(t, desc, err)
				if got, want := d.Reason, ReasonClass; got != want {
					t.Errorf("%s denial reason = %v, want %v", desc, got, want)
				}
				if got := ln.accepted(t); len(got) != 0 {
					t.Errorf("%s: the listener accepted connections from %q, want none", desc, got)
				}
			}
			rec.wantReasons(t, desc, tt.wantReasons...)
			for i, d := range rec.all() {
				if got, want := d.Addr, netip.MustParseAddr("127.0.0.1"); got != want {
					t.Errorf("%s: OnDenial call %d Addr = %v, want %v", desc, i+1, got, want)
				}
				if got, want := d.Port, port; got != want {
					t.Errorf("%s: OnDenial call %d Port = %d, want %d", desc, i+1, got, want)
				}
			}
		})
	}
}

// The scheme check reports a URL without an address. The server receives a
// request only in report-only mode.
func TestReportOnlySchemeRule(t *testing.T) {
	tests := []struct {
		name       string
		reportOnly bool
		wantHits   int
	}{
		{name: "enforcing", wantHits: 0},
		{name: "report-only", reportOnly: true, wantHits: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var hits hitCounter
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				hits.hit()
				io.WriteString(w, lastHopBody)
			}))
			t.Cleanup(srv.Close)
			var rec denialRecorder
			// Loopback is permitted. Only the http scheme
			// violates the policy.
			p := mustPolicy(t, reportOnlyOpts(tt.reportOnly, WithTarget("https://127.0.0.1"), rec.option())...)
			// A nil Proxy keeps the test independent of the
			// environment.
			rt, err := p.Wrap(&http.Transport{})
			if err != nil {
				t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
			}
			desc := "client.Get(" + srv.URL + ") against an https baseline, " + tt.name

			resp, err := (&http.Client{Transport: rt}).Get(srv.URL)

			if tt.reportOnly {
				if err != nil {
					t.Fatalf("%s = _, %v, want a response", desc, err)
				}
				body, readErr := io.ReadAll(resp.Body)
				resp.Body.Close()
				if readErr != nil {
					t.Fatalf("%s: reading the body = _, %v, want %q", desc, readErr, lastHopBody)
				}
				if string(body) != lastHopBody {
					t.Errorf("%s body = %q, want %q", desc, body, lastHopBody)
				}
			} else {
				if err == nil {
					resp.Body.Close()
					t.Fatalf("%s = a response, nil, want the http scheme denied", desc)
				}
				denial(t, desc, err)
			}
			hits.wantHits(t, desc, "destination", tt.wantHits)
			rec.wantReasons(t, desc, ReasonScheme)
			d := rec.only(t, desc)
			if d.URL == nil || d.URL.String() != srv.URL {
				t.Errorf("%s: OnDenial URL = %v, want %v", desc, d.URL, srv.URL)
			}
			if d.Addr.IsValid() {
				t.Errorf("%s: OnDenial Addr = %v, want the zero Addr", desc, d.Addr)
			}
		})
	}
}

// Each report identifies the denied destination and reason.
func TestOnDenialReportsTheDestination(t *testing.T) {
	const port = 8080
	tests := []struct {
		name       string
		opts       []Option
		answer     []string
		wantReason Reason
		wantAddr   string
		wantClass  Class
	}{
		{
			name:       "class",
			opts:       []Option{WithTarget("https://93.184.216.34")},
			answer:     []string{"127.0.0.1"},
			wantReason: ReasonClass,
			wantAddr:   "127.0.0.1",
			wantClass:  ClassLoopback,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := newDNSServer(t, dnsScript{"host.callscreen.test.": {tt.answer}})
			var rec denialRecorder
			opts := append([]Option{WithDialer(stopDialer(srv)), rec.option()}, tt.opts...)
			p := mustPolicy(t, opts...)
			address := net.JoinHostPort("host.callscreen.test.", strconv.Itoa(port))
			desc := `dialContext("tcp", "` + address + `") resolving to ` + strings.Join(tt.answer, " ")

			conn, err := p.dialContext(context.Background(), "tcp", address)

			if conn != nil {
				conn.Close()
			}
			if err == nil {
				t.Fatalf("%s = a connection, nil, want a denial", desc)
			}
			d := rec.only(t, desc)
			if got, want := d.Reason, tt.wantReason; got != want {
				t.Errorf("%s: OnDenial reason = %v, want %v", desc, got, want)
			}
			if got, want := d.Addr, netip.MustParseAddr(tt.wantAddr); got != want {
				t.Errorf("%s: OnDenial Addr = %v, want %v", desc, got, want)
			}
			if got, want := d.Class, tt.wantClass; got != want {
				t.Errorf("%s: OnDenial Class = %v, want %v", desc, got, want)
			}
			if got, want := d.Port, port; got != want {
				t.Errorf("%s: OnDenial Port = %d, want %d", desc, got, want)
			}
		})
	}

	// The scheme check reports a URL before the destination address is
	// known.
	t.Run("scheme", func(t *testing.T) {
		var rec denialRecorder
		p := mustPolicy(t, WithTarget("https://127.0.0.1"), rec.option())
		rt, err := p.Wrap(&http.Transport{})
		if err != nil {
			t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
		}
		const target = "http://127.0.0.1:8080/v2/"
		desc := "client.Get(" + target + ") against an https baseline"

		resp, err := (&http.Client{Transport: rt}).Get(target)

		if err == nil {
			resp.Body.Close()
			t.Fatalf("%s = a response, nil, want the http scheme denied", desc)
		}
		d := rec.only(t, desc)
		if got, want := d.Reason, ReasonScheme; got != want {
			t.Errorf("%s: OnDenial reason = %v, want %v", desc, got, want)
		}
		if d.URL == nil || d.URL.String() != target {
			t.Errorf("%s: OnDenial URL = %v, want %v", desc, d.URL, target)
		}
	})
}

// A permitted request succeeds, and OnDenial is not called for it.
func TestOnDenialNotCalledForAPermittedDestination(t *testing.T) {
	clearProxyEnv(t)
	tests := []struct {
		name string
		// proxied is whether the request goes through a proxy.
		proxied bool
		// wantBody is what the request answers with.
		wantBody string
	}{
		{name: "direct", wantBody: lastHopBody},
		{name: "proxy", proxied: true, wantBody: proxyBody},
	}
	for _, tt := range tests {
		for _, mode := range []string{"enforcing", "report-only"} {
			t.Run(tt.name+", "+mode, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					io.WriteString(w, lastHopBody)
				}))
				t.Cleanup(srv.Close)
				port := serverPort(t, srv)
				var rec denialRecorder
				dialer := testResolver(t, dnsScript{destName + ".": {{"127.0.0.1"}}})
				// The http target 127.0.0.1 sets the http
				// baseline and permits the loopback destination.
				opts := []Option{
					WithTarget("http://127.0.0.1"),
					WithDialer(dialer),
					rec.option(),
				}
				p := mustPolicy(t, reportOnlyOpts(mode == "report-only", opts...)...)
				base := &http.Transport{}
				var rt http.RoundTripper
				target := "http://" + destName + ":" + strconv.Itoa(port) + "/v2/"
				if tt.proxied {
					proxy := newFakeProxy(t)
					rt = wrapWithProxy(t, p, base, proxy.url())
				} else {
					var err error
					rt, err = p.Wrap(base)
					if err != nil {
						t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
					}
				}
				desc := "client.Get(" + target + "), " + tt.name + ", " + mode

				resp, err := (&http.Client{Transport: rt}).Get(target)

				if err != nil {
					t.Fatalf("%s = _, %v, want a response", desc, err)
				}
				body, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil {
					t.Fatalf("%s: reading the body = _, %v, want %q", desc, err, tt.wantBody)
				}
				if string(body) != tt.wantBody {
					t.Errorf("%s body = %q, want %q", desc, body, tt.wantBody)
				}
				rec.wantNone(t, desc)
			})
		}
	}
}

// In report-only mode, a failed request to the target leaves its class
// unrecorded and reports nothing. The first response from the target adds its
// address class to the baseline and reports nothing.
func TestReportOnlyAtTheTargetsFirstConnection(t *testing.T) {
	closedPort := closedLoopbackPort(t)
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, lastHopBody)
	}))
	t.Cleanup(httpSrv.Close)
	srv := newDNSServer(t, dnsScript{"registry.callscreen.test.": {{"127.0.0.1"}}})
	var rec denialRecorder
	p := mustPolicy(t,
		WithTarget("http://registry.callscreen.test."),
		WithDialer(&net.Dialer{Resolver: srv.resolver()}),
		rec.option(),
		ReportOnly(),
	)
	rt, err := p.Wrap(&http.Transport{})
	if err != nil {
		t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
	}
	failedTarget := "http://" + hostPort("registry.callscreen.test.", closedPort) + "/v2/"
	failedDesc := "RoundTrip(GET " + failedTarget + ") on a closed port in report-only mode"
	req, err := http.NewRequest("GET", failedTarget, nil)
	if err != nil {
		t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v, want a request`, failedTarget, err)
	}

	resp, err := rt.RoundTrip(req)
	if resp != nil {
		resp.Body.Close()
		t.Fatalf("%s returned a response, want none", failedDesc)
	}
	if err == nil {
		t.Fatalf("%s = _, nil, want a connection error", failedDesc)
	}
	rec.wantNone(t, failedDesc)
	if got := recordedClasses(p); got != 0 {
		t.Fatalf("%s recorded %v, want nothing", failedDesc, classesOf(got))
	}

	openTarget := "http://" + hostPort("registry.callscreen.test.", serverPort(t, httpSrv)) + "/v2/"
	openDesc := "RoundTrip(GET " + openTarget + ") on an open port in report-only mode"
	req2, err := http.NewRequest("GET", openTarget, nil)
	if err != nil {
		t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v, want a request`, openTarget, err)
	}

	resp, err = rt.RoundTrip(req2)
	if err != nil {
		t.Fatalf("%s = _, %v, want a response", openDesc, err)
	}
	resp.Body.Close()
	rec.wantNone(t, openDesc)
	if got, want := recordedClasses(p), bit(ClassLoopback); got != want {
		t.Errorf("%s recorded %v, want %v", openDesc, classesOf(got), classesOf(want))
	}
}

func TestReportOnlyTargetAfterRecordingReportsOnce(t *testing.T) {
	doGet := func(t *testing.T, rt http.RoundTripper, target, desc string) {
		t.Helper()
		req, err := http.NewRequest("GET", target, nil)
		if err != nil {
			t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v, want a request`, target, err)
		}
		resp, err := rt.RoundTrip(req)
		if err != nil {
			t.Fatalf("%s = _, %v, want a response", desc, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}

	t.Run("recorded before dial", func(t *testing.T) {
		httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			io.WriteString(w, lastHopBody)
		}))
		t.Cleanup(httpSrv.Close)
		port := serverPort(t, httpSrv)
		srv := newDNSServer(t, dnsScript{"registry.callscreen.test.": {{"127.0.0.1"}}})
		var rec denialRecorder
		p := mustPolicy(t,
			WithTarget("http://registry.callscreen.test."),
			WithDialer(&net.Dialer{Resolver: srv.resolver()}),
			rec.option(),
			ReportOnly(),
		)
		rt, err := p.Wrap(&http.Transport{})
		if err != nil {
			t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
		}
		recordTargetConnect(t, p, "10.0.0.1")
		target := "http://" + hostPort("registry.callscreen.test.", port) + "/v2/"
		desc := "RoundTrip(GET " + target + ") after recording private in report-only mode"

		doGet(t, rt, target, desc)
		doGet(t, rt, target, desc+" (reused connection)")

		d := rec.only(t, desc)
		if got, want := d.Reason, ReasonClass; got != want {
			t.Errorf("%s OnDenial Reason = %v, want %v", desc, got, want)
		}
		if got, want := d.Addr, netip.MustParseAddr("127.0.0.1"); got != want {
			t.Errorf("%s OnDenial Addr = %v, want %v", desc, got, want)
		}
		if got, want := d.Port, port; got != want {
			t.Errorf("%s OnDenial Port = %d, want %d", desc, got, want)
		}
		if got, want := d.Class, ClassLoopback; got != want {
			t.Errorf("%s OnDenial Class = %v, want %v", desc, got, want)
		}
	})

	t.Run("recorded before unspecified dial", func(t *testing.T) {
		skipUnlessConnectSupported(t, "tcp4", "127.0.0.1:0", "tcp4", "0.0.0.0")
		var hits hitCounter
		httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.hit()
			io.WriteString(w, lastHopBody)
		}))
		t.Cleanup(httpSrv.Close)
		port := serverPort(t, httpSrv)
		srv := newDNSServer(t, dnsScript{"registry.callscreen.test.": {{"0.0.0.0"}}})
		var rec denialRecorder
		p := mustPolicy(t,
			WithTarget("http://registry.callscreen.test."),
			WithDialer(&net.Dialer{Resolver: srv.resolver()}),
			rec.option(),
			ReportOnly(),
		)
		rt, err := p.Wrap(&http.Transport{})
		if err != nil {
			t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
		}
		recordTargetConnect(t, p, "10.0.0.1")
		target := "http://" + hostPort("registry.callscreen.test.", port) + "/v2/"
		desc := "RoundTrip(GET " + target + ") resolving to 0.0.0.0 after recording private in report-only mode"

		doGet(t, rt, target, desc)
		doGet(t, rt, target, desc+" (reused connection)")
		hits.wantHits(t, desc, "server", 2)

		d := rec.only(t, desc)
		if got, want := d.Reason, ReasonClass; got != want {
			t.Errorf("%s OnDenial Reason = %v, want %v", desc, got, want)
		}
		if got, want := d.Addr, netip.MustParseAddr("0.0.0.0"); got != want {
			t.Errorf("%s OnDenial Addr = %v, want %v", desc, got, want)
		}
		if got, want := d.Port, port; got != want {
			t.Errorf("%s OnDenial Port = %d, want %d", desc, got, want)
		}
		if got, want := d.Class, ClassLoopback; got != want {
			t.Errorf("%s OnDenial Class = %v, want %v", desc, got, want)
		}
	})

	// Candidate 1 passes veto while recorded is empty, records ClassPrivate in
	// ControlContext, and fails before connecting. Candidate 2 then runs veto
	// with ClassPrivate recorded and connects.
	for _, second := range []string{"127.0.0.1", "0.0.0.0"} {
		t.Run("recorded between candidate attempts, second "+second, func(t *testing.T) {
			if second == "0.0.0.0" {
				skipUnlessConnectSupported(t, "tcp4", "127.0.0.1:0", "tcp4", "0.0.0.0")
			}
			var hits hitCounter
			httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				hits.hit()
				io.WriteString(w, lastHopBody)
			}))
			t.Cleanup(httpSrv.Close)
			port := serverPort(t, httpSrv)
			srv := newDNSServer(t, dnsScript{
				"registry.callscreen.test.": {{"127.0.0.1", second}},
			})
			var p *Policy
			var rec denialRecorder
			var calls int
			d := &net.Dialer{
				Resolver: srv.resolver(),
				ControlContext: func(_ context.Context, _, _ string, _ syscall.RawConn) error {
					calls++
					if calls == 1 {
						recordTargetConnect(t, p, "10.0.0.1")
						return errStopDial
					}
					return nil
				},
			}
			p = mustPolicy(t,
				WithTarget("http://registry.callscreen.test."),
				WithDialer(d),
				rec.option(),
				ReportOnly(),
			)
			rt, err := p.Wrap(&http.Transport{})
			if err != nil {
				t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
			}
			target := "http://" + hostPort("registry.callscreen.test.", port) + "/v2/"
			desc := "RoundTrip(GET " + target + ") recording private between 127.0.0.1 and " + second + " in report-only mode"

			doGet(t, rt, target, desc)
			doGet(t, rt, target, desc+" (reused connection)")
			hits.wantHits(t, desc, "server", 2)

			denied := rec.only(t, desc)
			if got, want := denied.Reason, ReasonClass; got != want {
				t.Errorf("%s OnDenial Reason = %v, want %v", desc, got, want)
			}
			if got, want := denied.Addr, netip.MustParseAddr(second); got != want {
				t.Errorf("%s OnDenial Addr = %v, want %v", desc, got, want)
			}
			if got, want := denied.Port, port; got != want {
				t.Errorf("%s OnDenial Port = %d, want %d", desc, got, want)
			}
			if got, want := denied.Class, ClassLoopback; got != want {
				t.Errorf("%s OnDenial Class = %v, want %v", desc, got, want)
			}
		})
	}

	// net.IP.String formats ::ffff:0.0.0.0 as "0.0.0.0" before net.Dialer
	// calls ControlContext. This subtest calls controlContext and
	// finishTargetRequest directly to exercise "::ffff:0.0.0.0".
	t.Run("recorded between candidate attempts, second ::ffff:0.0.0.0", func(t *testing.T) {
		ln := listen(t, "127.0.0.1:0")
		port := ln.port(t)
		var rec denialRecorder
		p := mustPolicy(t,
			WithTarget("https://registry.callscreen.test."),
			rec.option(),
			ReportOnly(),
		)
		ctx, td := withTargetDial(context.Background())
		ctrl := p.controlContext()
		if err := ctrl(ctx, "tcp4", hostPort("127.0.0.1", port), nil); err != nil {
			t.Fatalf("candidate 1 controlContext = %v, want nil", err)
		}
		recordTargetConnect(t, p, "10.0.0.1")
		if err := ctrl(ctx, "tcp6", hostPort("::ffff:0.0.0.0", port), nil); err != nil {
			t.Fatalf("candidate 2 controlContext = %v, want nil", err)
		}
		rawConn, err := net.Dial("tcp4", hostPort("127.0.0.1", port))
		if err != nil {
			t.Fatalf("net.Dial(127.0.0.1:%d) = _, %v, want a connection", port, err)
		}
		defer rawConn.Close()
		conn := rawConn
		if ap, ok := peerAddrPort(rawConn.RemoteAddr()); ok {
			p.mu.Lock()
			attempt := td.attemptForPeer(ap.Addr())
			p.mu.Unlock()
			if attempt.bypassed {
				conn = &targetConn{Conn: rawConn, dialAddr: attempt.addr}
			}
		}
		resp, err := p.finishTargetRequest(ctx, conn, &http.Response{Body: http.NoBody})
		if err != nil {
			t.Fatalf("finishTargetRequest = _, %v, want a response", err)
		}
		resp.Body.Close()

		desc := "target request with ::ffff:0.0.0.0 second candidate in report-only mode"
		denied := rec.only(t, desc)
		if got, want := denied.Addr, netip.MustParseAddr("::ffff:0.0.0.0"); got != want {
			t.Errorf("%s OnDenial Addr = %v, want %v", desc, got, want)
		}
		if got, want := denied.Port, port; got != want {
			t.Errorf("%s OnDenial Port = %d, want %d", desc, got, want)
		}
		if got, want := denied.Class, ClassLoopback; got != want {
			t.Errorf("%s OnDenial Class = %v, want %v", desc, got, want)
		}
		if got, want := denied.Reason, ReasonClass; got != want {
			t.Errorf("%s OnDenial Reason = %v, want %v", desc, got, want)
		}
	})

	// With LocalAddr set to [::]:0, net.Dialer dials IPv4 targets on a tcp6
	// socket.
	t.Run("concurrent recording with IPv6 LocalAddr", func(t *testing.T) {
		if !usableIPv6Loopback(t) {
			t.Skip("no usable IPv6 loopback on this machine")
		}
		httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			io.WriteString(w, lastHopBody)
		}))
		t.Cleanup(httpSrv.Close)
		port := serverPort(t, httpSrv)
		probeDialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv6unspecified}}
		probeConn, err := probeDialer.Dial("tcp", hostPort("127.0.0.1", port))
		if err != nil {
			t.Skipf("dialing 127.0.0.1 from [::]:0 unsupported on this machine: %v", err)
		}
		probeConn.Close()

		srv := newDNSServer(t, dnsScript{"registry.callscreen.test.": {{"127.0.0.1"}}})
		var p *Policy
		var rec denialRecorder
		d := &net.Dialer{
			Resolver:  srv.resolver(),
			LocalAddr: &net.TCPAddr{IP: net.IPv6unspecified},
			ControlContext: func(_ context.Context, _, _ string, _ syscall.RawConn) error {
				recordTargetConnect(t, p, "10.0.0.1")
				return nil
			},
		}
		p = mustPolicy(t,
			WithTarget("http://registry.callscreen.test."),
			WithDialer(d),
			rec.option(),
			ReportOnly(),
		)
		rt, err := p.Wrap(&http.Transport{})
		if err != nil {
			t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
		}
		target := "http://" + hostPort("registry.callscreen.test.", port) + "/v2/"
		desc := "RoundTrip(GET " + target + ") from LocalAddr [::]:0 after concurrent private recording in report-only mode"

		doGet(t, rt, target, desc)
		doGet(t, rt, target, desc+" (reused connection)")

		denied := rec.only(t, desc)
		if got, want := denied.Addr, netip.MustParseAddr("127.0.0.1"); got != want {
			t.Errorf("%s OnDenial Addr = %v, want %v", desc, got, want)
		}
		if got, want := denied.Port, port; got != want {
			t.Errorf("%s OnDenial Port = %d, want %d", desc, got, want)
		}
		if got, want := denied.Class, ClassLoopback; got != want {
			t.Errorf("%s OnDenial Class = %v, want %v", desc, got, want)
		}
		if got, want := denied.Reason, ReasonClass; got != want {
			t.Errorf("%s OnDenial Reason = %v, want %v", desc, got, want)
		}
	})
}

// New fails when OnDenial is given a nil callback.
func TestOnDenialRejectsANilCallback(t *testing.T) {
	p, err := New(WithTarget("https://93.184.216.34"), OnDenial(nil))

	if err == nil {
		t.Fatalf("New(WithTarget(%q), OnDenial(nil)) = %v, nil, want an error", "https://93.184.216.34", p)
	}
	if p != nil {
		t.Errorf("New(WithTarget(%q), OnDenial(nil)) = %v, %v, want a nil Policy alongside the error", "https://93.184.216.34", p, err)
	}
}

// panicValue identifies the callback's panic.
type panicValue struct{}

// A panic in the OnDenial callback propagates to the caller of RoundTrip.
func TestOnDenialPanicPropagates(t *testing.T) {
	p := mustPolicy(t, WithTarget("https://127.0.0.1"), OnDenial(func(context.Context, *Denial) {
		panic(panicValue{})
	}))
	rt, err := p.Wrap(&http.Transport{})
	if err != nil {
		t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
	}
	const target = "http://127.0.0.1:8080/v2/"
	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v, want a request`, target, err)
	}

	got := func() (recovered any) {
		defer func() { recovered = recover() }()
		resp, err := rt.RoundTrip(req)
		if err == nil {
			resp.Body.Close()
		}
		return nil
	}()

	if _, ok := got.(panicValue); !ok {
		t.Errorf("RoundTrip(GET %s) with a panicking OnDenial recovered %v (%T), want the callback's panic value", target, got, got)
	}
}

// The callback may acquire the policy's lock to read its state. In the target
// case, veto acquires that lock to inspect the recorded class and record the
// dial attempt before decide calls OnDenial.
func TestOnDenialRunsOutsideThePolicyLock(t *testing.T) {
	tests := []struct {
		name string
		opts []Option
		// recorded is an address whose class the policy records for the target
		// before the dial, or "".
		recorded string
		host     string
		answer   []string
	}{
		{
			name:   "the address class rule in the dialer",
			opts:   []Option{WithTarget("https://93.184.216.34")},
			host:   "host.callscreen.test.",
			answer: []string{"10.0.0.1"},
		},
		{
			name:     "the target's answer after recording",
			opts:     []Option{WithTarget("https://host.callscreen.test.")},
			recorded: "127.0.0.1",
			host:     "host.callscreen.test.",
			answer:   []string{"10.0.0.1"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := newDNSServer(t, dnsScript{tt.host: {tt.answer}})
			var p *Policy
			read := make(chan classSet, 4)
			opts := append([]Option{
				WithDialer(stopDialer(srv)),
				OnDenial(func(context.Context, *Denial) {
					// Both methods acquire the policy's
					// lock.
					recordedClasses(p)
					read <- p.permitted()
				}),
			}, tt.opts...)
			p = mustPolicy(t, opts...)
			if tt.recorded != "" {
				recordTargetConnect(t, p, tt.recorded)
			}
			address := net.JoinHostPort(strings.TrimSuffix(tt.host, "."), "443")
			desc := `dialContext("tcp", "` + address + `") with an OnDenial that reads the policy, denied by ` + tt.name
			done := make(chan error, 1)

			// The buffered channel lets the goroutine exit after
			// the test times out.
			go func() {
				conn, err := p.dialContext(context.Background(), "tcp", address)
				if conn != nil {
					conn.Close()
				}
				done <- err
			}()

			select {
			case err := <-done:
				if err == nil {
					t.Fatalf("%s = a connection, nil, want a denial", desc)
				}
				denial(t, desc, err)
			case <-time.After(30 * time.Second):
				t.Fatalf("%s did not return, want a denial", desc)
			}
			if len(read) == 0 {
				t.Errorf("%s: the callback read the policy 0 times, want at least once", desc)
			}
		})
	}

	t.Run("finishTargetRequest", func(t *testing.T) {
		var p *Policy
		read := make(chan classSet, 4)
		p = mustPolicy(t,
			WithTarget("https://host.callscreen.test."),
			OnDenial(func(context.Context, *Denial) {
				recordedClasses(p)
				read <- p.permitted()
			}),
		)
		recordTargetConnect(t, p, "127.0.0.1")
		sc := newStubConn(netip.MustParseAddr("10.0.0.1"))
		tc := &targetConn{Conn: sc, dialAddr: netip.MustParseAddr("10.0.0.1")}
		desc := "finishTargetRequest with an OnDenial that reads the policy"
		done := make(chan error, 1)

		go func() {
			resp, err := p.finishTargetRequest(context.Background(), tc, &http.Response{Body: http.NoBody})
			if resp != nil {
				resp.Body.Close()
			}
			done <- err
		}()

		select {
		case err := <-done:
			if err == nil {
				t.Fatalf("%s = a response, nil, want a denial", desc)
			}
			denial(t, desc, err)
		case <-time.After(30 * time.Second):
			t.Fatalf("%s did not return, want a denial", desc)
		}
		if len(read) == 0 {
			t.Errorf("%s: the callback read the policy 0 times, want at least once", desc)
		}
	})
}

// reportCtxKey is the key of the context test's value.
type reportCtxKey struct{}

// The callback receives the request's context values at every check,
// including on net/http's dial goroutine.
func TestOnDenialReceivesTheRequestContext(t *testing.T) {
	const want = "the caller's value"
	tests := []struct {
		name string
		opts []Option
		// target is the request URL.
		target func(port int) string
		// wantReason says which enforcement point raises the denial.
		wantReason Reason
	}{
		{
			name:       "the scheme check",
			opts:       []Option{WithTarget("https://127.0.0.1")},
			target:     func(port int) string { return "http://127.0.0.1:" + strconv.Itoa(port) + "/v2/" },
			wantReason: ReasonScheme,
		},
		{
			name:       "the address check in the dialer",
			opts:       []Option{WithTarget("http://" + unknownName)},
			target:     func(port int) string { return "http://" + destName + ":" + strconv.Itoa(port) + "/v2/" },
			wantReason: ReasonClass,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var rec denialRecorder
			dialer := testResolver(t, dnsScript{destName + ".": {{"127.0.0.1"}}})
			opts := append([]Option{WithDialer(dialer), rec.option()}, tt.opts...)
			p := mustPolicy(t, opts...)
			rt, err := p.Wrap(&http.Transport{})
			if err != nil {
				t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
			}
			target := tt.target(8080)
			req, err := http.NewRequest("GET", target, nil)
			if err != nil {
				t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v, want a request`, target, err)
			}
			ctx := context.WithValue(context.Background(), reportCtxKey{}, want)
			desc := "client.Do(GET " + target + ") denied by " + tt.name

			resp, err := (&http.Client{Transport: rt}).Do(req.WithContext(ctx))

			if err == nil {
				resp.Body.Close()
				t.Fatalf("%s = a response, nil, want a denial", desc)
			}
			rec.wantReasons(t, desc, tt.wantReason)
			for i, ctx := range rec.contextsSeen() {
				if ctx == nil {
					t.Errorf("%s: OnDenial call %d context = nil, want the context in play at the denial", desc, i+1)
					continue
				}
				if got, _ := ctx.Value(reportCtxKey{}).(string); got != want {
					t.Errorf("%s: OnDenial call %d context value = %q, want %q, the value put on the request by the caller", desc, i+1, got, want)
				}
			}
		})
	}
}

// An address literal receives the pre-connect check. In report-only mode it
// reports once and the connection succeeds.
func TestReportOnlyOnAnAddressLiteralInDirectMode(t *testing.T) {
	tests := []struct {
		name        string
		reportOnly  bool
		wantReasons []Reason
	}{
		{name: "enforcing", wantReasons: []Reason{ReasonClass}},
		{name: "report-only", reportOnly: true, wantReasons: []Reason{ReasonClass}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ln := listen(t, "127.0.0.1:0")
			address := net.JoinHostPort("127.0.0.1", strconv.Itoa(ln.port(t)))
			var rec denialRecorder
			// The loopback literal violates the public baseline.
			p := mustPolicy(t, reportOnlyOpts(tt.reportOnly, WithTarget("https://93.184.216.34"), rec.option())...)
			desc := `dialContext("tcp", "` + address + `"), an address literal outside the public baseline, ` + tt.name

			conn, err := p.dialContext(context.Background(), "tcp", address)

			if tt.reportOnly {
				if conn != nil {
					conn.Close()
				}
				if err != nil {
					t.Fatalf("%s = _, %v, want a connection", desc, err)
				}
				if got := ln.accepted(t); len(got) != 1 {
					t.Errorf("%s: the listener accepted connections from %q, want one connection", desc, got)
				}
			} else {
				if conn != nil {
					conn.Close()
					t.Fatalf("%s = a connection, want none", desc)
				}
				if got, want := denial(t, desc, err).Reason, ReasonClass; got != want {
					t.Errorf("%s denial reason = %v, want %v", desc, got, want)
				}
				if got := ln.accepted(t); len(got) != 0 {
					t.Errorf("%s: the listener accepted connections from %q, want none", desc, got)
				}
			}
			rec.wantReasons(t, desc, tt.wantReasons...)
		})
	}
}

// Report-only mode lets a scheme violation reach the target's first HTTP
// response, where the policy records the peer address's class. Enforcement
// stops the request before it dials. The peer address's class of the first
// response is added to the baseline, and the address class rule permits that
// address. Only the scheme violation is reported.
func TestReportOnlyRecordsTheTargetsClasses(t *testing.T) {
	tests := []struct {
		name         string
		reportOnly   bool
		wantHits     int
		wantReasons  []Reason
		wantRecorded classSet
	}{
		{name: "enforcing", wantReasons: []Reason{ReasonScheme}},
		{
			name:         "report-only",
			reportOnly:   true,
			wantHits:     1,
			wantReasons:  []Reason{ReasonScheme},
			wantRecorded: bit(ClassLoopback),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var hits hitCounter
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				hits.hit()
				io.WriteString(w, lastHopBody)
			}))
			t.Cleanup(srv.Close)
			port := serverPort(t, srv)
			const host = "registry.callscreen.test"
			tlsDest := newTLSDestination(t, host, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				io.WriteString(w, lastHopBody)
			}))
			var rec denialRecorder
			// The policy records Loopback from the https target's first
			// HTTP response.
			p := mustPolicy(t, reportOnlyOpts(tt.reportOnly,
				WithTarget("https://"+host),
				WithDialer(testResolver(t, dnsScript{host + ".": {{"127.0.0.1"}}})),
				rec.option(),
			)...)
			base := &http.Transport{TLSClientConfig: tlsDest.transport(t).TLSClientConfig}
			rt, err := p.Wrap(base)
			if err != nil {
				t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
			}
			client := &http.Client{Transport: rt}
			target := "http://" + net.JoinHostPort(host, strconv.Itoa(port)) + "/v2/"
			desc := "client.Get(" + target + "), the target on the scheme refused by the baseline, " + tt.name
			httpsTarget := "https://" + net.JoinHostPort(host, tlsDest.port(t)) + "/v2/"
			followDesc := "client.Get(" + httpsTarget + ") after " + desc

			resp, err := client.Get(target)

			if err == nil {
				resp.Body.Close()
			}
			if tt.reportOnly && err != nil {
				t.Fatalf("%s = _, %v, want a response", desc, err)
			}
			if !tt.reportOnly && err == nil {
				t.Fatalf("%s = a response, nil, want the http scheme denied", desc)
			}
			hits.wantHits(t, desc, "destination", tt.wantHits)
			rec.wantReasons(t, desc, tt.wantReasons...)
			if got, want := recordedClasses(p), tt.wantRecorded; got != want {
				t.Errorf("%s recorded %v, want %v", desc, classesOf(got), classesOf(want))
			}

			// Enforcement stops the http request before recording; the policy
			// then records the target from this https request. Report-only mode
			// has already recorded it.
			resp, err = client.Get(httpsTarget)

			if resp != nil {
				resp.Body.Close()
			}
			if err != nil {
				t.Fatalf("%s = _, %v, want a response", followDesc, err)
			}
			if got, want := recordedClasses(p), bit(ClassLoopback); got != want {
				t.Errorf("%s recorded %v, want %v", followDesc, classesOf(got), classesOf(want))
			}
		})
	}
}

// Classes recorded from the target remain permitted for later requests in
// report-only mode.
func TestReportOnlyRecordingPermitsALaterRequestToTheClass(t *testing.T) {
	var hits hitCounter
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.hit()
		io.WriteString(w, lastHopBody)
	}))
	t.Cleanup(srv.Close)
	port := strconv.Itoa(serverPort(t, srv))
	const (
		host    = "registry.callscreen.test."
		sibling = "mirror.callscreen.test."
	)
	var rec denialRecorder
	p := mustPolicy(t,
		WithTarget("https://"+host),
		WithDialer(testResolver(t, dnsScript{
			host:    {{"127.0.0.1"}},
			sibling: {{"127.0.0.1"}},
		})),
		rec.option(),
		ReportOnly(),
	)
	rt, err := p.Wrap(&http.Transport{})
	if err != nil {
		t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
	}
	client := &http.Client{Transport: rt}
	first := "http://" + net.JoinHostPort(host, port) + "/v2/"
	desc := "client.Get(" + first + "), the target on the scheme refused by the baseline, report-only"

	resp, err := client.Get(first)

	if err != nil {
		t.Fatalf("%s = _, %v, want a response", desc, err)
	}
	resp.Body.Close()
	if got, want := recordedClasses(p), bit(ClassLoopback); got != want {
		t.Fatalf("%s recorded %v, want %v", desc, classesOf(got), classesOf(want))
	}

	// The second name shares the recorded class. Only its scheme violates
	// the policy.
	second := "http://" + net.JoinHostPort(sibling, port) + "/v2/"
	laterDesc := "client.Get(" + second + ") after " + desc

	resp, err = client.Get(second)

	if err != nil {
		t.Fatalf("%s = _, %v, want a response", laterDesc, err)
	}
	resp.Body.Close()
	hits.wantHits(t, laterDesc, "destination", 2)
	rec.wantReasons(t, laterDesc, ReasonScheme, ReasonScheme)
}

// A request sent through a proxy receives the scheme check. In report-only
// mode, the violation is reported once and the request reaches the proxy.
func TestReportOnlySchemeRuleThroughAProxy(t *testing.T) {
	clearProxyEnv(t)
	proxy := newFakeProxy(t)
	var rec denialRecorder
	// The baseline scheme is https, so the http destination violates the
	// scheme rule.
	p := mustPolicy(t, WithTarget("https://127.0.0.1"), rec.option(), ReportOnly())
	rt := wrapWithProxy(t, p, &http.Transport{}, proxy.url())
	target := "http://" + destName + ":8080/v2/"
	desc := "client.Get(" + target + ") through a proxy against an https baseline, report-only"

	resp, err := (&http.Client{Transport: rt}).Get(target)

	if err != nil {
		t.Fatalf("%s = _, %v, want a response", desc, err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("%s: reading the body = _, %v, want %q", desc, err, proxyBody)
	}
	if string(body) != proxyBody {
		t.Errorf("%s body = %q, want %q", desc, body, proxyBody)
	}
	rec.wantReasons(t, desc, ReasonScheme)
}
