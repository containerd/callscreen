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
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
)

// hitCounter counts the requests answered by a test server.
type hitCounter struct{ n atomic.Int64 }

func (h *hitCounter) hit()       { h.n.Add(1) }
func (h *hitCounter) count() int { return int(h.n.Load()) }
func (h *hitCounter) reset()     { h.n.Store(0) }

// wantHits fails the test unless the specified server was asked exactly want
// times. desc identifies the call under test and server identifies which
// server counted.
func (h *hitCounter) wantHits(t *testing.T, desc, server string, want int) {
	t.Helper()
	if got := h.count(); got != want {
		t.Errorf("%s: the %s server answered %d requests, want %d", desc, server, got, want)
	}
}

// redirectTo returns a handler that counts the request and redirects to
// target.
func redirectTo(h *hitCounter, target string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h.hit()
		http.Redirect(w, r, target, http.StatusFound)
	}
}

// lastHopBody identifies a completed redirect chain.
const lastHopBody = "reached the last hop"

// The second hop changes from https to http. Server request counts identify how
// far the client follows the chain.
func TestRoundTripChecksEveryRedirectHop(t *testing.T) {
	var firstHits, midHits, lastHits hitCounter
	last := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		lastHits.hit()
		io.WriteString(w, lastHopBody)
	}))
	t.Cleanup(last.Close)
	mid := httptest.NewServer(redirectTo(&midHits, last.URL))
	t.Cleanup(mid.Close)
	first := httptest.NewTLSServer(redirectTo(&firstHits, mid.URL))
	t.Cleanup(first.Close)
	// Go 1.26's httptest installs a dial function for example.com and its
	// subdomains. These requests use server URLs and the policy's dialer.
	// Wrap clones base for each subtest.
	base, ok := first.Client().Transport.(*http.Transport)
	if !ok {
		t.Fatalf("first.Client().Transport is %T, want an *http.Transport to wrap", first.Client().Transport)
	}
	base.DialContext = nil
	tests := []struct {
		name string

		opts []Option
		// wantDenied is whether the http hop is denied.
		wantDenied bool
	}{
		{
			name:       "https baseline denies the downgrade",
			opts:       []Option{WithTarget("https://127.0.0.1")},
			wantDenied: true,
		},
		{
			name: "http baseline permits it",
			opts: []Option{WithTarget("http://127.0.0.1")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			firstHits.reset()
			midHits.reset()
			lastHits.reset()
			p := mustPolicy(t, tt.opts...)
			rt, err := p.Wrap(base)
			if err != nil {
				t.Fatalf("Wrap(transport) = _, %v, want a RoundTripper", err)
			}
			// The transport must apply every policy check.
			client := &http.Client{Transport: rt}
			desc := "client.Get(" + first.URL + ") through " + tt.name

			resp, err := client.Get(first.URL)

			if !tt.wantDenied {
				if err != nil {
					t.Fatalf("%s = _, %v, want the chain to finish", desc, err)
				}
				defer resp.Body.Close()
				got, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatalf("%s: reading the body = _, %v, want %q", desc, err, lastHopBody)
				}
				if string(got) != lastHopBody {
					t.Errorf("%s body = %q, want %q", desc, got, lastHopBody)
				}
				firstHits.wantHits(t, desc, "first", 1)
				midHits.wantHits(t, desc, "mid", 1)
				lastHits.wantHits(t, desc, "last", 1)
				return
			}
			if err == nil {
				resp.Body.Close()
				t.Fatalf("%s = a response, nil, want the http hop denied", desc)
			}
			d := denial(t, desc, err)
			if got, want := d.Reason, ReasonScheme; got != want {
				t.Errorf("%s denial reason = %v, want %v", desc, got, want)
			}
			if d.URL == nil || d.URL.String() != mid.URL {
				t.Errorf("%s denial URL = %v, want %v, the hop that changed scheme", desc, d.URL, mid.URL)
			}
			firstHits.wantHits(t, desc, "first", 1)
			midHits.wantHits(t, desc, "mid", 0)
			lastHits.wantHits(t, desc, "last", 0)
		})
	}
}

// The transport enforces the scheme rule even when CheckRedirect accepts
// the redirect.
func TestRoundTripSchemeCheckIgnoresCheckRedirect(t *testing.T) {
	const elsewhere = "ftp://127.0.0.1:9/"
	var hits hitCounter
	srv := httptest.NewServer(redirectTo(&hits, elsewhere))
	t.Cleanup(srv.Close)
	p := mustPolicy(t, WithTarget("http://127.0.0.1"))
	client := &http.Client{
		Transport: mustWrap(t, p),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return nil
		},
	}
	desc := "client.Get(" + srv.URL + ") with a permissive CheckRedirect"

	resp, err := client.Get(srv.URL)

	if err == nil {
		resp.Body.Close()
		t.Fatalf("%s = a response, nil, want the %s hop denied", desc, elsewhere)
	}
	d := denial(t, desc, err)
	if got, want := d.Reason, ReasonScheme; got != want {
		t.Errorf("%s denial reason = %v, want %v", desc, got, want)
	}
	if d.URL == nil || d.URL.String() != elsewhere {
		t.Errorf("%s denial URL = %v, want %v", desc, d.URL, elsewhere)
	}
}

// The transport's Proxy function runs once on the request URL, for a request
// sent directly and for a request sent through a proxy.
func TestRoundTripCallsTheProxyFunctionOnce(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)
	proxy := newFakeProxy(t)
	for _, tt := range []struct {
		name  string
		proxy *url.URL
	}{
		{"directly", nil},
		{"through a proxy", proxy.url()},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var (
				mu   sync.Mutex
				seen []string
			)
			base := &http.Transport{
				Proxy: func(r *http.Request) (*url.URL, error) {
					mu.Lock()
					defer mu.Unlock()
					seen = append(seen, r.URL.String())
					return tt.proxy, nil
				},
			}
			p := mustPolicy(t, WithTarget("http://127.0.0.1"))
			rt, err := p.Wrap(base)
			if err != nil {
				t.Fatalf("Wrap(transport with a Proxy) = _, %v, want a RoundTripper", err)
			}
			target := srv.URL + "/v2/"
			desc := "client.Get(" + target + ") sent " + tt.name

			resp, err := (&http.Client{Transport: rt}).Get(target)

			if err != nil {
				t.Fatalf("%s = _, %v, want a response", desc, err)
			}
			resp.Body.Close()
			mu.Lock()
			defer mu.Unlock()
			if len(seen) != 1 || seen[0] != target {
				t.Errorf("%s: the Proxy function was called with %q, want exactly one call with [%q]", desc, seen, target)
			}
		})
	}
}

// RoundTrip's error for a failing Proxy function on the wrapped transport
// identifies the request URL without its password or query parameter values.
func TestRoundTripRedactsTheURLInAProxyFunctionError(t *testing.T) {
	const secret = "request-secret"
	tests := []struct {
		name   string
		target string
		parts  []string
	}{
		{"a URL with a host", "https://user:" + secret + "@registry.example.com/v2/?token=" + secret, []string{"https://", "registry.example.com"}},
		{"an opaque URL", "https:user:" + secret + "@registry.example.com/v2/?token=" + secret, []string{"https:"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			base := &http.Transport{
				Proxy: func(*http.Request) (*url.URL, error) { return nil, errors.New("proxy lookup failed") },
			}
			p := mustPolicy(t, WithTarget("https://registry.example.com"))
			rt, err := p.Wrap(base)
			if err != nil {
				t.Fatalf("Wrap(transport with a Proxy) = _, %v, want a RoundTripper", err)
			}
			req, err := http.NewRequest(http.MethodGet, tt.target, nil)
			if err != nil {
				t.Fatalf("http.NewRequest(GET, %q) = _, %v, want a request", tt.target, err)
			}
			desc := "RoundTrip(GET " + tt.target + ") with a Proxy function that fails"

			resp, err := rt.RoundTrip(req)

			if err == nil {
				resp.Body.Close()
				t.Fatalf("%s = a response, nil, want an error", desc)
			}
			wantRedacted(t, desc, err, secret, tt.parts...)
		})
	}
}

// Request state must reach the proxied transport's dial context. The caller's
// ControlContext observes it on the dial to the proxy.
func TestRoundTripStateReachesDialer(t *testing.T) {
	proxy := newFakeProxy(t)
	var (
		mu           sync.Mutex
		dials        int
		withoutState []string
	)
	d := &net.Dialer{
		ControlContext: func(ctx context.Context, _, address string, _ syscall.RawConn) error {
			mu.Lock()
			defer mu.Unlock()
			dials++
			if stateFromContext(ctx) == nil {
				withoutState = append(withoutState, address)
			}
			return nil
		},
	}
	p := mustPolicy(t, WithTarget("http://127.0.0.1"), WithDialer(d))
	rt := wrapWithProxy(t, p, &http.Transport{}, proxy.url())
	target := "http://" + destName + "/v2/"
	desc := "client.Get(" + target + ") through the proxy " + proxy.addr()

	resp, err := (&http.Client{Transport: rt}).Get(target)

	if err != nil {
		t.Fatalf("%s = _, %v, want a response", desc, err)
	}
	resp.Body.Close()
	mu.Lock()
	defer mu.Unlock()
	if dials == 0 {
		t.Fatalf("%s: the policy's dialer was not reached, want the proxy dialed through it", desc)
	}
	if len(withoutState) != 0 {
		t.Errorf("%s: %d of %d dials ran with no per-request state in the context, at %v, want the state in every one", desc, len(withoutState), dials, withoutState)
	}
}

func TestRoundTripLeavesTheRequestAlone(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)
	p := mustPolicy(t, WithTarget("http://127.0.0.1"))
	req, err := http.NewRequest("GET", srv.URL, nil)
	if err != nil {
		t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v, want a request`, srv.URL, err)
	}
	ctx := req.Context()
	rt := mustWrap(t, p)

	resp, err := rt.RoundTrip(req)

	if err != nil {
		t.Fatalf("RoundTrip(req) = _, %v, want a response", err)
	}
	resp.Body.Close()
	if req.Context() != ctx {
		t.Errorf("RoundTrip(req) replaced the request context, want the request left as it was")
	}
	if got := stateFromContext(req.Context()); got != nil {
		t.Errorf("RoundTrip(req) put the per-request state in the caller's own request context, want it only in the clone passed to the transport")
	}
}

// The policy denies HTTP requests to bracketed IPv4-mapped IPv6 literals
// with a zone suffix (such as http://[::ffff:169.254.169.254%25x]/) under the
// underlying IPv4 address's class (ReasonClass) and reports the denial to
// OnDenial before any connection is made.
func TestRoundTripDeniesZonedIPv4MappedLiteral(t *testing.T) {
	t.Run("loopback", func(t *testing.T) {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf(`net.Listen("tcp4", "127.0.0.1:0") = _, %v`, err)
		}
		var hits hitCounter
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.hit()
			io.WriteString(w, lastHopBody)
		}))
		srv.Listener.Close()
		srv.Listener = ln
		srv.Start()
		t.Cleanup(srv.Close)

		port := serverPort(t, srv)
		var rec denialRecorder
		p := mustPolicy(t, WithTarget("http://registry.example.com"), rec.option())
		rt := mustWrap(t, p)
		target := "http://[::ffff:127.0.0.1%25x]:" + strconv.Itoa(port) + "/v2/"
		desc := "client.Get(" + target + ")"

		resp, err := (&http.Client{Transport: rt}).Get(target)
		if resp != nil {
			resp.Body.Close()
		}
		if err == nil {
			t.Fatalf("%s = response, nil, want a denial", desc)
		}
		d := denial(t, desc, err)
		if d.Class != ClassLoopback || d.Addr != netip.MustParseAddr("127.0.0.1") || d.Port != port || d.Reason != ReasonClass {
			t.Errorf("%s denial = %+v, want Loopback 127.0.0.1:%d ReasonClass", desc, d, port)
		}
		rep := rec.only(t, desc)
		if rep.Class != ClassLoopback || rep.Addr != netip.MustParseAddr("127.0.0.1") || rep.Port != port {
			t.Errorf("%s OnDenial = %+v, want Loopback 127.0.0.1:%d", desc, rep, port)
		}
		hits.wantHits(t, desc, "loopback", 0)
	})

	t.Run("metadata", func(t *testing.T) {
		var denialRec denialRecorder
		var hookRec hookRecorder
		d := &net.Dialer{
			ControlContext: func(_ context.Context, network, addr string, _ syscall.RawConn) error {
				hookRec.record(network, addr)
				return errStopDial
			},
		}
		p := mustPolicy(t, WithTarget("http://registry.example.com"), WithDialer(d), denialRec.option())
		rt := mustWrap(t, p)
		const target = "http://[::ffff:169.254.169.254%25x]/latest/meta-data/"
		desc := "client.Get(" + target + ")"

		resp, err := (&http.Client{Transport: rt}).Get(target)
		if resp != nil {
			resp.Body.Close()
		}
		if err == nil {
			t.Fatalf("%s = response, nil, want a denial", desc)
		}
		got := denial(t, desc, err)
		if got.Class != ClassMetadata || got.Addr != netip.MustParseAddr("169.254.169.254") || got.Port != 80 || got.Reason != ReasonClass {
			t.Errorf("%s denial = %+v, want Metadata 169.254.169.254:80 ReasonClass", desc, got)
		}
		rep := denialRec.only(t, desc)
		if rep.Class != ClassMetadata || rep.Addr != netip.MustParseAddr("169.254.169.254") || rep.Port != 80 {
			t.Errorf("%s OnDenial = %+v, want Metadata 169.254.169.254:80", desc, rep)
		}
		if seen := hookRec.seen(); len(seen) != 0 {
			t.Errorf("%s called caller ControlContext with %q, want none", desc, seen)
		}
	})
}

// trackingBody is an io.ReadCloser request body that counts Close calls.
type trackingBody struct {
	r      io.Reader
	closes atomic.Int64
}

func (b *trackingBody) Read(p []byte) (int, error) {
	if b.r == nil {
		return 0, io.EOF
	}
	return b.r.Read(p)
}

func (b *trackingBody) Close() error {
	b.closes.Add(1)
	return nil
}

func (b *trackingBody) closeCount() int {
	return int(b.closes.Load())
}

func TestRoundTripClosesRequestBodyOnEarlyErrors(t *testing.T) {
	tests := []struct {
		name   string
		makeRT func(*testing.T) http.RoundTripper
		newReq func(*testing.T, io.ReadCloser) *http.Request
	}{
		{
			name: "nil request URL",
			makeRT: func(t *testing.T) http.RoundTripper {
				return mustWrap(t, mustPolicy(t, WithTarget("https://example.com")))
			},
			newReq: func(_ *testing.T, body io.ReadCloser) *http.Request {
				return &http.Request{
					Method: http.MethodPost,
					Body:   body,
				}
			},
		},
		{
			name: "scheme denial",
			makeRT: func(t *testing.T) http.RoundTripper {
				return mustWrap(t, mustPolicy(t, WithTarget("https://example.com")))
			},
			newReq: func(t *testing.T, body io.ReadCloser) *http.Request {
				t.Helper()
				req, err := http.NewRequest(http.MethodPost, "http://example.com/v2/", body)
				if err != nil {
					t.Fatalf("http.NewRequest = _, %v, want a request", err)
				}
				return req
			},
		},
		{
			name: "unsupported scheme denial",
			makeRT: func(t *testing.T) http.RoundTripper {
				return mustWrap(t, mustPolicy(t, WithTarget("http://example.com")))
			},
			newReq: func(t *testing.T, body io.ReadCloser) *http.Request {
				t.Helper()
				req, err := http.NewRequest(http.MethodPost, "ftp://example.com/v2/", body)
				if err != nil {
					t.Fatalf("http.NewRequest = _, %v, want a request", err)
				}
				return req
			},
		},
		{
			name: "proxy function error",
			makeRT: func(t *testing.T) http.RoundTripper {
				base := &http.Transport{
					Proxy: func(*http.Request) (*url.URL, error) {
						return nil, errors.New("proxy lookup failed")
					},
				}
				rt, err := mustPolicy(t, WithTarget("https://example.com")).Wrap(base)
				if err != nil {
					t.Fatalf("Wrap(transport with a Proxy) = _, %v, want a RoundTripper", err)
				}
				return rt
			},
			newReq: func(t *testing.T, body io.ReadCloser) *http.Request {
				t.Helper()
				req, err := http.NewRequest(http.MethodPost, "https://example.com/v2/", body)
				if err != nil {
					t.Fatalf("http.NewRequest = _, %v, want a request", err)
				}
				return req
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rt := tt.makeRT(t)

			body := &trackingBody{r: strings.NewReader("payload")}
			resp, err := rt.RoundTrip(tt.newReq(t, body))
			if resp != nil {
				resp.Body.Close()
			}
			if err == nil {
				t.Fatalf("RoundTrip with tracking body = response, nil, want an error")
			}
			if got := body.closeCount(); got != 1 {
				t.Errorf("RoundTrip closed request body %d times, want 1", got)
			}

			resp, err = rt.RoundTrip(tt.newReq(t, nil))
			if resp != nil {
				resp.Body.Close()
			}
			if err == nil {
				t.Fatalf("RoundTrip with nil body = response, nil, want an error")
			}
		})
	}
}

// The underlying direct or proxied transport owns closing req.Body after delegation.
func TestRoundTripDoesNotDoubleCloseRequestBodyOnDelegation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
	}))
	t.Cleanup(srv.Close)

	t.Run("direct request succeeds", func(t *testing.T) {
		p := mustPolicy(t, WithTarget("http://127.0.0.1"))
		rt := mustWrap(t, p)
		body := &trackingBody{r: strings.NewReader("payload")}
		req, err := http.NewRequest(http.MethodPost, srv.URL+"/v2/", body)
		if err != nil {
			t.Fatalf("http.NewRequest = _, %v, want a request", err)
		}

		resp, err := rt.RoundTrip(req)
		if err != nil {
			t.Fatalf("RoundTrip = _, %v, want a response", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if got := body.closeCount(); got != 1 {
			t.Errorf("RoundTrip closed request body %d times, want 1", got)
		}
	})

	t.Run("direct target hostname request succeeds", func(t *testing.T) {
		dns := newDNSServer(t, dnsScript{destName + ".": {{"127.0.0.1"}}})
		p := mustPolicy(t, WithTarget("http://"+destName), WithDialer(&net.Dialer{Resolver: dns.resolver()}))
		rt := mustWrap(t, p)
		body := &trackingBody{r: strings.NewReader("payload")}
		target := "http://" + destName + ":" + strconv.Itoa(serverPort(t, srv)) + "/v2/"
		req, err := http.NewRequest(http.MethodPost, target, body)
		if err != nil {
			t.Fatalf("http.NewRequest = _, %v, want a request", err)
		}

		resp, err := rt.RoundTrip(req)
		if err != nil {
			t.Fatalf("RoundTrip = _, %v, want a response", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if got := body.closeCount(); got != 1 {
			t.Errorf("RoundTrip closed request body %d times, want 1", got)
		}
	})

	t.Run("direct request fails inside transport", func(t *testing.T) {
		p := mustPolicy(t, WithTarget("http://registry.example.com"))
		rt := mustWrap(t, p)
		body := &trackingBody{r: strings.NewReader("payload")}
		req, err := http.NewRequest(http.MethodPost, srv.URL+"/v2/", body)
		if err != nil {
			t.Fatalf("http.NewRequest = _, %v, want a request", err)
		}

		resp, err := rt.RoundTrip(req)
		if resp != nil {
			resp.Body.Close()
		}
		if err == nil {
			t.Fatalf("RoundTrip = response, nil, want a denial")
		}
		denial(t, "RoundTrip", err)
		if got := body.closeCount(); got != 1 {
			t.Errorf("RoundTrip closed request body %d times, want 1", got)
		}
	})

	t.Run("proxied request succeeds", func(t *testing.T) {
		proxy := newFakeProxy(t)
		p := mustPolicy(t, WithTarget("http://127.0.0.1"))
		rt := wrapWithProxy(t, p, &http.Transport{}, proxy.url())
		body := &trackingBody{r: strings.NewReader("payload")}
		req, err := http.NewRequest(http.MethodPost, "http://"+destName+"/v2/", body)
		if err != nil {
			t.Fatalf("http.NewRequest = _, %v, want a request", err)
		}

		resp, err := rt.RoundTrip(req)
		if err != nil {
			t.Fatalf("RoundTrip = _, %v, want a response", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if got := body.closeCount(); got != 1 {
			t.Errorf("RoundTrip closed request body %d times, want 1", got)
		}
	})
}

// RoundTrip rejects URLs without a host (such as "http://:5000") before
// dialing, closes any non-nil request body, and preserves ReasonScheme denials
// when the scheme is disallowed.
func TestRoundTripRejectsEmptyHost(t *testing.T) {
	t.Run("permitted scheme", func(t *testing.T) {
		tests := []struct {
			name       string
			target     string
			scheme     string
			reportOnly bool
		}{
			{name: "http/enforcing", target: "http://127.0.0.1", scheme: "http", reportOnly: false},
			{name: "http/report-only", target: "http://127.0.0.1", scheme: "http", reportOnly: true},
			{name: "https/enforcing", target: "https://127.0.0.1", scheme: "https", reportOnly: false},
			{name: "https/report-only", target: "https://127.0.0.1", scheme: "https", reportOnly: true},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				ln := listen(t, "127.0.0.1:0")
				port := ln.port(t)
				var rec denialRecorder
				p := mustPolicy(t, reportOnlyOpts(tt.reportOnly, WithTarget(tt.target), rec.option())...)
				rt := mustWrap(t, p)
				rawURL := tt.scheme + "://:" + strconv.Itoa(port) + "/v2/"
				wantErr := fmt.Sprintf("callscreen: RoundTrip: %q: host required", rawURL)

				for _, withBody := range []bool{true, false} {
					var body io.ReadCloser
					var tracker *trackingBody
					if withBody {
						tracker = &trackingBody{r: strings.NewReader("payload")}
						body = tracker
					}
					req, err := http.NewRequest(http.MethodPost, rawURL, body)
					if err != nil {
						t.Fatalf("http.NewRequest = _, %v, want a request", err)
					}
					resp, err := rt.RoundTrip(req)
					if resp != nil {
						resp.Body.Close()
					}
					if err == nil {
						t.Fatalf("RoundTrip(%q) = response, nil, want an error", rawURL)
					}
					if err.Error() != wantErr {
						t.Errorf("RoundTrip(%q) = _, %q, want %q", rawURL, err, wantErr)
					}
					var d *Denial
					if errors.As(err, &d) {
						t.Errorf("RoundTrip(%q) = _, %v (*Denial), want non-Denial error", rawURL, err)
					}
					if tracker != nil {
						if got := tracker.closeCount(); got != 1 {
							t.Errorf("RoundTrip(%q) closed request body %d times, want 1", rawURL, got)
						}
					}
				}
				rec.wantNone(t, "RoundTrip("+rawURL+")")
				if got := ln.accepted(t); len(got) != 0 {
					t.Errorf("RoundTrip(%q): listener accepted %q, want none", rawURL, got)
				}
			})
		}
	})

	t.Run("disallowed scheme reports ReasonScheme", func(t *testing.T) {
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
				port := ln.port(t)
				var rec denialRecorder
				p := mustPolicy(t, reportOnlyOpts(tt.reportOnly, WithTarget("https://127.0.0.1"), rec.option())...)
				rt := mustWrap(t, p)
				rawURL := "http://:" + strconv.Itoa(port) + "/v2/"
				wantErr := fmt.Sprintf("callscreen: RoundTrip: %q: host required", rawURL)

				for _, withBody := range []bool{true, false} {
					var body io.ReadCloser
					var tracker *trackingBody
					if withBody {
						tracker = &trackingBody{r: strings.NewReader("payload")}
						body = tracker
					}
					req, err := http.NewRequest(http.MethodPost, rawURL, body)
					if err != nil {
						t.Fatalf("http.NewRequest = _, %v, want a request", err)
					}
					resp, err := rt.RoundTrip(req)
					if resp != nil {
						resp.Body.Close()
					}
					if err == nil {
						t.Fatalf("RoundTrip(%q) = response, nil, want an error", rawURL)
					}
					if tt.reportOnly {
						if err.Error() != wantErr {
							t.Errorf("RoundTrip(%q) = _, %q, want %q", rawURL, err, wantErr)
						}
						var d *Denial
						if errors.As(err, &d) {
							t.Errorf("RoundTrip(%q) = _, %v (*Denial), want non-Denial error", rawURL, err)
						}
					} else {
						d := denial(t, "RoundTrip("+rawURL+")", err)
						if d.Reason != ReasonScheme {
							t.Errorf("RoundTrip(%q) denial Reason = %v, want %v", rawURL, d.Reason, ReasonScheme)
						}
					}
					if tracker != nil {
						if got := tracker.closeCount(); got != 1 {
							t.Errorf("RoundTrip(%q) closed request body %d times, want 1", rawURL, got)
						}
					}
				}
				rec.wantReasons(t, "RoundTrip("+rawURL+")", ReasonScheme, ReasonScheme)
				if got := ln.accepted(t); len(got) != 0 {
					t.Errorf("RoundTrip(%q): listener accepted %q, want none", rawURL, got)
				}
			})
		}
	})

	t.Run("before Proxy function", func(t *testing.T) {
		ln := listen(t, "127.0.0.1:0")
		port := ln.port(t)
		var proxyCalled atomic.Bool
		base := &http.Transport{
			Proxy: func(*http.Request) (*url.URL, error) {
				proxyCalled.Store(true)
				return nil, nil
			},
		}
		p := mustPolicy(t, WithTarget("http://127.0.0.1"))
		rt, err := p.Wrap(base)
		if err != nil {
			t.Fatalf("Wrap(transport with a Proxy) = _, %v, want a RoundTripper", err)
		}
		rawURL := "http://:" + strconv.Itoa(port) + "/"
		tracker := &trackingBody{r: strings.NewReader("payload")}
		req, err := http.NewRequest(http.MethodPost, rawURL, tracker)
		if err != nil {
			t.Fatalf("http.NewRequest = _, %v, want a request", err)
		}

		resp, err := rt.RoundTrip(req)
		if resp != nil {
			resp.Body.Close()
		}
		if err == nil {
			t.Fatalf("RoundTrip(%q) = response, nil, want an error", rawURL)
		}
		wantErr := fmt.Sprintf("callscreen: RoundTrip: %q: host required", rawURL)
		if err.Error() != wantErr {
			t.Errorf("RoundTrip(%q) = _, %q, want %q", rawURL, err, wantErr)
		}
		var d *Denial
		if errors.As(err, &d) {
			t.Errorf("RoundTrip(%q) = _, %v (*Denial), want non-Denial error", rawURL, err)
		}
		if proxyCalled.Load() {
			t.Errorf("RoundTrip(%q) called Proxy function, want no call", rawURL)
		}
		if got := tracker.closeCount(); got != 1 {
			t.Errorf("RoundTrip(%q) closed request body %d times, want 1", rawURL, got)
		}
		if got := ln.accepted(t); len(got) != 0 {
			t.Errorf("RoundTrip(%q): listener accepted %q, want none", rawURL, got)
		}
	})
}
