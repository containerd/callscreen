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
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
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
