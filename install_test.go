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
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// funcRoundTripper is a RoundTripper that is not an *http.Transport. Wrap
// rejects it.
type funcRoundTripper func(*http.Request) (*http.Response, error)

// RoundTrip calls f.
func (f funcRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// mustWrap returns the RoundTripper from p.Wrap on an empty transport.
func mustWrap(t *testing.T, p *Policy) http.RoundTripper {
	t.Helper()
	rt, err := p.Wrap(&http.Transport{})
	if err != nil {
		t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
	}
	return rt
}

// Wrap rejects transports that could bypass policy checks.
func TestWrapRejects(t *testing.T) {
	dialContext := func(context.Context, string, string) (net.Conn, error) {
		return nil, nil
	}
	dial := func(string, string) (net.Conn, error) { return nil, nil }
	dialTLS := func(string, string) (net.Conn, error) { return nil, nil }
	tests := []struct {
		name string

		opts []Option
		rt   http.RoundTripper
	}{
		{
			name: "a RoundTripper that is not a transport",
			rt:   funcRoundTripper(func(*http.Request) (*http.Response, error) { return nil, nil }),
		},
		{
			name: "no RoundTripper at all",
			rt:   nil,
		},
		{
			name: "a nil transport",
			rt:   (*http.Transport)(nil),
		},
		{
			name: "a transport with DialTLSContext",
			rt: &http.Transport{DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				return nil, nil
			}},
		},
		{
			name: "a transport with DialTLS",
			rt:   &http.Transport{DialTLS: dialTLS}, //nolint:staticcheck // the test sets deprecated DialTLS to check that Wrap refuses it
		},
		{
			name: "a transport with DialContext with no dialer supplied",
			rt:   &http.Transport{DialContext: dialContext},
		},
		{
			name: "a transport with Dial with no dialer supplied",
			rt:   &http.Transport{Dial: dial}, //nolint:staticcheck // the test sets deprecated Dial to check that Wrap refuses it
		},
		{
			name: "a transport with DialTLSContext even when a dialer was supplied",
			opts: []Option{WithDialer(&net.Dialer{})},
			rt: &http.Transport{DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				return nil, nil
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := mustPolicy(t, append([]Option{WithTarget("https://registry.example.com")}, tt.opts...)...)

			got, err := p.Wrap(tt.rt)

			if err == nil {
				t.Fatalf("Wrap(%s) = %v, nil, want an error", tt.name, got)
			}
			if got != nil {
				t.Errorf("Wrap(%s) = %v, %v, want a nil RoundTripper alongside the error", tt.name, got, err)
			}
		})
	}
}

func TestWrapAcceptsADialFunctionWhenTheDialerWasSupplied(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)
	var (
		mu          sync.Mutex
		callerDials int
	)
	base := &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			mu.Lock()
			callerDials++
			mu.Unlock()
			var d net.Dialer
			return d.DialContext(ctx, network, address)
		},
	}
	p := mustPolicy(t, WithTarget("http://127.0.0.1"), WithDialer(&net.Dialer{}))
	rt, err := p.Wrap(base)
	if err != nil {
		t.Fatalf("Wrap(transport with a DialContext) with WithDialer supplied = _, %v, want a RoundTripper", err)
	}

	resp, err := (&http.Client{Transport: rt}).Get(srv.URL)

	if err != nil {
		t.Fatalf("client.Get(%q) = _, %v, want a response", srv.URL, err)
	}
	resp.Body.Close()
	mu.Lock()
	defer mu.Unlock()
	if callerDials != 0 {
		t.Errorf("client.Get(%q): the transport's own DialContext ran %d times, want 0", srv.URL, callerDials)
	}
}

// The server's certificate is trusted only through TLSClientConfig. A transport
// without that configuration must fail the same request.
func TestWrapPreservesTLSClientConfig(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)
	base, ok := srv.Client().Transport.(*http.Transport)
	if !ok {
		t.Fatalf("srv.Client().Transport is %T, want an *http.Transport to wrap", srv.Client().Transport)
	}
	// Go 1.26's httptest installs a dial function for example.com and
	// its subdomains. These requests use the server's URL and the
	// policy's dialer.
	base.DialContext = nil
	base.TLSClientConfig.MinVersion = tls.VersionTLS12
	base.TLSClientConfig.ServerName = "example.com"
	pool := base.TLSClientConfig.RootCAs
	p := mustPolicy(t, WithTarget("https://127.0.0.1"))

	rt, err := p.Wrap(base)

	if err != nil {
		t.Fatalf("Wrap(transport with a TLSClientConfig) = _, %v, want a RoundTripper", err)
	}
	w, ok := rt.(*roundTripper)
	if !ok {
		t.Fatalf("Wrap(transport) returned %T, want the library's RoundTripper", rt)
	}
	switch w.direct.TLSClientConfig {
	case nil:
		t.Errorf("Wrap(transport with a TLSClientConfig): the wrapped transport has no TLSClientConfig, want the caller's TLSClientConfig")
	default:
		if got := w.direct.TLSClientConfig.RootCAs; got != pool {
			t.Errorf("Wrap(transport with a TLSClientConfig): wrapped transport RootCAs = %p, want %p, the caller's pool", got, pool)
		}
		if got, want := w.direct.TLSClientConfig.MinVersion, uint16(tls.VersionTLS12); got != want {
			t.Errorf("Wrap(transport with a TLSClientConfig): wrapped transport MinVersion = %#x, want %#x", got, want)
		}
		if got, want := w.direct.TLSClientConfig.ServerName, "example.com"; got != want {
			t.Errorf("Wrap(transport with a TLSClientConfig): wrapped transport ServerName = %q, want %q", got, want)
		}
	}
	if base.DialContext != nil {
		t.Errorf("Wrap(transport) installed its dialing on the transport it was given, want the caller's transport left as it was")
	}

	resp, err := (&http.Client{Transport: rt}).Get(srv.URL)

	if err != nil {
		t.Fatalf("client.Get(%q) through the wrapped transport = _, %v, want a response, since the server's certificate is trusted through the preserved TLSClientConfig", srv.URL, err)
	}
	resp.Body.Close()

	bare, err := p.Wrap(&http.Transport{})
	if err != nil {
		t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
	}
	if resp, err := (&http.Client{Transport: bare}).Get(srv.URL); err == nil {
		resp.Body.Close()
		t.Errorf("client.Get(%q) through a transport with no TLSClientConfig = a response, nil, want a certificate error", srv.URL)
	}
}

// The public http target permits the scheme but excludes loopback. The wrapped
// transport must apply the address check.
func TestWrapInstallsTheAddressCheck(t *testing.T) {
	var hits hitCounter
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		hits.hit()
	}))
	t.Cleanup(srv.Close)
	target := srv.URL + "/v2/"
	p := mustPolicy(t, WithTarget("http://93.184.216.34"))
	rt, err := p.Wrap(&http.Transport{})
	if err != nil {
		t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
	}
	desc := "client.Get(" + target + ") with only the public class permitted"

	resp, err := (&http.Client{Transport: rt}).Get(target)

	if err == nil {
		resp.Body.Close()
		t.Fatalf("%s = a response, nil, want the loopback destination denied", desc)
	}
	d := denial(t, desc, err)
	if got, want := d.Reason, ReasonClass; got != want {
		t.Errorf("%s denial reason = %v, want %v", desc, got, want)
	}
	if got, want := d.Addr, netip.MustParseAddr("127.0.0.1"); got != want {
		t.Errorf("%s denial Addr = %v, want %v", desc, got, want)
	}
	if d.URL != nil {
		t.Errorf("%s denial URL = %v, want none", desc, d.URL)
	}
	hits.wantHits(t, desc, "destination", 0)
}

// net/http dials a Unicode request host in its Punycode form.
func TestTransportMatchesAUnicodeTarget(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("net.SplitHostPort(%q) = _, _, %v, want the server's port", srv.Listener.Addr(), err)
	}
	dialer := testResolver(t, dnsScript{punycodeName + ".": {{"127.0.0.1"}}})
	p := mustPolicy(t, WithTarget("http://"+unicodeName), WithDialer(dialer))
	target := "http://" + net.JoinHostPort(unicodeName, port) + "/"
	desc := "Get(" + target + ") through Wrap's RoundTripper with the target http://" + unicodeName

	resp, err := (&http.Client{Transport: mustWrap(t, p)}).Get(target)

	if err != nil {
		t.Fatalf("%s = _, %v, want a response", desc, err)
	}
	resp.Body.Close()
}

// net/http's HTTP/2 transport uses the connection opened by DialContext. The
// pre-connect check must run.
func TestHTTP2ReachesThePreConnectCheck(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	base, ok := srv.Client().Transport.(*http.Transport)
	if !ok {
		t.Fatalf("srv.Client().Transport is %T, want an *http.Transport to wrap", srv.Client().Transport)
	}
	if !base.ForceAttemptHTTP2 {
		t.Fatalf("the httptest server's transport has ForceAttemptHTTP2 = false, want true, or the request below is not HTTP/2")
	}
	port := strings.TrimPrefix(srv.URL, "https://")
	_, portText, err := net.SplitHostPort(port)
	if err != nil {
		t.Fatalf("net.SplitHostPort(%q) = _, _, %v, want the server's port", port, err)
	}

	t.Run("the HTTP/2 dial goes through the library's dialer", func(t *testing.T) {
		var (
			mu   sync.Mutex
			seen []string
		)
		d := &net.Dialer{
			ControlContext: func(_ context.Context, _, address string, _ syscall.RawConn) error {
				mu.Lock()
				defer mu.Unlock()
				seen = append(seen, address)
				return nil
			},
		}
		p := mustPolicy(t, WithTarget("https://127.0.0.1"), WithDialer(d))
		rt, err := p.Wrap(base)
		if err != nil {
			t.Fatalf("Wrap(the httptest HTTP/2 transport) = _, %v, want a RoundTripper", err)
		}

		resp, err := (&http.Client{Transport: rt}).Get(srv.URL)

		if err != nil {
			t.Fatalf("client.Get(%q) = _, %v, want a response", srv.URL, err)
		}
		resp.Body.Close()
		if got, want := resp.ProtoMajor, 2; got != want {
			t.Fatalf("client.Get(%q) answered over HTTP/%d, want HTTP/%d", srv.URL, got, want)
		}
		mu.Lock()
		defer mu.Unlock()
		// The caller's hook runs after the policy's pre-connect check.
		// Only the policy's DialContext uses this copy of the dialer.
		if len(seen) == 0 {
			t.Fatalf("client.Get(%q) over HTTP/2: the policy's dial path was not reached, want the connection dialed and checked through it", srv.URL)
		}
	})

	t.Run("the pre-connect check applies to the HTTP/2 dial", func(t *testing.T) {
		const name = "h2.callscreen.test."
		dns := newDNSServer(t, dnsScript{name: {{"10.1.2.3"}}})
		p := mustPolicy(t, WithTarget("https://127.0.0.1"), WithDialer(&net.Dialer{Resolver: dns.resolver()}))
		rt, err := p.Wrap(base)
		if err != nil {
			t.Fatalf("Wrap(the httptest HTTP/2 transport) = _, %v, want a RoundTripper", err)
		}
		target := "https://" + net.JoinHostPort(name, portText) + "/"
		desc := "client.Get(" + target + ") over the HTTP/2 transport"

		resp, err := (&http.Client{Transport: rt}).Get(target)

		if err == nil {
			resp.Body.Close()
			t.Fatalf("%s = a response, nil, want the dial denied at the pre-connect check", desc)
		}
		d := denial(t, desc, err)
		if got, want := d.Addr, netip.MustParseAddr("10.1.2.3"); got != want {
			t.Errorf("%s denial Addr = %v, want %v", desc, got, want)
		}
		if got, want := d.Reason, ReasonClass; got != want {
			t.Errorf("%s denial reason = %v, want %v", desc, got, want)
		}
	})
}

// newHTTP2Server starts an https server that offers HTTP/2 in ALPN and returns
// it with the pool that trusts its certificate.
func newHTTP2Server(t *testing.T, h http.Handler) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	tr, ok := srv.Client().Transport.(*http.Transport)
	if !ok {
		t.Fatalf("srv.Client().Transport is %T, want an *http.Transport with the pool that trusts the server", srv.Client().Transport)
	}
	return srv, tr.TLSClientConfig.RootCAs
}

// trustThroughTheClones adds the test server's certificate pool to both clones,
// giving a clone a TLSClientConfig if it has none. This lets a test keep the
// original transport's TLSClientConfig nil, as net/http's default HTTP/2 check
// requires.
func trustThroughTheClones(t *testing.T, rt http.RoundTripper, pool *x509.CertPool) {
	t.Helper()
	w, ok := rt.(*roundTripper)
	if !ok {
		t.Fatalf("Wrap(transport) returned %T, want the library's RoundTripper", rt)
	}
	for _, tr := range []*http.Transport{w.direct, w.proxied} {
		if tr.TLSClientConfig == nil {
			tr.TLSClientConfig = &tls.Config{}
		}
		tr.TLSClientConfig.RootCAs = pool
	}
}

// A request through Wrap's RoundTripper uses the HTTP version that the original
// transport uses: HTTP/2 for a transport with net/http's default HTTP/2 setup
// and for a transport with a dialer and TLS config that sets ForceAttemptHTTP2
// or a Protocols value that includes HTTP/2, and HTTP/1.1 for a transport with
// an empty TLSNextProto map.
func TestWrapKeepsHTTP2(t *testing.T) {
	srv, pool := newHTTP2Server(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	dial := (&net.Dialer{}).DialContext
	var http1And2 http.Protocols
	http1And2.SetHTTP1(true)
	http1And2.SetHTTP2(true)
	tests := []struct {
		name string
		base func() *http.Transport
		opts []Option
		// heuristic marks a row whose transport must have the shape net/http's
		// default HTTP/2 check applies to.
		heuristic bool
		// wantMajor is the required HTTP version of the response.
		wantMajor int
	}{
		{
			name:      "the default heuristic gives the transport HTTP/2",
			base:      func() *http.Transport { return &http.Transport{MaxIdleConns: 50} },
			heuristic: true,
			wantMajor: 2,
		},
		{
			name: "an empty TLSNextProto turns HTTP/2 off",
			base: func() *http.Transport {
				return &http.Transport{TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{}}
			},
			heuristic: true,
			wantMajor: 1,
		},
		{
			name: "ForceAttemptHTTP2 enables HTTP/2 on a transport with a dialer and TLS config",
			base: func() *http.Transport {
				return &http.Transport{DialContext: dial, TLSClientConfig: &tls.Config{RootCAs: pool}, ForceAttemptHTTP2: true}
			},
			opts:      []Option{WithDialer(&net.Dialer{})},
			wantMajor: 2,
		},
		{
			name: "Protocols with HTTP/2 enables HTTP/2 on a transport with a dialer and TLS config",
			base: func() *http.Transport {
				return &http.Transport{DialContext: dial, TLSClientConfig: &tls.Config{RootCAs: pool}, Protocols: &http1And2}
			},
			opts:      []Option{WithDialer(&net.Dialer{})},
			wantMajor: 2,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			base := tt.base()
			if tt.heuristic && (base.TLSClientConfig != nil || base.ForceAttemptHTTP2 || base.Protocols != nil || base.DialContext != nil || base.Dial != nil) { //nolint:staticcheck // the test reads deprecated Dial, which net/http's HTTP/2 heuristic also reads
				t.Fatalf("the transport under test is not in the shape read by net/http's HTTP/2 heuristic: TLSClientConfig %v, ForceAttemptHTTP2 %v, Protocols %v, DialContext %v, Dial %v", base.TLSClientConfig != nil, base.ForceAttemptHTTP2, base.Protocols, base.DialContext != nil, base.Dial != nil) //nolint:staticcheck // the test reads deprecated Dial, which net/http's HTTP/2 heuristic also reads
			}
			p := mustPolicy(t, append([]Option{WithTarget("https://127.0.0.1")}, tt.opts...)...)
			rt, err := p.Wrap(base)
			if err != nil {
				t.Fatalf("Wrap(%s) = _, %v, want a RoundTripper", tt.name, err)
			}
			trustThroughTheClones(t, rt, pool)
			desc := "client.Get(" + srv.URL + ") through a wrapped transport where " + tt.name

			resp, err := (&http.Client{Transport: rt}).Get(srv.URL)

			if err != nil {
				t.Fatalf("%s = _, %v, want a response over HTTP/%d", desc, err, tt.wantMajor)
			}
			resp.Body.Close()
			if got, want := resp.ProtoMajor, tt.wantMajor; got != want {
				t.Errorf("%s was answered over HTTP/%d, want HTTP/%d", desc, got, want)
			}
		})
	}
}

// Clone initializes HTTP/2 on the original transport. Wrap must preserve its
// other exported settings and leave it usable for HTTP/2 requests.
func TestWrapLeavesTheTransportAlone(t *testing.T) {
	srv, pool := newHTTP2Server(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	base := &http.Transport{
		MaxIdleConns: 50,
		Proxy:        func(*http.Request) (*url.URL, error) { return nil, nil },
	}
	// control matches base before Wrap. Cloning it writes the TLSNextProto
	// keys that net/http's HTTP/2 defaulting adds under the running Go version.
	control := &http.Transport{MaxIdleConns: base.MaxIdleConns, Proxy: base.Proxy}
	control.Clone()
	p := mustPolicy(t, WithTarget("https://127.0.0.1"))

	if _, err := p.Wrap(base); err != nil {
		t.Fatalf("Wrap(&http.Transport{MaxIdleConns: 50, Proxy: ...}) = _, %v, want a RoundTripper", err)
	}

	if base.DialContext != nil || base.Dial != nil { //nolint:staticcheck // the test reads deprecated Dial to check that Wrap left it unset
		t.Errorf("Wrap(transport) installed a dial function on the transport it was given, want the caller's transport left dialing as it was")
	}
	if base.Proxy == nil {
		t.Errorf("Wrap(transport) took Proxy off the transport it was given, want the caller's Proxy function left on it")
	}
	if base.ForceAttemptHTTP2 {
		t.Errorf("Wrap(transport) set ForceAttemptHTTP2 on the transport it was given, want that on the clones alone")
	}
	if got, want := base.MaxIdleConns, 50; got != want {
		t.Errorf("Wrap(transport): the transport's MaxIdleConns = %d, want %d", got, want)
	}
	if got, want := slices.Sorted(maps.Keys(base.TLSNextProto)), slices.Sorted(maps.Keys(control.TLSNextProto)); !slices.Equal(got, want) {
		t.Errorf("Wrap(transport): the transport's TLSNextProto keys = %v, want %v", got, want)
	}
	// The assertions and request below require the initialized TLS
	// configuration.
	cfg := base.TLSClientConfig
	if cfg == nil {
		t.Fatalf("Wrap(transport): the transport has no TLSClientConfig, want the one written by net/http's HTTP/2 defaulting")
	}
	if got, want := cfg.NextProtos, []string{"h2", "http/1.1"}; !slices.Equal(got, want) {
		t.Errorf("Wrap(transport): the transport's TLS NextProtos = %v, want %v", got, want)
	}
	if cfg.RootCAs != nil || cfg.ServerName != "" || cfg.MinVersion != 0 || cfg.InsecureSkipVerify || len(cfg.Certificates) != 0 || cfg.GetClientCertificate != nil {
		t.Errorf("Wrap(transport): the transport's TLSClientConfig has settings beyond ALPN, want nothing written into it but the ALPN list")
	}

	cfg.RootCAs = pool

	resp, err := (&http.Client{Transport: base}).Get(srv.URL)

	if err != nil {
		t.Fatalf("client.Get(%q) through the caller's own transport after Wrap = _, %v, want a response", srv.URL, err)
	}
	resp.Body.Close()
	if got, want := resp.ProtoMajor, 2; got != want {
		t.Errorf("client.Get(%q) through the caller's own transport after Wrap was answered over HTTP/%d, want HTTP/%d", srv.URL, got, want)
	}
}

// TLSNextProto handlers can share a connection pool with the original
// transport. The clone must be rejected even if its dial function checks new
// connections because pooled connections may have bypassed those checks.
func TestWrapRefusesASharedProtocolHandler(t *testing.T) {
	var (
		mu     sync.Mutex
		handed []string
	)
	base := &http.Transport{
		TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{
			"h2": func(authority string, _ *tls.Conn) http.RoundTripper {
				mu.Lock()
				defer mu.Unlock()
				handed = append(handed, authority)
				return nil
			},
		},
	}
	clone := cloneTransport(base)
	next, ok := clone.TLSNextProto["h2"]
	if !ok {
		t.Fatalf("cloneTransport(transport with an HTTP/2 handler): the clone does not have an HTTP/2 entry, want the caller's handler")
	}
	next("registry.example.com:443", nil)
	mu.Lock()
	shared := len(handed)
	mu.Unlock()
	if shared != 1 {
		t.Errorf("cloneTransport(transport with an HTTP/2 handler): the clone's HTTP/2 entry ran the caller's handler %d times, want 1", shared)
	}
	p := mustPolicy(t, WithTarget("https://127.0.0.1"))

	got, err := p.Wrap(base)

	if err == nil {
		t.Fatalf("Wrap(transport with an HTTP/2 handler in TLSNextProto) = %v, nil, want the transport refused", got)
	}
	if got != nil {
		t.Errorf("Wrap(transport with an HTTP/2 handler in TLSNextProto) = %v, %v, want a nil RoundTripper alongside the error", got, err)
	}
}

// The server reports connection closure after Client.CloseIdleConnections.
func TestWrapForwardsCloseIdleConnections(t *testing.T) {
	closed := make(chan struct{}, 8)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateClosed {
			select {
			case closed <- struct{}{}:
			default:
			}
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)
	p := mustPolicy(t, WithTarget("http://127.0.0.1"))
	rt, err := p.Wrap(&http.Transport{})
	if err != nil {
		t.Fatalf("Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
	}
	client := &http.Client{Transport: rt}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("client.Get(%q) = _, %v, want a response", srv.URL, err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	select {
	case <-closed:
		t.Fatalf("client.Get(%q): the connection closed on its own, so nothing below could tell CloseIdleConnections apart from that", srv.URL)
	default:
	}

	client.CloseIdleConnections()

	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Errorf("client.CloseIdleConnections(): the server saw no connection close within 10s, want the call reaching the wrapper's transport")
	}
}

func TestWrapRejectsPlan9(t *testing.T) {
	prev := goos
	goos = "plan9"
	t.Cleanup(func() { goos = prev })

	p := mustPolicy(t, WithTarget("https://registry.example.com"))

	got, err := p.Wrap(&http.Transport{})

	if err == nil {
		t.Fatalf("Wrap(&http.Transport{}) on plan9 = %v, nil, want an unsupported-platform error", got)
	}
	if got != nil {
		t.Errorf("Wrap(&http.Transport{}) on plan9 = %v, %v, want a nil RoundTripper alongside the error", got, err)
	}
	if !strings.Contains(err.Error(), "plan9") || !strings.Contains(err.Error(), "ControlContext") {
		t.Errorf("Wrap(&http.Transport{}) on plan9 error = %q, want mention of plan9 and ControlContext", err)
	}
}

func TestWrapRejectsUninitializedPolicy(t *testing.T) {
	tests := []struct {
		name string
		wrap func() (http.RoundTripper, error)
	}{
		{
			name: "zero-value Policy",
			wrap: func() (http.RoundTripper, error) {
				var p Policy
				return p.Wrap(&http.Transport{})
			},
		},
		{
			name: "nil Policy",
			wrap: func() (http.RoundTripper, error) {
				return (*Policy)(nil).Wrap(&http.Transport{})
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.wrap()

			if err == nil {
				t.Fatalf("Wrap(&http.Transport{}) on %s = %v, nil, want an error", tt.name, got)
			}
			if got != nil {
				t.Errorf("Wrap(&http.Transport{}) on %s = %v, %v, want a nil RoundTripper alongside the error", tt.name, got, err)
			}
			if !strings.Contains(err.Error(), "callscreen.New()") {
				t.Errorf("Wrap(&http.Transport{}) on %s error = %q, want mention of callscreen.New()", tt.name, err)
			}
		})
	}
}

// shallowCopyPolicy returns a value copy of *p without triggering go vet's
// copylocks check.
func shallowCopyPolicy(p *Policy) *Policy {
	src := reflect.ValueOf(p).Elem()
	dst := reflect.New(src.Type()).Elem()
	dst.Set(src)
	return dst.Addr().Interface().(*Policy)
}

func TestWrapRejectsCopiedPolicy(t *testing.T) {
	t.Run("before first use", func(t *testing.T) {
		p := mustPolicy(t, WithTarget("http://127.0.0.1"))
		cp := shallowCopyPolicy(p)

		got, err := cp.Wrap(&http.Transport{})

		if err == nil {
			t.Fatalf("Wrap(&http.Transport{}) on a copied Policy before first use = %v, nil, want an error", got)
		}
		if got != nil {
			t.Errorf("Wrap(&http.Transport{}) on a copied Policy before first use = %v, %v, want a nil RoundTripper alongside the error", got, err)
		}
		if !strings.Contains(err.Error(), "copied") {
			t.Errorf("Wrap(&http.Transport{}) on a copied Policy before first use error = %q, want mention of copied", err)
		}
	})

	t.Run("after first use", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		t.Cleanup(srv.Close)
		p := mustPolicy(t, WithTarget("http://127.0.0.1"))
		rt := mustWrap(t, p)
		resp, err := (&http.Client{Transport: rt}).Get(srv.URL)
		if err != nil {
			t.Fatalf("client.Get(%q) = _, %v, want a response", srv.URL, err)
		}
		resp.Body.Close()

		cp := shallowCopyPolicy(p)

		got, err := cp.Wrap(&http.Transport{})

		if err == nil {
			t.Fatalf("Wrap(&http.Transport{}) on a copied Policy after first use = %v, nil, want an error", got)
		}
		if got != nil {
			t.Errorf("Wrap(&http.Transport{}) on a copied Policy after first use = %v, %v, want a nil RoundTripper alongside the error", got, err)
		}
		if !strings.Contains(err.Error(), "copied") {
			t.Errorf("Wrap(&http.Transport{}) on a copied Policy after first use error = %q, want mention of copied", err)
		}
	})
}

func TestWrapReusesOriginalPolicyAcrossTransports(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)
	p := mustPolicy(t, WithTarget("http://127.0.0.1"))

	rt1, err := p.Wrap(&http.Transport{})
	if err != nil {
		t.Fatalf("first Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
	}
	rt2, err := p.Wrap(&http.Transport{})
	if err != nil {
		t.Fatalf("second Wrap(&http.Transport{}) = _, %v, want a RoundTripper", err)
	}

	for i, rt := range []http.RoundTripper{rt1, rt2} {
		client := &http.Client{Transport: rt}
		resp, err := client.Get(srv.URL)
		if err != nil {
			t.Fatalf("transport %d: client.Get(%q) = _, %v, want a response", i+1, srv.URL, err)
		}
		resp.Body.Close()

		const denied = "http://10.1.2.3/"
		desc := fmt.Sprintf("transport %d client.Get(%s)", i+1, denied)
		resp, err = client.Get(denied)
		if err == nil {
			resp.Body.Close()
			t.Fatalf("%s = a response, nil, want the private destination denied", desc)
		}
		d := denial(t, desc, err)
		if got, want := d.Reason, ReasonClass; got != want {
			t.Errorf("%s denial reason = %v, want %v", desc, got, want)
		}
		if got, want := d.Addr, netip.MustParseAddr("10.1.2.3"); got != want {
			t.Errorf("%s denial Addr = %v, want %v", desc, got, want)
		}
	}
}
