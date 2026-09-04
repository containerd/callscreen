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
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/textproto"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The tests put these names in URLs without a trailing dot. Resolver scripts
// list them with one, the form in which the DNS server receives a name.
const (
	destName    = "dest.callscreen.test"
	noProxyName = "noproxy.callscreen.test"
	// unknownName receives NXDOMAIN from the test DNS server.
	unknownName = "unknown.callscreen.test"
	// unicodeName is an internationalized name. Resolver scripts list it
	// in its Punycode form, punycodeName.
	unicodeName  = "münchen.callscreen.test"
	punycodeName = "xn--mnchen-3ya.callscreen.test"
)

// proxyBody identifies responses from the fake proxy.
const proxyBody = "answered by the proxy"

// recordedRequest contains the request method and target.
type recordedRequest struct {
	method string
	// target is the request line's target as written: an absolute URL for a
	// proxied http request, an authority for a CONNECT.
	target string
}

// fakeProxy is an http proxy that records what it was asked for. It answers an
// ordinary request itself and tunnels each CONNECT to the requested address.
type fakeProxy struct {
	ln net.Listener

	mu       sync.Mutex
	requests []recordedRequest
	conns    []net.Conn
	// respond writes the answer to a request that is not a CONNECT.
	respond func(w io.Writer, req recordedRequest)
}

// newFakeProxy starts a proxy that answers ordinary requests with proxyBody and
// returns it. It stops when the test ends.
func newFakeProxy(t *testing.T) *fakeProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf(`net.Listen("tcp", "127.0.0.1:0") = _, %v, want a listening socket`, err)
	}
	p := &fakeProxy{ln: ln, respond: respondWith(http.StatusOK, proxyBody)}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		p.serve(&wg)
	}()
	t.Cleanup(func() {
		// Closing the listener and connections releases serve and
		// its handlers before waiting for their goroutines.
		ln.Close()
		p.closeConns()
		wg.Wait()
	})
	return p
}

// respondWith returns a responder answering with one status and body.
func respondWith(status int, body string) func(io.Writer, recordedRequest) {
	return func(w io.Writer, _ recordedRequest) {
		fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Length: %d\r\n\r\n%s", status, http.StatusText(status), len(body), body)
	}
}

// redirectResponder returns a responder answering every request with a
// redirect to target.
func redirectResponder(target string) func(io.Writer, recordedRequest) {
	return func(w io.Writer, _ recordedRequest) {
		fmt.Fprintf(w, "HTTP/1.1 302 Found\r\nLocation: %s\r\nContent-Length: 0\r\n\r\n", target)
	}
}

// track records a connection held by the proxy. The cleanup closes it when the
// test ends.
func (p *fakeProxy) track(conn net.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.conns = append(p.conns, conn)
}

// closeConns closes every connection held by the proxy.
func (p *fakeProxy) closeConns() {
	p.mu.Lock()
	conns := p.conns
	p.conns = nil
	p.mu.Unlock()
	for _, c := range conns {
		c.Close()
	}
}

// setRespond replaces the responder for requests other than CONNECT.
func (p *fakeProxy) setRespond(fn func(io.Writer, recordedRequest)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.respond = fn
}

// url returns the proxy URL.
func (p *fakeProxy) url() *url.URL {
	return &url.URL{Scheme: "http", Host: p.ln.Addr().String()}
}

// addr returns the proxy's own address and port.
func (p *fakeProxy) addr() string { return p.ln.Addr().String() }

// recorded returns the requests made to the proxy.
func (p *fakeProxy) recorded() []recordedRequest {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]recordedRequest(nil), p.requests...)
}

// wantRequests fails the test unless the proxy was asked for exactly the
// request lines given, in order.
func (p *fakeProxy) wantRequests(t *testing.T, desc string, want ...string) []recordedRequest {
	t.Helper()
	got := p.recorded()
	lines := make([]string, len(got))
	for i, r := range got {
		lines[i] = r.method + " " + r.target
	}
	if len(lines) != len(want) || strings.Join(lines, "|") != strings.Join(want, "|") {
		t.Errorf("%s: the proxy on %v was asked for %v, want %v", desc, p.addr(), lines, want)
	}
	return got
}

// probeTarget identifies requests made by probe.
const probeTarget = "http://probe.callscreen.test/probe"

// wantNoRequest fails unless the proxy recorded only this call's probe.
// The tested request paths wait for a response before returning. handle records
// each request before responding.
func (p *fakeProxy) wantNoRequest(t *testing.T, desc string) {
	t.Helper()
	p.probe(t, desc)
	var lines []string
	for _, r := range p.recorded() {
		if r.method == http.MethodGet && r.target == probeTarget {
			continue
		}
		lines = append(lines, r.method+" "+r.target)
	}
	if len(lines) != 0 {
		t.Errorf("%s: the proxy on %v was asked for %v, want nothing", desc, p.addr(), lines)
	}
}

// probe sends a request and waits for its response. handle records the
// request before responding.
func (p *fakeProxy) probe(t *testing.T, desc string) {
	t.Helper()
	conn, err := net.Dial("tcp", p.addr())
	if err != nil {
		t.Fatalf(`%s: net.Dial("tcp", %q) = _, %v, want the probe connection that orders this assertion`, desc, p.addr(), err)
	}
	defer conn.Close()
	if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: probe.callscreen.test\r\n\r\n", probeTarget); err != nil {
		t.Fatalf("%s: writing the probe request to the proxy on %v = _, %v, want it sent", desc, p.addr(), err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("%s: reading the proxy's answer to the probe on %v = _, %v, want an answer", desc, p.addr(), err)
	}
	resp.Body.Close()
}

// serve accepts connections until the listener closes, handling each on its own
// goroutine. wg waits for all of them.
func (p *fakeProxy) serve(wg *sync.WaitGroup) {
	for {
		conn, err := p.ln.Accept()
		if err != nil {
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			p.handle(conn)
		}()
	}
}

// handle answers the requests arriving on one connection.
func (p *fakeProxy) handle(conn net.Conn) {
	defer conn.Close()
	p.track(conn)
	br := bufio.NewReader(conn)
	for {
		req, err := readRequestHead(br)
		if err != nil {
			return
		}
		p.mu.Lock()
		p.requests = append(p.requests, req)
		respond := p.respond
		p.mu.Unlock()

		if req.method == http.MethodConnect {
			p.tunnel(conn, br, req.target)
			return
		}
		respond(conn, req)
	}
}

// tunnel handles CONNECT and forwards traffic between conn and the destination.
// It reads through br to include bytes buffered after the CONNECT headers.
func (p *fakeProxy) tunnel(conn net.Conn, br *bufio.Reader, target string) {
	up, err := net.Dial("tcp", target)
	if err != nil {
		io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}
	defer up.Close()
	p.track(up)
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		io.Copy(up, br)
		up.Close()
	}()
	io.Copy(conn, up)
	conn.Close()
	<-done
}

// readRequestHead reads the request method and target and consumes the
// headers.
func readRequestHead(br *bufio.Reader) (recordedRequest, error) {
	tp := textproto.NewReader(br)
	line, err := tp.ReadLine()
	if err != nil {
		return recordedRequest{}, err
	}
	parts := strings.Fields(line)
	if len(parts) < 2 {
		return recordedRequest{}, fmt.Errorf("request line %q is not a method and a target", line)
	}
	if _, err := tp.ReadMIMEHeader(); err != nil {
		return recordedRequest{}, err
	}
	return recordedRequest{method: parts[0], target: parts[1]}, nil
}

// tlsDestination records the TLS server name from each handshake.
type tlsDestination struct {
	srv *httptest.Server

	mu    sync.Mutex
	names []string
}

// newTLSDestination starts an https server with a certificate valid only for
// name. Address literals fail certificate verification.
func newTLSDestination(t *testing.T, name string, handler http.Handler) *tlsDestination {
	t.Helper()
	d := &tlsDestination{srv: httptest.NewUnstartedServer(handler)}
	d.srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{nameCert(t, name)},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			d.mu.Lock()
			defer d.mu.Unlock()
			d.names = append(d.names, hello.ServerName)
			return nil, nil
		},
	}
	d.srv.StartTLS()
	t.Cleanup(d.srv.Close)
	return d
}

// port is the listening port of the destination.
func (d *tlsDestination) port(t *testing.T) string {
	t.Helper()
	_, port, err := net.SplitHostPort(d.srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("net.SplitHostPort(%q) = _, _, %v, want a host and port", d.srv.Listener.Addr(), err)
	}
	return port
}

// transport returns httptest's transport for this server. The transport trusts
// the server's certificate. Under Go 1.26, it also has a dial function that
// sends example.com and its subdomains to the listener.
func (d *tlsDestination) transport(t *testing.T) *http.Transport {
	t.Helper()
	tr, ok := d.srv.Client().Transport.(*http.Transport)
	if !ok {
		t.Fatalf("the test server's client transport is a %T, want an *http.Transport", d.srv.Client().Transport)
	}
	return tr
}

// wantServerNames fails the test unless exactly these server names arrived in
// the TLS handshakes.
func (d *tlsDestination) wantServerNames(t *testing.T, desc string, want ...string) {
	t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	if strings.Join(d.names, "|") != strings.Join(want, "|") {
		t.Errorf("%s: the destination saw the TLS server names %v, want %v", desc, d.names, want)
	}
}

// nameCert returns a self-signed certificate for name and nothing else.
func nameCert(t *testing.T, name string) tls.Certificate {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey(rand.Reader) = _, _, %v, want a key", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		DNSNames:              []string{name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("x509.CreateCertificate for %q = _, %v, want a certificate", name, err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

// testResolver returns a dialer resolving through an in-process DNS server
// answering from script.
func testResolver(t *testing.T, script dnsScript) *net.Dialer {
	t.Helper()
	return &net.Dialer{Resolver: newDNSServer(t, script).resolver()}
}

// wrapWithProxy wraps a transport that returns proxyURL for every request.
func wrapWithProxy(t *testing.T, p *Policy, base *http.Transport, proxyURL *url.URL) http.RoundTripper {
	t.Helper()
	base.Proxy = func(*http.Request) (*url.URL, error) { return proxyURL, nil }

	rt, err := p.Wrap(base)

	if err != nil {
		t.Fatalf("Wrap(transport with proxy %v) = _, %v, want a RoundTripper", proxyURL, err)
	}
	return rt
}

// envProxyFunc reads proxy settings on every call and matches NO_PROXY
// against the URL host. http.ProxyFromEnvironment reads the environment once
// per process (see ProxyFromEnvironment in net/http).
func envProxyFunc(req *http.Request) (*url.URL, error) {
	for _, entry := range strings.Split(os.Getenv("NO_PROXY"), ",") {
		if entry = strings.TrimSpace(entry); entry != "" && strings.EqualFold(entry, req.URL.Hostname()) {
			return nil, nil
		}
	}
	raw := os.Getenv("HTTP_PROXY")
	if raw == "" {
		return nil, nil
	}
	return url.Parse(raw)
}

// clearProxyEnv clears the four proxy variables read by envProxyFunc.
func clearProxyEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY"} {
		t.Setenv(name, "")
		t.Setenv(strings.ToLower(name), "")
	}
}

// A request for which the transport's Proxy function returns a proxy goes
// through that proxy and gets its answer: the proxy forwards an http request
// and tunnels an https request with CONNECT.
func TestProxiedRequestGoesThroughTheProxy(t *testing.T) {
	const destBody = "answered by the destination"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, destBody)
	}))
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	// Nothing listens on port 9. The proxy answers the http request itself.
	const forwarded = "http://127.0.0.1:9/v2/"
	tests := []struct {
		name string

		url         string
		wantBody    string
		wantRequest string
	}{
		{
			name:        "an http request the proxy forwards",
			url:         forwarded,
			wantBody:    proxyBody,
			wantRequest: "GET " + forwarded,
		},
		{
			name:        "an https request the proxy tunnels",
			url:         srv.URL + "/v2/",
			wantBody:    destBody,
			wantRequest: "CONNECT " + srv.Listener.Addr().String(),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			proxy := newFakeProxy(t)
			base := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}
			p := mustPolicy(t, WithTarget("http://127.0.0.1"))
			client := &http.Client{Transport: wrapWithProxy(t, p, base, proxy.url())}
			desc := "client.Get(" + tt.url + ") through the proxy " + proxy.addr()

			resp, err := client.Get(tt.url)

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
			proxy.wantRequests(t, desc, tt.wantRequest)
		})
	}
}

// A direct request does not reuse a connection that an earlier request to the
// same host and port opened through a proxy. net/http keys its HTTP/2 pool by
// host and port alone (see Transport.roundTrip in net/http), and the tunneled
// connection received no address check.
func TestDirectRequestDoesNotReuseATunneledHTTP2Connection(t *testing.T) {
	proxy := newFakeProxy(t)
	srv, pool := newHTTP2Server(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	var useProxy atomic.Bool
	base := &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: pool},
		ForceAttemptHTTP2: true,
		Proxy: func(*http.Request) (*url.URL, error) {
			if useProxy.Load() {
				return proxy.url(), nil
			}
			return nil, nil
		},
	}
	// The baseline is public, so the policy denies the loopback test server. The
	// target's name has no DNS answer, so it adds no class to the baseline.
	p := mustPolicy(t, WithTarget("https://"+unknownName), WithDialer(testResolver(t, dnsScript{})))
	rt, err := p.Wrap(base)
	if err != nil {
		t.Fatalf("Wrap(HTTP/2 transport with a per-request Proxy function) = _, %v, want a RoundTripper", err)
	}
	client := &http.Client{Transport: rt}
	connect := "CONNECT " + srv.Listener.Addr().String()

	useProxy.Store(true)
	desc := "client.Get(" + srv.URL + ") through the proxy " + proxy.addr() + " under a public baseline"
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("%s = _, %v, want a response", desc, err)
	}
	resp.Body.Close()
	if got, want := resp.ProtoMajor, 2; got != want {
		t.Fatalf("%s was answered over HTTP/%d, want HTTP/%d for the tunneled connection to enter the HTTP/2 pool", desc, got, want)
	}
	proxy.wantRequests(t, desc, connect)

	useProxy.Store(false)
	desc = "client.Get(" + srv.URL + ") sent directly after a request through the proxy"

	resp, err = client.Get(srv.URL)

	if err == nil {
		resp.Body.Close()
		t.Fatalf("%s = a response over HTTP/%d, nil, want the loopback destination denied", desc, resp.ProtoMajor)
	}
	d := denial(t, desc, err)
	if got, want := d.Class, ClassLoopback; got != want {
		t.Errorf("%s denial class = %v, want %v", desc, got, want)
	}
	proxy.wantRequests(t, desc, connect)
}

// A direct request gets the address checks when its context comes from a
// proxied response. net/http sets the response's Request to the request that
// RoundTrip sent to the proxied transport (see Transport.roundTrip in
// net/http). That request's context contains the proxy that RoundTrip chose.
func TestDirectRequestWithAProxiedContextIsChecked(t *testing.T) {
	proxy := newFakeProxy(t)
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)
	const proxied = "http://10.0.0.1:8080/v2/"
	base := &http.Transport{
		Proxy: func(r *http.Request) (*url.URL, error) {
			if r.URL.String() == proxied {
				return proxy.url(), nil
			}
			return nil, nil
		},
	}
	// The baseline is public, so the policy denies the loopback test server. The
	// target's name has no DNS answer, so it adds no class to the baseline.
	p := mustPolicy(t, WithTarget("http://"+unknownName), WithDialer(testResolver(t, dnsScript{})))
	rt, err := p.Wrap(base)
	if err != nil {
		t.Fatalf("Wrap(transport with a per-request Proxy function) = _, %v, want a RoundTripper", err)
	}
	client := &http.Client{Transport: rt}
	desc := "client.Get(" + proxied + ") through the proxy " + proxy.addr()
	resp, err := client.Get(proxied)
	if err != nil {
		t.Fatalf("%s = _, %v, want the proxy's answer", desc, err)
	}
	resp.Body.Close()
	ctx := resp.Request.Context()
	if st := stateFromContext(ctx); st == nil || st.proxy == nil {
		t.Fatalf("%s: the response's request context contains no proxy, want the proxy that RoundTrip chose for the request", desc)
	}
	desc = "client.Do(GET " + srv.URL + ") sent directly with the proxied response's request context"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatalf("%s: http.NewRequestWithContext = _, %v, want a request", desc, err)
	}

	resp, err = client.Do(req)

	if err == nil {
		resp.Body.Close()
		t.Fatalf("%s = a response, nil, want the loopback destination denied", desc)
	}
	d := denial(t, desc, err)
	if got, want := d.Class, ClassLoopback; got != want {
		t.Errorf("%s denial class = %v, want %v", desc, got, want)
	}
	proxy.wantRequests(t, desc, "GET "+proxied)
}

// CloseIdleConnections closes the idle connections opened through a proxy. The
// next request through the proxy opens a new tunnel.
func TestCloseIdleConnectionsClosesIdleTunneledConnections(t *testing.T) {
	proxy := newFakeProxy(t)
	srv, pool := newHTTP2Server(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	base := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}, ForceAttemptHTTP2: true}
	p := mustPolicy(t, WithTarget("https://"+unknownName), WithDialer(testResolver(t, dnsScript{})))
	client := &http.Client{Transport: wrapWithProxy(t, p, base, proxy.url())}
	connect := "CONNECT " + srv.Listener.Addr().String()
	desc := "client.Get(" + srv.URL + ") through the proxy " + proxy.addr()
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("%s = _, %v, want a response", desc, err)
	}
	resp.Body.Close()
	desc += ", again after client.CloseIdleConnections()"

	client.CloseIdleConnections()
	resp, err = client.Get(srv.URL)

	if err != nil {
		t.Fatalf("%s = _, %v, want a response", desc, err)
	}
	resp.Body.Close()
	proxy.wantRequests(t, desc, connect, connect)
}

// A direct request to the proxy's own address gets the address check. Here a
// proxied response redirects to a NO_PROXY name that resolves to the proxy's
// address, and the policy denies that hop.
func TestProxyRedirectToTheProxyAddressIsDenied(t *testing.T) {
	clearProxyEnv(t)
	proxy := newFakeProxy(t)
	// The redirect specifies the proxy's own address and port, reached
	// through a name excluded from proxying by NO_PROXY.
	proxy.setRespond(redirectResponder("http://" + noProxyName + ":" + proxyPort(t, proxy) + "/v2/"))
	dialer := testResolver(t, dnsScript{noProxyName + ".": {{"127.0.0.1"}}})
	t.Setenv("HTTP_PROXY", "http://"+proxy.addr())
	t.Setenv("NO_PROXY", noProxyName)
	base := &http.Transport{Proxy: envProxyFunc}
	p := mustPolicy(t, WithTarget("http://"+destName), WithDialer(dialer))
	rt, err := p.Wrap(base)
	if err != nil {
		t.Fatalf("Wrap(transport reading the proxy environment) = _, %v, want a RoundTripper", err)
	}
	target := "http://" + destName + "/v2/"
	desc := "client.Get(" + target + "), redirected to the proxy's own address on a NO_PROXY host"

	resp, err := (&http.Client{Transport: rt}).Get(target)

	if err == nil {
		resp.Body.Close()
		t.Fatalf("%s = a response, nil, want the redirect denied", desc)
	}
	d := denial(t, desc, err)
	if got, want := d.Reason, ReasonClass; got != want {
		t.Errorf("%s denial reason = %v, want %v", desc, got, want)
	}
	if got, want := d.Addr, netip.MustParseAddr("127.0.0.1"); got != want {
		t.Errorf("%s denial address = %v, want %v, the proxy's own address", desc, got, want)
	}
	proxy.wantRequests(t, desc, "GET "+target)
}

// proxyPort is the listening port of a fake proxy.
func proxyPort(t *testing.T, p *fakeProxy) string {
	t.Helper()
	_, port, err := net.SplitHostPort(p.addr())
	if err != nil {
		t.Fatalf("net.SplitHostPort(%q) = _, _, %v, want a host and a port", p.addr(), err)
	}
	return port
}

// A request sent straight to the direct or the proxied transport, without
// going through RoundTrip, is dialed directly and gets the address check.
func TestProxyTransportWithoutStateDialsDirect(t *testing.T) {
	clearProxyEnv(t)
	proxy := newFakeProxy(t)
	dialer := testResolver(t, dnsScript{destName + ".": {{"127.0.0.1"}}})
	p := mustPolicy(t, WithTarget("http://"+unknownName), WithDialer(dialer))
	rt, err := p.Wrap(&http.Transport{Proxy: func(*http.Request) (*url.URL, error) { return proxy.url(), nil }})
	if err != nil {
		t.Fatalf("Wrap(transport with proxy %v) = _, %v, want a RoundTripper", proxy.addr(), err)
	}
	wrapped, ok := rt.(*roundTripper)
	if !ok {
		t.Fatalf("Wrap returned a %T, want a *roundTripper", rt)
	}
	target := "http://" + destName + ":8080/v2/"
	for _, tt := range []struct {
		name      string
		transport *http.Transport
	}{
		{"direct", wrapped.direct},
		{"proxied", wrapped.proxied},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req, err := http.NewRequest("GET", target, nil)
			if err != nil {
				t.Fatalf(`http.NewRequest("GET", %q, nil) = _, %v, want a request`, target, err)
			}
			desc := "the " + tt.name + " transport's own RoundTrip(GET " + target + ")"

			resp, err := tt.transport.RoundTrip(req)

			if err == nil {
				resp.Body.Close()
				t.Fatalf("%s = a response, nil, want the destination checked as a direct dial", desc)
			}
			d := denial(t, desc, err)
			if got, want := d.Class, ClassLoopback; got != want {
				t.Errorf("%s denial class = %v, want %v", desc, got, want)
			}
			proxy.wantNoRequest(t, desc)
		})
	}
}

// The scheme rule applies to each redirect hop of a proxied request. An https
// request through the proxy that redirects to http is denied at the http hop.
func TestProxyRedirectDowngradeIsDenied(t *testing.T) {
	clearProxyEnv(t)
	// The redirect target uses an unused port. Passing the scheme check
	// would produce a connection error.
	const downgraded = "http://127.0.0.1:9/v2/next"
	dest := newTLSDestination(t, destName, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, downgraded, http.StatusFound)
	}))
	port := dest.port(t)
	proxy := newFakeProxy(t)
	base := dest.transport(t)
	// The proxy tunnels to the address in the URL. The certificate is valid
	// only for destName.
	base.TLSClientConfig.ServerName = destName
	p := mustPolicy(t, WithTarget("https://127.0.0.1"), WithDialer(&net.Dialer{}))
	rt := wrapWithProxy(t, p, base, proxy.url())
	target := "https://" + net.JoinHostPort("127.0.0.1", port) + "/v2/"
	desc := "client.Get(" + target + ") through the proxy " + proxy.addr() + ", redirected to " + downgraded

	resp, err := (&http.Client{Transport: rt}).Get(target)

	if err == nil {
		resp.Body.Close()
		t.Fatalf("%s = a response, nil, want the http hop denied under an https baseline", desc)
	}
	d := denial(t, desc, err)
	if got, want := d.Reason, ReasonScheme; got != want {
		t.Errorf("%s denial reason = %v, want %v", desc, got, want)
	}
	if d.URL == nil || d.URL.String() != downgraded {
		t.Errorf("%s denial URL = %v, want %v, the hop that changed scheme", desc, d.URL, downgraded)
	}
	// The scheme check rejects the second hop before the Proxy function runs.
	proxy.wantRequests(t, desc, "CONNECT "+net.JoinHostPort("127.0.0.1", port))
	dest.wantServerNames(t, desc, destName)
}
