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
	"net/http"
	"net/netip"
	"net/url"
)

// requestState holds the proxy that RoundTrip chose for one request. RoundTrip
// stores it in the context of each request it sends to the proxied transport,
// for that transport's Proxy function and dialer. The dialer needs it because a
// host and port alone cannot distinguish a proxy from a destination.
//
// net/http passes the dial function a context that keeps the request
// context's values and drops its cancellation (see Transport.getConn in
// net/http).
type requestState struct {
	// proxy is the proxy that RoundTrip chose for the request URL.
	proxy *url.URL
}

// stateKey identifies requestState values in a context.
type stateKey struct{}

// withState returns a context derived from ctx that contains st.
func withState(ctx context.Context, st *requestState) context.Context {
	return context.WithValue(ctx, stateKey{}, st)
}

// stateFromContext returns the request state stored in ctx, or nil.
func stateFromContext(ctx context.Context) *requestState {
	st, _ := ctx.Value(stateKey{}).(*requestState)
	return st
}

// roundTripper checks each request's scheme, including redirect hops. The
// dialer receives only a host and port; the scheme is available here.
type roundTripper struct {
	// policy supplies the request and dial checks.
	policy *Policy

	// direct handles the requests for which the caller's Proxy function
	// returns no proxy. Its Proxy is nil, and its dial function applies the
	// address checks.
	direct *http.Transport

	// proxied handles the requests for which the caller's Proxy function
	// returns a proxy. Its Proxy function returns the proxy that RoundTrip
	// chose, and its dial function connects to that proxy without checks.
	//
	// net/http keys its HTTP/2 pool by host and port alone and consults that
	// pool before it calls the Proxy function (see Transport.roundTrip in
	// net/http). A separate transport keeps connections opened through a proxy
	// out of the pool that direct requests use.
	proxied *http.Transport

	// proxy is the transport's original Proxy function, or nil.
	proxy func(*http.Request) (*url.URL, error)
}

// RoundTrip checks the scheme, selects a proxy, and passes the request to the
// direct or the proxied transport. The direct transport's dialer checks the
// destination. A request sent through a proxy receives no address check.
//
// The caller's Proxy function runs once per request, here. The proxied
// transport's Proxy function and dialer use its answer.
func (rt *roundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL == nil {
		return nil, errors.New("callscreen: RoundTrip: nil request URL")
	}
	// The zero address limits this check to the scheme.
	if d := rt.policy.decide(req.Context(), rt.policy.check(req.URL, netip.Addr{}, 0)); d != nil {
		return nil, d
	}

	var proxyURL *url.URL
	if rt.proxy != nil {
		u, err := rt.proxy(req)
		if err != nil {
			return nil, fmt.Errorf("callscreen: RoundTrip: proxy for %s: %w", redactURL(req.URL), err)
		}
		proxyURL = u
	}
	if proxyURL == nil {
		return rt.direct.RoundTrip(req)
	}
	// WithContext returns a shallow copy, so the caller's request is not modified.
	outreq := req.WithContext(withState(req.Context(), &requestState{proxy: proxyURL}))
	return rt.proxied.RoundTrip(outreq)
}

// CloseIdleConnections closes the idle connections of both transports.
// http.Client.CloseIdleConnections calls this method.
func (rt *roundTripper) CloseIdleConnections() {
	rt.direct.CloseIdleConnections()
	rt.proxied.CloseIdleConnections()
}
