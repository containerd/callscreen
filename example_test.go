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

package callscreen_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"

	"github.com/containerd/callscreen"
)

// The policy's target is https://registry.example.com. Until a direct request
// to the registry receives an HTTP response, the policy permits only public
// addresses for other hosts.
func Example() {
	p, err := callscreen.New(callscreen.WithTarget("https://registry.example.com"))
	if err != nil {
		log.Fatal(err)
	}
	rt, err := p.Wrap(&http.Transport{})
	if err != nil {
		log.Fatal(err)
	}
	client := &http.Client{Transport: rt}

	// The policy rejects the metadata address before connecting.
	_, err = client.Get("https://169.254.169.254/latest/meta-data/")

	var d *callscreen.Denial
	if errors.As(err, &d) {
		fmt.Println(d.Addr, d.Class, errors.Is(err, callscreen.ErrDenied))
	}
	// Output:
	// 169.254.169.254 metadata true
}

// A registry client sets its target to the registry's URL. The test server's
// URL here has the address 127.0.0.1, so this target permits loopback and
// public addresses over http or https.
func ExampleWithTarget() {
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "{}")
	}))
	defer registry.Close()
	p, err := callscreen.New(callscreen.WithTarget(registry.URL))
	if err != nil {
		log.Fatal(err)
	}
	rt, err := p.Wrap(&http.Transport{})
	if err != nil {
		log.Fatal(err)
	}
	client := &http.Client{Transport: rt}

	resp, err := client.Get(registry.URL + "/v2/")

	if err != nil {
		log.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(resp.StatusCode, string(body))

	// The policy rejects a token endpoint on a private address.
	_, err = client.Get("http://10.0.0.5/v2/token")

	var d *callscreen.Denial
	if errors.As(err, &d) {
		fmt.Println(d.Addr, d.Class)
	}
	// Output:
	// 200 {}
	// 10.0.0.5 private
}

// Wrap preserves the transport's TLS configuration. The returned RoundTripper
// applies the policy and uses the TLS settings of the transport passed to Wrap.
func ExamplePolicy_Wrap() {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer server.Close()
	// The transport trusts the test server's certificate.
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	base := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}
	p, err := callscreen.New(callscreen.WithTarget(server.URL))
	if err != nil {
		log.Fatal(err)
	}
	rt, err := p.Wrap(base)
	if err != nil {
		log.Fatal(err)
	}
	client := &http.Client{Transport: rt}

	resp, err := client.Get(server.URL)

	if err != nil {
		log.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(resp.StatusCode, string(body))
	// Output:
	// 200 ok
}

// In report-only mode, the policy sends each violation to the OnDenial callback
// and lets the request proceed. The target permits public addresses over http
// or https. The test server listens on a loopback address, which the target
// does not permit. The policy reports the address and connects to it.
func ExampleReportOnly() {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer server.Close()
	p, err := callscreen.New(
		callscreen.WithTarget("http://registry.example.com"),
		callscreen.ReportOnly(),
		callscreen.OnDenial(func(_ context.Context, d *callscreen.Denial) {
			fmt.Println("reported:", d.Addr, d.Class)
		}),
	)
	if err != nil {
		log.Fatal(err)
	}
	rt, err := p.Wrap(&http.Transport{})
	if err != nil {
		log.Fatal(err)
	}
	client := &http.Client{Transport: rt}

	resp, err := client.Get(server.URL)

	if err != nil {
		log.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(resp.StatusCode, string(body))
	// Output:
	// reported: 127.0.0.1 loopback
	// 200 ok
}
