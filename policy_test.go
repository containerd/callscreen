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
	"net/netip"
	"net/url"
	"slices"
	"testing"
)

// classRule maps each baseline class to its permitted destination classes under
// the address class rule.
var classRule = map[Class][]Class{
	ClassPublic:     {ClassPublic},
	ClassPrivate:    {ClassPublic, ClassPrivate},
	ClassLoopback:   {ClassPublic, ClassLoopback},
	ClassLinkLocal:  {ClassPublic, ClassLinkLocal},
	ClassCarrierNAT: {ClassPublic, ClassCarrierNAT},
	ClassMetadata:   {ClassPublic, ClassMetadata},
	ClassTesting:    {ClassPublic, ClassTesting},
	ClassReserved:   {ClassPublic, ClassReserved},
}

// classAddr contains one address per class.
var classAddr = map[Class]string{
	ClassPublic:     "93.184.216.34",
	ClassPrivate:    "10.0.0.1",
	ClassLoopback:   "127.0.0.1",
	ClassLinkLocal:  "169.254.1.1",
	ClassCarrierNAT: "100.64.0.1",
	ClassMetadata:   "169.254.169.254",
	ClassTesting:    "192.0.2.1",
	ClassReserved:   "240.0.0.1",
}

func TestCheckDecisionTable(t *testing.T) {
	for baseline, permitted := range classRule {
		t.Run(baseline.String(), func(t *testing.T) {
			target := "https://" + classAddr[baseline]
			p, err := New(WithTarget(target))
			if err != nil {
				t.Fatalf("New(WithTarget(%q)) = _, %v, want no error", target, err)
			}

			for dest := ClassPublic; dest <= ClassReserved; dest++ {
				addr := netip.MustParseAddr(classAddr[dest])
				if got := Classify(addr); got != dest {
					t.Errorf("Classify(%v) = %v, want %v", addr, got, dest)
					continue
				}
				want := slices.Contains(permitted, dest)

				d := p.check(nil, addr, 443)

				if (d == nil) != want {
					t.Errorf("check(nil, %v, 443) with baseline %v = %v, want %s", addr, baseline, d, permittedOrNot(want))
					continue
				}
				if d != nil {
					if d.Reason != ReasonClass {
						t.Errorf("check(nil, %v, 443) with baseline %v denied for reason %q, want %q", addr, baseline, d.Reason, ReasonClass)
					}
					if d.Class != dest || d.Addr != addr || d.Port != 443 {
						t.Errorf("check(nil, %v, 443) with baseline %v = Denial{Addr: %v, Port: %d, Class: %v}, want Denial{Addr: %v, Port: 443, Class: %v}",
							addr, baseline, d.Addr, d.Port, d.Class, addr, dest)
					}
				}
			}
		})
	}
}

// permittedOrNot formats the expected outcome for a failure message.
func permittedOrNot(permitted bool) string {
	if permitted {
		return "nil (permitted)"
	}
	return "denied"
}

// The scheme rule applies to every permitted address class.
func TestCheckScheme(t *testing.T) {
	// No case here is denied by the address class rule: each uses a public
	// address or no address.
	addr := netip.MustParseAddr(classAddr[ClassPublic])
	tests := []struct {
		name      string
		opts      []Option
		rawURL    string
		addr      netip.Addr
		permitted bool
	}{
		{"no target permits https", nil, "https://example.com/v2/", addr, true},
		{"no target denies http", nil, "http://example.com/v2/", addr, false},
		{"an unsupported scheme is denied without a target", nil, "ftp://example.com/x", addr, false},
		{"https target permits https", []Option{WithTarget("https://example.com")}, "https://example.com/v2/", addr, true},
		{"https target denies http", []Option{WithTarget("https://example.com")}, "http://example.com/v2/", addr, false},
		{"http target permits http", []Option{WithTarget("http://example.com:5000")}, "http://example.com/v2/", addr, true},
		{"http target permits https", []Option{WithTarget("http://example.com:5000")}, "https://example.com/v2/", addr, true},
		{"an unsupported scheme is denied under an https baseline", []Option{WithTarget("https://example.com")}, "ftp://example.com/x", addr, false},
		{"an unsupported scheme is denied under an http baseline", []Option{WithTarget("http://example.com")}, "ftp://example.com/x", addr, false},
		{"a destination with no address is still scheme checked", []Option{WithTarget("https://example.com")}, "http://example.com/v2/", netip.Addr{}, false},
		{"a destination with no address passes on a permitted scheme", []Option{WithTarget("https://example.com")}, "https://example.com/v2/", netip.Addr{}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := New(tt.opts...)
			if err != nil {
				t.Fatalf("New() = _, %v, want no error", err)
			}
			u, err := url.Parse(tt.rawURL)
			if err != nil {
				t.Fatalf("url.Parse(%q) = _, %v, want no error", tt.rawURL, err)
			}

			d := p.check(u, tt.addr, 443)

			if (d == nil) != tt.permitted {
				t.Fatalf("check(%q, %v, 443) = %v, want %s", tt.rawURL, tt.addr, d, permittedOrNot(tt.permitted))
			}
			if d != nil && d.Reason != ReasonScheme {
				t.Errorf("check(%q, %v, 443) denied for reason %q, want %q", tt.rawURL, tt.addr, d.Reason, ReasonScheme)
			}
			if d != nil && (d.URL == nil || *d.URL != *u) {
				t.Errorf("check(%q, %v, 443) = Denial{URL: %v}, want URL %v", tt.rawURL, tt.addr, d.URL, u)
			}
			if d != nil && d.URL == u {
				t.Errorf("check(%q, %v, 443) = Denial{URL: %p}, want a copy of the URL", tt.rawURL, tt.addr, d.URL)
			}
		})
	}
}

// Address checks are independent of the destination port.
func TestCheckPortDoesNotDecide(t *testing.T) {
	permitted := netip.MustParseAddr(classAddr[ClassPublic])
	denied := netip.MustParseAddr(classAddr[ClassPrivate])
	p, err := New(WithTarget("https://example.com"))
	if err != nil {
		t.Fatalf("New(WithTarget(%q)) = _, %v, want no error", "https://example.com", err)
	}

	for _, port := range []int{0, 80, 443, 5000, 8080, 65535} {
		if d := p.check(nil, permitted, port); d != nil {
			t.Errorf("check(nil, %v, %d) = %v, want nil (permitted), as at every other port", permitted, port, d)
		}

		d := p.check(nil, denied, port)

		if d == nil {
			t.Errorf("check(nil, %v, %d) = nil, want a denial for reason %q, as at every other port", denied, port, ReasonClass)
			continue
		}
		if d.Reason != ReasonClass {
			t.Errorf("check(nil, %v, %d) denied for reason %q, want %q", denied, port, d.Reason, ReasonClass)
		}
		if d.Port != port {
			t.Errorf("check(nil, %v, %d) = Denial{Port: %d}, want Port %d", denied, port, d.Port, port)
		}
	}
}
