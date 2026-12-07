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
	"net"
	"net/netip"
	"strings"
	"testing"
)

// New rejects each case's options with an error and a nil Policy.
func TestNewConstructionErrors(t *testing.T) {
	tests := []struct {
		name string
		opts []Option
	}{{
		name: "a second target",
		opts: []Option{WithTarget("https://a.example.com"), WithTarget("https://b.example.com")},
	}, {
		name: "a target with no scheme",
		opts: []Option{WithTarget("registry.example.com/v2/")},
	}, {
		name: "a target with a host and no scheme",
		opts: []Option{WithTarget("//registry.example.com")},
	}, {
		name: "a target that is only a path",
		opts: []Option{WithTarget("/only/path")},
	}, {
		name: "a target with an address and a port and no scheme",
		opts: []Option{WithTarget("127.0.0.1:5000")},
	}, {
		name: "a target with an unsupported scheme",
		opts: []Option{WithTarget("ftp://registry.example.com")},
	}, {
		name: "a target with the file scheme",
		opts: []Option{WithTarget("file:///etc/passwd")},
	}, {
		name: "a target with no host",
		opts: []Option{WithTarget("https://")},
	}, {
		name: "a target with a port and no host",
		opts: []Option{WithTarget("http://:5000")},
	}, {
		name: "a target that does not parse",
		opts: []Option{WithTarget("https://[::1")},
	}, {
		name: "an empty target",
		opts: []Option{WithTarget("")},
	}}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := New(tt.opts...)

			if err == nil {
				t.Fatalf("New() with %s = %v, nil, want an error", tt.name, p)
			}
			if p != nil {
				t.Errorf("New() with %s = %v, %v, want a nil Policy alongside the error", tt.name, p, err)
			}
		})
	}
}

// A WithTarget error for a target that parses identifies the target URL without
// its password or query parameter values.
func TestWithTargetErrorRedactsTheURL(t *testing.T) {
	const secret = "target-secret"
	tests := []struct {
		name  string
		opts  []Option
		parts []string
	}{{
		name:  "a second target",
		opts:  []Option{WithTarget("https://user:" + secret + "@a.example.com/v2/?token=" + secret), WithTarget("https://user:" + secret + "@b.example.com/v2/?token=" + secret)},
		parts: []string{"https://", "a.example.com"},
	}, {
		name:  "a target with a host and no scheme",
		opts:  []Option{WithTarget("//user:" + secret + "@registry.example.com/v2/?token=" + secret)},
		parts: []string{"registry.example.com"},
	}, {
		name:  "a target with an unsupported scheme",
		opts:  []Option{WithTarget("ftp://user:" + secret + "@registry.example.com/v2/?token=" + secret)},
		parts: []string{"ftp://", "registry.example.com"},
	}, {
		name:  "a target with a port and no host",
		opts:  []Option{WithTarget("http://user:" + secret + "@:5000/v2/?token=" + secret)},
		parts: []string{"http://", ":5000"},
	}, {
		name:  "an opaque target with an unsupported scheme",
		opts:  []Option{WithTarget("user:" + secret + "@registry.example.com:5000/v2/?token=" + secret)},
		parts: []string{"user:"},
	}, {
		name:  "an opaque target with no host",
		opts:  []Option{WithTarget("http:user:" + secret + "@registry.example.com/v2/?token=" + secret)},
		parts: []string{"http:"},
	}}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := New(tt.opts...)

			if err == nil {
				t.Fatalf("New() with %s = %v, nil, want an error", tt.name, p)
			}
			wantRedacted(t, "New() with "+tt.name, err, secret, tt.parts...)
		})
	}
}

// WithTarget returns a fixed error string when the target URL fails to parse.
func TestWithTargetParseError(t *testing.T) {
	const (
		password = "target-password"
		token    = "target-token"
		wantErr  = "callscreen: WithTarget: invalid target URL"
	)
	tests := []struct {
		name   string
		rawURL string
	}{{
		name:   "unclosed IPv6 bracket",
		rawURL: "https://user:" + password + "@[::1/v2/?token=" + token,
	}, {
		name:   "control character in path",
		rawURL: "https://user:" + password + "@registry.example.com/v2/\x7f?token=" + token,
	}}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := New(WithTarget(tt.rawURL))
			if err == nil {
				t.Fatalf("New(WithTarget(%q)) = %v, nil, want an error", tt.rawURL, p)
			}
			if p != nil {
				t.Errorf("New(WithTarget(%q)) = %v, %v, want a nil Policy alongside the error", tt.rawURL, p, err)
			}
			if got := err.Error(); got != wantErr {
				t.Errorf("New(WithTarget(%q)) error = %q, want %q", tt.rawURL, got, wantErr)
			}
			if strings.Contains(err.Error(), password) {
				t.Errorf("New(WithTarget(%q)) error %q leaked password", tt.rawURL, err)
			}
			if strings.Contains(err.Error(), token) {
				t.Errorf("New(WithTarget(%q)) error %q leaked query token", tt.rawURL, err)
			}
			if unwrapped := errors.Unwrap(err); unwrapped != nil {
				t.Errorf("errors.Unwrap(err) = %v, want nil", unwrapped)
			}
		})
	}
}

func TestNewAccepts(t *testing.T) {
	tests := []struct {
		name string
		opts []Option
	}{
		{"no options", nil},
		{"options without a target", []Option{WithDialer(&net.Dialer{}), ReportOnly(), OnDenial(func(context.Context, *Denial) {})}},
		{"an https target", []Option{WithTarget("https://registry.example.com")}},
		{"an http target on a port", []Option{WithTarget("http://127.0.0.1:5000")}},
		{"a target with a path and a trailing dot", []Option{WithTarget("https://registry.example.com./v2/")}},
		{"a bracketed IPv6 target", []Option{WithTarget("http://[::1]:5000")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := New(tt.opts...)

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if p == nil {
				t.Fatalf("policy should not be nil")
			}
		})
	}
}

// A policy starts with public addresses and an empty scheme baseline.
// WithTarget sets the scheme baseline and adds an address-literal target's
// class.
func TestNewBaseline(t *testing.T) {
	tests := []struct {
		name         string
		opts         []Option
		wantScheme   string
		wantRecorded classSet
		wantTargetID targetID
		wantIn       []Class
		wantOut      []Class
	}{
		{"no target", nil, "", 0, targetID{}, []Class{ClassPublic}, []Class{ClassPrivate, ClassLoopback, ClassLinkLocal, ClassCarrierNAT, ClassMetadata, ClassTesting, ClassReserved}},
		{"an http address-literal target", []Option{WithTarget("http://127.0.0.1:5000")}, "http", bit(ClassLoopback), targetID{addr: netip.MustParseAddr("127.0.0.1")}, []Class{ClassPublic, ClassLoopback}, []Class{ClassPrivate, ClassLinkLocal, ClassCarrierNAT, ClassMetadata, ClassTesting, ClassReserved}},
		{"an https hostname target", []Option{WithTarget("https://registry.example.com")}, "https", 0, targetID{name: "registry.example.com"}, []Class{ClassPublic}, []Class{ClassPrivate, ClassLoopback, ClassLinkLocal, ClassCarrierNAT, ClassMetadata, ClassTesting, ClassReserved}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := New(tt.opts...)

			if err != nil {
				t.Fatalf("New() with %s = _, %v, want no error", tt.name, err)
			}
			if p.classes != bit(ClassPublic) {
				t.Errorf("New() with %s: classes = %v, want %v", tt.name, classesOf(p.classes), classesOf(bit(ClassPublic)))
			}
			if p.recorded != tt.wantRecorded {
				t.Errorf("New() with %s: recorded = %v, want %v", tt.name, classesOf(p.recorded), classesOf(tt.wantRecorded))
			}
			if p.targetID != tt.wantTargetID {
				t.Errorf("New() with %s: targetID = %+v, want %+v", tt.name, p.targetID, tt.wantTargetID)
			}
			if wantNilTarget := tt.wantTargetID == (targetID{}); (p.target == nil) != wantNilTarget {
				t.Errorf("New() with %s: target == nil is %v, want %v", tt.name, p.target == nil, wantNilTarget)
			}
			if p.scheme != tt.wantScheme {
				t.Errorf("New() with %s: scheme baseline = %q, want %q", tt.name, p.scheme, tt.wantScheme)
			}
			for _, c := range tt.wantIn {
				if !p.permitted().has(c) {
					t.Errorf("New() with %s: permitted set has(%v) = false, want true", tt.name, c)
				}
			}
			for _, c := range tt.wantOut {
				if p.permitted().has(c) {
					t.Errorf("New() with %s: permitted set has(%v) = true, want false", tt.name, c)
				}
			}
		})
	}
}
