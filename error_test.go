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
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

// mustParseURL parses rawURL or fails the test.
func mustParseURL(t *testing.T, rawURL string) *url.URL {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("url.Parse(%q) = _, %v, want no error", rawURL, err)
	}
	return u
}

// wantRedacted fails the test if err's message contains secret or omits any of
// parts, the parts of the URL that are not secret.
func wantRedacted(t *testing.T, desc string, err error, secret string, parts ...string) {
	t.Helper()
	msg := err.Error()
	if strings.Contains(msg, secret) {
		t.Errorf("%s = _, %q, want the URL's password and query parameter values redacted", desc, msg)
	}
	for _, part := range parts {
		if !strings.Contains(msg, part) {
			t.Errorf("%s = _, %q, want a message containing %q", desc, msg, part)
		}
	}
}

// Error returns a message for a denial with any field absent or undefined.
func TestDenialErrorWithAbsentFields(t *testing.T) {
	tests := []struct {
		name   string
		denial *Denial
	}{
		{"the zero value", &Denial{}},
		{"an address only", &Denial{Addr: netip.MustParseAddr("64:ff9b::7f00:1")}},
		{"a URL only", &Denial{URL: mustParseURL(t, "http://example.com/v2/")}},
		{"every field", &Denial{URL: mustParseURL(t, "https://example.com/v2/"), Addr: netip.MustParseAddr("10.0.0.1"), Port: 443, Class: ClassPrivate, Reason: ReasonClass}},
		{"an undefined reason", &Denial{Addr: netip.MustParseAddr("10.0.0.1"), Port: 443, Class: ClassPrivate, Reason: Reason(99)}},
		{"an undefined class", &Denial{Addr: netip.MustParseAddr("10.0.0.1"), Port: 443, Class: Class(99), Reason: ReasonClass}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.denial.Error(); got == "" {
				t.Errorf("(&Denial{...}).Error() for %s = %q, want a non-empty message", tt.name, got)
			}
		})
	}
}

// redactURL redacts the password, the opaque part, the query parameter values,
// and the fragment. Denial.Error includes the redacted URL and leaves
// Denial.URL unchanged.
func TestRedactURL(t *testing.T) {
	const secret = "denial-secret"
	tests := []struct {
		name   string
		rawURL string
		want   string
	}{
		{"a password", "ftp://user:" + secret + "@example.com/v2/", "ftp://user:xxxxx@example.com/v2/"},
		{"a query parameter value", "https://example.com/v2/?token=" + secret, "https://example.com/v2/?token=%5BREDACTED%5D"},
		{"a later value of a repeated parameter", "https://example.com/v2/?token=a&token=" + secret, "https://example.com/v2/?token=%5BREDACTED%5D"},
		{"a value with an invalid escape", "https://example.com/v2/?token=" + secret + "%zz", "https://example.com/v2/"},
		{"an opaque part", "http:user:" + secret + "@example.com/v2/?token=" + secret, "http:xxxxx?token=%5BREDACTED%5D"},
		{"a fragment", "https://example.com/v2/#" + secret, "https://example.com/v2/"},
		{"an escaped fragment", "https://example.com/v2/#token%2F" + secret, "https://example.com/v2/"},
		{"an opaque part with a fragment", "http:user:" + secret + "@example.com/v2/?token=" + secret + "#" + secret, "http:xxxxx?token=%5BREDACTED%5D"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u := mustParseURL(t, tt.rawURL)
			d := &Denial{URL: mustParseURL(t, tt.rawURL), Reason: ReasonScheme}

			got := redactURL(u)
			msg := d.Error()

			if got != tt.want {
				t.Errorf("redactURL(%q) = %q, want %q", tt.rawURL, got, tt.want)
			}
			if u.String() != tt.rawURL {
				t.Errorf("redactURL(%q) changed its argument to %q, want it unchanged", tt.rawURL, u.String())
			}
			if d.URL.String() != tt.rawURL {
				t.Errorf("(&Denial{URL: %q}).Error() changed d.URL to %q, want it unchanged", tt.rawURL, d.URL.String())
			}
			if !strings.Contains(msg, got) {
				t.Errorf("(&Denial{URL: %q}).Error() = %q, want it to contain redactURL's %q", tt.rawURL, msg, got)
			}
		})
	}
}

func TestRedactURLClearsRawFragment(t *testing.T) {
	u := &url.URL{
		Scheme:      "https",
		Host:        "example.com",
		Path:        "/v2/",
		RawFragment: "token%2Fsecret",
	}
	want := "https://example.com/v2/"
	if got := redactURL(u); got != want {
		t.Errorf("redactURL(u with RawFragment) = %q, want %q", got, want)
	}
	if u.RawFragment != "token%2Fsecret" {
		t.Errorf("redactURL changed u.RawFragment to %q, want it unchanged", u.RawFragment)
	}
}

func TestPublicRedactURL(t *testing.T) {
	const secret = "url-secret"
	tests := []struct {
		name   string
		rawURL string
		want   string
	}{
		{"plain URL", "https://example.com/v2/", "https://example.com/v2/"},
		{"empty string", "", ""},
		{"password", "https://user:" + secret + "@example.com/v2/", "https://user:xxxxx@example.com/v2/"},
		{"query parameters", "https://example.com/v2/?a=" + secret + "&b=other", "https://example.com/v2/?a=%5BREDACTED%5D&b=%5BREDACTED%5D"},
		{"repeated query parameter", "https://example.com/v2/?token=first&token=" + secret, "https://example.com/v2/?token=%5BREDACTED%5D"},
		{"empty query parameter value", "https://example.com/v2/?flag=", "https://example.com/v2/?flag=%5BREDACTED%5D"},
		{"query with invalid escape", "https://example.com/v2/?token=" + secret + "%zz", "https://example.com/v2/"},
		{"fragment", "https://example.com/v2/#" + secret, "https://example.com/v2/"},
		{"escaped fragment", "https://example.com/v2/#token%2F" + secret, "https://example.com/v2/"},
		{"opaque URL", "http:user:" + secret + "@example.com/v2/?token=" + secret + "#" + secret, "http:xxxxx?token=%5BREDACTED%5D"},
		{"password query and fragment", "https://user:" + secret + "@example.com/v2/?token=" + secret + "#frag-" + secret, "https://user:xxxxx@example.com/v2/?token=%5BREDACTED%5D"},
		{"unparseable URL", "://missing-scheme", "[REDACTED]"},
		{"malformed URL with secrets", "https://user:" + secret + "@example.com/?token=" + secret + "#" + secret + "%zz", "[REDACTED]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := RedactURL(tt.rawURL); got != tt.want {
				t.Errorf("RedactURL(%q) = %q, want %q", tt.rawURL, got, tt.want)
			}
		})
	}
}

// errors.Is and errors.As must recognize a denial through error wrapping.
func TestDenialIs(t *testing.T) {
	d := &Denial{Addr: netip.MustParseAddr("10.0.0.1"), Port: 443, Class: ClassPrivate, Reason: ReasonClass}
	wrapped := []struct {
		name string
		err  error
	}{
		{"the denial itself", error(d)},
		{"wrapped in *url.Error", &url.Error{Op: "Get", URL: "https://example.com/v2/", Err: d}},
		{"wrapped twice", &url.Error{Op: "Get", URL: "https://example.com/v2/", Err: fmt.Errorf("dial tcp: %w", d)}},
	}
	for _, tt := range wrapped {
		t.Run(tt.name, func(t *testing.T) {
			if !errors.Is(tt.err, ErrDenied) {
				t.Errorf("errors.Is(%v, ErrDenied) = false, want true", tt.err)
			}
			if errors.Is(tt.err, io.EOF) {
				t.Errorf("errors.Is(%v, io.EOF) = true, want false", tt.err)
			}
			var got *Denial
			if !errors.As(tt.err, &got) {
				t.Fatalf("errors.As(%v, **Denial) = false, want true", tt.err)
			}
			if got != d {
				t.Errorf("errors.As(%v, **Denial) reached %v, want the original denial %v", tt.err, got, d)
			}
		})
	}
}

func TestReasonString(t *testing.T) {
	tests := []struct {
		reason Reason
		want   string
	}{
		{ReasonClass, "class not permitted"},
		{ReasonScheme, "scheme not permitted"},
		{Reason(0), "unknown"},
		{Reason(-1), "unknown"},
		{Reason(99), "unknown"},
	}
	for _, tt := range tests {
		if got := tt.reason.String(); got != tt.want {
			t.Errorf("Reason(%d).String() = %q, want %q", int(tt.reason), got, tt.want)
		}
	}
}
