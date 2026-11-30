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
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// ErrDenied identifies policy denials through errors.Is(err, ErrDenied).
var ErrDenied = errors.New("callscreen: destination not permitted")

// Reason identifies the policy rule a destination violated. The zero value is
// not a valid reason.
type Reason int

const (
	// ReasonClass identifies a destination outside the permitted classes.
	ReasonClass Reason = iota + 1
	// ReasonScheme identifies an unsupported scheme or an http request with
	// an https baseline.
	ReasonScheme
)

// String returns the text that Denial.Error includes for r.
func (r Reason) String() string {
	switch r {
	case ReasonClass:
		return "class not permitted"
	case ReasonScheme:
		return "scheme not permitted"
	}
	return "unknown"
}

// Denial describes a destination rejected by a policy check.
// errors.As can retrieve it through the *url.Error returned by http.Client.Do.
// That [*url.Error] retains query parameter values in [url.Error.URL].
// [Denial.Error] redacts URL passwords and query parameter values.
type Denial struct {
	// URL is a copy of the URL supplied to the check. It is nil for a check
	// made with only an address. The copy keeps the URL's user information and
	// query. Error redacts the password and the query parameter values.
	URL *url.URL

	// Addr is the destination address before normalization. It is zero when
	// the check concerns only a URL, such as a scheme check.
	Addr netip.Addr

	// Port is the destination port, or zero when unspecified. It does not
	// affect the policy decision.
	Port int

	// Class is the result of Classify(Addr), or Class(0) for an invalid
	// Addr.
	Class Class

	// Reason is the rule the destination violated.
	Reason Reason
}

// Error identifies the destination and the policy violation. It redacts the
// URL's password and query parameter values.
func (d *Denial) Error() string {
	var b strings.Builder
	b.WriteString("callscreen: blocked")
	if d.URL != nil {
		b.WriteString(" ")
		b.WriteString(redactURL(d.URL))
	}
	if d.Addr.IsValid() {
		b.WriteString(" ")
		b.WriteString(d.Addr.String())
	}
	if d.Port != 0 {
		b.WriteString(" port ")
		b.WriteString(strconv.Itoa(d.Port))
	}
	if d.Class != Class(0) {
		b.WriteString(" (")
		b.WriteString(d.Class.String())
		b.WriteString(")")
	}
	b.WriteString(": ")
	b.WriteString(d.Reason.String())
	return b.String()
}

// redactURL returns u as a string with its password replaced by "xxxxx" and the
// values of each query parameter replaced by a single percent-encoded
// "[REDACTED]". It drops a query pair that [url.ParseQuery] rejects. It
// replaces the opaque part of an opaque URL (a scheme with no "//" after it,
// such as "http:user:password@host") with "xxxxx", since that part can contain
// a password.
func redactURL(u *url.URL) string {
	cp := *u
	if cp.Opaque != "" {
		cp.Opaque = "xxxxx"
	}
	if cp.RawQuery != "" {
		q := cp.Query()
		for name := range q {
			q.Set(name, "[REDACTED]")
		}
		cp.RawQuery = q.Encode()
	}
	return cp.Redacted()
}

// Is reports whether target is ErrDenied.
func (d *Denial) Is(target error) bool { return target == ErrDenied }

// copyURL copies u for a denial, preserving the URL at the time of the
// check. It returns nil for nil input. A shallow copy suffices because
// url.URL contains value fields and a pointer to immutable url.Userinfo.
func copyURL(u *url.URL) *url.URL {
	if u == nil {
		return nil
	}
	cp := *u
	return &cp
}
