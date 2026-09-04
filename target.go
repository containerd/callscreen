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
	"net/netip"
	"net/url"
	"strings"
	"unicode"

	"golang.org/x/net/idna"
)

// targetID identifies the target for class recording.
type targetID struct {
	// addr is the normalized address of an address-literal target.
	addr netip.Addr

	// name is the target hostname converted by toASCII, ASCII-lowercased,
	// with one trailing dot removed.
	name string
}

// newTargetID returns the identity of the target URL u.
func newTargetID(u *url.URL) targetID {
	host := toASCII(u.Hostname())
	if addr, err := netip.ParseAddr(host); err == nil {
		return targetID{addr: normalize(addr)}
	}
	return targetID{name: foldName(host)}
}

// toASCII converts a non-ASCII host to Punycode with idna.Lookup, as net/http
// does before dialing. It returns host unchanged when host is ASCII or
// idna.Lookup rejects it.
func toASCII(host string) string {
	for i := 0; i < len(host); i++ {
		if host[i] > unicode.MaxASCII {
			if s, err := idna.Lookup.ToASCII(host); err == nil {
				return s
			}
			return host
		}
	}
	return host
}

// isTarget reports whether host matches the policy's target. host must omit
// the port and, for IPv6 literals, the brackets. A non-ASCII name must be
// converted by toASCII.
//
// Address literals are normalized before comparison. Names are
// ASCII-lowercased with one trailing dot removed. A non-ASCII target matches
// the Punycode form of its name: the target "münchen.example.com" matches the
// host "xn--mnchen-3ya.example.com".
func (p *Policy) isTarget(host string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		return p.targetID.addr.IsValid() && normalize(addr) == p.targetID.addr
	}
	return p.targetID.name != "" && p.targetID.name == foldName(host)
}

// foldName removes one trailing dot and lowercases ASCII letters for target
// comparison. It leaves other bytes unchanged.
func foldName(name string) string {
	name = strings.TrimSuffix(name, ".")
	// Only ASCII letters are lowercased. net/http and toASCII pass a non-ASCII
	// host that idna.Lookup rejects, such as one containing "_", through with
	// its raw bytes. strings.ToLower would map some non-ASCII letters in such a
	// host to ASCII ones (U+212A KELVIN SIGN to "k"), so the host could match
	// an ASCII target, and its address class could be recorded as the target's
	// class and permitted.
	var b []byte
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c < 'A' || c > 'Z' {
			continue
		}
		if b == nil {
			b = []byte(name)
		}
		b[i] = c + ('a' - 'A')
	}
	if b == nil {
		return name
	}
	return string(b)
}

// permitted returns the configured classes plus the classes recorded from the
// target. Connections permitted before recording remain permitted when reused.
func (p *Policy) permitted() classSet {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.classes | p.recorded
}

// targetDialKey is the context key of the value that identifies a dial to the
// target.
type targetDialKey struct{}

// withTargetDial returns a copy of ctx that contains a value identifying a dial
// to the target. net.Dialer passes the dial's context values to ControlContext.
func withTargetDial(ctx context.Context) context.Context {
	return context.WithValue(ctx, targetDialKey{}, true)
}

// isTargetDial reports whether ctx is the context of a dial to the target.
func isTargetDial(ctx context.Context) bool {
	target, _ := ctx.Value(targetDialKey{}).(bool)
	return target
}

// recordFirst records the class of addr as the target's class if the target
// has no recorded class.
func (p *Policy) recordFirst(addr netip.Addr) {
	class := Classify(addr)

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.recorded == 0 {
		p.recorded = bit(class)
	}
}
