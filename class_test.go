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
	"testing"
)

func TestClassString(t *testing.T) {
	tests := []struct {
		class Class
		want  string
	}{
		{ClassPublic, "public"},
		{ClassPrivate, "private"},
		{ClassLoopback, "loopback"},
		{ClassLinkLocal, "link-local"},
		{ClassCarrierNAT, "carrier-nat"},
		{ClassMetadata, "metadata"},
		{ClassTesting, "testing"},
		{ClassReserved, "reserved"},
		{Class(0), "unknown"},
		{Class(-1), "unknown"},
		{Class(99), "unknown"},
	}
	for _, tt := range tests {
		if got := tt.class.String(); got != tt.want {
			t.Errorf("Class(%d).String() = %q, want %q", int(tt.class), got, tt.want)
		}
	}
}

func TestClassify(t *testing.T) {
	tests := []struct {
		addr string
		want Class
	}{
		{"8.8.8.8", ClassPublic},
		{"1.1.1.1", ClassPublic},
		{"192.31.196.1", ClassPublic}, // AS112-v4, globally reachable
		{"192.52.193.1", ClassPublic}, // AMT, globally reachable
		{"192.175.48.1", ClassPublic}, // direct delegation AS112, globally reachable
		{"2606:4700:4700::1111", ClassPublic},
		{"2620:4f:8000::1", ClassPublic}, // direct delegation AS112, globally reachable

		{"10.0.0.1", ClassPrivate},
		{"10.255.255.255", ClassPrivate},
		{"172.16.0.1", ClassPrivate},
		{"172.31.255.255", ClassPrivate},
		{"192.168.1.1", ClassPrivate},
		{"fc00::1", ClassPrivate},
		{"fd12:3456:789a::1", ClassPrivate},
		{"fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", ClassPrivate},
		{"fec0::1", ClassPrivate},
		{"feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", ClassPrivate},
		// These addresses fall just outside the private prefixes.
		{"9.255.255.255", ClassPublic},
		{"11.0.0.1", ClassPublic},
		{"172.15.255.255", ClassPublic},
		{"172.32.0.1", ClassPublic},
		{"192.167.255.255", ClassPublic},
		{"192.169.0.1", ClassPublic},
		{"fbff:ffff::1", ClassPublic},
		{"fe00::1", ClassPublic},

		{"127.0.0.1", ClassLoopback},
		{"127.255.255.254", ClassLoopback},
		{"0.0.0.0", ClassLoopback},
		{"0.1.2.3", ClassLoopback},
		{"::1", ClassLoopback},
		{"::", ClassLoopback},

		{"169.254.0.1", ClassLinkLocal},
		{"169.254.255.255", ClassLinkLocal},
		{"fe80::1", ClassLinkLocal},
		{"febf:ffff::1", ClassLinkLocal},
		{"fe7f:ffff::1", ClassPublic}, // outside fe80::/10

		{"100.64.0.1", ClassCarrierNAT},
		{"100.127.255.255", ClassCarrierNAT},
		{"100.63.255.255", ClassPublic},
		{"100.128.0.1", ClassPublic},

		// Metadata entries take precedence over broader matching
		// prefixes.
		{"169.254.0.23", ClassMetadata},       // inside link-local
		{"169.254.42.42", ClassMetadata},      // inside link-local
		{"169.254.169.252", ClassMetadata},    // inside link-local
		{"169.254.169.254", ClassMetadata},    // inside link-local
		{"169.254.170.2", ClassMetadata},      // inside link-local
		{"169.254.170.23", ClassMetadata},     // inside link-local
		{"168.63.129.16", ClassMetadata},      // otherwise public
		{"100.100.100.200", ClassMetadata},    // inside carrier NAT
		{"192.0.0.192", ClassMetadata},        // inside reserved
		{"fd00:42::42", ClassMetadata},        // inside private
		{"fd00:c1::a9fe:a9fe", ClassMetadata}, // inside private
		{"fd00:ec2::23", ClassMetadata},       // inside private
		{"fd00:ec2::254", ClassMetadata},      // inside private
		{"fd00:a9fe:a9fe::1", ClassMetadata},  // inside private
		{"fd20:ce::254", ClassMetadata},       // inside private
		{"fe80::a9fe:a9fe", ClassMetadata},    // inside link-local

		// Neighbors stay in the wider class.
		{"169.254.0.22", ClassLinkLocal},
		{"169.254.0.24", ClassLinkLocal},
		{"169.254.42.41", ClassLinkLocal},
		{"169.254.42.43", ClassLinkLocal},
		{"169.254.169.251", ClassLinkLocal},
		{"169.254.169.253", ClassLinkLocal},
		{"169.254.170.1", ClassLinkLocal},
		{"169.254.170.3", ClassLinkLocal},
		{"169.254.170.22", ClassLinkLocal},
		{"169.254.170.24", ClassLinkLocal},
		{"100.100.100.201", ClassCarrierNAT},
		{"fd00:42::41", ClassPrivate},
		{"fd00:42::43", ClassPrivate},
		{"fd00:c1::a9fe:a9fd", ClassPrivate},
		{"fd00:c1::a9fe:a9ff", ClassPrivate},
		{"fd00:ec2::22", ClassPrivate},
		{"fd00:ec2::24", ClassPrivate},
		{"fd00:ec2::253", ClassPrivate},
		{"fd00:a9fe:a9fe::", ClassPrivate},
		{"fd00:a9fe:a9fe::2", ClassPrivate},
		{"fe80::a9fe:a9fd", ClassLinkLocal},
		{"fe80::a9fe:a9ff", ClassLinkLocal},

		{"192.0.2.1", ClassTesting},
		{"198.51.100.1", ClassTesting},
		{"203.0.113.1", ClassTesting},
		{"198.18.0.1", ClassTesting},
		{"198.19.255.255", ClassTesting},
		{"198.20.0.1", ClassPublic}, // outside 198.18.0.0/15
		{"2001:db8::1", ClassTesting},
		{"3fff::1", ClassTesting},
		{"3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff", ClassTesting},
		{"3fff:1000::1", ClassPublic},      // outside 3fff::/20
		{"2001:2::1", ClassTesting},        // inside 2001::/23
		{"2001:2:0:ffff::1", ClassTesting}, // upper half of 2001:2::/48

		{"224.0.0.1", ClassReserved},
		{"239.255.255.255", ClassReserved},
		{"240.0.0.1", ClassReserved},
		{"255.255.255.254", ClassReserved}, // upper half of 240.0.0.0/4
		{"255.255.255.255", ClassReserved},
		{"192.0.0.1", ClassReserved},
		{"192.0.0.8", ClassReserved},   // dummy address
		{"192.0.0.170", ClassReserved}, // NAT64 discovery
		{"192.0.0.171", ClassReserved}, // DNS64 discovery
		{"192.88.99.2", ClassReserved}, // 6a44 relay anycast
		{"ff02::1", ClassReserved},
		{"ffff::1", ClassReserved},          // upper half of ff00::/8
		{"2001::1", ClassReserved},          // Teredo, inside IETF protocol assignments
		{"2001:1ff:ffff::1", ClassReserved}, // last of 2001::/23
		{"100::1", ClassReserved},
		{"100:0:0:1::1", ClassReserved},
		{"5f00::1", ClassReserved},
		{"64:ff9b:1::1", ClassReserved}, // local-use translation, not NAT64
		{"::2", ClassReserved},
		{"::127.0.0.1", ClassReserved},
		{"::10.0.0.1", ClassReserved},
		{"::169.254.169.254", ClassReserved},
		{"::8.8.8.8", ClassReserved},
		{"::ffff:ffff", ClassReserved},
		{"::ffff:0:0:0", ClassReserved},
		{"::ffff:0:127.0.0.1", ClassReserved},
		{"::ffff:0:10.0.0.1", ClassReserved},
		{"::ffff:0:169.254.169.254", ClassReserved},
		{"::ffff:0:8.8.8.8", ClassReserved},
		{"::ffff:0:ffff:ffff", ClassReserved},
		{"2001:200::1", ClassPublic},           // outside 2001::/23
		{"::1:0:0", ClassPublic},               // outside ::/96
		{"::fffe:ffff:ffff:ffff", ClassPublic}, // outside ::ffff:0:0:0/96
		{"::ffff:1:0:0", ClassPublic},          // outside ::ffff:0:0:0/96

		// These public prefixes are within larger reserved prefixes.
		{"192.0.0.9", ClassPublic},
		{"192.0.0.10", ClassPublic},
		{"2001:1::1", ClassPublic},
		{"2001:1::2", ClassPublic},
		{"2001:1::3", ClassPublic},
		{"2001:3::1", ClassPublic},
		{"2001:4:112::1", ClassPublic},
		{"2001:20::1", ClassPublic},
		{"2001:30::1", ClassPublic},
	}
	for _, tt := range tests {
		addr := netip.MustParseAddr(tt.addr)

		if got := Classify(addr); got != tt.want {
			t.Errorf("Classify(%s) = %v, want %v", tt.addr, got, tt.want)
		}
	}
}

func TestClassifyInvalid(t *testing.T) {
	var zero netip.Addr

	if got := Classify(zero); got != Class(0) {
		t.Errorf("Classify(zero netip.Addr) = %v, want %v", got, Class(0))
	}
	if got := Classify(netip.Addr{}); got != Class(0) {
		t.Errorf("Classify(netip.Addr{}) = %v, want %v", got, Class(0))
	}
}

// netip.Prefix.Contains rejects zoned addresses. Classify must remove the
// zone before matching either an embedded-IPv4 prefix or a class prefix.
func TestClassifyStripsZone(t *testing.T) {
	tests := []struct {
		addr string
		want Class
	}{
		{"fe80::1%eth0", ClassLinkLocal},
		{"fe80::1%1", ClassLinkLocal},
		{"ff02::1%eth0", ClassReserved},
		{"fd00:ec2::254%eth0", ClassMetadata},
		{"fe80::a9fe:a9fe%eth0", ClassMetadata},
		{"::ffff:127.0.0.1%eth0", ClassLoopback}, // zone stripped before the address is unwrapped
	}
	for _, tt := range tests {
		addr := netip.MustParseAddr(tt.addr)

		if got := Classify(addr); got != tt.want {
			t.Errorf("Classify(%s) = %v, want %v", tt.addr, got, tt.want)
		}
	}
}

func TestClassifyUnwrapsEmbeddedIPv4(t *testing.T) {
	tests := []struct {
		addr string
		want Class
	}{
		// These addresses encode 127.0.0.1.
		{"::ffff:127.0.0.1", ClassLoopback},
		{"::ffff:7f00:1", ClassLoopback},
		{"64:ff9b::7f00:1", ClassLoopback},
		{"2002:7f00:1::", ClassLoopback},

		// These addresses encode 10.0.0.1.
		{"::ffff:10.0.0.1", ClassPrivate},
		{"64:ff9b::a00:1", ClassPrivate},
		{"2002:a00:1::", ClassPrivate},

		// These addresses encode 169.254.169.252.
		{"::ffff:169.254.169.252", ClassMetadata},
		{"64:ff9b::a9fe:a9fc", ClassMetadata},
		{"2002:a9fe:a9fc::", ClassMetadata},

		// These addresses encode 169.254.169.254.
		{"::ffff:169.254.169.254", ClassMetadata},
		{"64:ff9b::a9fe:a9fe", ClassMetadata},
		{"2002:a9fe:a9fe::", ClassMetadata},

		// These addresses encode 169.254.0.23.
		{"::ffff:169.254.0.23", ClassMetadata},
		{"64:ff9b::a9fe:17", ClassMetadata},
		{"2002:a9fe:17::", ClassMetadata},

		// These addresses encode 169.254.42.42.
		{"::ffff:169.254.42.42", ClassMetadata},
		{"64:ff9b::a9fe:2a2a", ClassMetadata},
		{"2002:a9fe:2a2a::", ClassMetadata},

		// These addresses encode 169.254.170.2.
		{"::ffff:169.254.170.2", ClassMetadata},
		{"64:ff9b::a9fe:aa02", ClassMetadata},
		{"2002:a9fe:aa02::", ClassMetadata},

		// These addresses encode 169.254.170.23.
		{"::ffff:169.254.170.23", ClassMetadata},
		{"64:ff9b::a9fe:aa17", ClassMetadata},
		{"2002:a9fe:aa17::", ClassMetadata},

		// A public address stays public through every encoding.
		{"::ffff:8.8.8.8", ClassPublic},
		{"64:ff9b::808:808", ClassPublic},
		{"2002:808:808::", ClassPublic},

		// The base address of each encoding embeds 0.0.0.0.
		{"::ffff:0.0.0.0", ClassLoopback},
		{"64:ff9b::", ClassLoopback},
		{"2002::", ClassLoopback},

		// The 6to4 address encodes IPv4 in bits 16 through 47.
		{"2002:7f00:1:dead:beef::1", ClassLoopback},
	}
	for _, tt := range tests {
		addr := netip.MustParseAddr(tt.addr)

		if got := Classify(addr); got != tt.want {
			t.Errorf("Classify(%s) = %v, want %v", tt.addr, got, tt.want)
		}
	}
}

func TestTableSortedByPrefixLength(t *testing.T) {
	tables := map[string][]classEntry{"ipv4Table": ipv4Table, "ipv6Table": ipv6Table}
	for name, table := range tables {
		for i := 1; i < len(table); i++ {
			if table[i-1].prefix.Bits() < table[i].prefix.Bits() {
				t.Errorf("%s[%d] = %v (/%d) precedes %s[%d] = %v (/%d), want prefix length descending",
					name, i-1, table[i-1].prefix, table[i-1].prefix.Bits(),
					name, i, table[i].prefix, table[i].prefix.Bits())
			}
		}
	}
}

// netip.Prefix.Contains requires the address and prefix to have the same
// address family.
func TestTableWellFormed(t *testing.T) {
	tables := []struct {
		name string
		is4  bool
		rows []classEntry
	}{
		{"ipv4Table", true, ipv4Table},
		{"ipv6Table", false, ipv6Table},
	}
	for _, tab := range tables {
		seen := make(map[netip.Prefix]bool, len(tab.rows))
		for i, e := range tab.rows {
			if !e.prefix.IsValid() {
				t.Errorf("%s[%d] = %v, want a valid prefix", tab.name, i, e.prefix)
			}
			if got := e.prefix.Addr().Is4(); got != tab.is4 {
				t.Errorf("%s[%d] = %v, Addr().Is4() = %v, want %v", tab.name, i, e.prefix, got, tab.is4)
			}
			if e.class < ClassPublic || e.class > ClassReserved {
				t.Errorf("%s[%d] = %v, class = %v, want a defined class", tab.name, i, e.prefix, e.class)
			}
			if seen[e.prefix] {
				t.Errorf("%s[%d] = %v, want no duplicate prefix", tab.name, i, e.prefix)
			}
			seen[e.prefix] = true
		}
	}
}

func TestTableCoversEveryClass(t *testing.T) {
	seen := make(map[Class]bool)

	for _, e := range append(append([]classEntry{}, ipv4Table...), ipv6Table...) {
		seen[e.class] = true
	}

	for c := ClassPublic; c <= ClassReserved; c++ {
		if !seen[c] {
			t.Errorf("ipv4Table and ipv6Table hold no row for class %v, want at least one", c)
		}
	}
}
