//go:build iana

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

// These tests compare class.go with the IANA registries over the network.
// Run them with:
//
//	go test -tags iana -run TestIANA ./...
package callscreen

import (
	"encoding/csv"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"
)

const (
	ipv4RegistryURL = "https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry-1.csv"
	ipv6RegistryURL = "https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry-1.csv"
)

// footnote matches the footnote references in the registries' address column
// ("192.0.0.0/24 [2]") and flag columns ("False [1]").
var footnote = regexp.MustCompile(`\s*\[\d+\]`)

// normalizedPrefixes lists the encodings Classify converts to IPv4 before
// consulting the tables. Their IPv6 reachability flags do not determine the
// class of the embedded address.
var normalizedPrefixes = map[netip.Prefix]bool{
	netip.MustParsePrefix("::ffff:0:0/96"): true,
	netip.MustParsePrefix("64:ff9b::/96"):  true,
	netip.MustParsePrefix("2002::/16"):     true,
}

// tally counts the registry rows handled by each check and exemption.
type tally struct {
	checked    int // checked counts rows compared against registry reachability.
	normalized int // normalized counts embedded-IPv4 prefixes.
	terminated int // terminated counts rows with blank reachability.
	unstated   int // unstated counts rows with "N/A" reachability.
}

// TestIANA compares classification with the IANA special-purpose address
// registries. It checks the first and last address of each prefix against
// its global reachability flag.
//
// Two exemptions:
//
//   - The three embedded-IPv4 prefixes above, handled by normalization.
//   - Rows whose Globally Reachable column is blank or "N/A".
//
// The registries hold four rows of the second kind. One is 2002::/16, an
// embedded-IPv4 prefix that normalization handles first. The other three are:
//
//   - 192.88.99.0/24, "Deprecated (6to4 Relay Anycast)", is the anycast prefix
//     for 6to4 relay routers that RFC 7526 deprecates. Section 7 of RFC 7526
//     removes the prefix's Boolean values from the registry.
//   - 2001:10::/28, "Deprecated (previously ORCHID)", is the prefix RFC 4843
//     allocates to the experimental Overlay Routable Cryptographic Hash
//     Identifiers. The registry gives it a termination date of 2014-03 and
//     blank flag columns.
//   - 2001::/32, "TEREDO", is the prefix of Teredo, which tunnels IPv6 over UDP
//     through NATs (RFC 4380). RFC 8190 sets its Globally Reachable value
//     to "N/A".
//
// A Globally Reachable value other than "True", "False", blank, or "N/A" fails
// the test. The counts below are what the registries held on 2026-08-25.
func TestIANA(t *testing.T) {
	registries := []struct {
		name string
		url  string
		want tally
	}{
		{"ipv4", ipv4RegistryURL, tally{checked: 25, terminated: 1}},
		{"ipv6", ipv6RegistryURL, tally{checked: 20, normalized: 3, terminated: 1, unstated: 1}},
	}
	for _, reg := range registries {
		t.Run(reg.name, func(t *testing.T) {
			var got tally

			for _, row := range fetchRegistry(t, reg.url) {
				checkRow(t, row, &got)
			}

			if got != reg.want {
				t.Errorf("%s registry: rows handled = %+v, want %+v", reg.name, got, reg.want)
			}
			t.Logf("%s registry: rows handled = %+v", reg.name, got)
		})
	}
}

// registryRow is one prefix from a registry, with the registry's reachability
// for it, footnotes removed.
type registryRow struct {
	name   string // the registry's name for the block, for failure messages
	prefix netip.Prefix
	reach  string
}

// fetchRegistry reads one registry over the network and returns its rows,
// failing the test on anything it cannot read.
func fetchRegistry(t *testing.T, url string) []registryRow {
	t.Helper()

	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		t.Fatalf("Get(%q) = _, %v, want no error", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Get(%q) status = %q, want %q", url, resp.Status, "200 OK")
	}

	records, err := csv.NewReader(resp.Body).ReadAll()
	if err != nil {
		t.Fatalf("csv.ReadAll(%q) = _, %v, want no error", url, err)
	}
	if len(records) < 2 {
		t.Fatalf("csv.ReadAll(%q) returned %d records, want a header and at least one row", url, len(records))
	}

	column := make(map[string]int, len(records[0]))
	for i, name := range records[0] {
		column[strings.TrimSpace(name)] = i
	}
	addrCol, ok := column["Address Block"]
	if !ok {
		t.Fatalf(`csv header of %q = %q, want an "Address Block" column`, url, records[0])
	}
	nameCol, ok := column["Name"]
	if !ok {
		t.Fatalf(`csv header of %q = %q, want a "Name" column`, url, records[0])
	}
	reachCol, ok := column["Globally Reachable"]
	if !ok {
		t.Fatalf(`csv header of %q = %q, want a "Globally Reachable" column`, url, records[0])
	}

	var rows []registryRow
	for _, record := range records[1:] {
		blocks := clean(record[addrCol])
		name := clean(record[nameCol])
		reach := clean(record[reachCol])

		// One cell can hold several prefixes: "192.0.0.170/32,
		// 192.0.0.171/32".
		for _, block := range strings.Split(blocks, ",") {
			block = strings.TrimSpace(block)
			if block == "" {
				continue
			}
			prefix, err := netip.ParsePrefix(block)
			if err != nil {
				t.Errorf("netip.ParsePrefix(%q) = _, %v, want no error", block, err)
				continue
			}
			rows = append(rows, registryRow{name: name, prefix: prefix, reach: reach})
		}
	}
	return rows
}

// clean collapses whitespace, removes footnote references, and trims
// surrounding whitespace.
func clean(field string) string {
	return strings.TrimSpace(footnote.ReplaceAllString(strings.Join(strings.Fields(field), " "), ""))
}

// checkRow checks the class of the first and last addresses in row.prefix
// and updates got. Checking both endpoints helps detect incorrect prefix
// lengths.
func checkRow(t *testing.T, row registryRow, got *tally) {
	// 2002::/16 is an embedded-IPv4 prefix with reachability "N/A". Its
	// normalization exemption takes precedence over the reachability flag.
	if normalizedPrefixes[row.prefix.Masked()] {
		got.normalized++
		t.Logf("skipping %s (%s): handled by normalization", row.prefix, row.name)
		return
	}
	var reachable bool
	switch row.reach {
	case "True":
		reachable = true
	case "False":
		reachable = false
	case "":
		// The rows with a termination date, 192.88.99.0/24 and
		// 2001:10::/28, leave the flag columns blank.
		got.terminated++
		t.Logf("skipping %s (%s): Globally Reachable is blank", row.prefix, row.name)
		return
	case "N/A":
		got.unstated++
		t.Logf("skipping %s (%s): Globally Reachable = %q", row.prefix, row.name, row.reach)
		return
	default:
		t.Errorf("%s (%s): Globally Reachable = %q, want one of %q", row.prefix, row.name, row.reach, []string{"True", "False", "", "N/A"})
		return
	}
	got.checked++

	for _, addr := range []netip.Addr{row.prefix.Masked().Addr(), lastAddr(row.prefix)} {
		class := Classify(addr)
		switch {
		case reachable && class != ClassPublic:
			t.Errorf("Classify(%s) in %s (%s) = %v, want %v", addr, row.prefix, row.name, class, ClassPublic)
		case !reachable && class == ClassPublic:
			t.Errorf("Classify(%s) in %s (%s) = %v, want any class other than %v", addr, row.prefix, row.name, class, ClassPublic)
		}
	}
}

// lastAddr returns the highest address in p.
func lastAddr(p netip.Prefix) netip.Addr {
	p = p.Masked()
	if p.Addr().Is4() {
		b := p.Addr().As4()
		setHostBits(b[:], p.Bits())
		return netip.AddrFrom4(b)
	}
	b := p.Addr().As16()
	setHostBits(b[:], p.Bits())
	return netip.AddrFrom16(b)
}

// setHostBits sets the host bits of b to one. bits is the prefix length.
func setHostBits(b []byte, bits int) {
	for i := bits; i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
}
