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
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// dnsScript maps rooted names, such as "host.callscreen.test.", to successive
// DNS answers. Rounds advance separately for each name and record type. After
// the last round, the server repeats that answer.
//
// Addresses use netip.ParseAddr syntax. Each round may contain both families;
// an A or AAAA query receives the matching family.
type dnsScript map[string][][]string

// dnsServer is a UDP DNS server that answers from a script.
type dnsServer struct {
	conn *net.UDPConn

	mu     sync.Mutex
	script dnsScript
	rounds map[string]int
}

// newDNSServer starts a server answering from script and returns it. It stops
// when the test ends.
func newDNSServer(t *testing.T, script dnsScript) *dnsServer {
	t.Helper()
	for name := range script {
		if !strings.HasSuffix(name, ".") {
			t.Fatalf("newDNSServer: script name %q is not rooted, want a trailing dot", name)
		}
	}
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf(`net.ListenUDP("udp", 127.0.0.1:0) = _, %v, want a listening socket`, err)
	}
	s := &dnsServer{
		conn:   conn,
		script: script,
		rounds: make(map[string]int),
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.serve()
	}()
	t.Cleanup(func() {
		conn.Close()
		<-done
	})
	return s
}

// resolver returns a Go resolver that sends every query to s.
func (s *dnsServer) resolver() *net.Resolver {
	addr := s.conn.LocalAddr().String()
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "udp", addr)
		},
	}
}

// queryKey identifies queries by case-insensitive name and record type.
func queryKey(name string, typ dnsmessage.Type) string {
	return strings.ToLower(name) + " " + typ.String()
}

// serve answers queries until test cleanup closes the socket.
func (s *dnsServer) serve() {
	buf := make([]byte, 1500)
	for {
		n, from, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		reply, err := s.answer(buf[:n])
		if err != nil {
			// Queries that fail parsing or response construction
			// time out at the resolver.
			continue
		}
		s.conn.WriteToUDP(reply, from)
	}
}

// answer builds a DNS reply. Unknown names receive NXDOMAIN. Known names
// without addresses of the requested type receive an empty NOERROR response.
func (s *dnsServer) answer(query []byte) ([]byte, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(query)
	if err != nil {
		return nil, err
	}
	q, err := p.Question()
	if err != nil {
		return nil, err
	}
	name := strings.ToLower(q.Name.String())

	s.mu.Lock()
	rounds, known := s.script[name]
	var answers []string
	if known && len(rounds) > 0 {
		key := queryKey(name, q.Type)
		i := s.rounds[key]
		s.rounds[key]++
		if i >= len(rounds) {
			i = len(rounds) - 1
		}
		answers = rounds[i]
	}
	s.mu.Unlock()

	reply := dnsmessage.Header{
		ID:                 hdr.ID,
		Response:           true,
		OpCode:             hdr.OpCode,
		Authoritative:      true,
		RecursionDesired:   hdr.RecursionDesired,
		RecursionAvailable: true,
	}
	if !known {
		reply.RCode = dnsmessage.RCodeNameError
	}
	b := dnsmessage.NewBuilder(nil, reply)
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(q); err != nil {
		return nil, err
	}
	if err := b.StartAnswers(); err != nil {
		return nil, err
	}
	rh := dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}
	for _, raw := range answers {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return nil, fmt.Errorf("dnsScript entry %q for %q: %v", raw, name, err)
		}
		switch {
		case q.Type == dnsmessage.TypeA && addr.Is4():
			if err := b.AResource(rh, dnsmessage.AResource{A: addr.As4()}); err != nil {
				return nil, err
			}
		case q.Type == dnsmessage.TypeAAAA && addr.Is6() && !addr.Is4In6():
			if err := b.AAAAResource(rh, dnsmessage.AAAAResource{AAAA: addr.As16()}); err != nil {
				return nil, err
			}
		}
	}
	return b.Finish()
}
