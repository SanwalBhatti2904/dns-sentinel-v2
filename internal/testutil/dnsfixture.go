// Package testutil provides a small authoritative DNS server for tests.
//
// It speaks the real DNS wire protocol over UDP and TCP on the loopback
// interface so that production code paths (resolver, security checks,
// monitoring, propagation) can be exercised without internet access.
// It is test infrastructure only and is never used by the application.
package testutil

import (
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type DNSFixture struct {
	Addr    string // host:port, usable as a resolver
	Queries int64

	mu         sync.RWMutex
	records    map[string][]dns.RR // key: fqdn(lower)|TYPE
	names      map[string]bool
	delay      time.Duration
	truncateTo bool // answer UDP queries with TC=1 and no data
	udp, tcp   *dns.Server
}

// StartDNS launches a fixture server. Each zone line is a standard
// presentation-format RR, for example `example.com. 300 IN A 192.0.2.1`.
func StartDNS(tb testing.TB, zone ...string) *DNSFixture {
	tb.Helper()
	f := &DNSFixture{records: map[string][]dns.RR{}, names: map[string]bool{}}
	f.Set(zone...)

	var tl net.Listener
	var pc net.PacketConn
	var err error
	for i := 0; i < 20; i++ {
		tl, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			tb.Fatalf("tcp listen: %v", err)
		}
		port := tl.Addr().(*net.TCPAddr).Port
		pc, err = net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			break
		}
		tl.Close()
	}
	if err != nil {
		tb.Fatalf("could not allocate matching udp/tcp port: %v", err)
	}
	f.Addr = tl.Addr().String()

	mux := dns.NewServeMux()
	mux.HandleFunc(".", f.handle)

	started := make(chan struct{}, 2)
	notify := func() { started <- struct{}{} }
	f.udp = &dns.Server{PacketConn: pc, Handler: mux, NotifyStartedFunc: notify}
	f.tcp = &dns.Server{Listener: tl, Handler: mux, NotifyStartedFunc: notify}
	go f.udp.ActivateAndServe()
	go f.tcp.ActivateAndServe()
	<-started
	<-started
	tb.Cleanup(func() { f.udp.Shutdown(); f.tcp.Shutdown() })
	return f
}

// Set replaces the whole zone.
func (f *DNSFixture) Set(zone ...string) {
	recs := map[string][]dns.RR{}
	names := map[string]bool{}
	for _, line := range zone {
		rr, err := dns.NewRR(line)
		if err != nil {
			panic(fmt.Sprintf("bad fixture record %q: %v", line, err))
		}
		k := key(rr.Header().Name, rr.Header().Rrtype)
		recs[k] = append(recs[k], rr)
		names[strings.ToLower(rr.Header().Name)] = true
	}
	f.mu.Lock()
	f.records, f.names = recs, names
	f.mu.Unlock()
}

func (f *DNSFixture) SetDelay(d time.Duration) { f.mu.Lock(); f.delay = d; f.mu.Unlock() }

// TruncateUDP makes the server answer UDP queries with the TC bit set and
// no answers, forcing clients to retry over TCP.
func (f *DNSFixture) TruncateUDP(v bool) { f.mu.Lock(); f.truncateTo = v; f.mu.Unlock() }

func (f *DNSFixture) QueryCount() int64 { return atomic.LoadInt64(&f.Queries) }

func key(name string, t uint16) string {
	return strings.ToLower(dns.Fqdn(name)) + "|" + dns.TypeToString[t]
}

func (f *DNSFixture) handle(w dns.ResponseWriter, r *dns.Msg) {
	atomic.AddInt64(&f.Queries, 1)
	f.mu.RLock()
	delay, trunc := f.delay, f.truncateTo
	f.mu.RUnlock()
	if delay > 0 {
		time.Sleep(delay)
	}

	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true
	m.RecursionAvailable = true
	if len(r.Question) != 1 {
		m.Rcode = dns.RcodeFormatError
		w.WriteMsg(m)
		return
	}
	q := r.Question[0]
	_, isUDP := w.RemoteAddr().(*net.UDPAddr)
	if trunc && isUDP {
		m.Truncated = true
		w.WriteMsg(m)
		return
	}

	f.mu.RLock()
	rrs := f.records[key(q.Name, q.Qtype)]
	exists := f.names[strings.ToLower(q.Name)]
	f.mu.RUnlock()

	if len(rrs) == 0 && !exists {
		m.Rcode = dns.RcodeNameError
	}
	for _, rr := range rrs {
		m.Answer = append(m.Answer, dns.Copy(rr))
	}
	// Like a validating-aware server, add covering RRSIGs when the client sets DO.
	if opt := r.IsEdns0(); opt != nil && opt.Do() && q.Qtype != dns.TypeRRSIG && len(rrs) > 0 {
		f.mu.RLock()
		for _, sig := range f.records[key(q.Name, dns.TypeRRSIG)] {
			if s, ok := sig.(*dns.RRSIG); ok && s.TypeCovered == q.Qtype {
				m.Answer = append(m.Answer, dns.Copy(sig))
			}
		}
		f.mu.RUnlock()
	}
	w.WriteMsg(m)
}
