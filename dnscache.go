package main

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	dnsCacheTTL      = 45 * time.Second
	dnsNegTTL        = 5 * time.Second // cache failures briefly to blunt floods
	dnsCacheMax      = 4096
	dnsLookupTimeout = 5 * time.Second
)

type dnsEntry struct {
	ips []string
	err error
	exp time.Time
}

type dnsCall struct {
	wg  sync.WaitGroup
	ips []string
	err error
}

var dnsState = struct {
	sync.Mutex
	cache    map[string]dnsEntry
	inflight map[string]*dnsCall
}{
	cache:    make(map[string]dnsEntry),
	inflight: make(map[string]*dnsCall),
}

func cloneIPs(s []string) []string { return append([]string(nil), s...) }

// cachedLookupHost is net.LookupHost with a TTL cache and de-duplication
// of concurrent lookups for the same name.
func cachedLookupHost(host string) ([]string, error) {
	key := strings.ToLower(strings.TrimSuffix(host, "."))
	st := &dnsState

	st.Lock()
	if e, ok := st.cache[key]; ok && time.Now().Before(e.exp) {
		st.Unlock()
		return cloneIPs(e.ips), e.err
	}
	if c, ok := st.inflight[key]; ok { // someone is already resolving it
		st.Unlock()
		c.wg.Wait()
		return cloneIPs(c.ips), c.err
	}
	c := &dnsCall{}
	c.wg.Add(1)
	st.inflight[key] = c
	st.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), dnsLookupTimeout)
	c.ips, c.err = net.DefaultResolver.LookupHost(ctx, host)
	cancel()

	ttl := dnsCacheTTL
	if c.err != nil {
		ttl = dnsNegTTL
	}
	now := time.Now()
	st.Lock()
	if len(st.cache) >= dnsCacheMax {
		for k, e := range st.cache { // drop expired first
			if now.After(e.exp) {
				delete(st.cache, k)
			}
		}
		for k := range st.cache { // still full: drop arbitrary entries
			if len(st.cache) < dnsCacheMax {
				break
			}
			delete(st.cache, k)
		}
	}
	st.cache[key] = dnsEntry{ips: c.ips, err: c.err, exp: now.Add(ttl)}
	delete(st.inflight, key)
	st.Unlock()
	c.wg.Done()

	return cloneIPs(c.ips), c.err
}
