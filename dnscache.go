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
	dnsNegTTL        = 5 * time.Second /* 失败的结果也短暂缓存, 减轻被刷的压力 */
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

/* 带TTL缓存的net.LookupHost, 同一个域名的并发查询只会真正查询一次.
   Go的解析器拿不到记录的TTL, 所以用固定的45秒(小于httpDNS返回的60秒) */
func cachedLookupHost(host string) ([]string, error) {
	key := strings.ToLower(strings.TrimSuffix(host, "."))
	st := &dnsState

	st.Lock()
	if e, ok := st.cache[key]; ok && time.Now().Before(e.exp) {
		st.Unlock()
		return cloneIPs(e.ips), e.err
	}
	if c, ok := st.inflight[key]; ok { /* 已经有人在查询了, 等它的结果 */
		st.Unlock()
		c.wg.Wait()
		return cloneIPs(c.ips), c.err
	}
	c := &dnsCall{}
	c.wg.Add(1)
	st.inflight[key] = c
	st.Unlock()

	/* 即使查询过程panic也要唤醒等待的goroutine并清理inflight */
	finished := false
	defer func() {
		if !finished {
			st.Lock()
			delete(st.inflight, key)
			st.Unlock()
			c.err = context.Canceled
			c.wg.Done()
		}
	}()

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
		for k, e := range st.cache { /* 先清理过期的 */
			if now.After(e.exp) {
				delete(st.cache, k)
			}
		}
		for k := range st.cache { /* 还是满的: 随机删到有空位 */
			if len(st.cache) < dnsCacheMax {
				break
			}
			delete(st.cache, k)
		}
	}
	st.cache[key] = dnsEntry{ips: c.ips, err: c.err, exp: now.Add(ttl)}
	delete(st.inflight, key)
	st.Unlock()
	finished = true
	c.wg.Done()

	return cloneIPs(c.ips), c.err
}
