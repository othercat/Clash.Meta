package provider

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/common/atomic"
	"github.com/metacubex/mihomo/common/singledo"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	"github.com/dlclark/regexp2"
	"golang.org/x/sync/errgroup"
)

type HealthCheckOption struct {
	URL      string
	Interval uint
}

type extraOption struct {
	expectedStatus utils.IntRanges[uint16]
	filters        map[string]struct{}
}

type HealthCheck struct {
	ctx            context.Context
	ctxCancel      context.CancelFunc
	url            string
	extra          map[string]*extraOption
	mu             sync.Mutex
	proxies        []C.Proxy
	interval       time.Duration
	lazy           bool
	expectedStatus utils.IntRanges[uint16]
	lastTouch      atomic.TypedValue[time.Time]
	singleDo       *singledo.Single[struct{}]
	timeout        time.Duration
	automatic      *checkSession
}

func (hc *HealthCheck) setProxies(proxies []C.Proxy) {
	hc.mu.Lock()
	hc.proxies = proxies
	hc.mu.Unlock()
}

func (hc *HealthCheck) registerHealthCheckTask(url string, expectedStatus utils.IntRanges[uint16], filter string, interval uint) {
	url = strings.TrimSpace(url)
	if len(url) == 0 || url == hc.url {
		log.Debugln("ignore invalid health check url: %s", url)
		return
	}

	hc.mu.Lock()
	defer hc.mu.Unlock()

	// if the provider has not set up health checks, then modify it to be the same as the group's interval
	if hc.interval == 0 {
		hc.interval = time.Duration(interval) * time.Second
	}

	if hc.extra == nil {
		hc.extra = make(map[string]*extraOption)
	}

	// prioritize the use of previously registered configurations, especially those from provider
	if _, ok := hc.extra[url]; ok {
		// provider default health check does not set filter
		if url != hc.url && len(filter) != 0 {
			splitAndAddFiltersToExtra(filter, hc.extra[url])
		}

		log.Debugln("health check url: %s exists", url)
		return
	}

	option := &extraOption{filters: map[string]struct{}{}, expectedStatus: expectedStatus}
	splitAndAddFiltersToExtra(filter, option)
	hc.extra[url] = option
}

func splitAndAddFiltersToExtra(filter string, option *extraOption) {
	filter = strings.TrimSpace(filter)
	if len(filter) != 0 {
		for _, regex := range strings.Split(filter, "`") {
			regex = strings.TrimSpace(regex)
			if len(regex) != 0 {
				option.filters[regex] = struct{}{}
			}
		}
	}
}

func (hc *HealthCheck) auto() bool {
	return hc.interval != 0
}

func (hc *HealthCheck) check() {
	hc.checkWithCoalescing(hc.ctx, hc.singleDo, false, "")
}

func (hc *HealthCheck) checkAutomatic() {
	hc.mu.Lock()
	run := hc.automatic
	hc.mu.Unlock()
	if run != nil {
		hc.runAutomatic(run, "")
	}
}

func (hc *HealthCheck) runAutomatic(run *checkSession, preferred string) {
	hc.checkWithCoalescing(run.ctx, run.once, true, preferred)
}

func (hc *HealthCheck) checkWithCoalescing(ctx context.Context, single *singledo.Single[struct{}], automatic bool, preferred string) {
	hc.mu.Lock()
	proxies := hc.proxies
	hc.mu.Unlock()
	if len(proxies) == 0 || ctx.Err() != nil {
		return
	}

	_, _, _ = single.Do(func() (struct{}, error) {
		if preferred != "" {
			for i, p := range proxies {
				if p.Name() == preferred {
					if i > 0 {
						// Never mutate the provider's shared slice.
						proxies = append([]C.Proxy(nil), proxies...)
						proxies[0], proxies[i] = proxies[i], proxies[0]
					}
					break
				}
			}
		}
		id := utils.NewUUIDV4().String()
		log.Debugln("Start New Health Checking {%s}", id)
		batch := probeBatch{ctx: ctx, proxies: proxies, automatic: automatic, uid: id}
		batch.ordinary.SetLimit(adapter.OrdinaryProbeLimit)
		hc.execute(&batch, hc.url, &extraOption{expectedStatus: hc.expectedStatus})
		for url, option := range hc.extra {
			hc.execute(&batch, url, option)
		}
		_ = batch.ordinary.Wait()
		_ = batch.phantom.Wait()
		log.Debugln("Finish A Health Checking {%s}", id)
		return struct{}{}, nil
	})
}

type probeBatch struct {
	ctx               context.Context
	proxies           []C.Proxy
	automatic         bool
	uid               string
	ordinary, phantom errgroup.Group
}

func (hc *HealthCheck) execute(batch *probeBatch, url string, option *extraOption) {
	uid := batch.uid
	url = strings.TrimSpace(url)
	if len(url) == 0 {
		log.Debugln("Health Check has been skipped due to testUrl is empty, {%s}", uid)
		return
	}

	var filterReg *regexp2.Regexp
	var expectedStatus utils.IntRanges[uint16]
	if option != nil {
		expectedStatus = option.expectedStatus
		if len(option.filters) != 0 {
			filters := make([]string, 0, len(option.filters))
			for filter := range option.filters {
				filters = append(filters, filter)
			}

			filterReg = regexp2.MustCompile(strings.Join(filters, "|"), regexp2.None)
		}
	}

	for _, proxy := range batch.proxies {
		if batch.ctx.Err() != nil || adapter.ProbeSessionFrom(batch.ctx).Stopped() {
			return
		}
		// skip proxies that do not require health check
		if filterReg != nil {
			if match, _ := filterReg.MatchString(proxy.Name()); !match {
				continue
			}
		}

		p := proxy
		if adapter.IsFishport(p) {
			// Join the desktop queue without consuming any normal
			// workers. Only profile cancellation, not the HTTP budget, applies here.
			batch.phantom.Go(func() error {
				_, _ = p.URLTest(batch.ctx, url, expectedStatus)
				return nil
			})
			continue
		}
		batch.ordinary.Go(func() error {
			ctx := batch.ctx
			if ctx.Err() != nil {
				return nil
			}
			log.Debugln("Health Checking, proxy: %s, url: %s, id: {%s}", p.Name(), url, uid)
			if batch.automatic {
				_, _ = automaticProbes.test(ctx, p, url, expectedStatus, hc.timeout)
			} else {
				_, _ = adapter.Probe(ctx, p, url, expectedStatus, hc.timeout, false)
			}
			log.Debugln("Health Checked, proxy: %s, url: %s, uid: {%s}", p.Name(), url, uid)
			return nil
		})
	}
}

func (hc *HealthCheck) close() {
	hc.ctxCancel()
}

func NewHealthCheck(proxies []C.Proxy, url string, timeout uint, interval uint, lazy bool, expectedStatus utils.IntRanges[uint16]) *HealthCheck {
	if url == "" {
		expectedStatus = nil
		interval = 0
	}
	if timeout == 0 {
		timeout = 5000
	}
	ctx, cancel := context.WithCancel(context.Background())

	return &HealthCheck{
		ctx:            ctx,
		ctxCancel:      cancel,
		automatic:      newCheckSession(ctx),
		proxies:        proxies,
		url:            url,
		timeout:        time.Duration(timeout) * time.Millisecond,
		extra:          map[string]*extraOption{},
		interval:       time.Duration(interval) * time.Second,
		lazy:           lazy,
		expectedStatus: expectedStatus,
		singleDo:       singledo.NewSingle[struct{}](time.Second),
	}
}
