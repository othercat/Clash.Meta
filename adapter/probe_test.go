package adapter

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/uplink"
	C "github.com/metacubex/mihomo/constant"
)

type ordinaryFixture struct {
	C.Proxy
	first func(context.Context)
}

func (p *ordinaryFixture) Type() C.AdapterType { return C.Direct }
func (p *ordinaryFixture) URLTest(ctx context.Context, _ string, _ utils.IntRanges[uint16]) (uint16, error) {
	p.first(ctx)
	return 11, nil
}

func TestOrdinaryAdmissionManualPriorityAndNetworkBudget(t *testing.T) {
	var wg sync.WaitGroup
	slots := &ordinaryProbes
	for i := 0; i < 4; i++ {
		if err := slots.acquire(context.Background(), true); err != nil {
			t.Fatal(err)
		}
	}
	defer func() {
		for i := 0; i < 3; i++ {
			slots.release()
		}
	}()
	var order []string
	var mu sync.Mutex
	enqueue := func(name string, auto bool) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			proxy := &ordinaryFixture{first: func(ctx context.Context) {
				if _, ok := ctx.Deadline(); !ok || ctx.Err() != nil {
					t.Error("network budget expired in queue")
				}
				mu.Lock()
				order = append(order, name)
				mu.Unlock()
			}}
			if _, err := Probe(context.Background(), proxy, "http://example.invalid", nil, 20*time.Millisecond, auto); err != nil {
				t.Error(err)
			}
		}()
	}
	enqueue("auto", true)
	enqueue("manual", false)
	until := time.Now().Add(2 * time.Second)
	for {
		slots.mu.Lock()
		waiting := len(slots.manual) + len(slots.automatic)
		slots.mu.Unlock()
		if waiting == 2 {
			break
		}
		if time.Now().After(until) {
			slots.release()
			t.Fatal("queue stalled")
		}
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if err := slots.acquire(ctx, false); !errors.Is(err, context.DeadlineExceeded) {
		slots.release()
		t.Fatal(err)
	}
	slots.release()
	wg.Wait()
	if len(order) != 2 || order[0] != "manual" {
		t.Errorf("order=%v", order)
	}
}

func TestOrdinaryCancelledProbeDoesNotPoisonHistory(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p := NewProxy(outbound.NewDirect())
	_, err := p.urlTest(ctx, "http://127.0.0.1:1/", nil, false)
	if err == nil || len(p.DelayHistory()) != 0 {
		t.Fatal("cancelled probe recorded as failure", err)
	}
}

func TestFishportStoppedSessionSkipsQueuedRoutesAndKeepsManualSubscriber(t *testing.T) {
	testPhantomQueueChange(t, func(s *ProbeSession) { s.Stop() })
}

func TestCellularTransitionSkipsWiFiPhantomBacklog(t *testing.T) {
	defer uplink.SetCellular("")
	testPhantomQueueChange(t, func(*ProbeSession) { uplink.SetCellular("en28") })
}

func testPhantomQueueChange(t *testing.T, retire func(*ProbeSession)) {
	var queue fishportQueue
	var session ProbeSession
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	auto := session.Bind(ctx)
	started, release := make(chan struct{}), make(chan struct{})
	events := make(chan error, 4)
	blocking := fakePhantom("first", func(ctx context.Context) error {
		close(started)
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	skipped := fakePhantom("retired", func(context.Context) error { t.Error("retired probe entered helper"); return nil })
	keep := fakePhantom("manual", func(context.Context) error { return nil })
	run := func(ctx context.Context, p *Proxy) {
		_, err := queue.test(ctx, p, "http://fixture.invalid", nil)
		events <- err
	}
	go run(ctx, blocking)
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	go run(auto, skipped)
	awaitProbes(t, &queue, 2, 1)
	go run(auto, keep)
	awaitProbes(t, &queue, 3, 1)
	go run(ctx, keep)
	awaitProbes(t, &queue, 3, 2)
	retire(&session)
	close(release)
	cancelled := 0
	for i := 0; i < 4; i++ {
		select {
		case e := <-events:
			if errors.Is(e, context.Canceled) {
				cancelled++
			} else if e != nil {
				t.Fatal(e)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if cancelled != 1 || len(skipped.DelayHistory()) != 0 || len(keep.DelayHistory()) != 1 {
		t.Fatal("unexpected Phantom history", cancelled)
	}
}
