package resolver

import (
	"context"
	"sync"
	"testing"
)

func TestObservation(t *testing.T) {
	if Observation(context.Background()) != nil {
		t.Fatal("unexpected observation")
	}
	var o DNSObservation
	ctx := o.Context(context.Background())
	if Observation(ctx) != &o {
		t.Fatal("lost observation")
	}
	if _, s := o.Snapshot(); s != "unknown" {
		t.Fatal(s)
	}
	o.Begin()
	o.Begin()
	o.End(true, true)
	if _, s := o.Snapshot(); s != "stale" {
		t.Fatal(s)
	}
	o.End(false, false)
	if _, s := o.Snapshot(); s != "mixed" {
		t.Fatal(s)
	}
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); o.Begin(); o.Snapshot(); o.End(true, false) }()
	}
	wg.Wait()
	if ms, s := o.Snapshot(); ms < 0 || s != "mixed" || o.active != 0 {
		t.Fatalf("invalid state %v %s", ms, s)
	}
}
