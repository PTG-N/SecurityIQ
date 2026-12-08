package etw

import "testing"

func TestFeed(t *testing.T) {
	var f Feed
	if f.HasPublisher() {
		t.Fatal("no publisher yet")
	}
	done := f.AddPublisher()
	if !f.HasPublisher() {
		t.Fatal("publisher not counted")
	}
	ch, cancel := f.Subscribe(1) // raised to 16
	for i := 0; i < 20; i++ {
		f.Publish(ProcessStart{PID: int64(i), Name: "x.exe"})
	}
	if f.Dropped() != 4 {
		t.Fatalf("dropped %d, want 4", f.Dropped())
	}
	if p := <-ch; p.PID != 0 {
		t.Fatalf("first = %d", p.PID)
	}
	cancel()
	cancel()                         // idempotent
	f.Publish(ProcessStart{PID: 99}) // no subscriber: must not panic
	done()
	done()
	if f.HasPublisher() {
		t.Fatal("publisher not released exactly once")
	}
}
