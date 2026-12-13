package auth

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestHasherSemaphoreCtxCancel(t *testing.T) {
	h, err := NewHasher(1024, 1, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if h.waitTimeout != 3*time.Second || DefaultHashWaitTimeout != 3*time.Second {
		t.Fatalf("unexpected default waitTimeout: %v", h.waitTimeout)
	}
	enc, err := h.Hash(context.Background(), "secret-password")
	if err != nil {
		t.Fatal(err)
	}

	// Fill the single semaphore slot so callers must wait.
	h.sem <- struct{}{}
	defer func() {
		select {
		case <-h.sem:
		default:
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	_, err = h.Hash(ctx, "secret-password")
	elapsed := time.Since(start)
	if !errors.Is(err, ErrHasherBusy) || !errors.Is(err, context.Canceled) {
		t.Fatalf("Hash with canceled ctx: got err=%v, want ErrHasherBusy+Canceled", err)
	}
	if elapsed >= time.Second {
		t.Fatalf("Hash waited too long after ctx cancel: %v", elapsed)
	}

	// Already-canceled context also fails fast on Verify and VerifyDummy.
	if ok, err := h.Verify(ctx, "secret-password", enc); ok || !errors.Is(err, ErrHasherBusy) || !errors.Is(err, context.Canceled) {
		t.Fatalf("Verify with canceled ctx: got ok=%v err=%v", ok, err)
	}
	if err := h.VerifyDummy(ctx, "secret-password"); !errors.Is(err, ErrHasherBusy) || !errors.Is(err, context.Canceled) {
		t.Fatalf("VerifyDummy with canceled ctx: got err=%v", err)
	}

	// Release the manually held slot; no slot leaked from errors above.
	<-h.sem
	if len(h.sem) != 0 {
		t.Fatalf("semaphore leaked: len=%d", len(h.sem))
	}
	if ok, err := h.Verify(context.Background(), "secret-password", enc); err != nil || !ok {
		t.Fatalf("Verify after release failed: ok=%v err=%v", ok, err)
	}
	if len(h.sem) != 0 {
		t.Fatalf("semaphore leaked after Verify: len=%d", len(h.sem))
	}
}

func TestHasherSemaphoreTimeoutAndNoLeak(t *testing.T) {
	h, err := NewHasher(1024, 1, 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	h.SetWaitTimeout(30 * time.Millisecond)

	enc, err := h.Hash(context.Background(), "secret-password")
	if err != nil {
		t.Fatal(err)
	}

	// Occupy all slots.
	h.sem <- struct{}{}
	h.sem <- struct{}{}

	start := time.Now()
	if _, err := h.Hash(context.Background(), "secret-password"); !errors.Is(err, ErrHasherBusy) {
		t.Fatalf("Hash timeout: got err=%v, want ErrHasherBusy", err)
	}
	if elapsed := time.Since(start); elapsed < 20*time.Millisecond || elapsed > time.Second {
		t.Fatalf("Hash timeout elapsed=%v out of expected bounds", elapsed)
	}

	if ok, err := h.Verify(context.Background(), "secret-password", enc); ok || !errors.Is(err, ErrHasherBusy) {
		t.Fatalf("Verify timeout: got ok=%v err=%v, want ErrHasherBusy", ok, err)
	}

	// Release the two held slots and confirm both are reusable with zero leaks.
	<-h.sem
	<-h.sem
	if len(h.sem) != 0 {
		t.Fatalf("semaphore leaked after timeouts: len=%d", len(h.sem))
	}
	if _, err := h.Hash(context.Background(), "another-password"); err != nil {
		t.Fatalf("Hash after release failed: %v", err)
	}
	if ok, err := h.Verify(context.Background(), "secret-password", enc); err != nil || !ok {
		t.Fatalf("Verify after release failed: ok=%v err=%v", ok, err)
	}
	if len(h.sem) != 0 {
		t.Fatalf("semaphore leaked after normal ops: len=%d", len(h.sem))
	}
}
