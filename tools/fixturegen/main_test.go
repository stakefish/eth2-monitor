package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// TestFetchAndRecordBlock_Gloas: a Gloas block only shows whether it is empty
// once its envelope is known. Slot 4595816 bid 19 blobs but never revealed a
// payload, so the bid alone must not make it look non-empty.
func TestFetchAndRecordBlock_Gloas(t *testing.T) {
	prev := envelopeWait
	envelopeWait = 10 * time.Millisecond
	t.Cleanup(func() { envelopeWait = prev })

	src := filepath.Join("..", "..", beaconRoot, "hoodi", "gloas")
	serve := func(mux *http.ServeMux, path, file string, status int) {
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) {
			body, err := os.ReadFile(filepath.Join(src, file))
			if err != nil {
				t.Error(err)
			}
			w.WriteHeader(status)
			_, _ = w.Write(body)
		})
	}
	mux := http.NewServeMux()
	serve(mux, "/eth/v2/beacon/blocks/4595808", "block_4595808.json", http.StatusOK)
	serve(mux, "/eth/v2/beacon/blocks/4595816", "block_4595816.json", http.StatusOK)
	serve(mux, "/eth/v1/beacon/execution_payload_envelopes/4595808", "envelope_4595808.json", http.StatusOK)
	serve(mux, "/eth/v1/beacon/execution_payload_envelopes/4595816", "envelope_4595816.json", http.StatusNotFound)
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	for _, tc := range []struct {
		slot  uint64
		empty bool
	}{{4595808, false}, {4595816, true}} {
		out := t.TempDir()
		_, b, err := fetchAndRecordBlock(context.Background(), server.URL, out, tc.slot)
		if err != nil {
			t.Fatalf("slot %d: %v", tc.slot, err)
		}
		if got := blockIsEmpty(b); got != tc.empty {
			t.Errorf("slot %d: empty=%v, want %v", tc.slot, got, tc.empty)
		}
		if _, err := os.Stat(filepath.Join(out, envelopeFile(tc.slot))); err != nil {
			t.Errorf("slot %d: envelope response not recorded: %v", tc.slot, err)
		}
	}
}

func TestReplaceDir(t *testing.T) {
	write := func(dir, name string) {
		t.Helper()
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	names := func(dir string) (out []string) {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			out = append(out, e.Name())
		}
		return out
	}
	root := t.TempDir()
	src, dst := filepath.Join(root, "staging", "new"), filepath.Join(root, "beacon", "scenario")

	write(src, "first")
	if err := replaceDir(src, dst); err != nil { // no earlier capture, parent missing
		t.Fatalf("first capture: %v", err)
	}
	write(src, "second")
	if err := replaceDir(src, dst); err != nil {
		t.Fatalf("second capture: %v", err)
	}
	if got := names(dst); !slices.Equal(got, []string{"second"}) {
		t.Errorf("after replacing: %v, want only the new capture", got)
	}

	// src is gone now, so the swap fails half way.
	if err := replaceDir(src, dst); err == nil {
		t.Error("replaceDir with no source succeeded")
	}
	if got := names(dst); !slices.Equal(got, []string{"second"}) {
		t.Errorf("after a failed swap: %v, want the old capture back", got)
	}
}
