package beaconchain

// Offline tests for the multi-endpoint BeaconChain: start-up while no
// endpoint is reachable yet.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/rs/zerolog"
)

func quietClientLogs(t *testing.T) {
	t.Helper()
	prevLevel := zerolog.GlobalLevel()
	zerolog.SetGlobalLevel(zerolog.WarnLevel)
	t.Cleanup(func() { zerolog.SetGlobalLevel(prevLevel) })
}

// TestNew_StartsWhileEndpointsUnreachable covers start-up before the
// network path to the beacon node exists, so every probe fails. New must
// still return a usable client instead of "client is not active"; the
// first real call happens later, once the endpoint answers.
func TestNew_StartsWhileEndpointsUnreachable(t *testing.T) {
	quietClientLogs(t)

	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(down.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	bc, err := New(ctx, []string{down.URL}, time.Second, nil)
	if err != nil {
		t.Fatalf("New(down) = %v; want a client that waits for the endpoint", err)
	}
	if bc.Service().IsActive() {
		t.Fatal("Service().IsActive() = true against an endpoint that only returns 503")
	}
}
