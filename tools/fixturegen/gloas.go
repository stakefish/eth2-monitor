package main

// Gloas (ePBS) capture: the execution payload is not in the block but in an
// envelope the builder reveals later, so it is fetched and stored separately.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// envelopeWait is how long after its block a Gloas payload may still be
// revealed before a 404 counts as withheld. The spec deadline is half a
// slot (6s); a head event arrives a few seconds into the slot. A variable so
// the test does not have to wait.
var envelopeWait = 10 * time.Second

func envelopeFile(slot uint64) string { return fmt.Sprintf("envelope_%d.json", slot) }

// captureEnvelope records the payload envelope response of a Gloas block as
// envelope_<slot>.json and copies what it revealed into b. A 404 that
// persists past envelopeWait is recorded too: the payload was withheld.
func captureEnvelope(ctx context.Context, base, outDir string, b *blockShallow) error {
	path := fmt.Sprintf("/eth/v1/beacon/execution_payload_envelopes/%d", b.Slot)
	deadline := time.Now().Add(envelopeWait)
	for {
		body, code, err := probe(ctx, base, path)
		switch {
		case err != nil:
			return err
		case len(body) > maxFixtureBytes:
			return fmt.Errorf("envelope exceeds %d bytes", maxFixtureBytes)
		case code == http.StatusNotFound && time.Now().Before(deadline):
			select {
			case <-time.After(min(time.Second, envelopeWait)):
			case <-ctx.Done():
				return ctx.Err()
			}
			continue
		case code != http.StatusOK && code != http.StatusNotFound:
			return fmt.Errorf("GET %s: status %d (body: %s)", path, code, truncate(string(body), 200))
		}

		if code == http.StatusOK {
			var env struct {
				Data struct {
					Message struct {
						Payload struct {
							Transactions []string `json:"transactions"`
						} `json:"payload"`
						ExecutionRequests shallowRequests `json:"execution_requests"`
					} `json:"message"`
				} `json:"data"`
			}
			if err := json.Unmarshal(body, &env); err != nil {
				return fmt.Errorf("decode envelope: %w", err)
			}
			b.HasExecutionPayload = true
			b.NumTransactions = len(env.Data.Message.Payload.Transactions)
			b.setRequests(&env.Data.Message.ExecutionRequests)
		}
		dst := filepath.Join(outDir, envelopeFile(b.Slot))
		if err := os.WriteFile(dst, body, 0o644); err != nil {
			return fmt.Errorf("write %s: %w", dst, err)
		}
		fmt.Printf("fixturegen: wrote %s (%d bytes, status %d)\n", dst, len(body), code)
		return nil
	}
}
