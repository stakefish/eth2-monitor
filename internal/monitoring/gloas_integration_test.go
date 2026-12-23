package monitoring

// Gloas (ePBS) proposals end to end: the real BuildEpochContext and
// CheckProposal against two captured Hoodi blocks from epoch 143619.
// Validator 608227 took a builder's bid at slot 4595808 and the payload was
// revealed; validator 566490 self-built at 4595816 and never revealed the
// payload, although its bid commits to 19 blobs.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stakefish/eth2-monitor/internal/beaconchain"
	"github.com/stakefish/eth2-monitor/internal/spec"

	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/prometheus/client_golang/prometheus"
)

const (
	gloasEpoch        phase0.Epoch = 143619
	gloasRevealedSlot phase0.Slot  = 4595808
	gloasWithheldSlot phase0.Slot  = 4595816
	envelopePath                   = "/eth/v1/beacon/execution_payload_envelopes/"
)

func jsonHandler(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}
}

// buildGloasEpoch runs BuildEpochContext for the captured epoch; overrides
// replace the default route with the same path. The shared config_spec.json
// does not list GLOAS_FORK_EPOCH, so every test here also covers a node that
// serves Gloas blocks without announcing the fork.
func buildGloasEpoch(t *testing.T, relays []string, overrides ...fixtureRoute) (*EpochContext, *MonitorMetrics) {
	t.Helper()
	quietGoEth2Client(t)
	quietScenarioLogging(t)
	t.Setenv("TMPDIR", t.TempDir()) // isolate LoadCache/SaveCache

	var validators struct {
		Data []struct {
			Index     string `json:"index"`
			Validator struct {
				Pubkey string `json:"pubkey"`
			} `json:"validator"`
		} `json:"data"`
	}
	if err := json.Unmarshal(loadBeaconFixture(t, "gloas", "validators.json"), &validators); err != nil {
		t.Fatal(err)
	}
	slotOf := map[string]phase0.Slot{"608227": gloasRevealedSlot, "566490": gloasWithheldSlot}
	var keys, duties []string
	for _, v := range validators.Data {
		keys = append(keys, v.Validator.Pubkey)
		duties = append(duties, fmt.Sprintf(`{"pubkey":%q,"validator_index":%q,"slot":"%d"}`, v.Validator.Pubkey, v.Index, slotOf[v.Index]))
	}
	const dutiesJSON = `{"dependent_root":"0x0000000000000000000000000000000000000000000000000000000000000000","execution_optimistic":false,"data":[%s]}`

	routes := []fixtureRoute{
		{Path: "/eth/v1/beacon/states/4595808/validators", Status: http.StatusOK, File: "validators.json"},
		{Path: "/eth/v1/beacon/states/head/committees", Handler: jsonHandler(`{"execution_optimistic":false,"finalized":false,"data":[]}`)},
		{Path: "/eth/v1/validator/duties/proposer/143619", Handler: jsonHandler(fmt.Sprintf(dutiesJSON, strings.Join(duties, ",")))},
		{Path: blockRouteFor(4595808), Status: http.StatusOK, File: "block_4595808.json"},
		{Path: blockRouteFor(4595816), Status: http.StatusOK, File: "block_4595816.json"},
		{Path: envelopePath + "4595808", Status: http.StatusOK, File: "envelope_4595808.json"},
		{Path: envelopePath + "4595816", Status: http.StatusNotFound, File: "envelope_4595816.json"},
	}
	for e := gloasEpoch - 1; e <= gloasEpoch+1; e++ {
		routes = append(routes, fixtureRoute{Path: fmt.Sprintf("/eth/v1/validator/duties/attester/%d", e), Handler: jsonHandler(fmt.Sprintf(dutiesJSON, ""))})
	}
	for _, o := range overrides {
		routes = slices.DeleteFunc(routes, func(r fixtureRoute) bool { return r.Path == o.Path })
	}
	routes = append(routes, overrides...)

	m := NewMonitorMetrics(prometheus.NewRegistry())
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	bc, err := beaconchain.New(ctx, fixtureServer(t, "gloas", routes).URL, 10*time.Second, m.BeaconRequestMetrics())
	if err != nil {
		t.Fatalf("BeaconChain.New: %v", err)
	}
	ec, err := BuildEpochContext(ctx, bc, gloasEpoch, keys, relays)
	if err != nil || ec == nil {
		t.Fatalf("BuildEpochContext: ec=%v err=%v", ec, err)
	}
	return ec, m
}

// settleProposals is the orchestrator's proposal step.
func settleProposals(ec *EpochContext, m *MonitorMetrics) {
	for slot, block := range ec.Blocks {
		if idx, ok := ec.ProposerDuties[slot]; ok && CheckProposal(block, slot, idx, ec.MEV, ec.ValidatorPubkeyFromIndex, ec.Epoch, m) {
			delete(ec.ProposerDuties, slot)
		}
	}
	FinalizeMissedProposals(ec.ProposerDuties, ec.ValidatorPubkeyFromIndex, ec.Epoch, m)
}

func TestGloas_OnlyWithheldPayloadIsEmpty(t *testing.T) {
	posted := captureSlack(t)
	ec, m := buildGloasEpoch(t, nil)
	settleProposals(ec, m)

	counterIs(t, m.TotalCanonicalProposals, 2, "TotalCanonicalProposals")
	counterIs(t, m.TotalMissedProposals, 0, "TotalMissedProposals")
	counterIs(t, m.TotalProposedEmptyBlocks, 1, "TotalProposedEmptyBlocks")
	if got := gaugeValue(t, m.LastProposedEmptyBlockSlot); got != float64(gloasWithheldSlot) {
		t.Errorf("LastProposedEmptyBlockSlot = %v, want %d", got, gloasWithheldSlot)
	}
	if len(*posted) != 1 {
		t.Errorf("want one Slack report (the empty block), got %v", *posted)
	}
	key := beaconAPILabelKey{endpoint: envelopePath + "{block_id}", method: http.MethodGet, statusClass: "2xx"}
	if got := snapshotBeaconAPI(t, m, key).counter; got != 1 {
		t.Errorf("templated 2xx envelope requests = %v, want 1 (tracked proposals only)", got)
	}
}

// TestGloas_RelaysNotConsulted: relays stopped delivering at the fork, so
// asking them would log an error every epoch and count builder blocks as
// missing bid traces.
func TestGloas_RelaysNotConsulted(t *testing.T) {
	posted := captureSlack(t)
	var relayHits atomic.Int32
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		relayHits.Add(1)
		_, _ = w.Write([]byte(`[]`))
	}))
	t.Cleanup(relay.Close)

	ec, m := buildGloasEpoch(t, []string{relay.URL})
	settleProposals(ec, m)

	if n := relayHits.Load(); n != 0 {
		t.Errorf("relay received %d requests for a Gloas epoch, want 0", n)
	}
	counterIs(t, m.TotalMissingBidTraces, 0, "TotalMissingBidTraces")
	counterIs(t, m.TotalRelayAbsentBuilderBlocks, 0, "TotalRelayAbsentBuilderBlocks")
	counterIs(t, m.TotalVanillaBlocks, 0, "TotalVanillaBlocks (builder-built, and a withheld payload is only empty)")
	counterIs(t, m.TotalProposedEmptyBlocks, 1, "TotalProposedEmptyBlocks")
	if len(*posted) != 1 {
		t.Errorf("want one Slack report (the empty block), got %v", *posted)
	}
}

func TestGloas_SelfBuiltIsVanilla(t *testing.T) {
	posted := captureSlack(t)
	ec, m := buildGloasEpoch(t, []string{"http://127.0.0.1:1"})
	ec.Blocks[gloasRevealedSlot].Bid.BuilderIndex = gloas.BuilderIndexSelfBuild
	delete(ec.ProposerDuties, gloasWithheldSlot)
	settleProposals(ec, m)

	counterIs(t, m.TotalVanillaBlocks, 1, "TotalVanillaBlocks")
	counterIs(t, m.TotalMissingBidTraces, 0, "TotalMissingBidTraces")
	if len(*posted) != 1 || !strings.Contains((*posted)[0], "self-built") {
		t.Errorf("want one self-built report, got %v", *posted)
	}
}

// TestGloas_EnvelopeErrorIsNotEmptyOrMissed: a node that fails to serve the
// envelope says nothing about the payload, so it must not raise an alert. The
// block itself is on chain and still counts as proposed.
func TestGloas_EnvelopeErrorIsNotEmptyOrMissed(t *testing.T) {
	posted := captureSlack(t)
	var hits atomic.Int32
	ec, m := buildGloasEpoch(t, nil, fixtureRoute{Path: envelopePath + "4595808", Handler: func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}})
	if n := hits.Load(); n != 3 {
		t.Errorf("envelope requested %d times, want 3 (retries)", n)
	}
	if _, ok := ec.Blocks[gloasRevealedSlot]; !ok {
		t.Error("block dropped; its attestations would be reported as missed")
	}
	delete(ec.ProposerDuties, gloasWithheldSlot)
	settleProposals(ec, m)

	counterIs(t, m.TotalCanonicalProposals, 1, "TotalCanonicalProposals")
	counterIs(t, m.TotalMissedProposals, 0, "TotalMissedProposals")
	counterIs(t, m.TotalProposedEmptyBlocks, 0, "TotalProposedEmptyBlocks")
	if len(*posted) != 0 {
		t.Errorf("want no Slack report, got %v", *posted)
	}
}

func TestGloas_EnvelopeTransientErrorRecovers(t *testing.T) {
	var hits atomic.Int32
	ec, _ := buildGloasEpoch(t, nil, fixtureRoute{Path: envelopePath + "4595808", Handler: func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		jsonHandler(string(loadBeaconFixture(t, "gloas", "envelope_4595808.json")))(w, nil)
	}})
	if executionPayload(ec.Blocks[gloasRevealedSlot]) == nil {
		t.Error("payload missing after one transient envelope error")
	}
}

// TestGloas_UnservedEnvelopeIsNotEmpty: Lighthouse words its 404 the same for
// a withheld payload and for any other block it has no envelope for.
// When the next block builds on the payload it was revealed, so the 404 must
// not turn into an empty-block alert.
func TestGloas_UnservedEnvelopeIsNotEmpty(t *testing.T) {
	const revealedHash = "0x55ba20d0b33e2bb8e0cf10556a6f7ba359a07fa028a534f7bdf270add682afad"
	posted := captureSlack(t)
	var next map[string]any
	if err := json.Unmarshal(loadBeaconFixture(t, "gloas", "block_4595816.json"), &next); err != nil {
		t.Fatal(err)
	}
	node := next
	for _, key := range []string{"data", "message", "body", "signed_execution_payload_bid", "message"} {
		node = node[key].(map[string]any)
	}
	node["parent_block_hash"] = revealedHash
	nextJSON, err := json.Marshal(next)
	if err != nil {
		t.Fatal(err)
	}

	ec, m := buildGloasEpoch(t, nil,
		fixtureRoute{Path: envelopePath + "4595808", Status: http.StatusNotFound, File: "envelope_4595816.json"},
		fixtureRoute{Path: blockRouteFor(4595816), Handler: jsonHandler(string(nextJSON))},
	)
	settleProposals(ec, m)

	counterIs(t, m.TotalCanonicalProposals, 2, "TotalCanonicalProposals")
	counterIs(t, m.TotalProposedEmptyBlocks, 1, "TotalProposedEmptyBlocks (only the withheld payload)")
	if got := gaugeValue(t, m.LastProposedEmptyBlockSlot); got != float64(gloasWithheldSlot) {
		t.Errorf("LastProposedEmptyBlockSlot = %v, want %d", got, gloasWithheldSlot)
	}
	if len(*posted) != 1 {
		t.Errorf("want one Slack report (the withheld payload), got %v", *posted)
	}
}

// TestIsGloasEpoch: the last pre-fork epoch is fetched together with the first
// Gloas blocks (lookahead); its relays must still be asked.
func TestIsGloasEpoch(t *testing.T) {
	const fork phase0.Epoch = 143616
	first := spec.EpochLowestSlot(fork)
	fulu, gloasBlock := &beaconchain.Block{}, &beaconchain.Block{Bid: &gloas.ExecutionPayloadBid{}}
	boundary := map[phase0.Slot]*beaconchain.Block{first - 2: fulu, first - 1: fulu, first: gloasBlock, first + 3: gloasBlock}
	if isGloasEpoch(boundary, fork-1) {
		t.Error("last pre-fork epoch judged by its lookahead blocks")
	}
	if !isGloasEpoch(boundary, fork) {
		t.Error("fork epoch not recognised")
	}
}
