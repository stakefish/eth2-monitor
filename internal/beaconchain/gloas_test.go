package beaconchain

// Gloas (ePBS) coverage on two real Hoodi slots from epoch 143619, four
// epochs after the fork:
//
//	4595808 - builder-built, payload revealed (6 transactions)
//	4595816 - self-built, payload never revealed although the bid commits
//	          to 19 blobs; the envelope endpoint answers 404

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/rs/zerolog"
)

const (
	gloasRevealedSlot phase0.Slot = 4595808
	gloasWithheldSlot phase0.Slot = 4595816
)

func quietLogs(t *testing.T) {
	t.Helper()
	prevLevel := zerolog.GlobalLevel()
	zerolog.SetGlobalLevel(zerolog.WarnLevel)
	t.Cleanup(func() { zerolog.SetGlobalLevel(prevLevel) })
}

func gloasChain(t *testing.T) (context.Context, *BeaconChain) {
	t.Helper()
	quietLogs(t)

	server := fixtureServer(t, "gloas", []fixtureRoute{
		{Path: "/eth/v2/beacon/blocks/4595808", Status: http.StatusOK, File: "block_4595808.json"},
		{Path: "/eth/v2/beacon/blocks/4595816", Status: http.StatusOK, File: "block_4595816.json"},
		{Path: "/eth/v1/beacon/execution_payload_envelopes/4595808", Status: http.StatusOK, File: "envelope_4595808.json"},
		{Path: "/eth/v1/beacon/execution_payload_envelopes/4595816", Status: http.StatusNotFound, File: "envelope_4595816.json"},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	bc, err := New(ctx, server.URL, 10*time.Second, nil)
	if err != nil {
		t.Fatalf("New(fixtureServer): %v", err)
	}
	return ctx, bc
}

// TestGetBlock_Gloas reproduces "unsupported block version at slot
// 4595808", which made every post-fork slot look missed.
func TestGetBlock_Gloas(t *testing.T) {
	ctx, bc := gloasChain(t)
	block, err := bc.GetBlock(ctx, gloasRevealedSlot)
	if err != nil {
		t.Fatalf("GetBlock: %v", err)
	}
	if block.Message.Slot != gloasRevealedSlot || block.Message.ProposerIndex != 608227 {
		t.Errorf("slot=%d proposer=%d, want %d / 608227", block.Message.Slot, block.Message.ProposerIndex, gloasRevealedSlot)
	}
	if bid := block.Bid; bid == nil || bid.BuilderIndex != 0 || bid.BlockHash.String() != "0x55ba20d0b33e2bb8e0cf10556a6f7ba359a07fa028a534f7bdf270add682afad" {
		t.Errorf("Bid = %v, want builder 0 and the hash of the revealed payload", bid)
	}
	atts := block.Message.Body.Attestations
	if len(atts) != 8 {
		t.Fatalf("got %d attestations, want 8", len(atts))
	}
	if atts[0].Data.Slot != 4595807 || len(atts[0].CommitteeBits.BitIndices()) != 64 || atts[0].AggregationBits.Count() == 0 {
		t.Errorf("first attestation lost data in conversion: slot=%d committees=%d votes=%d",
			atts[0].Data.Slot, len(atts[0].CommitteeBits.BitIndices()), atts[0].AggregationBits.Count())
	}
}

// TestGetBlock_GloasLeavesPayloadEmpty: the bid's blob commitments must not
// leak into the block body, or a never-revealed payload would look non-empty.
func TestGetBlock_GloasLeavesPayloadEmpty(t *testing.T) {
	ctx, bc := gloasChain(t)
	block, err := bc.GetBlock(ctx, gloasWithheldSlot)
	if err != nil {
		t.Fatalf("GetBlock: %v", err)
	}
	if body := block.Message.Body; body.ExecutionPayload != nil || len(body.BlobKZGCommitments) != 0 {
		t.Errorf("payload=%v blobs=%d, want none before the envelope is attached", body.ExecutionPayload, len(body.BlobKZGCommitments))
	}
}

func TestGetPayloadEnvelope(t *testing.T) {
	ctx, bc := gloasChain(t)

	env, err := bc.GetPayloadEnvelope(ctx, gloasWithheldSlot)
	if err != nil || env != nil {
		t.Errorf("withheld payload: env=%v err=%v, want nil, nil", env, err)
	}

	env, err = bc.GetPayloadEnvelope(ctx, gloasRevealedSlot)
	if err != nil || env == nil {
		t.Fatalf("revealed payload: env=%v err=%v", env, err)
	}
	block, err := bc.GetBlock(ctx, gloasRevealedSlot)
	if err != nil {
		t.Fatalf("GetBlock: %v", err)
	}
	block.AttachEnvelope(env)
	payload := block.Message.Body.ExecutionPayload
	if payload == nil {
		t.Fatal("AttachEnvelope left ExecutionPayload nil")
	}
	if got := payload.BlockHash.String(); got != "0x55ba20d0b33e2bb8e0cf10556a6f7ba359a07fa028a534f7bdf270add682afad" {
		t.Errorf("BlockHash = %s, does not match the bid in the block", got)
	}
	if len(payload.Transactions) != 6 || string(payload.ExtraData) != "builder.nflaig.eth 6781e5727eec" {
		t.Errorf("txs=%d extra_data=%q", len(payload.Transactions), payload.ExtraData)
	}
	if block.Message.Body.ExecutionRequests == nil {
		t.Error("AttachEnvelope left ExecutionRequests nil")
	}
}

// TestBlockFromGloas_WithoutBid: Bid == nil means "before Gloas" to every
// caller, so a Gloas block that lacks one must not get through.
func TestBlockFromGloas_WithoutBid(t *testing.T) {
	for name, block := range map[string]*gloas.SignedBeaconBlock{
		"no message": {},
		"no body":    {Message: &gloas.BeaconBlock{}},
		"no bid":     {Message: &gloas.BeaconBlock{Body: &gloas.BeaconBlockBody{}}},
	} {
		if got, err := blockFromGloas(block); err == nil {
			t.Errorf("%s: got %v, want an error", name, got)
		}
	}
}

// TestEndpointTemplate_Envelope: an untemplated slot would add one
// Prometheus series per proposal.
func TestEndpointTemplate_Envelope(t *testing.T) {
	const want = "/eth/v1/beacon/execution_payload_envelopes/{block_id}"
	if got := endpointTemplate("/token/eth/v1/beacon/execution_payload_envelopes/4595808"); got != want {
		t.Errorf("endpointTemplate = %q, want %q", got, want)
	}
}
