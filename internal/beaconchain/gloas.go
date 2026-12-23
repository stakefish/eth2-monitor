package beaconchain

// Gloas (EIP-7732, ePBS) splits a proposal in two: the beacon block commits
// to a builder's bid, and the builder reveals the execution payload later in
// a separate envelope. The monitor keeps working on the Electra block shape;
// this file converts the block, keeps its bid, and attaches the payload once
// it is fetched.

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	eth2client "github.com/attestantio/go-eth2-client"
	"github.com/attestantio/go-eth2-client/api"
	"github.com/attestantio/go-eth2-client/spec/deneb"
	"github.com/attestantio/go-eth2-client/spec/electra"
	"github.com/attestantio/go-eth2-client/spec/gloas"
	"github.com/attestantio/go-eth2-client/spec/phase0"
)

// Block is a beacon block in the Electra shape, plus what Gloas adds to it.
type Block struct {
	*electra.SignedBeaconBlock
	// Bid is the bid a Gloas block commits to: who builds the payload
	// (gloas.BuilderIndexSelfBuild = the proposer) and its hash. Nil before
	// Gloas, so it also tells the two apart.
	Bid *gloas.ExecutionPayloadBid
	// PayloadUnknown means the node could not say what the payload was, so
	// a nil ExecutionPayload must not be read as "never revealed".
	PayloadUnknown bool
}

// blockFromGloas maps the fields the monitor reads. ExecutionPayload,
// ExecutionRequests and BlobKZGCommitments stay unset: the block only holds
// the bid's promise of them, and a builder may never reveal the payload
// (Hoodi slot 4595816 bid 19 blobs and delivered nothing). AttachEnvelope
// fills in what was revealed. The result must not be hashed or re-encoded.
func blockFromGloas(block *gloas.SignedBeaconBlock) (*Block, error) {
	msg := block.Message
	if msg == nil || msg.Body == nil || msg.Body.SignedExecutionPayloadBid == nil || msg.Body.SignedExecutionPayloadBid.Message == nil {
		return nil, errors.New("gloas block without an execution payload bid")
	}
	attestations := make([]*electra.Attestation, len(msg.Body.Attestations))
	for i, a := range msg.Body.Attestations {
		attestations[i] = (*electra.Attestation)(a) // same fields, different SSZ tags
	}
	return &Block{
		SignedBeaconBlock: &electra.SignedBeaconBlock{
			Message: &electra.BeaconBlock{
				Slot:          msg.Slot,
				ProposerIndex: msg.ProposerIndex,
				ParentRoot:    msg.ParentRoot,
				StateRoot:     msg.StateRoot,
				Body: &electra.BeaconBlockBody{
					RANDAOReveal: msg.Body.RANDAOReveal,
					ETH1Data:     msg.Body.ETH1Data,
					Graffiti:     msg.Body.Graffiti,
					Attestations: attestations,
				},
			},
			Signature: block.Signature,
		},
		Bid: msg.Body.SignedExecutionPayloadBid.Message,
	}, nil
}

// GetPayloadEnvelope returns the revealed execution payload for the block at
// slot, or (nil, nil) when the node has none. That usually means it was never
// revealed, but nodes give the same 404 for an envelope they did not store.
func (beacon *BeaconChain) GetPayloadEnvelope(ctx context.Context, slot phase0.Slot) (*gloas.ExecutionPayloadEnvelope, error) {
	provider := beacon.service.(eth2client.ExecutionPayloadProvider)
	resp, err := provider.SignedExecutionPayloadEnvelope(ctx, &api.SignedExecutionPayloadEnvelopeOpts{
		Block: fmt.Sprintf("%v", slot),
	})
	if err != nil {
		var apiErr *api.Error
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
			return nil, nil
		}
		return nil, err
	}
	env, err := resp.Data.Message()
	if err != nil {
		return nil, err
	}
	if env.Payload == nil {
		return nil, fmt.Errorf("execution payload envelope at slot %v has no payload", slot)
	}
	return env, nil
}

// AttachEnvelope fills the execution fields of a block returned by GetBlock
// from its revealed envelope. The Gloas-only payload fields (block access
// list, slot number, builder requests) have no Electra counterpart.
func (b *Block) AttachEnvelope(env *gloas.ExecutionPayloadEnvelope) {
	p := env.Payload
	b.Message.Body.ExecutionPayload = &deneb.ExecutionPayload{
		ParentHash:    p.ParentHash,
		FeeRecipient:  p.FeeRecipient,
		StateRoot:     p.StateRoot,
		ReceiptsRoot:  p.ReceiptsRoot,
		LogsBloom:     p.LogsBloom,
		PrevRandao:    p.PrevRandao,
		BlockNumber:   p.BlockNumber,
		GasLimit:      p.GasLimit,
		GasUsed:       p.GasUsed,
		Timestamp:     p.Timestamp,
		ExtraData:     p.ExtraData,
		BaseFeePerGas: p.BaseFeePerGas,
		BlockHash:     p.BlockHash,
		Transactions:  p.Transactions,
		Withdrawals:   p.Withdrawals,
		BlobGasUsed:   p.BlobGasUsed,
		ExcessBlobGas: p.ExcessBlobGas,
	}
	if r := env.ExecutionRequests; r != nil {
		b.Message.Body.ExecutionRequests = &electra.ExecutionRequests{
			Deposits:       r.Deposits,
			Withdrawals:    r.Withdrawals,
			Consolidations: r.Consolidations,
		}
	}
}
