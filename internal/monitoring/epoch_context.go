package monitoring

import (
	"context"
	"maps"
	"slices"
	"time"

	"github.com/stakefish/eth2-monitor/internal/beaconchain"
	"github.com/stakefish/eth2-monitor/internal/spec"

	v1 "github.com/attestantio/go-eth2-client/api/v1"
	"github.com/attestantio/go-eth2-client/spec/phase0"
	"github.com/pkg/errors"
	"github.com/rs/zerolog/log"
)

// VALIDATOR_INDEX_INVALID is the sentinel cached for pubkeys the beacon API
// reports no index for; entries with this value are skipped by
// ResolveValidatorKeys instead of being re-resolved every cache hit.
const VALIDATOR_INDEX_INVALID = ^phase0.ValidatorIndex(0)

// EpochContext bundles everything fetched once per epoch. Built fresh each
// iteration; never reused across epochs.
//
// Lifetime asymmetry vs the orchestrator's persistent state:
//
//   - ProposerDuties is per-epoch (a block can only be proposed at its
//     assigned slot; lookahead doesn't help). The orchestrator deletes
//     entries as it confirms canonical proposals, then hands the remainder
//     to FinalizeMissedProposals.
//   - AttesterDuties spans (epoch-1, epoch, epoch+1) because attestations
//     can be included in blocks up to ~32 slots later. Only the current-epoch
//     duties seed the orchestrator's long-lived unfulfilledAttesterDuties
//     map; the prev/next-epoch duties feed BuildCommitteeLookup so
//     AggregationBits offsets resolve correctly for cross-epoch attestations.
type EpochContext struct {
	Epoch                    phase0.Epoch
	ValidatorPubkeyFromIndex map[phase0.ValidatorIndex]string
	AttesterDuties           []*v1.AttesterDuty
	CommitteeLookup          map[phase0.Slot]map[phase0.CommitteeIndex]*CommitteeInfo
	ProposerDuties           map[phase0.Slot]phase0.ValidatorIndex
	Blocks                   map[phase0.Slot]*beaconchain.Block
	MEV                      MEVContext
}

// MEVContext is the per-epoch relay state CheckProposal classifies
// proposals against. Zero value = MEV monitoring disabled. For a Gloas epoch
// only Enabled is set: the block's bid names the builder, so no relay is asked.
type MEVContext struct {
	Enabled bool
	// RelaysComplete is true when every configured relay answered with
	// traces for the epoch, i.e. the absence of a bid for a tracked slot
	// means no relay delivered a payload rather than a relay-side gap.
	RelaysComplete bool
	// BestBids holds, per tracked duty slot, the highest-value delivered
	// trace across relays.
	BestBids map[phase0.Slot]BidTrace
	// Registrations holds the relay-side mev-boost registration of each
	// validator whose proposal is a vanilla candidate (looked up lazily by
	// resolveRelayAbsent). A missing entry reads as RegistrationUnknown.
	Registrations map[phase0.ValidatorIndex]Registration
}

// trace returns the best relay-delivered trace for slot, nil when no
// configured relay reported one.
func (c MEVContext) trace(slot phase0.Slot) *BidTrace {
	if t, ok := c.BestBids[slot]; ok {
		return &t
	}
	return nil
}

// BuildEpochContext fetches all per-epoch state. Blocks come before the relay
// sweep because they tell whether the epoch is Gloas, in which case no relay
// is asked. Returns (nil, nil) when no tracked
// validators are active in the epoch (caller treats as a soft skip). Returns
// (nil, err) on hard fetch failures.
//
// ListBestBids errors are intentionally swallowed inside (logged, partial
// results retained) to preserve the existing soft-error contract — relay
// misbehavior never crashes the monitor.
//
// The Measure(...) label strings are part of what operators grep for; keep
// them stable.
func BuildEpochContext(
	ctx context.Context,
	beacon *beaconchain.BeaconChain,
	epoch phase0.Epoch,
	plainKeys []string,
	mevRelays []string,
) (*EpochContext, error) {
	var (
		validatorPubkeyFromIndex map[phase0.ValidatorIndex]string
		resolveErr               error
	)
	Measure(func() {
		validatorPubkeyFromIndex, resolveErr = ResolveValidatorKeys(ctx, beacon, plainKeys, epoch)
	}, "ResolveValidatorKeys(epoch=%v)", epoch)
	if resolveErr != nil {
		return nil, errors.Wrap(resolveErr, "ResolveValidatorKeys")
	}

	if len(validatorPubkeyFromIndex) == 0 {
		// Soft-fail: can happen on mass exit, key rotation gap, or
		// beacon-node desync. Don't crash the monitor — caller skips this
		// epoch and re-resolves next iteration.
		return nil, nil
	}
	log.Debug().
		Uint64("epoch", uint64(epoch)).
		Int("active", len(validatorPubkeyFromIndex)).
		Int("configured", len(plainKeys)).
		Msg("resolved validators")

	trackedValidators := slices.Collect(maps.Keys(validatorPubkeyFromIndex))

	var (
		allDuties       []*v1.AttesterDuty
		committeeLookup map[phase0.Slot]map[phase0.CommitteeIndex]*CommitteeInfo
		dutiesErr       error
	)
	Measure(func() {
		// Fetch attester duties for 3 epochs (prev, current, next).
		// AttesterDuty provides CommitteeLength and ValidatorCommitteeIndex
		// for tracked validators only.
		for e := epoch - 1; e <= epoch+1; e++ {
			duties, err := beacon.GetAttesterDuties(ctx, phase0.Epoch(e), trackedValidators)
			if err != nil {
				dutiesErr = errors.Wrapf(err, "GetAttesterDuties(epoch=%v)", e)
				return
			}
			allDuties = append(allDuties, duties...)
		}

		// Fetch lengths for EVERY committee (not just those containing
		// tracked validators) across the same epoch window. This is required
		// so processAttestations can advance AggregationBits offsets
		// correctly across EIP-7549 attestations that span committees we
		// don't track. Without full lengths the offset drifts and we report
		// false missed attestations — especially against clients like Caplin
		// that aggregate across many committees per attestation.
		committeeLengths := make(map[phase0.Slot]map[phase0.CommitteeIndex]uint64)
		for e := epoch - 1; e <= epoch+1; e++ {
			cl, err := beacon.GetCommitteeLengths(ctx, phase0.Epoch(e))
			if err != nil {
				dutiesErr = errors.Wrapf(err, "GetCommitteeLengths(epoch=%v)", e)
				return
			}
			for slot, byIdx := range cl {
				if committeeLengths[slot] == nil {
					committeeLengths[slot] = make(map[phase0.CommitteeIndex]uint64, len(byIdx))
				}
				for idx, length := range byIdx {
					committeeLengths[slot][idx] = length
				}
			}
		}
		committeeLookup = BuildCommitteeLookup(allDuties, committeeLengths, validatorPubkeyFromIndex)
	}, "ListAttesterDuties(epoch=%v)", epoch)
	if dutiesErr != nil {
		return nil, dutiesErr
	}

	var (
		proposerDuties    map[phase0.Slot]phase0.ValidatorIndex
		proposerDutiesErr error
	)
	Measure(func() {
		proposerDuties, proposerDutiesErr = ListProposerDuties(ctx, beacon, epoch, trackedValidators)
	}, "ListProposerDuties(epoch=%v)", epoch)
	if proposerDutiesErr != nil {
		return nil, errors.Wrap(proposerDutiesErr, "ListProposerDuties")
	}

	var (
		blocks    map[phase0.Slot]*beaconchain.Block
		blocksErr error
	)
	Measure(func() {
		blocks, blocksErr = ListEpochBlocks(ctx, beacon, epoch)
	}, "ListEpochBlocks(epoch=%v)", epoch)
	if blocksErr != nil {
		return nil, errors.Wrap(blocksErr, "ListEpochBlocks")
	}

	var payloadsErr error
	Measure(func() {
		payloadsErr = attachPayloads(ctx, beacon, proposerDuties, blocks)
	}, "AttachPayloads(epoch=%v)", epoch)
	if payloadsErr != nil {
		return nil, errors.Wrap(payloadsErr, "attachPayloads")
	}

	mevEnabled := len(mevRelays) > 0
	// Relays stopped delivering payloads at the Gloas fork.
	askRelays := mevEnabled && !isGloasEpoch(blocks, epoch)
	var bestBids map[phase0.Slot]BidTrace
	relaysComplete := false
	if askRelays {
		Measure(func() {
			var err error
			bestBids, err = ListBestBids(ctx, 4*time.Second, mevRelays, epoch, validatorPubkeyFromIndex, proposerDuties)
			if err != nil {
				// Soft error: partial results in bestBids are still usable,
				// but a missing bid can no longer be read as "no relay
				// delivered a payload" (see MEVContext.RelaysComplete).
				log.Error().Stack().Err(err).Msg("failed to fetch MEV bid traces")
			}
			relaysComplete = err == nil
		}, "ListBestBids(epoch=%v)", epoch)
		log.Debug().Uint64("epoch", uint64(epoch)).Int("count", len(bestBids)).Msg("MEV bid traces fetched")
	}

	// Settle the relay-absent tracked proposals: re-ask every relay per
	// slot (data APIs expose a payload 4-10 s after slot start and the
	// cursor-paged sweep can skip a row), then fetch the mev-boost
	// registration for the ones still classified vanilla. Runs even when
	// the sweep was incomplete, because those candidates are still reported.
	var registrations map[phase0.ValidatorIndex]Registration
	if askRelays {
		relayClient := relayClient{relays: mevRelays, timeout: 4 * time.Second}
		Measure(func() {
			registrations = relayClient.resolveRelayAbsent(ctx, proposerDuties, blocks, bestBids, validatorPubkeyFromIndex, relaysComplete)
		}, "ResolveRelayAbsent(epoch=%v)", epoch)
	}

	return &EpochContext{
		Epoch:                    epoch,
		ValidatorPubkeyFromIndex: validatorPubkeyFromIndex,
		AttesterDuties:           allDuties,
		CommitteeLookup:          committeeLookup,
		ProposerDuties:           proposerDuties,
		Blocks:                   blocks,
		MEV: MEVContext{
			Enabled:        mevEnabled,
			RelaysComplete: relaysComplete,
			BestBids:       bestBids,
			Registrations:  registrations,
		},
	}, nil
}

// isGloasEpoch reports whether epoch is past the Gloas fork, judged by its
// blocks. Forks activate on an epoch boundary, so any block of the epoch
// decides; the lookahead blocks of the next epoch do not count. The node's
// config is not consulted because it may not list the fork.
func isGloasEpoch(blocks map[phase0.Slot]*beaconchain.Block, epoch phase0.Epoch) bool {
	for slot, block := range blocks {
		if spec.EpochFromSlot(slot) == epoch {
			return block.Bid != nil
		}
	}
	return false
}

// attachPayloads fetches the execution payload of every tracked Gloas
// proposal and adds it to the block; earlier blocks already carry theirs. A
// payload that was never revealed leaves the block without one, so
// CheckProposal reports it as empty.
//
// When the node cannot tell what the payload was, the block is marked
// PayloadUnknown so that no payload verdict is drawn from its absence. The
// only error returned is ctx cancellation.
func attachPayloads(
	ctx context.Context,
	beacon *beaconchain.BeaconChain,
	proposerDuties map[phase0.Slot]phase0.ValidatorIndex,
	blocks map[phase0.Slot]*beaconchain.Block,
) error {
	for slot, idx := range proposerDuties {
		block := blocks[slot]
		if block == nil || block.Bid == nil {
			continue
		}
		env, err := fetchWithRetries(ctx, beacon.GetPayloadEnvelope, slot, 3)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil && env == nil && builtUpon(blocks, block.Bid.BlockHash) {
			err = errors.New("node has no envelope although a later block builds on the payload")
		}
		if err != nil {
			log.Error().Err(err).
				Uint64("slot", uint64(slot)).
				Uint64("validator", uint64(idx)).
				Msg("failed to fetch execution payload envelope; payload not evaluated")
			block.PayloadUnknown = true
			continue
		}
		if env != nil {
			block.AttachEnvelope(env)
		}
	}
	return nil
}

// builtUpon reports whether one of blocks extends the execution payload with
// the given hash, which proves that the payload was revealed.
func builtUpon(blocks map[phase0.Slot]*beaconchain.Block, payloadHash phase0.Hash32) bool {
	for _, block := range blocks {
		if block.Bid != nil && block.Bid.ParentBlockHash == payloadHash {
			return true
		}
	}
	return false
}

// SlotsWithBlocks returns the count of slots in [EpochLowestSlot(e.Epoch),
// EpochHighestSlot(e.Epoch)] that have a block (i.e. excludes the lookahead
// window). Callers derive the missed-slot gauge as
// SLOTS_PER_EPOCH - SlotsWithBlocks().
func (e *EpochContext) SlotsWithBlocks() int {
	count := 0
	for slot := spec.EpochLowestSlot(e.Epoch); slot <= spec.EpochHighestSlot(e.Epoch); slot++ {
		if _, ok := e.Blocks[slot]; ok {
			count++
		}
	}
	return count
}

// ResolveValidatorKeys turns plain-text pubkeys into validator indices,
// returning a map[index]→pubkey of the currently-attesting validators.
//
// Caching:
//   - Cache hits are entries with At within the 30-minute TTL window.
//     Stale entries (or first-run misses) are re-fetched from the beacon
//     API in chunks of 100 pubkeys.
//   - Pubkeys with no beacon response (exited / pending / unknown) are
//     cached as VALIDATOR_INDEX_INVALID for the same TTL so we don't
//     re-query every iteration. A newly-active validator becomes visible
//     within ~30 minutes of activation.
//
// The cache is persisted via SaveCache after a successful API round-trip;
// partial chunk failures discard the in-memory writes (next call retries
// from scratch).
func ResolveValidatorKeys(ctx context.Context, beacon *beaconchain.BeaconChain, plainPubKeys []string, epoch phase0.Epoch) (map[phase0.ValidatorIndex]string, error) {
	normalized := make([]string, len(plainPubKeys))
	for i, key := range plainPubKeys {
		normalized[i] = beaconchain.NormalizedPublicKey(key)
	}

	result := make(map[phase0.ValidatorIndex]string)

	// Resolve cached validators to indexes
	cache := LoadCache()
	uncached := []string{}
	for _, pubkey := range normalized {
		// time.Since(at) is positive (now − at); the previous code used
		// time.Until(at) which returns a negative duration for past times,
		// always satisfying "< 8h" → cache never expired. Shortened to 30m
		// to bound staleness exposure after a validator exit / key rotation.
		if cachedIndex, ok := cache.Validators[pubkey]; ok && time.Since(cachedIndex.At) < 30*time.Minute {
			if cachedIndex.Index != VALIDATOR_INDEX_INVALID {
				result[cachedIndex.Index] = pubkey
			}
		} else {
			uncached = append(uncached, pubkey)
		}
	}

	// Resolve validators not in cache
	for chunk := range slices.Chunk(uncached, 100) {
		partial, err := beacon.GetValidatorIndexes(ctx, chunk, epoch)
		if err != nil {
			return nil, errors.Wrap(err, "Could not retrieve validator indexes")
		}
		for _, pubkey := range chunk {
			if index, ok := partial[pubkey]; ok {
				result[index] = pubkey
				cache.Validators[pubkey] = CachedIndex{
					Index: index,
					At:    time.Now(),
				}
			} else {
				cache.Validators[pubkey] = CachedIndex{
					Index: VALIDATOR_INDEX_INVALID,
					At:    time.Now(),
				}
			}
		}
	}

	SaveCache(cache)

	return result, nil
}

// ListProposerDuties returns block proposers scheduled for epoch.
// The beacon API returns at most SLOTS_PER_EPOCH duties regardless of the
// indices filter (filtering is client-side in go-eth2-client), so chunking
// inputs has no effect on response size.
func ListProposerDuties(ctx context.Context, beacon *beaconchain.BeaconChain, epoch phase0.Epoch, validators []phase0.ValidatorIndex) (map[phase0.Slot]phase0.ValidatorIndex, error) {
	duties, err := beacon.GetProposerDuties(ctx, epoch, validators)
	if err != nil {
		return nil, err
	}
	return proposerDutyMap(duties), nil
}

// proposerDutyMap projects a []*v1.ProposerDuty into a slot→validator map.
//
// Defensive nil handling: duties is a slice of pointers. A non-conforming
// JSON response or future go-eth2-client quirk could leave entries nil;
// dereferencing duty.Slot below would panic. Skip nil entries silently so
// a single bad row doesn't take the orchestrator down.
//
// Extracted from ListProposerDuties so the nil-handling has direct test
// coverage without standing up a fake beacon node.
func proposerDutyMap(duties []*v1.ProposerDuty) map[phase0.Slot]phase0.ValidatorIndex {
	result := make(map[phase0.Slot]phase0.ValidatorIndex, len(duties))
	for _, duty := range duties {
		if duty == nil {
			continue
		}
		result[duty.Slot] = phase0.ValidatorIndex(duty.ValidatorIndex)
	}
	return result
}

// blockFetcher is the narrow GetBlock surface ListEpochBlocks depends on,
// extracted so tests can inject transient errors without standing up a fake
// beacon node. *beaconchain.BeaconChain satisfies it via its GetBlock method.
type blockFetcher interface {
	GetBlock(ctx context.Context, slot phase0.Slot) (*beaconchain.Block, error)
}

// ListEpochBlocks fetches every block in [epoch.lowSlot, epoch.highSlot+4],
// where the trailing 4-slot lookahead lets cross-epoch attestation
// inclusions surface in the same call. Persistent fetch errors are
// logged at ERROR but treated as missed slots (rather than propagated)
// so the orchestrator keeps the attestation-dedup invariant intact
// across restarts.
func ListEpochBlocks(ctx context.Context, beacon *beaconchain.BeaconChain, epoch phase0.Epoch) (map[phase0.Slot]*beaconchain.Block, error) {
	return listEpochBlocks(ctx, beacon, epoch)
}

// listEpochBlocks is the testable implementation of ListEpochBlocks,
// parameterised on the blockFetcher interface so tests can inject
// scripted transient/persistent errors without a fake beacon node.
func listEpochBlocks(ctx context.Context, fetch blockFetcher, epoch phase0.Epoch) (map[phase0.Slot]*beaconchain.Block, error) {
	result := make(map[phase0.Slot]*beaconchain.Block, spec.SLOTS_PER_EPOCH)
	low := spec.EpochLowestSlot(epoch)
	high := spec.EpochHighestSlot(epoch)

	// Fetch a few slots past the epoch end so attestations included in the
	// first blocks of E+1 are visible while processing E. Without this look-
	// ahead, attestations for E's last slots would appear missed.
	lookAhead := phase0.Slot(4)

	for slot := low; slot <= high+lookAhead; slot++ {
		block, err := fetchWithRetries(ctx, fetch.GetBlock, slot, 3)
		if err != nil {
			// Treat persistent fetch errors as missed slots to keep the
			// monitor running, but log at ERROR so operators can alert on
			// repeated occurrences. The alternative (return the error and
			// crash the orchestrator) would break attestation-dedup
			// contiguity by skipping ahead on restart.
			log.Error().Err(err).Uint64("slot", uint64(slot)).Msg("failed to fetch block after retries; treating as missed")
			continue
		}
		if block == nil {
			// Genuine missed slot (GetBlock translates a 404 to (nil, nil)).
			continue
		}
		result[slot] = block
	}
	return result, nil
}

// fetchWithRetries calls fetch up to maxAttempts times, backing off between
// failures. A nil result with a nil error is treated as success (404 →
// genuinely missed slot or never-revealed payload) and is returned
// immediately.
//
// Honours ctx cancellation: any sleep is short-circuited so shutdown is
// instant rather than blocked on backoff.
func fetchWithRetries[T any](ctx context.Context, fetch func(context.Context, phase0.Slot) (*T, error), slot phase0.Slot, maxAttempts int) (*T, error) {
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		result, err := fetch(ctx, slot)
		if err == nil {
			return result, nil
		}
		lastErr = err
		if attempt == maxAttempts-1 {
			break
		}
		backoff := time.Duration(200<<attempt) * time.Millisecond
		// Use NewTimer instead of time.After so we can Stop the unfired
		// timer when ctx.Done wins the select. time.After's timer keeps
		// running until it fires naturally; a fleet-wide shutdown with
		// many slots backing off would otherwise leak ~36 timers per
		// orchestrator goroutine for up to ~800ms.
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
	return nil, lastErr
}
