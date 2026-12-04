// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package scim

import (
	"fmt"
)

// Action is the scheduling decision for one entry.
type Action string

const (
	// ActionProcess runs the entry through reference checks and the applier.
	ActionProcess Action = "process"
	// ActionSkipApplied leaves an already applied entry untouched (resume).
	ActionSkipApplied Action = "skip_applied"
	// ActionSkipParked leaves a failed entry that is not retry-eligible.
	ActionSkipParked Action = "skip_parked"
	// ActionDedupe marks an entry whose dedup key was already scheduled in
	// the same batch (defensive; ingestion collapses intra-batch duplicates).
	ActionDedupe Action = "dedupe"
)

// Decision is the pure scheduling result for one entry.
type Decision struct {
	Entry  *Entry
	Seq    int
	Key    string
	Action Action
	Reason string
}

// Plan is the ordered schedule for a batch.
type Plan struct {
	Decisions []Decision
}

// BuildPlan is the scheduling core of the sync engine. It is intentionally pure:
// it performs no storage I/O and no identity writes, so the scheduling
// overhead of a 50k-entry batch can be measured independently of storage.
//
// Entries are expected in Seq order (the Store contract orders them). The
// planner:
//   - rejects entries whose status is outside pending/applied/failed;
//   - skips applied entries (resume without re-applying);
//   - (re)queues pending entries and retry-eligible failed entries;
//   - parks failed entries whose category is non-retryable or budget exhausted;
//   - detects duplicate dedup keys inside the batch.
func BuildPlan(batch *Batch, entries []*Entry, policy RetryPolicy) (*Plan, error) {
	plan := &Plan{Decisions: make([]Decision, 0, len(entries))}
	seenKeys := make(map[string]struct{}, len(entries))

	for _, entry := range entries {
		if entry == nil {
			return nil, fmt.Errorf("%w: nil entry in batch", ErrInvalidEntry)
		}
		if !entry.Status.Valid() {
			return nil, fmt.Errorf("%w: entry %s has illegal status %q", ErrIllegalTransition, entry.ID, entry.Status)
		}

		decision := Decision{Entry: entry, Seq: entry.Seq, Key: entry.DedupKey}

		if entry.DedupKey != "" {
			if _, duplicated := seenKeys[entry.DedupKey]; duplicated {
				decision.Action = ActionDedupe
				decision.Reason = "duplicate dedup key within batch"
				plan.Decisions = append(plan.Decisions, decision)
				continue
			}
			seenKeys[entry.DedupKey] = struct{}{}
		}

		switch entry.Status {
		case StatusApplied:
			decision.Action = ActionSkipApplied
			decision.Reason = "already applied"
		case StatusPending:
			decision.Action = ActionProcess
			decision.Reason = "pending"
		case StatusFailed:
			if policy.ShouldRetry(entry) {
				decision.Action = ActionProcess
				decision.Reason = "failed but retry-eligible"
			} else {
				decision.Action = ActionSkipParked
				decision.Reason = "failed and not retry-eligible (category or attempt budget)"
			}
		}

		plan.Decisions = append(plan.Decisions, decision)
	}

	return plan, nil
}

// Counts returns the number of decisions per action.
func (p *Plan) Counts() map[Action]int {
	counts := make(map[Action]int, len(p.Decisions))
	for _, decision := range p.Decisions {
		counts[decision.Action]++
	}
	return counts
}
