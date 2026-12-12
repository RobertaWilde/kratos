// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package sessionsync

import (
	"sync"
	"time"

	"github.com/gofrs/uuid"
)

// Notice is a durable-in-process notification that an identity's sessions were
// revoked. The database and federation outbox remain the source of truth; the
// hub only delivers the low-latency signal to open browser tabs.
type Notice struct {
	IdentityID uuid.UUID `json:"identity_id"`
	Epoch      uint64    `json:"epoch"`
	Reason     string    `json:"reason"`
	At         time.Time `json:"at"`
}

type hubSubscription struct {
	channel chan Notice
}

// Hub fans revocation notices out to the SSE connections of one Kratos
// process. A multi-replica deployment uses the polling endpoint and the
// federation reconciliation path so that a notification lost between
// process-local hubs is still recovered.
type Hub struct {
	mu          sync.RWMutex
	epochs      map[uuid.UUID]uint64
	subscribers map[uuid.UUID]map[*hubSubscription]struct{}
}

func NewHub() *Hub {
	return &Hub{
		epochs:      make(map[uuid.UUID]uint64),
		subscribers: make(map[uuid.UUID]map[*hubSubscription]struct{}),
	}
}

func (h *Hub) Epoch(identityID uuid.UUID) uint64 {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.epochs[identityID]
}

func (h *Hub) Revoke(identityID uuid.UUID, reason string) Notice {
	now := time.Now().UTC()

	h.mu.Lock()
	h.epochs[identityID]++
	notice := Notice{
		IdentityID: identityID,
		Epoch:      h.epochs[identityID],
		Reason:     reason,
		At:         now,
	}
	subscriptions := make([]chan Notice, 0, len(h.subscribers[identityID]))
	for subscription := range h.subscribers[identityID] {
		subscriptions = append(subscriptions, subscription.channel)
	}
	h.mu.Unlock()

	for _, channel := range subscriptions {
		select {
		case channel <- notice:
		default:
		}
	}
	return notice
}

func (h *Hub) Subscribe(identityID uuid.UUID) (<-chan Notice, func()) {
	sub := &hubSubscription{channel: make(chan Notice, 128)}

	h.mu.Lock()
	if h.subscribers[identityID] == nil {
		h.subscribers[identityID] = make(map[*hubSubscription]struct{})
	}
	h.subscribers[identityID][sub] = struct{}{}
	h.mu.Unlock()

	cancel := func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if subscriptions, ok := h.subscribers[identityID]; ok {
			delete(subscriptions, sub)
			if len(subscriptions) == 0 {
				delete(h.subscribers, identityID)
			}
		}
	}

	return sub.channel, cancel
}
