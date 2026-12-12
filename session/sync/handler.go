// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package sessionsync

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/gofrs/uuid"
	"github.com/ory/x/httprouterx"
	"github.com/ory/x/logrusx"

	"github.com/ory/kratos/identity"
	"github.com/ory/kratos/session"
)

const (
	RoutePrefix = "/sessions/sync"
	RouteState  = "/sessions/sync/state"
	RouteEvents = "/sessions/sync/events"
	RouteClient = "/sessions/sync/client.js"
)

//go:embed client.js
var clientJavaScript []byte

type SessionValidator interface {
	FetchFromRequest(context.Context, *http.Request, session.Expandables, identity.Expandables) (*session.Session, error)
	SessionActiveForRequest(context.Context, *http.Request) error
}

type StateResponse struct {
	Active     bool      `json:"active"`
	IdentityID uuid.UUID `json:"identity_id,omitempty"`
	SessionID  uuid.UUID `json:"session_id,omitempty"`
	Epoch      uint64    `json:"epoch"`
	ServerTime time.Time `json:"server_time"`
	Reason     string    `json:"reason,omitempty"`
	Degraded   bool      `json:"degraded,omitempty"`
}

type Handler struct {
	validator SessionValidator
	hub       *Hub
	now       func() time.Time
	logger    *logrusx.Logger
}

func NewHandler(validator SessionValidator, hub *Hub, logger ...*logrusx.Logger) *Handler {
	if hub == nil {
		hub = NewHub()
	}
	return &Handler{
		validator: validator,
		hub:       hub,
		now:       func() time.Time { return time.Now().UTC() },
		logger:    firstLogger(logger),
	}
}

func firstLogger(loggers []*logrusx.Logger) *logrusx.Logger {
	if len(loggers) > 0 {
		return loggers[0]
	}
	return nil
}

func (h *Handler) Hub() *Hub { return h.hub }

func (h *Handler) RegisterPublicRoutes(router *httprouterx.RouterPublic) {
	router.GET(RouteState, h.state)
	router.GET(RouteEvents, h.events)
	router.GET(RouteClient, h.client)
}

func (h *Handler) client(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(clientJavaScript)
}

func (h *Handler) state(w http.ResponseWriter, r *http.Request) {
	current, err := h.validator.FetchFromRequest(r.Context(), r, session.ExpandNothing, identity.ExpandNothing)
	if err != nil {
		h.writeValidationError(w, r, err)
		return
	}

	writeJSON(w, http.StatusOK, StateResponse{
		Active:     true,
		IdentityID: current.IdentityID,
		SessionID:  current.ID,
		Epoch:      h.hub.Epoch(current.IdentityID),
		ServerTime: h.now(),
	})
}

func (h *Handler) events(w http.ResponseWriter, r *http.Request) {
	current, err := h.validator.FetchFromRequest(r.Context(), r, session.ExpandNothing, identity.ExpandNothing)
	if err != nil {
		h.writeValidationError(w, r, err)
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "streaming is not supported"})
		return
	}

	events, cancel := h.hub.Subscribe(current.IdentityID)
	defer cancel()

	if err := h.validator.SessionActiveForRequest(r.Context(), r); err != nil {
		writeSSEEvent(w, flusher, "revoked", Notice{
			IdentityID: current.IdentityID,
			Epoch:      h.hub.Epoch(current.IdentityID),
			Reason:     "session_inactive",
			At:         h.now(),
		})
		return
	}

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	writeSSEEvent(w, flusher, "state", StateResponse{
		Active:     true,
		IdentityID: current.IdentityID,
		SessionID:  current.ID,
		Epoch:      h.hub.Epoch(current.IdentityID),
		ServerTime: h.now(),
	})

	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case notice := <-events:
			writeSSEEvent(w, flusher, "revoked", notice)
			return
		case <-heartbeat.C:
			_, _ = fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

func (h *Handler) writeValidationError(w http.ResponseWriter, r *http.Request, err error) {
	var inactive *session.ErrNoActiveSessionFound
	if errors.As(err, &inactive) {
		writeJSON(w, http.StatusUnauthorized, StateResponse{
			Active:     false,
			ServerTime: h.now(),
			Reason:     "session_inactive",
		})
		return
	}

	h.validatorError(r, err)
	writeJSON(w, http.StatusServiceUnavailable, StateResponse{
		Active:     false,
		ServerTime: h.now(),
		Degraded:   true,
		Reason:     "session_state_unavailable",
	})
}

func (h *Handler) validatorError(r *http.Request, err error) {
	if h.logger == nil {
		return
	}
	h.logger.WithRequest(r).WithError(err).Warn("Session sync validation temporarily failed")
}

func writeSSEEvent(w http.ResponseWriter, flusher http.Flusher, event string, payload any) {
	body, err := json.Marshal(payload)
	if err != nil {
		return
	}
	_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, body)
	flusher.Flush()
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
