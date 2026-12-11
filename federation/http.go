package federation

import (
	"encoding/json"
	"errors"
	"net/http"
)

const RouteRevocationEvents = "/federation/v1/revocation/events"

type Handler struct {
	coordinator *Coordinator
}

func NewHandler(coordinator *Coordinator) *Handler {
	return &Handler{coordinator: coordinator}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	decoder := json.NewDecoder(r.Body)
	var signed SignedEvent
	if err := decoder.Decode(&signed); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid revocation event JSON")
		return
	}

	outcome, err := h.coordinator.ApplyRemote(r.Context(), signed)
	if err != nil {
		switch {
		case errors.Is(err, ErrInvalidSignature):
			writeJSONError(w, http.StatusUnauthorized, "invalid revocation signature")
		case errors.Is(err, ErrInvalidEvent):
			writeJSONError(w, http.StatusBadRequest, err.Error())
		default:
			writeJSONError(w, http.StatusInternalServerError, "failed to apply revocation event")
		}
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":           "accepted",
		"event_id":         outcome.EventID,
		"epoch":            outcome.Epoch,
		"duplicate":        outcome.Duplicate,
		"stale":            outcome.Stale,
		"revoked_sessions": outcome.RevokedSessions,
	})
}

func writeJSONError(w http.ResponseWriter, status int, reason string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": reason})
}

var _ http.Handler = (*Handler)(nil)
