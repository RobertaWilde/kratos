package federation

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

type Sender interface {
	Send(ctx context.Context, target Target, event SignedEvent) error
}

type HTTPSender struct {
	Client *http.Client
}

func NewHTTPSender(timeout time.Duration) *HTTPSender {
	if timeout <= 0 {
		timeout = DefaultRequestTimeout
	}
	return &HTTPSender{Client: &http.Client{Timeout: timeout}}
}

func (s *HTTPSender) Send(ctx context.Context, target Target, event SignedEvent) error {
	body, err := json.Marshal(event)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.Endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Kratos-Federation-Protocol", ProtocolVersion)

	client := s.Client
	if client == nil {
		client = http.DefaultClient
	}
	res, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("deliver revocation event %s to %s: %w", event.ID, target.Key, err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		data, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
		return fmt.Errorf("deliver revocation event %s to %s returned %d: %s", event.ID, target.Key, res.StatusCode, string(bytes.TrimSpace(data)))
	}
	return nil
}

type DispatchReport struct {
	Delivered int
	Retried   int
	Recovered int
}

type Dispatcher struct {
	coordinator *Coordinator
	backend     Backend
	signer      Signer
	sender      Sender
	policy      Policy
	now         func() time.Time
}

func NewDispatcher(coordinator *Coordinator, sender Sender) *Dispatcher {
	return &Dispatcher{
		coordinator: coordinator,
		backend:     coordinator.backend,
		signer:      coordinator.signer,
		sender:      sender,
		policy:      coordinator.policy,
		now:         coordinator.now,
	}
}

func (d *Dispatcher) RunOnce(ctx context.Context) (DispatchReport, error) {
	now := d.now().UTC()
	report := DispatchReport{}

	recovered, err := d.backend.RecoverStaleClaims(ctx, now.Add(-d.policy.StaleClaimAge), now)
	if err != nil {
		return report, err
	}
	report.Recovered = recovered

	deliveries, err := d.backend.DueDeliveries(ctx, now, d.policy.BatchSize)
	if err != nil {
		return report, err
	}
	for _, queued := range deliveries {
		delivery, claimed, err := d.backend.ClaimDelivery(ctx, queued.ID, now)
		if err != nil {
			return report, err
		}
		if !claimed {
			continue
		}

		event, err := d.backend.GetEvent(ctx, delivery.EventID)
		if err != nil {
			if markErr := d.backend.MarkDeliveryRetry(ctx, delivery.ID, delivery.Attempts, now.Add(d.policy.Backoff(delivery.Attempts)), err.Error(), now); markErr != nil {
				return report, markErr
			}
			report.Retried++
			continue
		}
		if d.signer == nil {
			err := ErrInvalidSignature
			if markErr := d.backend.MarkDeliveryRetry(ctx, delivery.ID, delivery.Attempts, now.Add(d.policy.Backoff(delivery.Attempts)), err.Error(), now); markErr != nil {
				return report, markErr
			}
			report.Retried++
			continue
		}
		signed, err := d.signer.Sign(event)
		if err != nil {
			if markErr := d.backend.MarkDeliveryRetry(ctx, delivery.ID, delivery.Attempts, now.Add(d.policy.Backoff(delivery.Attempts)), err.Error(), now); markErr != nil {
				return report, markErr
			}
			report.Retried++
			continue
		}

		sendCtx, cancel := context.WithTimeout(ctx, d.policy.RequestTimeout)
		err = d.sender.Send(sendCtx, Target{Key: delivery.TargetKey, Endpoint: delivery.Endpoint}, signed)
		cancel()
		if err == nil {
			if err := d.backend.MarkDeliveryDelivered(ctx, delivery.ID, d.now().UTC()); err != nil {
				return report, err
			}
			report.Delivered++
			continue
		}
		nextAttempt := d.now().UTC().Add(d.policy.Backoff(delivery.Attempts))
		if err := d.backend.MarkDeliveryRetry(ctx, delivery.ID, delivery.Attempts, nextAttempt, err.Error(), d.now().UTC()); err != nil {
			return report, err
		}
		report.Retried++
	}
	return report, nil
}

type ReconcileReport struct {
	EventsChecked        int
	DeliveriesAdded      int
	StaleClaimsRecovered int
}

type Reconciler struct {
	coordinator *Coordinator
	backend     Backend
	policy      Policy
	now         func() time.Time
}

func NewReconciler(coordinator *Coordinator) *Reconciler {
	return &Reconciler{
		coordinator: coordinator,
		backend:     coordinator.backend,
		policy:      coordinator.policy,
		now:         coordinator.now,
	}
}

func (r *Reconciler) RunOnce(ctx context.Context) (ReconcileReport, error) {
	now := r.now().UTC()
	report := ReconcileReport{}

	recovered, err := r.backend.RecoverStaleClaims(ctx, now.Add(-r.policy.StaleClaimAge), now)
	if err != nil {
		return report, err
	}
	report.StaleClaimsRecovered = recovered

	events, err := r.backend.ReconcileEvents(ctx, now.Add(-r.policy.Retention), r.policy.BatchSize*10)
	if err != nil {
		return report, err
	}
	report.EventsChecked = len(events)
	for _, event := range events {
		targets := r.coordinator.targets(ctx)
		added, err := r.backend.EnsureDeliveries(ctx, event.ID, targets, now)
		if err != nil {
			return report, err
		}
		report.DeliveriesAdded += added
	}
	return report, nil
}

type ErrorHandler func(context.Context, error)

type Worker struct {
	dispatcher *Dispatcher
	reconciler *Reconciler
	policy     Policy
	now        func() time.Time
	onError    ErrorHandler
}

func NewWorker(coordinator *Coordinator, sender Sender, onError ErrorHandler) *Worker {
	return &Worker{
		dispatcher: NewDispatcher(coordinator, sender),
		reconciler: NewReconciler(coordinator),
		policy:     coordinator.policy,
		now:        coordinator.now,
		onError:    onError,
	}
}

func (w *Worker) Run(ctx context.Context) error {
	dispatchTicker := time.NewTicker(w.policy.DispatchInterval)
	defer dispatchTicker.Stop()
	reconcileTicker := time.NewTicker(w.policy.ReconcileInterval)
	defer reconcileTicker.Stop()

	w.runDispatch(ctx)
	w.runReconcile(ctx)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-dispatchTicker.C:
			w.runDispatch(ctx)
		case <-reconcileTicker.C:
			w.runReconcile(ctx)
		}
	}
}

func (w *Worker) DispatchOnce(ctx context.Context) (DispatchReport, error) {
	return w.dispatcher.RunOnce(ctx)
}

func (w *Worker) ReconcileOnce(ctx context.Context) (ReconcileReport, error) {
	return w.reconciler.RunOnce(ctx)
}

func (w *Worker) runDispatch(ctx context.Context) {
	if _, err := w.dispatcher.RunOnce(ctx); err != nil && w.onError != nil {
		w.onError(ctx, err)
	}
}

func (w *Worker) runReconcile(ctx context.Context) {
	if _, err := w.reconciler.RunOnce(ctx); err != nil && w.onError != nil {
		w.onError(ctx, err)
	}
}
