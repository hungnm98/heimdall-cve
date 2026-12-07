package api

import (
	"net/http"

	"github.com/hungnm98/heimdall-cve/internal/model"
	"github.com/hungnm98/heimdall-cve/internal/service"
)

// ---- notification channels ----

// notificationChannelDTO never carries the webhook URL (write-only).
type notificationChannelDTO struct {
	ID                 int64    `json:"id"`
	Name               string   `json:"name"`
	Type               string   `json:"type"`
	ChannelLabel       string   `json:"channel_label"`
	Events             []string `json:"events"`
	Enabled            bool     `json:"enabled"`
	WebhookFingerprint string   `json:"webhook_fingerprint"`
	CreatedBy          string   `json:"created_by"`
	CreatedAt          string   `json:"created_at"`
	UpdatedAt          string   `json:"updated_at"`
}

func toNotificationChannel(c model.NotificationChannel) notificationChannelDTO {
	events := make([]string, 0, len(c.Events))
	for _, e := range c.Events {
		events = append(events, string(e))
	}
	return notificationChannelDTO{
		ID: c.ID, Name: c.Name, Type: c.Type, ChannelLabel: c.ChannelLabel, Events: events, Enabled: c.Enabled,
		WebhookFingerprint: c.WebhookFingerprint, CreatedBy: c.CreatedBy,
		CreatedAt: ts(c.CreatedAt), UpdatedAt: ts(c.UpdatedAt),
	}
}

type notificationChannelInputDTO struct {
	Name         string   `json:"name"`
	Type         string   `json:"type"`
	WebhookURL   string   `json:"webhook_url"`
	ChannelLabel string   `json:"channel_label"`
	Events       []string `json:"events"`
	Enabled      bool     `json:"enabled"`
}

func (in notificationChannelInputDTO) toService() service.NotificationChannelInput {
	events := make([]model.EventType, 0, len(in.Events))
	for _, e := range in.Events {
		events = append(events, model.EventType(e))
	}
	return service.NotificationChannelInput{
		Name: in.Name, Type: in.Type, WebhookURL: in.WebhookURL, ChannelLabel: in.ChannelLabel,
		Events: events, Enabled: in.Enabled,
	}
}

func (h *handler) listNotificationChannels(w http.ResponseWriter, r *http.Request) {
	cs, err := h.s.Channels.List(r.Context())
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, list(cs, "", toNotificationChannel))
}

func (h *handler) createNotificationChannel(w http.ResponseWriter, r *http.Request) {
	var in notificationChannelInputDTO
	if !decode(w, r, &in) {
		return
	}
	c, err := h.s.Channels.Create(r.Context(), actorFrom(r.Context()), in.toService())
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, toNotificationChannel(*c))
}

func (h *handler) updateNotificationChannel(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var in notificationChannelInputDTO
	if !decode(w, r, &in) {
		return
	}
	c, err := h.s.Channels.Update(r.Context(), actorFrom(r.Context()), id, in.toService())
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toNotificationChannel(*c))
}

func (h *handler) deleteNotificationChannel(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := h.s.Channels.Delete(r.Context(), actorFrom(r.Context()), id); err != nil {
		h.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *handler) testNotificationChannel(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if err := h.s.Channels.Test(r.Context(), actorFrom(r.Context()), id); err != nil {
		h.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
