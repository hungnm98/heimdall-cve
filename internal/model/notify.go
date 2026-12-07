package model

import "time"

// EventType names a notification event.
type EventType string

const (
	EventScanSummary      EventType = "scan.summary"
	EventFindingNew       EventType = "finding.new"
	EventFindingSLABreach EventType = "finding.sla_breached"
	EventRuntimeEOLSoon   EventType = "runtime.eol_soon"
	EventAgentMessage     EventType = "agent.message" // sent by an AI agent through MCP
)

// EventTypes lists every event type.
var EventTypes = []EventType{EventScanSummary, EventFindingNew, EventFindingSLABreach, EventRuntimeEOLSoon, EventAgentMessage}

// NotificationChannel is a notifier managed in the web UI (config-file
// notifiers are not stored). Its webhook URL is a sealed secret (SecretID).
type NotificationChannel struct {
	ID                 int64
	Name               string // unique, also against config-file notifier names
	Type               string // "slack-webhook"
	SecretID           int64  // sealed webhook URL in the secret store
	WebhookFingerprint string // secret.Fingerprint of the URL
	ChannelLabel       string // display only, e.g. "#security"
	Events             []EventType
	Enabled            bool
	CreatedBy          string
	CreatedAt          time.Time
	UpdatedAt          time.Time
}

// Wants reports whether the channel subscribes to t (no events = all).
func (c NotificationChannel) Wants(t EventType) bool {
	if len(c.Events) == 0 {
		return true
	}
	for _, e := range c.Events {
		if e == t {
			return true
		}
	}
	return false
}

// NotificationEvent is what notifiers render and deliver.
type NotificationEvent struct {
	Type     EventType
	Title    string
	Body     string
	Severity Severity
	Run      *ScanRun
	Diff     *Diff
	Findings []Finding
	Links    []string
	Channel  string // optional routing override
}
