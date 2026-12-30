// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/ANIMANxd/sylenix-guard/internal/engine"
	"github.com/ANIMANxd/sylenix-guard/internal/policy"
)

type simulationStep struct {
	Tool      string
	Arguments map[string]any
	Ingest    bool
}
type simulationResult struct {
	Decision, Rule, Reason                  string
	Tainted, Confidential, Ingested, Mapped bool
}

// A fresh engine for each run. No dispatch, audit writer or approver.
func simulateDraft(data []byte) ([]byte, error) {
	var in struct {
		Policy, Server, Approval string
		Tainted, Confidential    bool
		Steps                    []simulationStep
	}
	invalid := errors.New("invalid simulation")
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if !json.Valid(data) || hasDuplicateKeys(data) || d.Decode(&in) != nil || len(in.Steps) < 1 || len(in.Steps) > 32 || len(in.Policy) > 256<<10 || in.Server == "" {
		return nil, invalid
	}
	raw, err := normalizeDraft([]byte(in.Policy))
	if err != nil {
		return nil, invalid
	}
	pol, err := policy.Parse(raw)
	if err != nil || pol.Approval == "dialog" {
		return nil, invalid
	}
	srv, ok := pol.Servers[in.Server]
	if !ok {
		return nil, invalid
	}
	cfg := sidecarConfig(pol, srv)
	switch in.Approval {
	case "":
	case "deny":
		cfg.Approval = "deny"
	case "webhook":
		if cfg.Approval != "webhook" {
			return nil, invalid
		}
	default:
		return nil, invalid
	}
	eng := engine.New(cfg, time.Now)
	if err = eng.SetSessionState("preview", "preview", in.Tainted || in.Confidential, in.Confidential); err != nil {
		return nil, invalid
	}
	out := []simulationResult{}
	for _, step := range in.Steps {
		if strings.TrimSpace(step.Tool) == "" || len(step.Tool) > 160 || step.Arguments == nil {
			return nil, invalid
		}
		dec, err := eng.Check(engine.Request{Server: in.Server, AgentID: "preview", SessionID: "preview", Tool: step.Tool, Arguments: step.Arguments})
		if err != nil {
			return nil, invalid
		}
		_, mapped := cfg.Tools[step.Tool]
		r := simulationResult{Decision: dec.Outcome.String(), Rule: dec.Rule, Reason: dec.Reason, Tainted: dec.Tainted, Confidential: dec.Confidential, Mapped: mapped}
		if step.Ingest && dec.Outcome == engine.Allow {
			st, err := eng.Ingest(engine.Result{Server: in.Server, AgentID: "preview", SessionID: "preview", Tool: step.Tool})
			if err != nil {
				return nil, invalid
			}
			r.Ingested = true
			r.Tainted, r.Confidential = st.Tainted, st.Confidential
		}
		out = append(out, r)
	}
	return json.Marshal(out)
}

type approvalEntry struct {
	consoleEvent
	Status, Channel, Requested string
	Start                      int
	ref                        string
}
type approvalLog struct {
	Items   []approvalEntry
	Limited bool
	next    int
	open    map[string]int
}

// Keep a bounded window ordered by the latest event. Correlation values
// never leave the server. Missing outcomes are not evidence of a live request.
func (a *approvalLog) visit(e consoleEvent, ref, channel string) {
	status := ""
	switch {
	case e.Event == "approval_requested":
		status = "Unresolved"
	case e.Event == "approval" && (e.Decision == "once" || e.Decision == "grant"), e.Event == "check" && e.Rule == "APPROVAL_GRANTED" && e.Decision == "allow":
		status = "Granted"
	case e.Event == "approval" && e.Decision == "deny", e.Event == "check" && e.Rule == "APPROVAL_DENIED" && e.Decision == "deny":
		status = "Denied"
	default:
		return
	}
	if channel != "webhook" && channel != "dialog" && channel != "deny" {
		channel = ""
	}
	if ref == "…" {
		ref = ""
	}
	row := approvalEntry{consoleEvent: e, Status: status, Channel: channel, ref: ref}
	if a.open == nil {
		a.open = map[string]int{}
	}
	if status == "Unresolved" {
		row.Start, row.Requested = e.Seq, e.Time
	} else if i, ok := a.open[ref]; ok {
		prev := a.Items[i]
		if prev.Tool == e.Tool && prev.Session == e.Session {
			row.Start, row.Requested, row.Channel = prev.Start, prev.Requested, prev.Channel
			delete(a.open, ref)
			a.Items[i] = row
			return
		}
	}
	i := len(a.Items)
	if i < 500 {
		a.Items = append(a.Items, row)
	} else {
		a.Limited = true
		i = a.next
		a.next = (i + 1) % 500
		if old := a.Items[i]; old.Status == "Unresolved" && a.open[old.ref] == i {
			delete(a.open, old.ref)
		}
		a.Items[i] = row
	}
	if status == "Unresolved" && ref != "" {
		a.open[ref] = i
	}
}
