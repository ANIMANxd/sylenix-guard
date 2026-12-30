// SPDX-License-Identifier: Apache-2.0
package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"sort"
	"strconv"
)

const explorerPageSize = 100
const maxSessionIndex = 4096

var sessionLabel = regexp.MustCompile(`^[0-9a-f]{20}$`)

type sessionSummary struct {
	ID                                         string
	First, Last                                string
	FirstSeq, LastSeq                          int
	Events, Allowed, Blocked, Shadow, Observed int
	TaintAt, ConfidentialAt                    int
	LastTool                                   string
}
type traceRow struct {
	consoleEvent
	TaintChange, ConfidentialChange bool
}
type explorerScan struct {
	approvals                               approvalLog
	insights                                *insightScan
	id, filter                              string
	offset, total, target                   int
	limited                                 bool
	index                                   map[string]*sessionSummary
	detail                                  []traceRow
	prior                                   consoleEvent
	priorTaintKnown, priorConfidentialKnown bool
}

func newExplorerScan(r *http.Request) (*explorerScan, error) {
	id := r.Header.Get("X-Explore")
	if id == "" {
		return nil, nil
	}
	page, err := strconv.Atoi(r.Header.Get("X-Page"))
	if err != nil || page < 0 || page > 10000000 {
		return nil, errors.New("invalid page")
	}
	if id == "insights" {
		ins, err := newInsightScan(r)
		if err != nil {
			return nil, err
		}
		return &explorerScan{id: id, insights: ins}, nil
	}
	if id != "approvals" && id != "index" && id != "unassigned" && !sessionLabel.MatchString(id) {
		return nil, errors.New("invalid session")
	}
	filter := r.Header.Get("X-Outcome")
	switch filter {
	case "", "allow", "deny", "would block", "observe", "ingest", "changes":
	default:
		return nil, errors.New("invalid outcome")
	}
	target := 0
	if raw := r.Header.Get("X-Event"); raw != "" {
		target, err = strconv.Atoi(raw)
		if err != nil || target < 1 || page != 0 || filter != "" || id == "index" || id == "approvals" {
			return nil, errors.New("invalid event selection")
		}
	}
	return &explorerScan{id: id, target: target, filter: filter, offset: page * explorerPageSize, index: map[string]*sessionSummary{}, detail: []traceRow{}}, nil
}
func (x *explorerScan) visit(e consoleEvent, taintKnown, confidentialKnown bool) {
	id := e.Session
	if id == "" {

		id = "unassigned"
	}
	if x.id != "index" && x.id != id {
		return
	}
	s := x.index[id]
	if s == nil {
		if len(x.index) >= maxSessionIndex {
			x.limited = true
			return
		}
		s = &sessionSummary{ID: id, First: e.Time, FirstSeq: e.Seq}
		x.index[id] = s
	}
	s.Last = e.Time
	s.LastSeq = e.Seq
	s.Events++
	if e.Tool != "" {
		s.LastTool = e.Tool
	}
	switch e.Decision {
	case "deny":
		s.Blocked++
	case "allow":
		s.Allowed++
	case "would block":
		s.Shadow++
	case "observe":
		s.Observed++
	}
	if e.Tainted && s.TaintAt == 0 {
		s.TaintAt = e.Seq
	}
	if e.Confidential && s.ConfidentialAt == 0 {
		s.ConfidentialAt = e.Seq
	}
	if x.id == "index" {
		return
	}
	known := x.prior.Seq != 0 && e.Session != ""
	row := traceRow{e, known && x.priorTaintKnown && e.Tainted && !x.prior.Tainted, known && x.priorConfidentialKnown && e.Confidential && !x.prior.Confidential}
	x.prior = e
	x.priorTaintKnown, x.priorConfidentialKnown = taintKnown, confidentialKnown
	switch x.filter {
	case "":
	case "changes":
		if !row.TaintChange && !row.ConfidentialChange {
			return
		}
	case "ingest":
		if e.Event != "ingest" {
			return
		}
	default:
		if e.Decision != x.filter {
			return
		}
	}
	// Keep only one page while locating a selected event in the verified stream.
	if x.target > 0 {
		if x.total%explorerPageSize == 0 {
			x.offset = x.total
			x.detail = x.detail[:0]
		}
		if e.Seq == x.target {
			x.target = 0
		}
	}
	if x.total >= x.offset && len(x.detail) < explorerPageSize {
		x.detail = append(x.detail, row)
	}
	x.total++
}
func (x *explorerScan) result(count int) ([]byte, error) {
	if x.target > 0 {
		return nil, errors.New("selected event unavailable")
	}
	list := make([]*sessionSummary, 0, len(x.index))
	for _, s := range x.index {
		list = append(list, s)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].LastSeq > list[j].LastSeq })
	return json.Marshal(map[string]any{"count": count, "sessions": list, "limited": x.limited, "events": x.detail, "total": x.total, "pageSize": explorerPageSize, "page": x.offset / explorerPageSize})
}
