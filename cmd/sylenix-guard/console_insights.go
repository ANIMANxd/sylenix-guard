// SPDX-License-Identifier: Apache-2.0
package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/ANIMANxd/sylenix-guard/internal/audit"
)

const (
	insightMaxTools    = 256
	insightMaxRules    = 128
	insightMaxRepeats  = 256
	insightMaxEvidence = 200
)

type insightCount struct {
	Key   string
	Count int
}

type insightRepeat struct {
	Session string
	Tool    string
	Denials int
	Last    string
}

type insightEvidence struct {
	Session           string
	Capability        string
	Seq               int
	Time              string
	Event             string
	Tool              string
	Decision          string
	Rule              string
	Tainted           *bool `json:"Tainted,omitempty"`
	Confidential      *bool `json:"Confidential,omitempty"`
	Kind              string
	TaintKnown        bool
	ConfidentialKnown bool
}

type insightEnforced struct {
	Total, Allowed, Blocked                 int
	Sidecar, SidecarAllowed, SidecarBlocked int
	Native, NativeAllowed, NativeBlocked    int
	MCP, MCPAllowed, MCPBlocked             int
}

type insightObserve struct {
	Total, WouldBlock, WouldAllow int
}

type insightCoverage struct {
	Records, Decisions                 int
	ApprovalRequests, ApprovalOutcomes int
	Ingest, Discovery, Other           int
}

type insightFlags struct {
	TaintRecorded, TaintTrue               int
	ConfidentialRecorded, ConfidentialTrue int
}

type insightApprovals struct {
	Requests, Outcomes int
}

type insightLimits struct {
	Tools, Rules, Repeated, Evidence int
}

type insightResult struct {
	Records   int
	Decisions int
	Enforced  insightEnforced
	Observe   insightObserve
	Coverage  insightCoverage
	Flags     insightFlags
	Approvals insightApprovals
	First     string
	Last      string

	TopBlockedTools      []insightCount
	TopBlockedRules      []insightCount
	TopWouldBlockTools   []insightCount
	TopWouldBlockRules   []insightCount
	BlockedToolGroups    int
	BlockedRuleGroups    int
	WouldBlockToolGroups int
	WouldBlockRuleGroups int
	RepeatedDenials      []insightRepeat
	Evidence             []insightEvidence
	EvidenceTotal        int
	ToolsLimited         bool
	RulesLimited         bool
	WouldToolsLimited    bool
	WouldRulesLimited    bool
	RepeatedLimited      bool
	EvidenceLimited      bool
	Limited              bool
	Limits               insightLimits
}

type insightRepeatKey struct {
	Session string
	Tool    string
}

type insightScan struct {
	outcome, flag, tool, rule, session string

	res          insightResult
	blockedTools map[string]int
	blockedRules map[string]int
	wouldTools   map[string]int
	wouldRules   map[string]int
	repeats      map[insightRepeatKey]*insightRepeat

	evidenceRing  []insightEvidence
	evidenceNext  int
	evidenceTotal int
}

func validInsightFilterValue(value string) bool {
	if len(value) > 160 || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func newInsightScan(r *http.Request) (*insightScan, error) {
	outcome := r.Header.Get("X-Outcome")
	switch outcome {
	case "", "review", "allow", "deny", "would block", "observe":
	default:
		return nil, errors.New("invalid outcome")
	}
	flag := r.Header.Get("X-Insight-Flag")
	switch flag {
	case "", "tainted", "confidential":
	default:
		return nil, errors.New("invalid flag")
	}
	tool := r.Header.Get("X-Insight-Tool")
	rule := r.Header.Get("X-Insight-Rule")
	session := r.Header.Get("X-Insight-Session")
	if !validInsightFilterValue(tool) || !validInsightFilterValue(rule) {
		return nil, errors.New("invalid filter")
	}
	if session != "" && !sessionLabel.MatchString(session) {
		return nil, errors.New("invalid session")
	}
	return &insightScan{
		outcome:      outcome,
		flag:         flag,
		tool:         tool,
		rule:         rule,
		session:      session,
		blockedTools: map[string]int{},
		blockedRules: map[string]int{},
		wouldTools:   map[string]int{},
		wouldRules:   map[string]int{},
		repeats:      map[insightRepeatKey]*insightRepeat{},
	}, nil
}

func addInsightCount(counts map[string]int, key string, limit int, groups *int, limited *bool) {
	if _, ok := counts[key]; ok {
		counts[key]++
		return
	}
	*groups++
	if len(counts) >= limit {
		*limited = true
		return
	}
	counts[key] = 1
}

func (ins *insightScan) addDenial(e consoleEvent) {
	if e.Session == "" {
		return
	}
	key := insightRepeatKey{Session: e.Session, Tool: e.Tool}
	if row := ins.repeats[key]; row != nil {
		row.Denials++
		row.Last = e.Time
		return
	}
	if len(ins.repeats) >= insightMaxRepeats {
		ins.res.RepeatedLimited = true
		return
	}
	ins.repeats[key] = &insightRepeat{Session: e.Session, Tool: e.Tool, Denials: 1, Last: e.Time}
}

func (ins *insightScan) visit(rec audit.Record, e consoleEvent, taintKnown, confidentialKnown bool) {
	if e.Time != "" {
		if ins.res.First == "" {
			ins.res.First = e.Time
		}
		ins.res.Last = e.Time
	}
	event, _ := rec["event"].(string)
	decision, _ := rec["decision"].(string)
	kind, outcome := "", ""
	switch event {
	case "check":
		if decision == "allow" || decision == "deny" {
			if agent, _ := rec["agent_id"].(string); strings.HasPrefix(agent, "native-") {
				kind, outcome = "native", decision
			} else {
				kind, outcome = "sidecar", decision
			}
		}
	case "allow":
		if decision == "" || decision == "allow" {
			kind, outcome = "mcp", "allow"
		}
	case "block":
		kind, outcome = "mcp", "deny"
	case "observe":
		if wouldBlock, ok := rec["would_block"].(bool); ok {
			kind = "observe"
			if wouldBlock {
				outcome = "would block"
			} else {
				outcome = "observe"
			}
		}
	}
	if kind == "" {
		switch event {
		case "approval_requested":
			ins.res.Coverage.ApprovalRequests++
			ins.res.Approvals.Requests++
		case "approval":
			ins.res.Coverage.ApprovalOutcomes++
			ins.res.Approvals.Outcomes++
		case "ingest":
			ins.res.Coverage.Ingest++
		case "tool_pinned", "tool_quarantined", "tool_listed":
			ins.res.Coverage.Discovery++
		default:
			ins.res.Coverage.Other++
		}
		return
	}
	ins.res.Decisions++
	ins.res.Coverage.Decisions++
	if taintKnown {
		ins.res.Flags.TaintRecorded++
		if e.Tainted {
			ins.res.Flags.TaintTrue++
		}
	}
	if confidentialKnown {
		ins.res.Flags.ConfidentialRecorded++
		if e.Confidential {
			ins.res.Flags.ConfidentialTrue++
		}
	}
	switch kind {
	case "sidecar":
		ins.res.Enforced.Total++
		ins.res.Enforced.Sidecar++
		if outcome == "allow" {
			ins.res.Enforced.Allowed++
			ins.res.Enforced.SidecarAllowed++
		} else {
			ins.res.Enforced.Blocked++
			ins.res.Enforced.SidecarBlocked++
		}
	case "native":
		ins.res.Enforced.Total++
		ins.res.Enforced.Native++
		if outcome == "allow" {
			ins.res.Enforced.Allowed++
			ins.res.Enforced.NativeAllowed++
		} else {
			ins.res.Enforced.Blocked++
			ins.res.Enforced.NativeBlocked++
		}
	case "mcp":
		ins.res.Enforced.Total++
		ins.res.Enforced.MCP++
		if outcome == "allow" {
			ins.res.Enforced.Allowed++
			ins.res.Enforced.MCPAllowed++
		} else {
			ins.res.Enforced.Blocked++
			ins.res.Enforced.MCPBlocked++
		}
	case "observe":
		ins.res.Observe.Total++
		if outcome == "would block" {
			ins.res.Observe.WouldBlock++
		} else {
			ins.res.Observe.WouldAllow++
		}
	}
	if (kind == "sidecar" || kind == "native" || kind == "mcp") && outcome == "deny" {
		addInsightCount(ins.blockedTools, e.Tool, insightMaxTools, &ins.res.BlockedToolGroups, &ins.res.ToolsLimited)
		addInsightCount(ins.blockedRules, e.Rule, insightMaxRules, &ins.res.BlockedRuleGroups, &ins.res.RulesLimited)
		ins.addDenial(e)
	}
	if kind == "observe" && outcome == "would block" {
		addInsightCount(ins.wouldTools, e.Tool, insightMaxTools, &ins.res.WouldBlockToolGroups, &ins.res.WouldToolsLimited)
		addInsightCount(ins.wouldRules, e.Rule, insightMaxRules, &ins.res.WouldBlockRuleGroups, &ins.res.WouldRulesLimited)
	}
	if ins.matches(outcome, e, taintKnown, confidentialKnown) {
		ins.evidenceTotal++
		ev := insightEvidence{
			Session: e.Session, Capability: e.Capability, Seq: e.Seq, Time: e.Time,
			Event: e.Event, Tool: e.Tool, Decision: e.Decision, Rule: e.Rule,
			Kind: kind, TaintKnown: taintKnown, ConfidentialKnown: confidentialKnown,
		}
		if taintKnown {
			value := e.Tainted
			ev.Tainted = &value
		}
		if confidentialKnown {
			value := e.Confidential
			ev.Confidential = &value
		}
		if len(ins.evidenceRing) < insightMaxEvidence {
			ins.evidenceRing = append(ins.evidenceRing, ev)
		} else {
			ins.evidenceRing[ins.evidenceNext] = ev
			ins.evidenceNext = (ins.evidenceNext + 1) % insightMaxEvidence
		}
	}
}

func (ins *insightScan) matches(outcome string, e consoleEvent, taintKnown, confidentialKnown bool) bool {
	switch ins.outcome {
	case "":
	case "review":
		if outcome != "deny" && outcome != "would block" {
			return false
		}
	case "allow", "deny", "would block", "observe":
		if outcome != ins.outcome {
			return false
		}
	default:
		return false
	}
	if ins.tool != "" && e.Tool != ins.tool {
		return false
	}
	if ins.rule != "" && e.Rule != ins.rule {
		return false
	}
	if ins.session != "" && e.Session != ins.session {
		return false
	}
	switch ins.flag {
	case "":
	case "tainted":
		if !taintKnown || !e.Tainted {
			return false
		}
	case "confidential":
		if !confidentialKnown || !e.Confidential {
			return false
		}
	default:
		return false
	}
	return true
}

func sortedInsightCounts(counts map[string]int) []insightCount {
	list := make([]insightCount, 0, len(counts))
	for key, count := range counts {
		list = append(list, insightCount{Key: key, Count: count})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Count != list[j].Count {
			return list[i].Count > list[j].Count
		}
		return list[i].Key < list[j].Key
	})
	return list
}

func (ins *insightScan) orderedEvidence() []insightEvidence {
	n := len(ins.evidenceRing)
	out := make([]insightEvidence, 0, n)
	if n < insightMaxEvidence {
		for i := n - 1; i >= 0; i-- {
			out = append(out, ins.evidenceRing[i])
		}
		return out
	}
	for i := 0; i < insightMaxEvidence; i++ {
		idx := (ins.evidenceNext - 1 - i + insightMaxEvidence) % insightMaxEvidence
		out = append(out, ins.evidenceRing[idx])
	}
	return out
}

func (ins *insightScan) result(count int) ([]byte, error) {
	res := ins.res
	res.Records = count
	res.Coverage.Records = count
	res.TopBlockedTools = sortedInsightCounts(ins.blockedTools)
	res.TopBlockedRules = sortedInsightCounts(ins.blockedRules)
	res.TopWouldBlockTools = sortedInsightCounts(ins.wouldTools)
	res.TopWouldBlockRules = sortedInsightCounts(ins.wouldRules)
	repeated := make([]insightRepeat, 0, len(ins.repeats))
	for _, row := range ins.repeats {
		if row.Denials >= 2 {
			repeated = append(repeated, *row)
		}
	}
	sort.Slice(repeated, func(i, j int) bool {
		if repeated[i].Denials != repeated[j].Denials {
			return repeated[i].Denials > repeated[j].Denials
		}
		if repeated[i].Last != repeated[j].Last {
			return repeated[i].Last > repeated[j].Last
		}
		if repeated[i].Session != repeated[j].Session {
			return repeated[i].Session < repeated[j].Session
		}
		return repeated[i].Tool < repeated[j].Tool
	})
	res.RepeatedDenials = repeated
	res.Evidence = ins.orderedEvidence()
	res.EvidenceTotal = ins.evidenceTotal
	res.EvidenceLimited = ins.evidenceTotal > len(res.Evidence)
	res.Limited = res.ToolsLimited || res.RulesLimited || res.WouldToolsLimited || res.WouldRulesLimited || res.RepeatedLimited || res.EvidenceLimited
	res.Limits = insightLimits{Tools: insightMaxTools, Rules: insightMaxRules, Repeated: insightMaxRepeats, Evidence: insightMaxEvidence}
	return json.Marshal(res)
}
