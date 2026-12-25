// SPDX-License-Identifier: Apache-2.0

// Package observe records shadow decisions without blocking live calls.
package observe

import (
	"sort"

	"github.com/ANIMANxd/sylenix-guard/internal/audit"
	"github.com/ANIMANxd/sylenix-guard/internal/engine"
)

// Recorder appends one privacy-preserving observation per evaluated call.
type Recorder struct {
	Audit *audit.Writer
}

// Record never writes argument values, raw paths, hosts or tool output.
func (r *Recorder) Record(obs engine.Observation) {
	if r == nil || r.Audit == nil {
		return
	}
	classes := append([]string(nil), obs.Classes...)
	sort.Strings(classes)
	keys := append([]string(nil), obs.ArgKeys...)
	sort.Strings(keys)
	_ = r.Audit.Write(audit.Record{
		"event":         "observe",
		"tainted":       obs.Tainted,
		"confidential":  obs.Confidential,
		"mode":          "observe",
		"agent_id":      obs.AgentID,
		"session_id":    obs.SessionID,
		"server":        obs.Server,
		"tool":          obs.Tool,
		"would_block":   obs.WouldBlock,
		"would_taint":   obs.WouldTaint,
		"would_rule":    obs.WouldRule,
		"classes":       classes,
		"arg_keys":      keys,
		"dir_bucket":    obs.DirBucket,
		"dest_category": obs.DestCategory,
	})
}
