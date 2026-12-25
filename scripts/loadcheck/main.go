// SPDX-License-Identifier: Apache-2.0

// Run go run ./scripts/loadcheck for Engine.Check. For HTTP use -port with
// a dedicated loopback sidecar running templates/support-crm-agent.yaml
// in enforce mode with --approve deny and a temporary --state-dir.
// Each worker represents one agent, with one outstanding request at a time.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/ANIMANxd/sylenix-guard/internal/engine"
)

const server = "support-crm-agent"

var origin = time.Now()
var tick = func() time.Duration { return time.Since(origin) }

func main() {
	port := flag.Int("port", 0, "dedicated local sidecar port, zero for in-process checks")
	agents := flag.Int("agents", 1, "concurrent agents")
	n := flag.Int("n", 10000, "approximate total checks, rounded up to complete pairs per agent")
	flag.Parse()
	if *agents < 1 || *agents > 256 || *n < 1 || *n > 10000000 || *port < 0 || *port > 65535 {
		log.Fatal("expected 1..256 agents, 1..10000000 checks and port 0..65535")
	}
	e := engine.New(engine.Config{Approval: "deny", SensitivePaths: []string{".env*", ".ssh", ".aws/credentials", "*.kdbx"}, Tools: map[string]engine.ToolConfig{
		"get_ticket":   {Class: engine.ReadUntrusted},
		"get_customer": {Class: engine.ReadSensitive},
		"send_email":   {Class: engine.WriteHighImpact},
	}}, nil)
	client := &http.Client{
		Transport:     &http.Transport{MaxIdleConnsPerHost: *agents},
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	base := fmt.Sprintf("http://127.0.0.1:%d/v1/", *port)
	workers := *agents
	per := 2 * ((*n + 2*workers - 1) / (2 * workers))
	samples := make([]time.Duration, per*workers)
	start := make(chan struct{})
	var ready, done sync.WaitGroup
	ready.Add(*agents)
	done.Add(*agents)
	for i := range *agents {
		go func() {
			defer done.Done()
			id := fmt.Sprintf("bench-%d", i)
			req := [2]engine.Request{
				{AgentID: id, SessionID: "session", Server: server, Tool: "get_customer", Arguments: map[string]any{"customer_id": "synthetic"}},
				{AgentID: id, SessionID: "session", Server: server, Tool: "send_email", Arguments: map[string]any{"to": "demo@example.invalid"}},
			}
			var bodies [2][]byte
			if *port == 0 {
				if _, err := e.Ingest(engine.Result{AgentID: id, SessionID: "session", Server: server, Tool: "get_ticket"}); err != nil {
					log.Fatal(err)
				}
			} else {
				state := post(client, base+"ingest", encode(map[string]any{"agent_id": id, "session_id": "session", "server": server, "tool": "get_ticket", "content": "synthetic"}))
				if !state.Tainted {
					log.Fatal("expected tainted session")
				}
				for j, r := range req {
					bodies[j] = encode(map[string]any{"agent_id": id, "session_id": "session", "server": server, "tool": r.Tool, "arguments": r.Arguments})
				}
			}
			check := func(j int) {
				if *port == 0 {
					d, err := e.Check(req[j])
					if err != nil || !d.Tainted || !d.Confidential || d.Outcome != [2]engine.Outcome{engine.Allow, engine.Deny}[j] {
						log.Fatal("unexpected engine decision")
					}
				} else {
					d := post(client, base+"check", bodies[j])
					if !d.Tainted || !d.Confidential || d.Decision != [2]string{"allow", "deny"}[j] {
						log.Fatal("unexpected HTTP decision")
					}
				}
			}
			for j := range 20 {
				check(j % 2)
			}
			ready.Done()
			<-start
			for j := range per {
				t := tick()
				check(j % 2)
				samples[i*per+j] = tick() - t
			}
		}()
	}
	ready.Wait()
	t := time.Now()
	close(start)
	done.Wait()
	elapsed := time.Since(t)
	fmt.Printf("agents=%d n=%d checks/s=%.0f\n", workers, len(samples), float64(len(samples))/elapsed.Seconds())
	for j, label := range []string{"get_customer", "send_email"} {
		group := make([]time.Duration, len(samples)/2)
		for i := range group {
			group[i] = samples[2*i+j]
		}
		report(label, group)
	}
	report("combined", samples)
}

func report(label string, samples []time.Duration) {
	slices.Sort(samples)
	var total time.Duration
	var slow int
	for _, d := range samples {
		total += d
		if d >= time.Millisecond {
			slow++
		}
	}
	p := func(percent int) time.Duration { return samples[(percent*len(samples)+99)/100-1] }
	fmt.Printf("%s mean=%v p50=%v p95=%v p99=%v max=%v >=1ms=%d\n",
		label, total/time.Duration(len(samples)), p(50), p(95), p(99), p(100), slow)
}

type response struct {
	Decision              string
	Tainted, Confidential bool
}

func encode(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		log.Fatal(err)
	}
	return b
}

func post(client *http.Client, url string, body []byte) response {
	res, err := client.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		log.Fatal(err)
	}
	defer res.Body.Close()
	var d response
	raw, err := io.ReadAll(io.LimitReader(res.Body, 65536))
	if err != nil || res.StatusCode != 200 || json.Unmarshal(raw, &d) != nil {
		log.Fatal("invalid sidecar response")
	}
	return d
}
