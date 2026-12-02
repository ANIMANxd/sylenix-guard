// SPDX-License-Identifier: Apache-2.0

// Run with: node --test sdk/ts/sdk_test.ts
import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { Guard, GuardDenied, GuardUnavailable } from "./sylenix_guard.ts";

function startMock(decision: string): Promise<{ server: http.Server; url: string; set: (d: string) => void }> {
  let current = decision;
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      let body = "";
      req.on("data", (chunk) => { body += chunk; });
      req.on("end", () => {
        const payload = JSON.stringify({
          decision: current,
          rule: current === "allow" ? "" : "APPROVAL_DENIED",
          reason: "mock",
          tainted: false,
          confidential: false,
        });
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(payload);
      });
    });
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      const port = typeof address === "object" && address ? address.port : 0;
      resolve({ server, url: `http://127.0.0.1:${port}`, set: (d: string) => { current = d; } });
    });
  });
}

test("allow returns the decision", async () => {
  const mock = await startMock("allow");
  try {
    const out = await new Guard(mock.url).check({
      agent_id: "a", session_id: "t1", server: "s", tool: "read_ticket",
    });
    assert.equal(out.decision, "allow");
  } finally {
    mock.server.close();
  }
});

test("deny and unknown decisions fail closed", async () => {
  const mock = await startMock("deny");
  try {
    await assert.rejects(
      new Guard(mock.url).check({ agent_id: "a", session_id: "t1", server: "s", tool: "send_email" }),
      (err: unknown) => err instanceof GuardDenied,
    );
    mock.set("future-state");
    await assert.rejects(
      new Guard(mock.url).check({ agent_id: "a", session_id: "t1", server: "s", tool: "send_email" }),
      (err: unknown) => err instanceof GuardDenied && (err as GuardDenied).decision === "future-state",
    );
  } finally {
    mock.server.close();
  }
});

test("unavailable fails closed", async () => {
  await assert.rejects(
    new Guard("http://127.0.0.1:1", 200).check({ agent_id: "a", session_id: "t1", server: "s", tool: "x" }),
    (err: unknown) => err instanceof GuardUnavailable,
  );
});
