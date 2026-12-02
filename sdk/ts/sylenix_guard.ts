// SPDX-License-Identifier: Apache-2.0

/** Zero-dependency TypeScript client for the Sylenix Guard sidecar. */

export class GuardDenied extends Error {
  rule: string;
  reason: string;
  decision: string;
  constructor(rule = "", reason = "", decision = "deny") {
    super(reason || rule || "denied");
    this.name = "GuardDenied";
    this.rule = rule;
    this.reason = reason;
    this.decision = decision;
  }
}

export class GuardUnavailable extends Error {
  constructor(message = "sidecar unavailable") {
    super(message);
    this.name = "GuardUnavailable";
  }
}

export interface CheckOptions {
  agent_id: string;
  principal_id?: string;
  session_id: string;
  server: string;
  tool: string;
  arguments?: Record<string, unknown>;
}

export class Guard {
  baseUrl: string;
  timeoutMs: number;

  constructor(baseUrl = "http://127.0.0.1:7070", timeoutMs = 10000) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.timeoutMs = timeoutMs;
  }

  private async post(path: string, payload: unknown): Promise<any> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const response = await fetch(this.baseUrl + path, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
        signal: controller.signal,
      });
      if (!response.ok) {
        throw new GuardUnavailable(`sidecar returned HTTP ${response.status}`);
      }
      return await response.json();
    } catch (error) {
      if (error instanceof GuardUnavailable) throw error;
      throw new GuardUnavailable();
    } finally {
      clearTimeout(timer);
    }
  }

  async check(options: CheckOptions): Promise<any> {
    if (!options.session_id) {
      throw new GuardDenied("UNPARSEABLE_CALL", "empty session_id");
    }
    const data = await this.post("/v1/check", {
      agent_id: options.agent_id,
      principal_id: options.principal_id ?? "",
      session_id: options.session_id,
      server: options.server,
      tool: options.tool,
      arguments: options.arguments ?? {},
    });
    if (data.decision !== "allow") {
      throw new GuardDenied(data.rule ?? "", data.reason ?? "", data.decision ?? "deny");
    }
    return data;
  }

  async ingest(options: CheckOptions & { content: string; content_type?: string }): Promise<any> {
    if (!options.session_id) {
      throw new GuardDenied("UNPARSEABLE_CALL", "empty session_id");
    }
    return this.post("/v1/ingest", {
      agent_id: options.agent_id,
      principal_id: options.principal_id ?? "",
      session_id: options.session_id,
      server: options.server,
      tool: options.tool,
      content: options.content,
      content_type: options.content_type ?? "text/plain",
    });
  }

  async health(): Promise<any> {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);
      const response = await fetch(this.baseUrl + "/v1/health", { signal: controller.signal });
      clearTimeout(timer);
      if (!response.ok) throw new GuardUnavailable();
      return await response.json();
    } catch {
      throw new GuardUnavailable();
    }
  }
}
