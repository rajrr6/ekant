/**
 * TypeScript client for Ekant, self-hosted sandboxes for AI agents.
 * No dependencies: it uses the global `fetch` of Node.js 18+, Deno, Bun
 * and browsers.
 */

export interface SandboxInfo {
  id: string;
  backend: string;
  image?: string;
  cpus: number;
  memory_mb: number;
  created_at: number;
  expires_at: number;
  network: boolean;
  template?: string;
  forked_from?: string;
  paused: boolean;
  /** Set by a coordinator: the machine that holds the sandbox. */
  node?: string;
}

export interface ExecResult {
  exit_code: number | null;
  signal: number | null;
  stdout: string;
  stderr: string;
  stdout_truncated: boolean;
  stderr_truncated: boolean;
  timed_out: boolean;
  duration_ms: number;
}

export interface AllowRule {
  host: string;
  methods?: string[];
  paths?: string[];
  ports?: number[];
}

export interface SecretRule {
  host: string;
  header: string;
  value: string;
}

export interface NetworkPolicy {
  allow?: AllowRule[];
  secrets?: SecretRule[];
}

export interface NetworkCall {
  time_ms: number;
  method: string;
  host: string;
  port: number;
  path: string;
  allowed: boolean;
  status?: number;
  reason?: string;
  secrets_added?: string[];
  duration_ms: number;
}

export interface TemplateInfo {
  name: string;
  cpus: number;
  memory_mb: number;
  created_at: number;
  keeps_processes: boolean;
  node?: string;
}

export interface CreateOptions {
  image?: string;
  cpus?: number;
  memory_mb?: number;
  ttl_secs?: number;
  template?: string;
  network?: NetworkPolicy;
}

export interface RunOptions {
  env?: Record<string, string>;
  cwd?: string;
  stdin?: string;
  timeout_secs?: number;
}

/** The server refused a request or could not be reached. */
export class EkantError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(status ? `${status}: ${message}` : message);
    this.name = "EkantError";
  }
}

declare const process: { env: Record<string, string | undefined> } | undefined;

function fromEnv(name: string): string | undefined {
  return typeof process !== "undefined" ? process.env[name] : undefined;
}

export class Ekant {
  readonly url: string;
  readonly apiKey?: string;

  /** `url` and `apiKey` default to `EKANT_URL` and `EKANT_API_KEY`. */
  constructor(opts: { url?: string; apiKey?: string } = {}) {
    this.url = (opts.url ?? fromEnv("EKANT_URL") ?? "http://127.0.0.1:7070").replace(/\/+$/, "");
    this.apiKey = opts.apiKey ?? fromEnv("EKANT_API_KEY");
  }

  async request<T = unknown>(
    method: string,
    path: string,
    opts: { json?: unknown; body?: Uint8Array | string; query?: Record<string, string | undefined> } = {},
  ): Promise<T> {
    let url = this.url + path;
    if (opts.query) {
      const q = new URLSearchParams();
      for (const [k, v] of Object.entries(opts.query)) if (v !== undefined) q.set(k, v);
      url += `?${q}`;
    }
    const headers: Record<string, string> = {};
    if (this.apiKey) headers.authorization = `Bearer ${this.apiKey}`;
    let body: BodyInit | undefined;
    if (opts.json !== undefined) {
      headers["content-type"] = "application/json";
      body = JSON.stringify(opts.json);
    } else if (opts.body !== undefined) {
      body = opts.body as BodyInit;
    }
    let resp: Response;
    try {
      resp = await fetch(url, { method, headers, body });
    } catch (e) {
      throw new EkantError(0, `could not reach ${this.url}: ${(e as Error).message}`);
    }
    if (!resp.ok) {
      const text = await resp.text();
      let message = text;
      try {
        message = JSON.parse(text).error ?? text;
      } catch {
        // not JSON
      }
      throw new EkantError(resp.status, message);
    }
    if (resp.status === 204) return undefined as T;
    const kind = resp.headers.get("content-type") ?? "";
    if (kind.includes("application/json")) return (await resp.json()) as T;
    return new Uint8Array(await resp.arrayBuffer()) as T;
  }

  async create(opts: CreateOptions = {}): Promise<Sandbox> {
    const info = await this.request<SandboxInfo>("POST", "/v1/sandboxes", { json: opts });
    return new Sandbox(this, info);
  }

  async get(id: string): Promise<Sandbox> {
    return new Sandbox(this, await this.request<SandboxInfo>("GET", `/v1/sandboxes/${id}`));
  }

  async list(): Promise<Sandbox[]> {
    const out = await this.request<{ sandboxes: SandboxInfo[] }>("GET", "/v1/sandboxes");
    return out.sandboxes.map((s) => new Sandbox(this, s));
  }

  async templates(): Promise<TemplateInfo[]> {
    return (await this.request<{ templates: TemplateInfo[] }>("GET", "/v1/templates")).templates;
  }

  async deleteTemplate(name: string): Promise<void> {
    await this.request("DELETE", `/v1/templates/${encodeURIComponent(name)}`);
  }

  async health(): Promise<Record<string, unknown>> {
    return this.request("GET", "/healthz");
  }
}

export class Sandbox {
  readonly id: string;

  constructor(
    readonly client: Ekant,
    public info: SandboxInfo,
  ) {
    this.id = info.id;
  }

  private path(rest = ""): string {
    return `/v1/sandboxes/${this.id}${rest}`;
  }

  /** Runs a command. A string runs with `sh -c`; an array runs as is. */
  async run(cmd: string | string[], opts: RunOptions = {}): Promise<ExecResult> {
    return this.client.request<ExecResult>("POST", this.path("/exec"), { json: { cmd, ...opts } });
  }

  async write(path: string, data: string | Uint8Array, mode?: number): Promise<void> {
    await this.client.request("PUT", this.path("/files"), {
      body: data,
      query: { path, mode: mode === undefined ? undefined : mode.toString(8) },
    });
  }

  async read(path: string): Promise<Uint8Array> {
    return this.client.request<Uint8Array>("GET", this.path("/files"), { query: { path } });
  }

  async readText(path: string): Promise<string> {
    return new TextDecoder().decode(await this.read(path));
  }

  /** Replaces the network rules. Empty rules mean no network. */
  async setNetwork(policy: NetworkPolicy): Promise<unknown> {
    return this.client.request("PUT", this.path("/network"), {
      json: { allow: policy.allow ?? [], secrets: policy.secrets ?? [] },
    });
  }

  async networkLog(): Promise<NetworkCall[]> {
    return (await this.client.request<{ calls: NetworkCall[] }>("GET", this.path("/network/log"))).calls;
  }

  async pause(): Promise<void> {
    this.info = await this.client.request<SandboxInfo>("POST", this.path("/pause"));
  }

  async resume(): Promise<void> {
    this.info = await this.client.request<SandboxInfo>("POST", this.path("/resume"));
  }

  async fork(count = 1, ttl_secs?: number): Promise<Sandbox[]> {
    const out = await this.client.request<{ sandboxes: SandboxInfo[] }>("POST", this.path("/fork"), {
      json: { count, ttl_secs },
    });
    return out.sandboxes.map((s) => new Sandbox(this.client, s));
  }

  async saveTemplate(name: string): Promise<TemplateInfo> {
    return this.client.request<TemplateInfo>("POST", this.path("/template"), { json: { name } });
  }

  async killAll(): Promise<number> {
    return (await this.client.request<{ killed: number }>("POST", this.path("/kill"))).killed;
  }

  async delete(): Promise<void> {
    try {
      await this.client.request("DELETE", this.path());
    } catch (e) {
      if (!(e instanceof EkantError && e.status === 404)) throw e;
    }
  }

  /** For `await using sb = await ek.create()`. */
  async [Symbol.asyncDispose ?? Symbol.for("Symbol.asyncDispose")](): Promise<void> {
    await this.delete();
  }
}
