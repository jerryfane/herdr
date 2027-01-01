// Beside the shared `../herdr-agent-state.test.ts` on purpose: Bun 1.3 caches a
// test file over 50 KB and then breaks the named pipe tests in it.
import { afterEach, beforeEach, expect, spyOn, test } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { createServer, type Server } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

const environmentNames = [
  "HERDR_ENV",
  "HERDR_OMP_IDLE_DEBOUNCE_MS",
  "HERDR_OMP_RETRY_GRACE_MS",
  "HERDR_OMP_STATUS_RESEND_MS",
  "HERDR_OMP_HEARTBEAT_MS",
  "HERDR_OMP_LOGIN_CHECK_MS",
  "HERDR_PANE_ID",
  "HERDR_SOCKET_PATH",
  "OMPCODE",
];
const originalEnvironment = environmentNames.map((name) => [name, process.env[name]] as const);

type Report = {
  id: string;
  method: string;
  params: {
    state?: string;
    state_seq?: number;
    heartbeat?: boolean;
    message?: string;
    stop_reason?: string;
    setup_required?: { reason: string };
    seq: number;
    agent_session_path?: string;
  };
};
type Loss = "close" | "server_unavailable";
type Handler = (event: unknown, context: unknown) => unknown;

let server: Server;
let directory: string;
let taken: Report[];
let lost: Report[];
let toLose: number;
let loss: Loss;
let importCounter = 0;

// Herdr's socket. It takes each report except the next `count` after
// `lose(count, how)`: their connection closes without an answer, or the
// answer is that error.
beforeEach(async () => {
  taken = [];
  lost = [];
  toLose = 0;
  directory = await mkdtemp(join(tmpdir(), "herdr-omp-"));
  server = createServer((socket) => {
    let input = "";
    socket.setEncoding("utf8");
    socket.on("data", (chunk) => {
      input += chunk;
      if (!input.endsWith("\n")) {
        return;
      }
      const report: Report = JSON.parse(input);
      if (toLose === 0) {
        taken.push(report);
        socket.end(`${JSON.stringify({ id: report.id, result: { type: "ok" } })}\n`);
        return;
      }
      toLose -= 1;
      lost.push(report);
      if (loss === "close") {
        socket.end();
      } else {
        socket.end(`${JSON.stringify({ id: report.id, error: { code: loss, message: "" } })}\n`);
      }
    });
  });
  const socketPath = join(directory, "herdr.sock");
  const listening = Promise.withResolvers<void>();
  server.once("error", listening.reject);
  server.listen(process.platform === "win32" ? `\\\\.\\pipe\\${socketPath}` : socketPath, listening.resolve);
  await listening.promise;

  // Tests may run inside an OMP shell, whose nested sessions do not report.
  delete process.env.OMPCODE;
  process.env.HERDR_ENV = "1";
  process.env.HERDR_PANE_ID = "test:p1";
  process.env.HERDR_SOCKET_PATH = socketPath;
  process.env.HERDR_OMP_IDLE_DEBOUNCE_MS = "0";
  process.env.HERDR_OMP_HEARTBEAT_MS = "0";
});

afterEach(async () => {
  const closed = Promise.withResolvers<void>();
  server.close(() => closed.resolve());
  await closed.promise;
  await rm(directory, { recursive: true });
  for (const [name, value] of originalEnvironment) {
    if (value === undefined) {
      delete process.env[name];
    } else {
      process.env[name] = value;
    }
  }
});

function lose(count: number, how: Loss) {
  toLose = count;
  loss = how;
}

async function installExtension(setModel?: (model: unknown) => Promise<boolean>) {
  const handlers = new Map<string, Handler>();
  importCounter += 1;
  // A fresh module per test: it reads the environment as it loads.
  const { default: install } = await import(`./herdr-agent-state.ts?test=${importCounter}`);
  install({
    on: (event: string, handler: Handler) => handlers.set(event, handler),
    events: { on: () => () => {} },
    setModel,
  });
  return (event: string, data: unknown, context: unknown) => handlers.get(event)?.(data, context);
}

function agentContext(idle: boolean, sessionFile?: string) {
  return {
    hasUI: true,
    isIdle: () => idle,
    sessionManager: { getSessionFile: () => sessionFile, getSessionId: () => undefined },
  };
}

// The reports cross a real socket, so real time passes here and below.
async function waitFor(predicate: () => boolean): Promise<void> {
  const deadline = Date.now() + 3_000;
  while (!predicate() && Date.now() < deadline) {
    await Bun.sleep(5);
  }
  expect(predicate()).toBe(true);
}

const states = (reports: Report[]) => reports.map(({ params }) => params.state);

test("ticks during a slow report deliver one pulse before the next turn", async () => {
  process.env.HERDR_OMP_HEARTBEAT_MS = "60000";
  const emit = await installExtension();
  const context = agentContext(true);
  // Fire the actual timer callback before the socket can acknowledge the
  // first report. No real-time race between the heartbeat and the reply.
  const intervals = spyOn(globalThis, "setInterval");
  try {
    emit("session_start", {}, context);
    const tick = intervals.mock.calls.find(([, ms]) => ms === 60_000)?.[0];
    if (typeof tick !== "function") throw new Error("Missing reporter timer");
    for (let i = 0; i < 3; i++) void tick();
    emit("agent_start", {}, agentContext(false));
    await waitFor(() => taken.at(-1)?.params.state === "working");
    expect(taken.map((r) => r.method)).toEqual([
      "pane.report_agent",
      "pane.report_agent_heartbeat",
      "pane.report_agent",
    ]);
    expect(taken[1].params.state_seq).toBe(taken[0].params.seq);
    expect(states(taken)).toEqual(["idle", undefined, "working"]);
  } finally {
    intervals.mockRestore();
    emit("session_shutdown", {}, context);
  }
});

test("an idle reporter pulses for its current state without replaying it", async () => {
  process.env.HERDR_OMP_HEARTBEAT_MS = "20";
  const emit = await installExtension();
  const context = agentContext(true);
  const pulses = () => taken.filter((r) => r.method === "pane.report_agent_heartbeat");
  const reports = () => taken.filter((r) => r.method === "pane.report_agent");
  try {
    emit("session_start", {}, context);
    await waitFor(() => pulses().length >= 2);
    expect(states(reports())).toEqual(["idle"]);
    expect(reports()[0].params.heartbeat).toBe(true);
    expect(pulses()[0].params.state_seq).toBe(reports()[0].params.seq);
    expect(pulses()[1].params.seq).toBeGreaterThan(pulses()[0].params.seq);
    emit("agent_start", {}, agentContext(false));
    await waitFor(() => reports().length === 2);
    await waitFor(() => pulses().at(-1)?.params.state_seq === reports()[1].params.seq);
    expect(states(reports())).toEqual(["idle", "working"]);
    expect(pulses().every((r) => r.params.state === undefined)).toBe(true);
  } finally {
    emit("session_shutdown", {}, context);
  }
  // Use another live reporter as the clock: the old one must stay silent
  // while the replacement completes two intervals across the same socket.
  const replacement = await installExtension();
  try {
    replacement("session_start", {}, context);
    await waitFor(() => reports().length === 3);
    const current = reports()[2].params.seq;
    const start = taken.indexOf(reports()[2]);
    await waitFor(() => pulses().filter((r) => r.params.state_seq === current).length >= 2);
    expect(taken.slice(start + 1).every((r) => r.params.state_seq === current)).toBe(true);
  } finally {
    replacement("session_shutdown", {}, context);
  }
  // The host may also reuse the same extension instance after shutdown.
  try {
    emit("session_start", {}, context);
    await waitFor(() => reports().length === 4);
    await waitFor(() => pulses().at(-1)?.params.state_seq === reports()[3].params.seq);
    expect(states(reports())).toEqual(["idle", "working", "idle", "idle"]);
  } finally {
    emit("session_shutdown", {}, context);
  }
});

test("only a run that omp ended on the account's usage limit reports it", async () => {
  process.env.HERDR_OMP_RETRY_GRACE_MS = "20";
  const emit = await installExtension();
  const context = agentContext(false);
  // `errorId` as omp 19 sets it.
  const failures = [
    { errorId: 0x8_1000, errorMessage: "The usage limit has been reached (code=usage_limit_reached)" },
    { errorId: 0xa_1000, errorMessage: "429 This request would exceed your account's rate limit" },
    { errorId: 0x2_1000, errorMessage: "429 Too many requests" },
  ];

  emit("session_start", {}, context);
  await waitFor(() => taken.length === 1);
  for (const failure of failures) {
    const before = taken.length;
    emit("agent_end", { messages: [{ role: "assistant", stopReason: "error", ...failure }] }, context);
    await waitFor(() => taken.length === before + 1);
    emit("agent_start", {}, context);
    await waitFor(() => taken.at(-1)?.params.state === "working");
  }

  const reported = taken.filter(({ method }) => method === "pane.report_agent");
  expect(reported.map(({ params }) => [params.state, params.stop_reason])).toEqual([
    ["working", undefined],
    ["idle", "usage_limit"],
    ["working", undefined],
    ["idle", "usage_limit"],
    ["working", undefined],
    ["idle", undefined],
    ["working", undefined],
  ]);
});

test("a run that failed at the provider is idle with its error; only an approval is blocked", async () => {
  process.env.HERDR_OMP_RETRY_GRACE_MS = "20";
  const emit = await installExtension();
  const context = agentContext(false);

  emit("session_start", {}, context);
  await waitFor(() => taken.length === 1);
  emit("tool_approval_requested", { toolName: "bash" }, context);
  await waitFor(() => taken.length === 2);
  emit("tool_approval_resolved", {}, context);
  await waitFor(() => taken.length === 3);
  const errorMessage = "529 Overloaded";
  emit("agent_end", { messages: [{ role: "assistant", stopReason: "error", errorMessage }] }, context);
  await waitFor(() => taken.length === 4);

  expect(taken.map(({ params }) => [params.state, params.message])).toEqual([
    ["working", undefined],
    ["blocked", "bash approval"],
    ["working", undefined],
    ["idle", errorMessage],
  ]);
});

const failedEnd = (errorMessage: string) => ({
  messages: [{ role: "assistant", stopReason: "error", errorMessage }],
});

for (const error of [
  "401 invalid x-api-key",
  "You have hit your usage limit",
  // Herdr hides keys, and knows them only whole: no cut here may split one.
  `${"x ".repeat(250)}sk-ant-${"Zx9".repeat(12)}`,
]) {
  test(`a failed run says why: ${error.slice(0, 60)}`, async () => {
    const emit = await installExtension();
    const context = agentContext(false);

    emit("session_start", {}, context);
    emit("agent_end", failedEnd(error), context);
    await waitFor(() => taken.length === 2);

    expect(taken.map(({ params }) => [params.state, params.message])).toEqual([
      ["working", undefined],
      ["idle", error],
    ]);
  });
}

test("only explicit usage waits block the running agent until the next request", async () => {
  const emit = await installExtension();
  const context = agentContext(false);
  const reset = "2026-12-28T23:00:00.000Z";
  const retry = { delayMs: 46_800_000, resetAtMs: Date.parse(reset) };
  emit("session_start", {}, context);
  await waitFor(() => taken.length === 1);
  emit("auto_retry_start", { ...retry, errorMessage: "429" }, context);
  emit("auto_retry_start", { ...retry, usageLimit: true }, context);
  await waitFor(() => taken.length === 2);
  expect(taken[1].params).toMatchObject({
    state: "blocked", message: `Usage limit reached; resets at ${reset}`,
    provider_wait: "usage_limit", provider_reset_unix_ms: retry.resetAtMs,
  });
  // The run goes on after the wait, so no run has stopped.
  expect(taken[1].params.stop_reason).toBeUndefined();
  emit("tool_approval_requested", { toolName: "bash" }, context);
  await waitFor(() => taken.length === 3);
  expect(taken[2].params.message).toBe("bash approval");
  expect(taken[2].params.provider_wait).toBeUndefined();
  emit("tool_approval_resolved", {}, context);
  await waitFor(() => taken.length === 4);
  expect(taken[3].params.provider_wait).toBe("usage_limit");
  emit("agent_start", {}, context);
  await waitFor(() => taken.length === 5);
  expect(taken[4].params.provider_wait).toBeUndefined();
  expect(taken[4].params.provider_reset_unix_ms).toBeUndefined();
  expect(states(taken)).toEqual(["working", "blocked", "blocked", "blocked", "working"]);
});

test("cancelled or ended usage waits leave no stale block", async () => {
  const emit = await installExtension();
  const context = agentContext(false);
  emit("session_start", {}, context);
  await waitFor(() => taken.length === 1);
  for (const end of ["auto_retry_end", "agent_end", "session_shutdown"]) {
    emit("agent_start", {}, context);
    await waitFor(() => taken.at(-1)?.params.state === "working");
    emit("auto_retry_start", { usageLimit: true }, context);
    await waitFor(() => taken.at(-1)?.params.state === "blocked");
    expect(taken.at(-1)?.params.message).toBe("Usage limit reached");
    expect(taken.at(-1)?.params.provider_wait).toBe("usage_limit");
    expect(taken.at(-1)?.params.provider_reset_unix_ms).toBeUndefined();
    emit(end, {}, context);
    await waitFor(() => taken.at(-1)?.params.state === (end === "auto_retry_end" ? "working" : "idle"));
    expect(taken.at(-1)?.params.provider_wait).toBeUndefined();
  }
});

// omp before 16.0.5: `auto_retry_start` and its wait follow `agent_end`.
test("a run waiting for its announced retry stays working past the grace", async () => {
  process.env.HERDR_OMP_RETRY_GRACE_MS = "20";
  const emit = await installExtension();
  const context = agentContext(false);

  emit("session_start", {}, context);
  emit("agent_end", failedEnd("529 Overloaded"), context);
  emit("auto_retry_start", { delayMs: 8_000 }, context);
  await Bun.sleep(150);
  emit("agent_start", {}, context);
  emit("agent_end", { messages: [] }, context);
  await waitFor(() => taken.some(({ params }) => params.state === "idle"));

  expect(taken.map(({ params }) => [params.state, params.message])).toEqual([
    ["working", undefined],
    ["idle", undefined],
  ]);
});

test("an announced retry that never starts ends idle with the error", async () => {
  process.env.HERDR_OMP_RETRY_GRACE_MS = "20";
  const emit = await installExtension();
  const context = agentContext(false);

  emit("session_start", {}, context);
  emit("agent_end", failedEnd("529 Overloaded"), context);
  emit("auto_retry_start", { delayMs: 1_000 }, context);
  await Bun.sleep(150);
  expect(states(taken)).toEqual(["working"]);
  await waitFor(() => taken.length === 2);
  expect(taken[1].params).toMatchObject({ state: "idle", message: "529 Overloaded" });
});

test("an approval during the wait for a retry that never starts still ends idle", async () => {
  process.env.HERDR_OMP_RETRY_GRACE_MS = "20";
  const emit = await installExtension();
  const context = agentContext(false);

  emit("session_start", {}, context);
  emit("agent_end", failedEnd("529 Overloaded"), context);
  emit("auto_retry_start", { delayMs: 200 }, context);
  emit("tool_approval_requested", { toolName: "bash" }, context);
  await waitFor(() => taken.at(-1)?.params.state === "blocked");
  emit("tool_approval_resolved", {}, context);
  await waitFor(() => taken.at(-1)?.params.state === "idle");

  expect(taken.map(({ params }) => [params.state, params.message])).toEqual([
    ["working", undefined],
    ["blocked", "bash approval"],
    ["working", undefined],
    ["idle", "529 Overloaded"],
  ]);
});

test("a cancelled retry is idle at once", async () => {
  process.env.HERDR_OMP_RETRY_GRACE_MS = "60000";
  const emit = await installExtension();
  const context = agentContext(false);

  emit("session_start", {}, context);
  emit("agent_end", failedEnd("529 Overloaded"), context);
  emit("auto_retry_start", { delayMs: 60_000 }, context);
  emit("auto_retry_end", { success: false, finalError: "Retry cancelled" }, context);
  await waitFor(() => taken.length === 2);
  expect(taken[1].params).toMatchObject({ state: "idle", message: "529 Overloaded" });
});

for (const how of ["close", "server_unavailable"] satisfies Loss[]) {
  test(`a lost idle is resent until Herdr takes it (${how})`, async () => {
    process.env.HERDR_OMP_STATUS_RESEND_MS = "30";
    const emit = await installExtension();
    const context = agentContext(false);

    emit("session_start", {}, context);
    await waitFor(() => taken.length === 1);
    // Two attempts for the report, two for its first resend.
    lose(4, how);
    emit("agent_end", { messages: [] }, context);
    await waitFor(() => taken.length === 2);
    expect(states(lost)).toEqual(["idle", "idle", "idle", "idle"]);
    expect(states(taken)).toEqual(["working", "idle"]);

    // Once taken, it is not sent again.
    await Bun.sleep(120);
    expect(taken).toHaveLength(2);
  });
}

test("the newest state is resent, not the lost one", async () => {
  process.env.HERDR_OMP_STATUS_RESEND_MS = "300";
  const emit = await installExtension();
  const context = agentContext(true);

  emit("session_start", {}, context);
  await waitFor(() => taken.length === 1);
  lose(2, "close");
  emit("agent_start", {}, context);
  await waitFor(() => lost.length === 2);
  emit("agent_end", { messages: [] }, context);
  await waitFor(() => taken.length === 3);

  expect(states(lost)).toEqual(["working", "working"]);
  expect(states(taken)).toEqual(["idle", "idle", "idle"]);
  const seqs = taken.map(({ params }) => params.seq);
  expect(seqs).toEqual(seqs.toSorted((a, b) => a - b));
});

test("a lost session report is resent before the state that needs it", async () => {
  process.env.HERDR_OMP_STATUS_RESEND_MS = "30";
  const emit = await installExtension();

  emit("session_start", {}, agentContext(true, "/tmp/omp-old.jsonl"));
  await waitFor(() => taken.length === 2);
  // Herdr misses the session report of `/new` and takes the state after it,
  // but ignores that: it still knows only the old session.
  lose(2, "close");
  emit("session_switch", { reason: "new" }, agentContext(true, "/tmp/omp-new.jsonl"));
  await waitFor(() => taken.length === 5);

  const session = "pane.report_agent_session";
  const state = "pane.report_agent";
  expect(lost.map(({ method }) => method)).toEqual([session, session]);
  expect(taken.slice(2).map(({ method }) => method)).toEqual([state, session, state]);
  for (const report of taken.slice(2)) {
    expect(report.params.agent_session_path).toBe("/tmp/omp-new.jsonl");
  }
});

// omp before 18.17 has the second way only.
test.each(["credentials.poll", "pollExternalChanges"])("a login that is missing, comes back or expires is reported, each after the run it ends (%s)", async (api) => {
  process.env.HERDR_OMP_LOGIN_CHECK_MS = "10";
  // What another omp process left in the credential store, and what omp serves.
  let stored: { provider: string; id: string; isProviderDefault?: boolean }[] = [];
  let available = stored;
  // "acme" names its models only when asked; its server is away the first time.
  let asked = 0;
  let polled = stored;
  const poll = async () => {
    const changed = stored !== polled;
    polled = stored;
    return changed;
  };
  const context = {
    ...agentContext(true),
    model: undefined as unknown,
    modelRegistry: {
      getAvailable: () => available,
      hasConfiguredAuth: (model: { provider: string }) =>
        available.some(({ provider }) => provider === model.provider),
      refreshProvider: async (provider: string) => {
        if (provider === "acme" && ++asked > 1) {
          available = stored;
        }
      },
      authStorage:
        api === "credentials.poll"
          ? { credentials: { poll, list: () => stored } }
          : { pollExternalChanges: poll, list: () => stored.map(({ provider }) => provider) },
    },
  };
  const emit = await installExtension(async (model) => {
    context.model = model;
    return true;
  });
  const shown = () => taken.map(({ params }) => [params.state, params.setup_required?.reason]);
  const signIn = ["blocked", "sign_in"];
  const idle = ["idle", undefined];
  try {
    emit("session_start", {}, context);
    await waitFor(() => taken.length === 1);
    expect(shown()).toEqual([signIn]);

    stored = [
      { provider: "acme", id: "small" },
      { provider: "acme", id: "best", isProviderDefault: true },
    ];
    await waitFor(() => taken.length === 2);
    expect(shown().at(-1)).toEqual(idle);
    // Without a model omp refuses the message that waited for the login.
    expect(context.model).toMatchObject({ id: "best" });

    emit("agent_start", {}, context);
    await waitFor(() => taken.length === 3);
    // omp drops a login whose refresh is refused in the middle of the run.
    stored = available = [];
    emit("credential_disabled", { provider: "acme" }, context);
    await Bun.sleep(50);
    expect(shown().at(-1)).toEqual(["working", undefined]);
    emit("agent_end", { messages: [{ role: "assistant", stopReason: "error", errorMessage: "login expired" }] }, context);
    await waitFor(() => taken.length === 5);
    expect(shown().slice(3)).toEqual([idle, signIn]);
    expect(taken[3].params.message).toBe("login expired");
  } finally {
    emit("session_shutdown", {}, context);
  }
});

test("an omp that cannot tell about a login made elsewhere is not held for one", async () => {
  process.env.HERDR_OMP_LOGIN_CHECK_MS = "10";
  const failing = {
    credentials: {
      poll: async () => {
        throw new Error("database is locked");
      },
      list: () => [],
    },
  };
  for (const authStorage of [undefined, {}, failing]) {
    taken.length = 0;
    const context = {
      ...agentContext(true),
      modelRegistry: { getAvailable: () => [], authStorage },
    };
    const emit = await installExtension();
    try {
      emit("session_start", {}, context);
      await waitFor(() => taken.at(-1)?.params.state === "idle");
      await Bun.sleep(50);
      expect(taken.at(-1)?.params.state).toBe("idle");
    } finally {
      emit("session_shutdown", {}, context);
    }
  }
});
