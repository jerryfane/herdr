// installed by herdr
// managed by herdr; reinstalling or updating the integration overwrites this file.
// add custom hooks/plugins beside this file instead of editing it.
// HERDR_INTEGRATION_ID=omp
// HERDR_INTEGRATION_VERSION=26
// @ts-nocheck

import net from "node:net";
import path from "node:path";

const HERDR_ENV = process.env.HERDR_ENV;
const socketPath = process.env.HERDR_SOCKET_PATH;
const socketEndpoint =
  process.platform === "win32" && socketPath ? `\\\\.\\pipe\\${socketPath}` : socketPath;
const paneId = process.env.HERDR_PANE_ID;
const source = "herdr:omp";
// OMP marks every shell it spawns with OMPCODE=1. A nested `omp` launched from
// a parent session's shell inherits it, so that process is not the pane's root
// agent and must not report its short-lived session over the parent's.
const nestedOmpSession = process.env.OMPCODE === "1";

const replyHint: string = "__HERDR_REPLY_HINT_JSON__";
const agentMessagesHint: string = "__HERDR_AGENT_MESSAGES_HINT_JSON__";

function replyHintEnabled(): boolean {
  return (
    enabled() &&
    process.env.HERDR_REPLY_HINT !== "0" &&
    replyHint.length > 0 &&
    replyHint !== "__HERDR_REPLY_HINT_" + "JSON__"
  );
}

function agentMessagesHintEnabled(): boolean {
  return (
    enabled() &&
    process.env.HERDR_AGENT_MESSAGES === "1" &&
    !process.env.GITMOOT_ORG_ROLE &&
    agentMessagesHint.length > 0 &&
    agentMessagesHint !== "__HERDR_AGENT_MESSAGES_HINT_" + "JSON__"
  );
}

/** What Herdr tells the agent that `prompt` does not say yet. */
function missingHints(
  prompt: unknown,
  ctx: { hasUI?: boolean; agent?: { kind?: string } } | undefined,
): string[] {
  if (!Array.isArray(prompt) || ctx?.hasUI !== true) {
    return [];
  }
  const hints: string[] = [];
  if (replyHintEnabled()) {
    hints.push(replyHint);
  }
  if (ctx?.agent?.kind !== "sub" && agentMessagesHintEnabled()) {
    hints.push(agentMessagesHint);
  }
  return hints.filter((hint) => !prompt.includes(hint));
}

function enabled() {
  return HERDR_ENV === "1" && !!socketPath && !!paneId && !nestedOmpSession;
}

// A server that is shutting down, being replaced or too busy answers
// `server_unavailable`: it did not take the report. Any other answer settles
// it, since sending the same report again would get the same one.
function isAcknowledgement(response: string): boolean {
  try {
    return JSON.parse(response)?.error?.code !== "server_unavailable";
  } catch {
    return false;
  }
}

function sendRequestAttempt(request: unknown, timeoutMs: number): Promise<boolean> {
  if (!enabled()) {
    return Promise.resolve(true);
  }

  return new Promise((resolve) => {
    let done = false;
    let timeout: ReturnType<typeof setTimeout> | undefined;
    const finish = (delivered: boolean) => {
      if (done) return;
      done = true;
      if (timeout) {
        clearTimeout(timeout);
      }
      socket.destroy();
      resolve(delivered);
    };

    const socket = net.createConnection(socketEndpoint!);
    let response = "";
    socket.setEncoding("utf8");
    socket.on("error", () => finish(false));
    socket.on("connect", () => socket.write(`${JSON.stringify(request)}\n`));
    socket.on("data", (chunk) => {
      response += chunk;
      const newline = response.indexOf("\n");
      if (newline !== -1) {
        finish(isAcknowledgement(response.slice(0, newline)));
      }
    });
    socket.on("end", () => finish(false));
    timeout = setTimeout(() => finish(false), timeoutMs);
    timeout.unref?.();
  });
}

async function sendRequestNow(request: unknown): Promise<boolean> {
  return (await sendRequestAttempt(request, 500)) || (await sendRequestAttempt(request, 1500));
}

// Every report goes through this one FIFO, so Herdr receives them in the
// order the agent produced them: it refuses a state or session report with a
// lower `seq` than one it accepted. Requests are built, `seq` included, when
// they are queued. A state report still waiting here gives way to a newer one,
// unless either is a turn boundary: Herdr must see the run start and its end.
type OutboxItem = {
  request: unknown;
  replaceable: boolean;
  // Herdr keeps a wrong status when this report is lost: a state report, or
  // the session report without which it ignores the states after it.
  status: boolean;
  settle?: () => void;
};

const outbox: OutboxItem[] = [];
let outboxDraining = false;
// Called once the outbox is empty after Herdr did not take a status report.
let onStatusLost: (() => void) | undefined;

async function drainOutbox(): Promise<void> {
  if (outboxDraining) {
    return;
  }
  outboxDraining = true;
  let statusLost = false;
  for (let item = outbox.shift(); item; item = outbox.shift()) {
    const delivered = await sendRequestNow(item.request).catch(() => false);
    if (item.status && !delivered) {
      statusLost = true;
    }
    item.settle?.();
  }
  outboxDraining = false;
  if (statusLost) {
    onStatusLost?.();
  }
}

function sendRequest(request: unknown, status = false): Promise<void> {
  const { promise, resolve } = Promise.withResolvers<void>();
  outbox.push({ request, replaceable: false, status, settle: resolve });
  void drainOutbox();
  return promise;
}

/**
 * The first place behind the summary of a shortened conversation: omp sends it
 * together with the answer right behind it, and a tool call needs its results
 * next. 0 without a summary.
 */
function afterSummary(messages: { role?: string }[]): number {
  let at = messages.findLastIndex((message) => message?.role === "compactionSummary") + 1;
  if (at > 0 && messages[at]?.role === "assistant") {
    at += 1;
    while (messages[at]?.role === "toolResult") {
      at += 1;
    }
  }
  return at;
}

type AgentState = "working" | "blocked" | "idle";
type CompactingState = { reason?: string; manual: boolean };
type CompactingPayload = { active: true; reason?: string; manual: boolean } | { active: false };

const idleDebounceMs = parseDurationEnv("HERDR_OMP_IDLE_DEBOUNCE_MS", 250);
// While the agent idles with jobs running, its job count is checked this
// often: a job that ends without starting a run must still reach Herdr.
const jobRefreshMs = parseDurationEnv("HERDR_OMP_JOB_REFRESH_MS", 60_000);
const retryGraceMs = parseDurationEnv("HERDR_OMP_RETRY_GRACE_MS", 2500);
// The wait before a status Herdr did not take is sent again.
const statusResendMs = parseDurationEnv("HERDR_OMP_STATUS_RESEND_MS", 10_000);
const retryableErrorPattern =
  /overloaded|provider.?returned.?error|rate.?limit|too many requests|429|500|502|503|504|service.?unavailable|server.?error|internal.?error|network.?error|connection.?error|connection.?refused|connection.?lost|websocket.?closed|websocket.?error|other side closed|fetch failed|upstream.?connect|reset before headers|socket hang up|ended without|http2 request did not get a response|timed? out|timeout|terminated|retry delay/i;
let reportSeq = Date.now() * 1000;
// The server marks the report stale after three missed one-minute pulses.
// A pulse never sends a state or advances a turn.
const heartbeatMs = Math.min(parseDurationEnv("HERDR_OMP_HEARTBEAT_MS", 60_000), 60_000);
let stateSeq: number | undefined;
let currentAgentSessionId: string | undefined;
let currentAgentSessionPath: string | undefined;
let currentAgentSessionCursor: string | undefined;
// omp's handler context, kept for `getAsyncJobSnapshot()` so every state
// report can count the session's async jobs, including reports a timer or
// the event bus queues outside a handler.
let jobContext: unknown;
// The count the newest queued state report carried.
let reportedBackgroundJobs: number | undefined;

function nextReportSeq(): number {
  reportSeq += 1;
  return reportSeq;
}

export function isAbsoluteSessionPath(file: unknown): file is string {
  return (
    typeof file === "string" &&
    (path.posix.isAbsolute(file) || path.win32.isAbsolute(file))
  );
}

// Async jobs (bash, eval, extension jobs) run inside omp's process, where
// Herdr sees no child process: their count keeps idle hibernation from
// stopping them. `undefined` when this omp cannot say.
export function runningBackgroundJobs(ctx: unknown): number | undefined {
  try {
    const running = ctx?.getAsyncJobSnapshot?.()?.running;
    return Array.isArray(running) ? running.length : undefined;
  } catch {
    return undefined;
  }
}

// omp reports neither a start without a login nor one that another process
// stored or removed, so the add-on looks: often while the user signs in.
const loginCheckMs = parseDurationEnv("HERDR_OMP_LOGIN_CHECK_MS", 10_000);
const signInCheckMs = Math.min(loginCheckMs, 2_000);

// How this omp takes in what another process stored or removed, and which
// providers have a login. Undefined when it has no way known here: a login
// made elsewhere would then stay unseen, so nothing may wait for one.
function loginStore(
  ctx: any,
): { poll(): Promise<boolean>; providers(): string[] } | undefined {
  const storage = ctx?.modelRegistry?.authStorage;
  const credentials = storage?.credentials;
  if (typeof credentials?.poll === "function") {
    return {
      poll: () => credentials.poll(),
      providers: () => credentials.list().map((each: any) => each.provider),
    };
  }
  // omp before 18.17.
  if (typeof storage?.pollExternalChanges === "function") {
    return { poll: () => storage.pollExternalChanges(), providers: () => storage.list() };
  }
  return undefined;
}

// No provider can take a request. omp drops a login whose refresh is refused,
// so an expired one counts too. False when this omp cannot say.
function signedOut(ctx: any): boolean {
  try {
    return loginStore(ctx) !== undefined && ctx.modelRegistry.getAvailable().length === 0;
  } catch {
    return false;
  }
}

// Some services name their models only once asked with the login. omp does that
// when it starts and after its own `/login`, not for a login it took in later.
async function askForModels(registry: any, providers: string[]): Promise<void> {
  for (const provider of new Set(providers)) {
    await registry.refreshProvider(provider, "online");
  }
}

// omp picks a model only when it starts and after its own `/login`. After any
// other sign-in this makes the choice omp makes at its start, for this session
// only. Returns whether omp can take a prompt now.
async function ensureModel(pi: any, ctx: any): Promise<boolean> {
  const registry = ctx.modelRegistry;
  if (ctx.model && registry.hasConfiguredAuth(ctx.model)) {
    return true;
  }
  const models = registry.getAvailable();
  let defaults: Record<string, string> = {};
  // Not a static import: older omp builds do not serve this module.
  try {
    defaults = (await import("@oh-my-pi/pi-catalog/provider-models")).DEFAULT_MODEL_PER_PROVIDER ?? {};
  } catch {}
  const model =
    ctx.models?.resolve("@default") ??
    models.find((each: any) => each.isProviderDefault) ??
    models.find((each: any) => defaults[each.provider] === each.id) ??
    models[0];
  return (await pi.setModel(model)) === true;
}

function updateSessionRef(ctx: any): void {
  if (ctx) {
    jobContext = ctx;
  }
  try {
    const file = ctx?.sessionManager?.getSessionFile?.();
    currentAgentSessionPath = isAbsoluteSessionPath(file) ? file : undefined;
  } catch {
    currentAgentSessionPath = undefined;
  }

  try {
    const id = ctx?.sessionManager?.getSessionId?.();
    currentAgentSessionId = typeof id === "string" && id.length > 0 ? id : undefined;
  } catch {
    currentAgentSessionId = undefined;
  }

  try {
    const cursor = ctx?.sessionManager?.getLeafId?.();
    currentAgentSessionCursor =
      typeof cursor === "string" && cursor.length > 0 ? cursor : undefined;
  } catch {
    currentAgentSessionCursor = undefined;
  }
}

function withSessionRef(params: Record<string, unknown>): Record<string, unknown> {
  const runtime = {
    agent_session_cursor: currentAgentSessionCursor,
    agent_process_pid: process.pid,
  };
  if (currentAgentSessionPath) {
    return { ...params, agent_session_path: currentAgentSessionPath, ...runtime };
  }
  if (currentAgentSessionId) {
    return { ...params, agent_session_id: currentAgentSessionId, ...runtime };
  }
  return params;
}

function parseDurationEnv(name: string, fallback: number): number {
  const raw = process.env[name];
  if (!raw) {
    return fallback;
  }
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed) || parsed < 0) {
    return fallback;
  }
  return parsed;
}

function currentSessionRef(): Record<string, unknown> | undefined {
  if (currentAgentSessionPath) {
    return {
      agent_session_path: currentAgentSessionPath,
      agent_session_cursor: currentAgentSessionCursor,
      agent_process_pid: process.pid,
    };
  }
  if (currentAgentSessionId) {
    return {
      agent_session_id: currentAgentSessionId,
      agent_session_cursor: currentAgentSessionCursor,
      agent_process_pid: process.pid,
    };
  }
  return undefined;
}

function reportSession(sessionStartSource = "startup"): Promise<void> {
  const sessionRef = currentSessionRef();
  if (!sessionRef) {
    return Promise.resolve();
  }

  const request = {
    id: `${source}:session:${Date.now()}:${Math.random().toString(36).slice(2)}`,
    method: "pane.report_agent_session",
    params: {
      pane_id: paneId,
      source,
      agent: "omp",
      seq: nextReportSeq(),
      session_start_source: sessionStartSource,
      ...sessionRef,
    },
  };
  return sendRequest(request, true);
}

type AgentControl = { socketPath: string; token: string; protocol: number };

// omp's getter for the topics control socket it serves this process's host
// (`pi.pi.currentTopicsControl()`, absent on older omp). The `topics:control`
// bus event only says it changed: any extension can emit on the bus, so its
// payload is never read.
const TOPICS_CONTROL_GETTER = "currentTopicsControl";

// The token acts for the agent: it goes only to the Herdr socket, never into
// a request id or a log.
let controlReported = false;
// A replaced Herdr server (`server.update_apply`, live handoff) keeps the
// control socket in memory only and starts without it, and an idle agent
// reports nothing else. While a socket is offered it is re-sent this often;
// Herdr takes an identical report as a no-op.
const controlRefreshMs = parseDurationEnv("HERDR_OMP_CONTROL_REFRESH_MS", 30_000);
let controlRefresh: ReturnType<typeof setInterval> | undefined;

export function parseAgentControl(data: unknown): AgentControl | undefined {
  if (typeof data !== "object" || data === null) {
    return undefined;
  }
  const { socketPath, token, protocol, pid } = data as Record<string, unknown>;
  if (
    typeof socketPath !== "string" ||
    !path.isAbsolute(socketPath) ||
    typeof token !== "string" ||
    token.length < 32 ||
    protocol !== 1 ||
    (pid !== undefined && pid !== process.pid)
  ) {
    return undefined;
  }
  return { socketPath, token, protocol };
}

/** Hand omp's current control socket to Herdr, or clear the one it has. */
function reportControl(pi: unknown, shutdown = false): Promise<void> {
  // `pi.pi` is omp's own API object; older omp builds lack it or the getter.
  const host = (pi as { pi?: Record<string, unknown> } | undefined)?.pi;
  const getter = host?.[TOPICS_CONTROL_GETTER];
  let control: AgentControl | undefined;
  if (!shutdown && typeof getter === "function") {
    try {
      control = parseAgentControl(getter.call(host));
    } catch {
      control = undefined;
    }
  }
  if (control && !controlRefresh && controlRefreshMs > 0) {
    controlRefresh = setInterval(() => void reportControl(pi), controlRefreshMs);
    controlRefresh.unref?.();
  } else if (!control && controlRefresh) {
    clearInterval(controlRefresh);
    controlRefresh = undefined;
  }
  if (!control && !controlReported) {
    return Promise.resolve();
  }
  controlReported = !!control;
  return sendRequest({
    id: `${source}:control:${Date.now()}:${Math.random().toString(36).slice(2)}`,
    method: "pane.report_agent_control",
    params: {
      pane_id: paneId,
      source,
      agent: "omp",
      agent_process_pid: process.pid,
      ...(control
        ? { socket_path: control.socketPath, token: control.token, protocol: control.protocol }
        : {}),
    },
  });
}

function stateRequest(
  state: AgentState,
  message?: string,
  compacting?: CompactingPayload,
  stopReason?: StopReason,
  usageWait?: UsageWait,
  signIn?: boolean,
): unknown {
  reportedBackgroundJobs = runningBackgroundJobs(jobContext);
  stateSeq = nextReportSeq();
  return {
    id: `${source}:${Date.now()}:${Math.random().toString(36).slice(2)}`,
    method: "pane.report_agent",
    params: withSessionRef({
      pane_id: paneId,
      source,
      agent: "omp",
      state,
      message,
      seq: stateSeq,
      ...(heartbeatMs > 0 ? { heartbeat: true } : {}),
      ...(reportedBackgroundJobs === undefined ? {} : { background_jobs: reportedBackgroundJobs }),
      ...(compacting === undefined ? {} : { compacting }),
      ...(stopReason === undefined ? {} : { stop_reason: stopReason }),
      ...(usageWait === undefined
        ? {}
        : { provider_wait: "usage_limit", provider_reset_unix_ms: usageWait.resetUnixMs }),
      ...(signIn ? { setup_required: { reason: "sign_in" } } : {}),
    }),
  };
}

// Herdr keeps 4 KiB of a prompt and 512 bytes of a reply; a guest prompt
// reaches omp behind the guest's label, hence the headroom.
const PROMPT_REPORT_MAX_CHARS = 8192;
const REPLY_REPORT_MAX_CHARS = 512;
// Herdr hides the secrets in a run's error, then keeps up to 8 KiB of it. It
// must see each key whole, so this only keeps the request under its size limit.
const ERROR_REPORT_MAX_CHARS = 65_536;

function messageText(message: unknown): string {
  const content =
    message && typeof message === "object" && "content" in message ? message.content : undefined;
  if (typeof content === "string") {
    return content.trim();
  }
  if (!Array.isArray(content)) {
    return "";
  }
  const texts: string[] = [];
  for (const block of content) {
    if (block && typeof block === "object" && block.type === "text" && typeof block.text === "string") {
      texts.push(block.text);
    }
  }
  return texts.join("\n").trim();
}

// Cut by code point so a surrogate pair is never split.
function capChars(text: string, max: number): string {
  const chars = Array.from(text);
  return chars.length > max ? chars.slice(0, max).join("") : text;
}

// A user prompt entered the conversation: a run's first, or steering and
// follow-up input omp takes in mid-run without settling. Herdr answers the
// prompts it logged ahead of it (`reply` goes to the newest) and marks this
// one working; an older Herdr answers "unknown method", which changes nothing.
function reportPrompt(text: string, reply: string | undefined): Promise<void> {
  return sendRequest({
    id: `${source}:prompt:${Date.now()}:${Math.random().toString(36).slice(2)}`,
    method: "pane.report_agent_prompt",
    params: {
      pane_id: paneId,
      source,
      agent: "omp",
      text: capChars(text, PROMPT_REPORT_MAX_CHARS),
      ...(reply ? { reply: capChars(reply, REPLY_REPORT_MAX_CHARS) } : {}),
    },
  });
}

// `boundary`: the state ends a run (Idle after a settle or a yield) or marks
// a compaction transition. It never replaces the Working before it, nor does
// the next run's Working replace it.
function queueState(
  state: AgentState,
  message: string | undefined,
  boundary: boolean,
  compacting?: CompactingPayload,
  stopReason?: StopReason,
  usageWait?: UsageWait,
  signIn?: boolean,
): void {
  const item = {
    request: stateRequest(state, message, compacting, stopReason, usageWait, signIn),
    replaceable: !boundary,
    status: true,
  };
  const last = outbox.length - 1;
  if (!boundary && last >= 0 && outbox[last].replaceable) {
    outbox[last] = item;
  } else {
    outbox.push(item);
  }
  void drainOutbox();
}

function lastAssistantMessage(messages: unknown[]): any | undefined {
  for (let i = messages.length - 1; i >= 0; i -= 1) {
    const message = messages[i] as any;
    if (message?.role === "assistant") {
      return message;
    }
  }
  return undefined;
}

// omp's own verdict on a failed request (`Flag.UsageLimit` in the assistant
// message's `errorId`): the account's limit is reached. The error text and
// status 429 do not tell that from a short throttle.
const OMP_ERROR_USAGE_LIMIT = 0x0008_0000;

type StopReason = "usage_limit";
// omp holds the run until the account's limit resets, at a time it may not know.
type UsageWait = { resetUnixMs?: number };
type RunFailure = { message?: string; stopReason?: StopReason };

// Empty when the run did not fail.
function runFailure(event: unknown): RunFailure {
  const messages = Array.isArray(event?.messages) ? event.messages : [];
  const assistant = lastAssistantMessage(messages);
  if (assistant?.stopReason !== "error") {
    return {};
  }
  return {
    message: assistant.errorMessage,
    stopReason: (assistant.errorId & OMP_ERROR_USAGE_LIMIT) !== 0 ? "usage_limit" : undefined,
  };
}

function askBlockedMessage(args: any): string {
  const questions = Array.isArray(args?.questions) ? args.questions : [];
  const firstQuestion = questions.find((question: any) => typeof question?.question === "string");
  if (firstQuestion?.question) {
    return firstQuestion.question;
  }
  return "waiting for user input";
}

export default function (pi) {
  if (!enabled()) {
    return;
  }

  let agentActive = false;
  let retryHoldActive = false;
  let usageWait: UsageWait | undefined;
  let failure: RunFailure = {};
  let blockedCount = 0;
  let blockedMessage: string | undefined;
  let compacting: CompactingState | undefined;
  let published: (RunFailure & { state: AgentState; compactingKey?: string }) | undefined;
  let idleTimer: ReturnType<typeof setTimeout> | undefined;
  let retryTimer: ReturnType<typeof setTimeout> | undefined;
  let resendTimer: ReturnType<typeof setTimeout> | undefined;
  let loginTimer: ReturnType<typeof setTimeout> | undefined;
  let checkingLogin = false;
  let signInRequired = false;
  let modelsAskedAt = 0;
  let rootSession = false;
  let heartbeat: NodeJS.Timeout | undefined;

  // The control refresh can be in flight on every tick. Queue behind it,
  // but keep at most one pulse waiting or in flight if the server is slow.
  let heartbeatPending = false;
  async function reportHeartbeat() {
    if (stateSeq === undefined || heartbeatPending || resendTimer) {
      return;
    }
    heartbeatPending = true;
    const seq = nextReportSeq();
    await sendRequest({
      id: `${source}:heartbeat:${seq}`,
      method: "pane.report_agent_heartbeat",
      params: { pane_id: paneId, source, agent: "omp", state_seq: stateSeq, seq },
    });
    heartbeatPending = false;
  }

  // The assistant's last words since the last reported prompt.
  let lastAssistantText: string | undefined;
  let jobRefresh: ReturnType<typeof setInterval> | undefined;

  // Re-report the idle state when its job count changed since the last
  // report; the refresh runs only while idle with jobs counted running.
  function refreshJobs() {
    if (published?.state === "idle" && runningBackgroundJobs(jobContext) !== reportedBackgroundJobs) {
      publishState(true);
    }
    syncJobRefresh();
  }

  function syncJobRefresh() {
    const wanted = published?.state === "idle" && (reportedBackgroundJobs ?? 0) > 0 && jobRefreshMs > 0;
    if (wanted && !jobRefresh) {
      jobRefresh = setInterval(refreshJobs, jobRefreshMs);
      jobRefresh.unref?.();
    } else if (!wanted && jobRefresh) {
      clearInterval(jobRefresh);
      jobRefresh = undefined;
    }
  }

  function clearTimer(timer: ReturnType<typeof setTimeout> | undefined) {
    if (timer) {
      clearTimeout(timer);
    }
  }

  function clearPendingTimers() {
    clearTimer(idleTimer);
    clearTimer(retryTimer);
    idleTimer = undefined;
    retryTimer = undefined;
  }

  function clearFailureState() {
    retryHoldActive = false;
    usageWait = undefined;
    failure = {};
  }

  function desiredState() {
    if (blockedCount > 0) {
      return { state: "blocked" as const, message: blockedMessage };
    }
    if (usageWait) {
      const { resetUnixMs } = usageWait;
      const message = resetUnixMs === undefined
        ? "Usage limit reached"
        : `Usage limit reached; resets at ${new Date(resetUnixMs).toISOString()}`;
      return { state: "blocked" as const, message, usageWait };
    }
    if (agentActive || retryHoldActive) {
      return { state: "working" as const, message: undefined };
    }
    // A run that fails on its login ends first; the sign-in follows its end.
    if (signInRequired && published?.state !== "working") {
      return { state: "blocked" as const, message: "Sign-in required", signIn: true };
    }
    // A failed run waits for the next prompt, not for an answer.
    return { state: "idle" as const, ...failure };
  }

  function compactingKey(state: CompactingState | undefined): string | undefined {
    return state ? `${state.manual ? "m" : "a"}:${state.reason ?? ""}` : undefined;
  }

  function activeCompacting(): CompactingPayload | undefined {
    return compacting
      ? {
          active: true,
          ...(compacting.reason ? { reason: compacting.reason } : {}),
          manual: compacting.manual,
        }
      : undefined;
  }

  // `boundary`: the state ends a run (see `queueState`).
  function publishState(force = false, boundary = false) {
    const next = desiredState();
    const nextCompactingKey = compactingKey(compacting);
    const compactingChanged = nextCompactingKey !== published?.compactingKey;
    if (
      !force &&
      !compactingChanged &&
      next.state === published?.state &&
      next.message === published.message &&
      next.stopReason === published.stopReason &&
      next.usageWait === published.usageWait
    ) {
      return;
    }
    const compactingPayload =
      activeCompacting() ?? (compactingChanged ? { active: false as const } : undefined);
    published = { ...next, compactingKey: nextCompactingKey };
    queueState(
      next.state,
      next.message,
      boundary || compactingChanged,
      compactingPayload,
      next.stopReason,
      next.usageWait,
      next.signIn,
    );
    syncJobRefresh();
    if (signInRequired && next.state === "idle") {
      publishState();
    }
  }

  async function checkLogin() {
    const ctx: any = jobContext;
    const store = loginStore(ctx);
    if (checkingLogin || !store) {
      return;
    }
    checkingLogin = true;
    clearTimer(loginTimer);
    // A check that fails cannot tell, and must not hold the agent.
    let required = false;
    try {
      const changed = await store.poll();
      if (signedOut(ctx) && (changed || Date.now() - modelsAskedAt >= loginCheckMs)) {
        modelsAskedAt = Date.now();
        await askForModels(ctx.modelRegistry, store.providers()).catch(() => {});
      }
      required = signedOut(ctx) || (signInRequired && !(await ensureModel(pi, ctx)));
    } catch {}
    checkingLogin = false;
    if (!rootSession || !onStatusLost) {
      return;
    }
    if (required !== signInRequired) {
      signInRequired = required;
      if (!required) {
        failure = {};
      }
      publishState();
    }
    loginTimer = setTimeout(checkLogin, signInRequired ? signInCheckMs : loginCheckMs);
    loginTimer.unref?.();
  }

  // Send the newest reported status again, not the lost report: Herdr may have
  // taken a newer one since. If this is lost too, the outbox asks again, so
  // at most one resend is waiting or under way.
  function resendStatus() {
    resendTimer = undefined;
    void reportSession();
    if (published) {
      queueState(
        published.state,
        published.message,
        true,
        activeCompacting(),
        published.stopReason,
        published.usageWait,
        published.signIn,
      );
      syncJobRefresh();
    }
  }

  function scheduleResend() {
    if (!resendTimer && statusResendMs > 0) {
      resendTimer = setTimeout(resendStatus, statusResendMs);
      resendTimer.unref?.();
    }
  }

  function scheduleIdle() {
    clearPendingTimers();
    idleTimer = setTimeout(() => {
      idleTimer = undefined;
      publishState(false, true);
    }, idleDebounceMs);
    idleTimer.unref?.();
  }

  // Always timed: omp can drop a retry it announced without another event.
  function holdForRetry(waitMs: number) {
    clearPendingTimers();
    retryHoldActive = true;
    publishState();

    retryTimer = setTimeout(endRetryHold, waitMs);
    retryTimer.unref?.();
  }

  function endRetryHold() {
    clearPendingTimers();
    retryHoldActive = false;
    publishState(false, true);
  }

  function activateRootSession(ctx: any, sessionStartSource = "startup"): boolean {
    if (ctx?.hasUI !== true) {
      return false;
    }
    const firstActivation = !rootSession;
    rootSession = true;
    onStatusLost = scheduleResend;
    updateSessionRef(ctx);
    void reportSession(sessionStartSource);
    // Herdr accepts the control socket only after the session report named
    // this process; the request queue keeps that order.
    void reportControl(pi);
    if (!heartbeat && heartbeatMs > 0) {
      heartbeat = setInterval(reportHeartbeat, heartbeatMs);
      heartbeat.unref?.();
    }
    if (firstActivation) {
      // Ask omp to signal its socket again in case it did before we listened.
      pi.events?.emit?.("topics:control:request");
    }
    return true;
  }

  function resetSessionState() {
    clearPendingTimers();
    clearFailureState();
    agentActive = false;
    blockedCount = 0;
    blockedMessage = undefined;
    compacting = undefined;
  }

  // A pending idle or retry timer keeps running: it changes nothing while
  // blocked, and nothing else ends a retry hold whose retry never comes.
  function activateBlocked(message: string | undefined) {
    blockedCount += 1;
    blockedMessage = message;
    publishState();
  }

  function deactivateBlocked() {
    blockedCount = Math.max(0, blockedCount - 1);
    if (blockedCount === 0) {
      blockedMessage = undefined;
    }
    publishState();
  }

  pi.events.on("herdr:blocked", (data) => {
    if (!rootSession) {
      return;
    }
    if (!data?.active) {
      deactivateBlocked();
      return;
    }

    activateBlocked(data.label);
  });

  // A change signal only: the socket and token come from omp's getter.
  pi.events.on("topics:control", () => {
    if (rootSession) {
      void reportControl(pi);
    }
  });

  pi.on("session_start", (_event, ctx) => {
    if (!activateRootSession(ctx)) {
      return;
    }
    // A reload can replace this extension mid-run without emitting another agent_start.
    agentActive = ctx?.isIdle?.() === false;
    signInRequired = signedOut(ctx);
    publishState(true);
    void checkLogin();
  });

  pi.on("credential_disabled", () => {
    if (rootSession) {
      void checkLogin();
    }
  });

  pi.on("session_switch", (event, ctx) => {
    if (!activateRootSession(ctx, event?.reason || "resume")) {
      return;
    }
    resetSessionState();
    // After `/new` on a busy agent, the new session's agent_start can come before this event.
    agentActive = ctx?.isIdle?.() === false;
    publishState(true);
  });

  pi.on("auto_compaction_start", (event, ctx) => {
    if (!rootSession && !activateRootSession(ctx)) {
      return;
    }
    updateSessionRef(ctx);
    const rawReason =
      typeof event?.reason === "string" && event.reason.trim().length > 0
        ? event.reason.trim()
        : typeof event?.action === "string" && event.action.trim().length > 0
          ? event.action.trim()
          : undefined;
    compacting = { reason: rawReason, manual: false };
    publishState();
  });

  // Only `auto_compaction_start` marks a compaction in progress. `session.compacting` is not a
  // manual-start signal: background speculation and context rollover fire it too, with no
  // matching end, and a handler makes omp hand over every message being summarised. Manual
  // `/compact` emits nothing extensions see before it ends, so it shows only as the summary.
  // Never subscribe to `session_before_compact` either: a handler disables remote/speculative
  // compaction.

  for (const eventName of ["session_branch", "session_tree", "session_compact", "auto_compaction_end"]) {
    pi.on(eventName, (_event, ctx) => {
      if (!rootSession && !activateRootSession(ctx)) {
        return;
      }
      updateSessionRef(ctx);
      if (eventName === "session_compact" || eventName === "auto_compaction_end") {
        compacting = undefined;
        publishState();
      }
      void reportSession(eventName === "session_branch" ? "branch" : eventName === "session_tree" ? "select" : "compact");
    });
  }

  pi.on("before_agent_start", (event, ctx) => {
    const hints = rootSession ? missingHints(event?.systemPrompt, ctx) : [];
    if (hints.length > 0) {
      return { systemPrompt: [...event.systemPrompt, ...hints] };
    }
  });

  // A turn that an add-on starts, as Gitmoot's does for a message from another
  // agent, raises no `before_agent_start` and runs on omp's plain system
  // prompt. `context` is raised before every model request; what it returns is
  // sent and not saved. The text goes in front, where it stays in one place
  // while the turn grows, but behind the summary of a shortened conversation:
  // Anthropic refuses every request that has its summary not first. omp copies
  // the conversation for this handler, so it is there only with a hint to give.
  if (replyHintEnabled() || agentMessagesHintEnabled()) {
    const timestamp = Date.now();
    pi.on("context", (event, ctx) => {
      if (!rootSession || typeof ctx?.getSystemPrompt !== "function") {
        return;
      }
      const hints = missingHints(ctx.getSystemPrompt(), ctx);
      if (hints.length > 0) {
        const note = {
          role: "custom",
          customType: "herdr-hints",
          content: hints.join("\n\n"),
          display: false,
          attribution: "agent",
          timestamp,
        };
        const messages = [...event.messages];
        messages.splice(afterSummary(messages), 0, note);
        return { messages };
      }
    });
  }

  pi.on("agent_start", (_event, ctx) => {
    if (!rootSession && !activateRootSession(ctx)) {
      return;
    }
    updateSessionRef(ctx);
    void reportSession();
    // A replaced Herdr server (update, handoff) starts without the socket.
    void reportControl(pi);
    clearPendingTimers();
    clearFailureState();
    compacting = undefined;
    agentActive = true;
    lastAssistantText = undefined;
    publishState();
  });

  pi.on("message_start", (event) => {
    const message = event?.message;
    if (
      !rootSession ||
      message?.role !== "user" ||
      message.attribution === "agent" ||
      message.synthetic === true
    ) {
      return;
    }
    // Herdr only logs prompts with text; a textless one names none of them.
    const text = messageText(message);
    if (!text) {
      return;
    }
    const reply = lastAssistantText;
    lastAssistantText = undefined;
    void reportPrompt(text, reply);
  });

  pi.on("message_end", (event) => {
    const message = event?.message;
    if (!rootSession || message?.role !== "assistant") {
      return;
    }
    const text = messageText(message);
    if (text) {
      lastAssistantText = text;
    }
  });

  pi.on("tool_approval_requested", (event, ctx) => {
    if (!rootSession && !activateRootSession(ctx)) {
      return;
    }
    const label = event?.reason || `${event?.toolName || "Tool"} approval`;
    activateBlocked(label);
  });

  pi.on("tool_approval_resolved", (_event, ctx) => {
    if (!rootSession && !activateRootSession(ctx)) {
      return;
    }
    deactivateBlocked();
  });

  pi.on("tool_execution_start", (event, ctx) => {
    if (event?.toolName !== "ask") {
      return;
    }
    if (!rootSession && !activateRootSession(ctx)) {
      return;
    }
    activateBlocked(askBlockedMessage(event.args));
  });

  pi.on("tool_execution_end", (event, ctx) => {
    if (event?.toolName !== "ask") {
      return;
    }
    if (!rootSession && !activateRootSession(ctx)) {
      return;
    }
    deactivateBlocked();
  });

  pi.on("agent_end", (event, ctx) => {
    if (!rootSession) {
      return;
    }
    if (!agentActive) {
      // OMP can emit duplicate/late end events while auto-retry is already
      // holding the pane in Working. Do not let an unqualified duplicate end
      // cancel the retry hold and publish a false Idle.
      return;
    }
    usageWait = undefined;
    if (event?.willContinue === true && event?.awaitingAsyncWork !== true) {
      // A continuation is already scheduled, so this end is not a settle.
      // Older builds omit the field and fall through as before.
      publishState();
      return;
    }

    updateSessionRef(ctx);
    void reportSession();

    agentActive = false;

    const { message: error, stopReason } = runFailure(event);
    failure = {
      message: error ? capChars(error.trim(), ERROR_REPORT_MAX_CHARS) : undefined,
      stopReason,
    };
    if (error && retryableErrorPattern.test(error)) {
      holdForRetry(retryGraceMs);
      return;
    }

    if (event?.awaitingAsyncWork === true) {
      // A pause that awaits background work yields to the user: the agent is
      // idle until a job result starts the next run, which can come at once.
      // Report the turn end now: the debounce would let that run cancel it.
      clearPendingTimers();
      publishState(false, true);
      return;
    }

    scheduleIdle();
  });

  // Before 16.0.5 omp ends the run, then announces the retry and how long it
  // waits. Later builds announce it and wait while the run is still active.
  pi.on("auto_retry_start", (event) => {
    if (!rootSession) return;
    // A long wait or a 429 alone is not an account limit. Only omp can tell.
    if (event.usageLimit === true) {
      clearPendingTimers();
      retryHoldActive = false;
      const reset = event.resetAtMs;
      // The upper bound is the last time a Date can hold.
      usageWait = Number.isSafeInteger(reset) && reset > 0 && reset <= 8_640_000_000_000_000
        ? { resetUnixMs: reset }
        : {};
      publishState();
    } else if (!agentActive) {
      holdForRetry(event.delayMs + retryGraceMs);
    }
  });

  // No retry follows: they are used up, or the user cancelled the wait.
  pi.on("auto_retry_end", () => {
    if (usageWait) {
      usageWait = undefined;
      publishState();
    }
    if (retryHoldActive) {
      endRetryHold();
    }
  });

  pi.on("session_shutdown", () => {
    if (rootSession) {
      if (usageWait) {
        resetSessionState();
        publishState(false, true);
      }
      clearPendingTimers();
      onStatusLost = undefined;
      if (heartbeat) {
        clearInterval(heartbeat);
        heartbeat = undefined;
      }
      clearTimer(resendTimer);
      resendTimer = undefined;
      clearTimer(loginTimer);
      loginTimer = undefined;
      compacting = undefined;
      if (jobRefresh) {
        clearInterval(jobRefresh);
        jobRefresh = undefined;
      }
      void reportControl(pi, true);
    }
  });
}
