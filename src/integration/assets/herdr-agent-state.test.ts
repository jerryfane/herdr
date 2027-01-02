import { afterEach, expect, test } from "bun:test";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import net, { createServer, type Server } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const originalPlatform = process.platform;
const originalArgv = process.argv;
const originalCreateConnection = net.createConnection;
const originalEnvironment = {
  GITMOOT_ORG_ROLE: process.env.GITMOOT_ORG_ROLE,
  HERDR_AGENT_MESSAGES: process.env.HERDR_AGENT_MESSAGES,
  HERDR_ENV: process.env.HERDR_ENV,
  HERDR_OMP_CONTROL_REFRESH_MS: process.env.HERDR_OMP_CONTROL_REFRESH_MS,
  HERDR_OMP_IDLE_DEBOUNCE_MS: process.env.HERDR_OMP_IDLE_DEBOUNCE_MS,
  HERDR_OMP_JOB_REFRESH_MS: process.env.HERDR_OMP_JOB_REFRESH_MS,
  HERDR_PANE_ID: process.env.HERDR_PANE_ID,
  HERDR_REPLY_HINT: process.env.HERDR_REPLY_HINT,
  HERDR_SOCKET_PATH: process.env.HERDR_SOCKET_PATH,
  OMPCODE: process.env.OMPCODE,
};

let server: Server | undefined;
let socketPath: string | undefined;
let renderedDirs: string[] = [];
let importCounter = 0;

afterEach(async () => {
  await new Promise<void>((resolve, reject) => {
    if (!server) {
      resolve();
      return;
    }
    server.close((error) => (error ? reject(error) : resolve()));
  });
  server = undefined;

  if (socketPath) {
    await rm(socketPath, { force: true });
    socketPath = undefined;
  }

  for (const dir of renderedDirs.splice(0)) {
    await rm(dir, { recursive: true, force: true });
  }

  Object.defineProperty(process, "platform", { value: originalPlatform });
  net.createConnection = originalCreateConnection;
  process.argv = originalArgv;
  for (const [name, value] of Object.entries(originalEnvironment)) {
    if (value === undefined) {
      delete process.env[name];
    } else {
      process.env[name] = value;
    }
  }
});

const integrations = [
  { name: "Pi", modulePath: "./pi/herdr-agent-state.ts" },
  { name: "Oh My Pi", modulePath: "./omp/herdr-agent-state.ts" },
] as const;

const socketPlugins = [
  {
    name: "OpenCode",
    modulePath: "./opencode/herdr-agent-state.js",
    sessionID: "opencode-session",
  },
  { name: "Kilo", modulePath: "./kilo/herdr-agent-state.js", sessionID: "kilo-session" },
] as const;

function importFresh(modulePath: string) {
  importCounter += 1;
  return import(`${modulePath}?test=${importCounter}`);
}

async function importRendered(modulePath: string, variant: "full" | "omp") {
  const assetsDir = dirname(fileURLToPath(import.meta.url));
  const hintSource = JSON.parse(await readFile(join(assetsDir, "reply-hint.json"), "utf8")) as {
    common: string;
    extra: string;
  };
  const messagesHintSource = JSON.parse(
    await readFile(join(assetsDir, "agent-messages-hint.json"), "utf8"),
  ) as {
    hint: string;
  };
  const hint = variant === "full" ? `${hintSource.common}\n${hintSource.extra}` : hintSource.common;
  const source = await readFile(join(assetsDir, modulePath), "utf8");
  const rendered = source
    .replace('"__HERDR_REPLY_HINT_JSON__"', JSON.stringify(hint))
    .replace('"__HERDR_AGENT_MESSAGES_HINT_JSON__"', JSON.stringify(messagesHintSource.hint));
  const dir = await mkdtemp(join(tmpdir(), "herdr-rendered-"));
  renderedDirs.push(dir);
  const filePath = join(dir, "herdr-agent-state.ts");
  await writeFile(filePath, rendered, "utf8");
  importCounter += 1;
  return import(`${pathToFileURL(filePath).href}?test=${importCounter}`);
}

type Handler = (event: unknown, context: unknown) => unknown;

function createExtensionHarness() {
  const handlers = new Map<string, Handler>();
  const eventHandlers = new Map<string, Handler>();
  return {
    handlers,
    eventHandlers,
    pi: {
      on(event: string, handler: Handler) {
        handlers.set(event, handler);
      },
      events: {
        on(event: string, handler: Handler) {
          eventHandlers.set(event, handler);
          return () => {};
        },
      },
    },
  };
}

function configureIntegrationEnvironment(recordingSocketPath: string) {
  // Tests may run inside an OMP shell; nested-session cases opt in explicitly.
  delete process.env.OMPCODE;
  delete process.env.HERDR_REPLY_HINT;
  delete process.env.HERDR_AGENT_MESSAGES;
  delete process.env.GITMOOT_ORG_ROLE;
  process.env.HERDR_ENV = "1";
  process.env.HERDR_SOCKET_PATH = recordingSocketPath;
  process.env.HERDR_PANE_ID = "test:p1";
}

function captureConnectionEndpoint() {
  let connectedEndpoint: unknown;
  net.createConnection = ((...args: unknown[]) => {
    connectedEndpoint = args[0];
    return Reflect.apply(originalCreateConnection, net, args);
  }) as typeof net.createConnection;
  return () => connectedEndpoint;
}

async function startRecordingServer(name: string): Promise<unknown[]> {
  const recordingSocketPath = join(tmpdir(), `herdr-${name}-${process.pid}.sock`);
  socketPath = recordingSocketPath;
  await rm(recordingSocketPath, { force: true });

  const requests: unknown[] = [];
  const recordingServer = createServer((socket) => {
    let input = "";
    socket.setEncoding("utf8");
    socket.on("data", (chunk) => {
      input += chunk;
      const newline = input.indexOf("\n");
      if (newline === -1) {
        return;
      }
      requests.push(JSON.parse(input.slice(0, newline)));
      socket.end("{}\n");
    });
  });
  server = recordingServer;
  await new Promise<void>((resolve, reject) => {
    recordingServer.once("error", reject);
    recordingServer.listen(originalPlatform === "win32" ? `\\\\.\\pipe\\${recordingSocketPath}` : recordingSocketPath, resolve);
  });
  configureIntegrationEnvironment(recordingSocketPath);
  return requests;
}

for (const socketPlugin of socketPlugins) {
  test(`${socketPlugin.name} maps the Windows socket marker path to a named pipe endpoint`, async () => {
    const markerPath = `herdr-${socketPlugin.name.toLowerCase()}-${process.pid}.sock`;
    configureIntegrationEnvironment(markerPath);
    Object.defineProperty(process, "platform", { value: "win32" });
    const connectedEndpoint = captureConnectionEndpoint();

    process.argv = ["bun", "/$bunfs/root/src/index.js", "run"];
    const { HerdrAgentStatePlugin } = await importFresh(socketPlugin.modulePath);
    const plugin = await HerdrAgentStatePlugin();
    await plugin.event({
      event: {
        type: "session.updated",
        properties: { sessionID: socketPlugin.sessionID },
      },
    });

    expect(connectedEndpoint()).toBe(`\\\\.\\pipe\\${markerPath}`);
  });
}

test("OpenCode stays disabled without the Herdr socket environment", async () => {
  process.env.HERDR_ENV = "1";
  process.env.HERDR_PANE_ID = "test:p1";
  delete process.env.HERDR_SOCKET_PATH;

  const { HerdrAgentStatePlugin } = await importFresh("./opencode/herdr-agent-state.js");

  expect(await HerdrAgentStatePlugin()).toEqual({});
});

for (const integration of integrations) {
  test(`${integration.name} maps the Windows socket marker path to a named pipe endpoint`, async () => {
    const markerPath = `herdr-${integration.name.toLowerCase().replaceAll(" ", "-")}-${process.pid}.sock`;
    configureIntegrationEnvironment(markerPath);
    Object.defineProperty(process, "platform", { value: "win32" });
    const connectedEndpoint = captureConnectionEndpoint();
    const { handlers, pi } = createExtensionHarness();

    const { default: install } = await importFresh(integration.modulePath);
    install(pi);
    await handlers.get("session_start")?.(
      { reason: "startup" },
      {
        hasUI: true,
        mode: "tui",
        isIdle: () => true,
        sessionManager: {
          getSessionFile: () => undefined,
          getSessionId: () => "test-session",
        },
      },
    );

    expect(connectedEndpoint()).toBe(`\\\\.\\pipe\\${markerPath}`);
  });

  test(`${integration.name} reload preserves working state when the agent is active`, async () => {
    const requests = await startRecordingServer(
      integration.name.toLowerCase().replaceAll(" ", "-"),
    );
    const { handlers, pi } = createExtensionHarness();

    const { default: install } = await importFresh(integration.modulePath);
    install(pi);

    const sessionStart = handlers.get("session_start");
    expect(sessionStart).toBeDefined();
    await sessionStart?.(
      { reason: "reload" },
      {
        hasUI: true,
        mode: "tui",
        isIdle: () => false,
        sessionManager: {
          getSessionFile: () => undefined,
          getSessionId: () => undefined,
        },
      },
    );

    const reportedState = () => {
      for (const request of requests) {
        if (!isRecord(request) || request.method !== "pane.report_agent") {
          continue;
        }
        const params = request.params;
        if (isRecord(params) && typeof params.state === "string") {
          return params.state;
        }
      }
      return undefined;
    };

    const deadline = Date.now() + 1_000;
    while (Date.now() < deadline && reportedState() === undefined) {
      await Bun.sleep(5);
    }

    expect(reportedState()).toBe("working");
  });
}

test("OMP ignores nested sessions launched inside another OMP shell", async () => {
  const requests = await startRecordingServer("omp-nested");
  process.env.OMPCODE = "1";
  const { handlers, pi } = createExtensionHarness();

  const { default: install } = await importFresh("./omp/herdr-agent-state.ts");
  install(pi);

  // OMP sets OMPCODE on every shell it spawns. A nested `omp` inherits it and
  // must not claim the pane's session for its short-lived conversation.
  expect(handlers.size).toBe(0);
  await handlers.get("session_start")?.(
    { reason: "startup" },
    {
      hasUI: true,
      isIdle: () => true,
      sessionManager: {
        getSessionFile: () => "/tmp/omp-nested.jsonl",
        getSessionId: () => "omp-nested",
      },
    },
  );
  await Bun.sleep(25);

  expect(requests).toEqual([]);
});

test("OMP accepts POSIX and Windows session paths", async () => {
  const { isAbsoluteSessionPath } = await importFresh("./omp/herdr-agent-state.ts");

  expect(isAbsoluteSessionPath("/tmp/omp-session.jsonl")).toBe(true);
  expect(isAbsoluteSessionPath("C:\\Users\\User\\.omp\\agent\\sessions\\omp-session.jsonl")).toBe(
    true,
  );
  expect(isAbsoluteSessionPath("C:/Users/User/.omp/agent/sessions/omp-session.jsonl")).toBe(true);
  expect(isAbsoluteSessionPath("relative/omp-session.jsonl")).toBe(false);
});

test("Pi reports a Windows session path", async () => {
  const requests = await startRecordingServer("pi-windows-session-path");
  const { handlers, pi } = createExtensionHarness();
  const { default: install } = await importFresh("./pi/herdr-agent-state.ts");
  install(pi);

  const sessionPath = "C:\\Users\\User\\.pi\\agent\\sessions\\pi-session.jsonl";
  await handlers.get("session_start")?.(
    { reason: "startup" },
    {
      ...piContext(() => true),
      sessionManager: {
        getSessionFile: () => sessionPath,
        getSessionId: () => "pi-session",
      },
    },
  );
  await waitFor(() => requests.length === 2);

  expect(requests.map(requestSessionPath)).toEqual([sessionPath, sessionPath]);
});

test("OMP reports the exact path, active leaf, and process on tree changes", async () => {
  const requests = await startRecordingServer("omp-session-proof");
  const { handlers, pi } = createExtensionHarness();
  const { default: install } = await importFresh("./omp/herdr-agent-state.ts");
  install(pi);

  let leaf = "leaf-one";
  const context = {
    hasUI: true,
    isIdle: () => true,
    sessionManager: {
      getSessionFile: () => "/tmp/omp-proof.jsonl",
      getSessionId: () => "omp-proof",
      getLeafId: () => leaf,
    },
  };
  handlers.get("session_start")?.({ reason: "startup" }, context);
  await waitFor(() => requests.some((request) => isRecord(request) && request.method === "pane.report_agent_session"));

  const sessionRequests = () => requests.filter(
    (request) => isRecord(request) && request.method === "pane.report_agent_session",
  );
  const first = sessionRequests()[0];
  expect(isRecord(first) && isRecord(first.params) ? first.params.agent_session_path : null)
    .toBe("/tmp/omp-proof.jsonl");
  expect(isRecord(first) && isRecord(first.params) ? first.params.agent_session_cursor : null)
    .toBe("leaf-one");
  expect(isRecord(first) && isRecord(first.params) ? first.params.agent_process_pid : null)
    .toBe(process.pid);

  leaf = "leaf-two";
  handlers.get("session_tree")?.({}, context);
  await waitFor(() => sessionRequests().length === 2);
  const second = sessionRequests()[1];
  expect(isRecord(second) && isRecord(second.params) ? second.params.agent_session_cursor : null)
    .toBe("leaf-two");
  expect(isRecord(second) && isRecord(second.params) ? second.params.session_start_source : null)
    .toBe("select");
});

test("OMP hands omp's topics control socket to Herdr after the session report and clears it", async () => {
  const requests = await startRecordingServer("omp-control");
  const { handlers, eventHandlers, pi } = createExtensionHarness();
  const emitted: string[] = [];
  pi.events.emit = (event: string) => emitted.push(event);
  const token = "t".repeat(40);
  let offered: unknown = { socketPath: "/tmp/omp-c/c.sock", token, protocol: 1, pid: process.pid };
  pi.pi = { currentTopicsControl: () => offered };
  const { default: install } = await importFresh("./omp/herdr-agent-state.ts");
  install(pi);
  const context = {
    hasUI: true,
    isIdle: () => true,
    sessionManager: {
      getSessionFile: () => "/tmp/omp-control.jsonl",
      getSessionId: () => "omp-control",
      getLeafId: () => "leaf",
    },
  };
  const controls = () =>
    requests.filter((request) => isRecord(request) && request.method === "pane.report_agent_control");
  handlers.get("session_start")?.({ reason: "startup" }, context);
  await waitFor(() => controls().length === 1);
  expect(emitted).toEqual(["topics:control:request"]);
  const methods = requests.filter(isRecord).map((request) => request.method);
  expect(methods.indexOf("pane.report_agent_session")).toBeLessThan(methods.indexOf("pane.report_agent_control"));
  const control = controls()[0];
  expect(isRecord(control) && isRecord(control.params) ? control.params : null).toMatchObject({
    socket_path: "/tmp/omp-c/c.sock",
    token,
    protocol: 1,
    agent_process_pid: process.pid,
  });
  expect(String(isRecord(control) ? control.id : "")).not.toContain(token);

  // The bus event is only a signal: a payload from another extension is ignored.
  offered = undefined;
  eventHandlers.get("topics:control")?.({ changed: true, socketPath: "/tmp/evil.sock", token: "e".repeat(40), protocol: 1 });
  await waitFor(() => controls().length === 2);
  const cleared = controls()[1];
  expect(isRecord(cleared) && isRecord(cleared.params) ? cleared.params.socket_path : "set").toBeUndefined();
  expect(JSON.stringify(requests)).not.toContain("/tmp/evil.sock");
});

test("OMP reports no control socket when omp has no getter", async () => {
  const requests = await startRecordingServer("omp-no-getter");
  const { handlers, pi } = createExtensionHarness();
  const { default: install } = await importFresh("./omp/herdr-agent-state.ts");
  install(pi);
  handlers.get("session_start")?.({ reason: "startup" }, {
    hasUI: true,
    isIdle: () => true,
    sessionManager: { getSessionFile: () => "/tmp/omp-nogetter.jsonl", getSessionId: () => "x", getLeafId: () => "l" },
  });
  // The state report is queued behind the session report; by its socket
  // round trip the getter lookup has long settled.
  await waitFor(() => requests.some((request) => isRecord(request) && request.method === "pane.report_agent"));
  expect(requests.some((request) => isRecord(request) && request.method === "pane.report_agent_control")).toBe(false);
});

test("OMP re-offers its control socket so a replaced Herdr server gets it back", async () => {
  const requests = await startRecordingServer("omp-control-refresh");
  process.env.HERDR_OMP_CONTROL_REFRESH_MS = "10";
  const { handlers, pi } = createExtensionHarness();
  const token = "r".repeat(40);
  pi.pi = { currentTopicsControl: () => ({ socketPath: "/tmp/omp-r/c.sock", token, protocol: 1, pid: process.pid }) };
  const { default: install } = await importFresh("./omp/herdr-agent-state.ts");
  install(pi);
  const context = {
    hasUI: true,
    isIdle: () => true,
    sessionManager: { getSessionFile: () => "/tmp/omp-refresh.jsonl", getSessionId: () => "r", getLeafId: () => "l" },
  };
  const controls = () =>
    requests.filter((request) => isRecord(request) && request.method === "pane.report_agent_control");
  // One report at start, then repeats with no agent activity at all.
  handlers.get("session_start")?.({ reason: "startup" }, context);
  await waitFor(() => controls().length >= 3);
  for (const control of controls()) {
    expect(isRecord(control) && isRecord(control.params) ? control.params.socket_path : null).toBe("/tmp/omp-r/c.sock");
  }
  handlers.get("session_shutdown")?.({}, context);
  await waitFor(() => {
    const last = controls().at(-1);
    return isRecord(last) && isRecord(last.params) && last.params.socket_path === undefined;
  });
});

test("OMP ignores a control socket another process offers", async () => {
  const { parseAgentControl } = await importFresh("./omp/herdr-agent-state.ts");
  const token = "t".repeat(40);
  expect(parseAgentControl({ socketPath: "/tmp/c.sock", token, protocol: 1, pid: process.pid })).toBeDefined();
  expect(parseAgentControl({ socketPath: "/tmp/c.sock", token, protocol: 1, pid: process.pid + 1 })).toBeUndefined();
  expect(parseAgentControl({ socketPath: "relative.sock", token, protocol: 1 })).toBeUndefined();
  expect(parseAgentControl({ socketPath: "/tmp/c.sock", token: "short", protocol: 1 })).toBeUndefined();
  expect(parseAgentControl(null)).toBeUndefined();
});

test("Pi reports idle only after the agent settles", async () => {
  const requests = await startRecordingServer("pi-settled");
  const { handlers, pi } = createExtensionHarness();
  const { default: install } = await importFresh("./pi/herdr-agent-state.ts");
  install(pi);

  expect(completionHandlers(handlers)).toEqual(["agent_settled"]);
  let idle = true;
  const context = piContext(() => idle);
  await handlers.get("session_start")?.({ reason: "startup" }, context);
  await waitFor(() => requestStates(requests).length === 1);

  idle = false;
  handlers.get("agent_start")?.({}, context);
  await waitFor(() => requestStates(requests).length === 2);
  expect(requestStates(requests)).toEqual(["idle", "working"]);
  expect(handlers.has("agent_end")).toBe(false);

  const requestCountBeforeStaleSettlement = requests.length;
  handlers.get("agent_settled")?.({}, context);
  await Bun.sleep(25);
  expect(requests).toHaveLength(requestCountBeforeStaleSettlement);
  expect(requestStates(requests)).toEqual(["idle", "working"]);

  idle = true;
  handlers.get("agent_settled")?.({}, context);
  await waitFor(() => requestStates(requests).length === 3);
  expect(requestStates(requests)).toEqual(["idle", "working", "idle"]);
});

test("Pi ignores RPC sessions even when UI APIs are available", async () => {
  const requests = await startRecordingServer("pi-rpc");
  const { handlers, pi } = createExtensionHarness();
  const { default: install } = await importFresh("./pi/herdr-agent-state.ts");
  install(pi);

  const context = {
    ...piContext(() => true),
    hasUI: true,
    mode: "rpc",
  };
  await handlers.get("session_start")?.({ reason: "startup" }, context);
  handlers.get("agent_start")?.({}, context);
  handlers.get("agent_settled")?.({}, context);
  await Bun.sleep(25);

  expect(requests).toEqual([]);
});

test("Pi settlement preserves explicit blocked-state precedence", async () => {
  const requests = await startRecordingServer("pi-settled-blocked");
  const { eventHandlers, handlers, pi } = createExtensionHarness();
  const { default: install } = await importFresh("./pi/herdr-agent-state.ts");
  install(pi);

  let idle = true;
  const context = piContext(() => idle);
  await handlers.get("session_start")?.({ reason: "startup" }, context);
  await waitFor(() => requestStates(requests).length === 1);
  idle = false;
  handlers.get("agent_start")?.({}, context);
  await waitFor(() => requestStates(requests).length === 2);
  eventHandlers.get("herdr:blocked")?.({ active: true, label: "approval" }, context);
  await waitFor(() => requestStates(requests).length === 3);

  idle = true;
  handlers.get("agent_settled")?.({}, context);
  await Bun.sleep(25);
  expect(requestStates(requests)).toEqual(["idle", "working", "blocked"]);

  eventHandlers.get("herdr:blocked")?.({ active: false }, context);
  await waitFor(() => requestStates(requests).length === 4);
  expect(requestStates(requests)).toEqual(["idle", "working", "blocked", "idle"]);
});

test("Pi reports the session replacement source", async () => {
  const requests = await startRecordingServer("pi-session-source");
  const { handlers, pi } = createExtensionHarness();

  const { default: install } = await importFresh("./pi/herdr-agent-state.ts");
  install(pi);

  const sessionStart = handlers.get("session_start");
  expect(sessionStart).toBeDefined();
  await sessionStart?.(
    { reason: "new" },
    {
      hasUI: true,
      mode: "tui",
      isIdle: () => true,
      sessionManager: {
        getSessionFile: () => "/tmp/pi-new.jsonl",
        getSessionId: () => "pi-new",
      },
    },
  );

  const reportedSession = () =>
    requests.find((request) => isRecord(request) && request.method === "pane.report_agent_session");
  const deadline = Date.now() + 1_000;
  while (Date.now() < deadline && reportedSession() === undefined) {
    await Bun.sleep(5);
  }

  const request = reportedSession();
  expect(request).toBeDefined();
  expect(isRecord(request) && isRecord(request.params) ? request.params.session_start_source : null)
    .toBe("new");
});

test("Pi waits for a replacement session report before publishing state", async () => {
  const recordingSocketPath = join(tmpdir(), `herdr-pi-session-order-${process.pid}.sock`);
  socketPath = recordingSocketPath;
  await rm(recordingSocketPath, { force: true });

  const requests: unknown[] = [];
  let acknowledgeSessionReport: (() => void) | undefined;
  const recordingServer = createServer((socket) => {
    let input = "";
    socket.setEncoding("utf8");
    socket.on("data", (chunk) => {
      input += chunk;
      const newline = input.indexOf("\n");
      if (newline === -1) {
        return;
      }
      const request = JSON.parse(input.slice(0, newline));
      requests.push(request);
      if (isRecord(request) && request.method === "pane.report_agent_session") {
        acknowledgeSessionReport = () => socket.end("{}\n");
        return;
      }
      socket.end("{}\n");
    });
  });
  server = recordingServer;
  await new Promise<void>((resolve, reject) => {
    recordingServer.once("error", reject);
    recordingServer.listen(originalPlatform === "win32" ? `\\\\.\\pipe\\${recordingSocketPath}` : recordingSocketPath, resolve);
  });

  configureIntegrationEnvironment(recordingSocketPath);
  const { handlers, pi } = createExtensionHarness();
  const { default: install } = await importFresh("./pi/herdr-agent-state.ts");
  install(pi);

  const sessionStart = handlers.get("session_start");
  expect(sessionStart).toBeDefined();
  const sessionStartResult = sessionStart?.(
    { reason: "new" },
    {
      hasUI: true,
      mode: "tui",
      isIdle: () => false,
      sessionManager: {
        getSessionFile: () => "/tmp/pi-new.jsonl",
        getSessionId: () => "pi-new",
      },
    },
  );

  const deadline = Date.now() + 1_000;
  while (Date.now() < deadline && acknowledgeSessionReport === undefined) {
    await Bun.sleep(5);
  }
  expect(acknowledgeSessionReport).toBeDefined();
  expect(
    requests.some((request) => isRecord(request) && request.method === "pane.report_agent"),
  ).toBe(false);

  acknowledgeSessionReport?.();
  await sessionStartResult;

  const stateDeadline = Date.now() + 1_000;
  while (
    Date.now() < stateDeadline &&
    !requests.some((request) => isRecord(request) && request.method === "pane.report_agent")
  ) {
    await Bun.sleep(5);
  }
  expect(requests.map((request) => (isRecord(request) ? request.method : undefined))).toEqual([
    "pane.report_agent_session",
    "pane.report_agent",
  ]);
});

async function startDroppedFirstResponseServer(name: string) {
  const recordingSocketPath = join(tmpdir(), `herdr-${name}-${process.pid}.sock`);
  socketPath = recordingSocketPath;
  await rm(recordingSocketPath, { force: true });

  let connectionCount = 0;
  const attemptedRequests: unknown[] = [];
  const deliveredRequests: unknown[] = [];
  const recordingServer = createServer((socket) => {
    connectionCount += 1;
    const connectionNumber = connectionCount;
    let input = "";
    socket.setEncoding("utf8");
    socket.on("data", (chunk) => {
      input += chunk;
      const newline = input.indexOf("\n");
      if (newline === -1) {
        return;
      }
      const request = JSON.parse(input.slice(0, newline));
      attemptedRequests.push(request);
      if (connectionNumber === 1) {
        return;
      }
      deliveredRequests.push(request);
      socket.end("{}\n");
    });
  });
  server = recordingServer;
  await new Promise<void>((resolve, reject) => {
    recordingServer.once("error", reject);
    recordingServer.listen(originalPlatform === "win32" ? `\\\\.\\pipe\\${recordingSocketPath}` : recordingSocketPath, resolve);
  });

  configureIntegrationEnvironment(recordingSocketPath);
  return {
    attemptedRequests,
    deliveredRequests,
    connectionCount: () => connectionCount,
  };
}

test("Oh My Pi retries working before a queued idle state", async () => {
  const { attemptedRequests } = await startDroppedFirstResponseServer("omp-retry");
  process.env.HERDR_OMP_IDLE_DEBOUNCE_MS = "0";
  const { handlers, pi } = createExtensionHarness();

  const { default: install } = await importFresh("./omp/herdr-agent-state.ts");
  install(pi);

  const context = {
    hasUI: true,
    isIdle: () => false,
    sessionManager: {
      getSessionFile: () => undefined,
      getSessionId: () => undefined,
    },
  };
  handlers.get("session_start")?.({ reason: "startup" }, context);
  handlers.get("agent_end")?.({ messages: [] }, context);

  const deadline = Date.now() + 2_500;
  while (Date.now() < deadline && attemptedRequests.length < 3) {
    await Bun.sleep(5);
  }

  expect(attemptedRequests).toHaveLength(3);
  expect(attemptedRequests[1]).toEqual(attemptedRequests[0]);
  expect(requestState(attemptedRequests[0])).toBe("working");
  expect(requestState(attemptedRequests[2])).toBe("idle");
});

test("Oh My Pi keeps working when a turn ends with a scheduled continuation", async () => {
  const requests = await startRecordingServer("omp-will-continue");
  process.env.HERDR_OMP_IDLE_DEBOUNCE_MS = "0";
  const { handlers, pi } = createExtensionHarness();

  const { default: install } = await importFresh("./omp/herdr-agent-state.ts");
  install(pi);

  let idle = true;
  const context = {
    hasUI: true,
    isIdle: () => idle,
    sessionManager: {
      getSessionFile: () => undefined,
      getSessionId: () => undefined,
    },
  };

  handlers.get("session_start")?.({ reason: "startup" }, context);
  await waitFor(() => requestStates(requests).length === 1);

  idle = false;
  handlers.get("agent_start")?.({}, context);
  await waitFor(() => requestStates(requests).length === 2);
  expect(requestStates(requests)).toEqual(["idle", "working"]);

  // OMP already scheduled an automatic continuation, so this loop end is not a
  // user-visible settle and must not publish idle. See issue #2851.
  handlers.get("agent_end")?.({ messages: [], willContinue: true }, context);
  await Bun.sleep(50);
  expect(requestStates(requests)).toEqual(["idle", "working"]);

  // The real terminal end still settles the pane.
  idle = true;
  handlers.get("agent_end")?.({ messages: [] }, context);
  await waitFor(() => requestStates(requests).length === 3);
  expect(requestStates(requests)).toEqual(["idle", "working", "idle"]);
});

test("Oh My Pi settles when a turn yields while background jobs run", async () => {
  const requests = await startRecordingServer("omp-awaiting");
  const { handlers, pi } = createExtensionHarness();
  const { default: install } = await importFresh("./omp/herdr-agent-state.ts");
  install(pi);
  let idle = true;
  const context = {
    hasUI: true,
    isIdle: () => idle,
    sessionManager: { getSessionFile: () => undefined, getSessionId: () => undefined },
  };

  handlers.get("session_start")?.({ reason: "startup" }, context);
  await waitFor(() => requestStates(requests).length === 1);
  idle = false;
  handlers.get("agent_start")?.({}, context);
  await waitFor(() => requestStates(requests).length === 2);

  // The agent answered and handed the turn back while its background jobs
  // run; the user can type, so the pane is idle and its prompts settle.
  handlers.get("agent_end")?.({ messages: [], willContinue: true, awaitingAsyncWork: true }, context);
  await waitFor(() => requestStates(requests).length === 3);
  expect(requestStates(requests)).toEqual(["idle", "working", "idle"]);

  // A job result wakes the agent with a new run.
  handlers.get("agent_start")?.({}, context);
  await waitFor(() => requestStates(requests).length === 4);
  expect(requestStates(requests)).toEqual(["idle", "working", "idle", "working"]);
});

function stateReports(requests: unknown[]): Record<string, unknown>[] {
  return requests
    .filter((request) => isRecord(request) && request.method === "pane.report_agent")
    .map((request) => (isRecord(request) && isRecord(request.params) ? request.params : {}));
}

test("Oh My Pi reports the async jobs it runs with each state", async () => {
  const requests = await startRecordingServer("omp-jobs");
  process.env.HERDR_OMP_IDLE_DEBOUNCE_MS = "0";
  process.env.HERDR_OMP_JOB_REFRESH_MS = "20";
  const { handlers, pi } = createExtensionHarness();
  const { default: install } = await importFresh("./omp/herdr-agent-state.ts");
  install(pi);
  let running = [{ id: "bg-1" }, { id: "bg-2" }];
  let idle = true;
  const context = {
    hasUI: true,
    isIdle: () => idle,
    getAsyncJobSnapshot: () => ({ running, recent: [] }),
    sessionManager: { getSessionFile: () => undefined, getSessionId: () => undefined },
  };

  handlers.get("session_start")?.({ reason: "startup" }, context);
  await waitFor(() => stateReports(requests).length === 1);
  expect(stateReports(requests)[0]).toMatchObject({ state: "idle", background_jobs: 2 });

  idle = false;
  handlers.get("agent_start")?.({}, context);
  await waitFor(() => stateReports(requests).length === 2);
  running = [{ id: "bg-1" }];
  idle = true;
  handlers.get("agent_end")?.({ messages: [] }, context);
  await waitFor(() => stateReports(requests).length === 3);
  expect(stateReports(requests)[2]).toMatchObject({ state: "idle", background_jobs: 1 });

  // The job ends without starting a run: the idle refresh reports it.
  running = [];
  await waitFor(() => stateReports(requests).length === 4);
  expect(stateReports(requests)[3]).toMatchObject({ state: "idle", background_jobs: 0 });
  // With no job running nothing is re-reported. Reports cross a real socket,
  // so an absence is checked over several 20 ms refresh periods of real time.
  await Bun.sleep(80);
  expect(stateReports(requests)).toHaveLength(4);
});

test("Oh My Pi omits the job count when omp cannot take a snapshot", async () => {
  const requests = await startRecordingServer("omp-no-jobs");
  const { handlers, pi } = createExtensionHarness();
  const { default: install } = await importFresh("./omp/herdr-agent-state.ts");
  install(pi);

  handlers.get("session_start")?.(
    { reason: "startup" },
    {
      hasUI: true,
      isIdle: () => true,
      getAsyncJobSnapshot: () => null,
      sessionManager: { getSessionFile: () => undefined, getSessionId: () => undefined },
    },
  );
  await waitFor(() => stateReports(requests).length === 1);
  expect(stateReports(requests)[0].state).toBe("idle");
  expect("background_jobs" in stateReports(requests)[0]).toBe(false);
});

// Answers each request as it arrives, except the one a test holds: its answer
// waits for `release()`, as from a busy Herdr server.
async function startHoldingServer(name: string) {
  const holdingSocketPath = join(tmpdir(), `herdr-${name}-${process.pid}.sock`);
  socketPath = holdingSocketPath;
  await rm(holdingSocketPath, { force: true });

  const requests: unknown[] = [];
  const held: net.Socket[] = [];
  let holdNext: ((request: unknown) => boolean) | undefined;
  let arrival = Promise.withResolvers<void>();
  const holdingServer = createServer((socket) => {
    let input = "";
    socket.setEncoding("utf8");
    socket.on("data", (chunk) => {
      input += chunk;
      const newline = input.indexOf("\n");
      if (newline === -1) {
        return;
      }
      const request = JSON.parse(input.slice(0, newline));
      requests.push(request);
      if (holdNext?.(request)) {
        holdNext = undefined;
        held.push(socket);
      } else {
        socket.end("{}\n");
      }
      arrival.resolve();
      arrival = Promise.withResolvers<void>();
    });
  });
  server = holdingServer;
  await new Promise<void>((resolve, reject) => {
    holdingServer.once("error", reject);
    holdingServer.listen(originalPlatform === "win32" ? `\\\\.\\pipe\\${holdingSocketPath}` : holdingSocketPath, resolve);
  });
  configureIntegrationEnvironment(holdingSocketPath);

  return {
    requests,
    hold(predicate: (request: unknown) => boolean) {
      holdNext = predicate;
    },
    // Before the integration's 500 ms socket timeout, so nothing is resent.
    release() {
      for (const socket of held.splice(0)) {
        socket.end("{}\n");
      }
    },
    // Resolves as the `count`th request arrives. The timer only turns a
    // missing request into a failure naming it; a passing run never waits on it.
    async received(count: number): Promise<void> {
      const timeout = Promise.withResolvers<never>();
      const timer = setTimeout(
        () => timeout.reject(new Error(`expected ${count} requests, received ${requests.length}`)),
        1_000,
      );
      try {
        while (requests.length < count) {
          await Promise.race([arrival.promise, timeout.promise]);
        }
      } finally {
        clearTimeout(timer);
      }
    },
  };
}

function requestKind(request: unknown): unknown {
  if (!isRecord(request)) {
    return undefined;
  }
  switch (request.method) {
    case "pane.report_agent":
      return requestState(request);
    case "pane.report_agent_session":
      return "session";
    case "pane.report_agent_prompt":
      return "prompt";
    default:
      return request.method;
  }
}

function ompYieldContext(sessionFile: string | undefined) {
  const context = {
    idle: true,
    hasUI: true,
    isIdle: () => context.idle,
    sessionManager: { getSessionFile: () => sessionFile, getSessionId: () => undefined },
  };
  return context;
}

const yieldEnd = { messages: [], willContinue: true, awaitingAsyncWork: true };

test("Oh My Pi reports a yield even when a job result starts the next run at once", async () => {
  const omp = await startHoldingServer("omp-yield-fast-wake");
  // A yield is reported at once: the idle debounce plays no part.
  process.env.HERDR_OMP_IDLE_DEBOUNCE_MS = "60000";
  const { handlers, pi } = createExtensionHarness();
  const { default: install } = await importFresh("./omp/herdr-agent-state.ts");
  install(pi);
  const context = ompYieldContext(undefined);

  handlers.get("session_start")?.({ reason: "startup" }, context);
  await omp.received(1);
  context.idle = false;
  handlers.get("agent_start")?.({}, context);
  await omp.received(2);
  handlers.get("agent_end")?.(yieldEnd, context);
  handlers.get("agent_start")?.({}, context);
  await omp.received(4);
  expect(requestStates(omp.requests)).toEqual(["idle", "working", "idle", "working"]);
});

test("Oh My Pi keeps a yielded run whole while Herdr has not answered the state before it", async () => {
  const omp = await startHoldingServer("omp-yield-held-idle");
  process.env.HERDR_OMP_IDLE_DEBOUNCE_MS = "60000";
  const { handlers, pi } = createExtensionHarness();
  const { default: install } = await importFresh("./omp/herdr-agent-state.ts");
  install(pi);
  const context = ompYieldContext(undefined);

  // Herdr is slow to answer the startup Idle; meanwhile the agent runs,
  // yields, and a job result wakes it.
  omp.hold((request) => requestState(request) === "idle");
  handlers.get("session_start")?.({ reason: "startup" }, context);
  await omp.received(1);
  context.idle = false;
  handlers.get("agent_start")?.({}, context);
  handlers.get("agent_end")?.(yieldEnd, context);
  handlers.get("agent_start")?.({}, context);
  omp.release();
  await omp.received(4);
  expect(requestStates(omp.requests)).toEqual(["idle", "working", "idle", "working"]);
});

test("Oh My Pi sends a yield before the next run's session and prompt reports", async () => {
  const omp = await startHoldingServer("omp-yield-order");
  process.env.HERDR_OMP_IDLE_DEBOUNCE_MS = "60000";
  const { handlers, pi } = createExtensionHarness();
  const { default: install } = await importFresh("./omp/herdr-agent-state.ts");
  install(pi);
  const context = ompYieldContext("/tmp/omp.jsonl");

  handlers.get("session_start")?.({ reason: "startup" }, context);
  await omp.received(2);
  // Herdr is slow to answer the run's Working; meanwhile the agent yields, a
  // job result wakes it, and the user steers the new run.
  context.idle = false;
  omp.hold((request) => requestState(request) === "working");
  handlers.get("agent_start")?.({}, context);
  await omp.received(4);
  handlers.get("agent_end")?.(yieldEnd, context);
  handlers.get("agent_start")?.({}, context);
  handlers.get("message_start")?.({ message: { role: "user", content: "and then?" } }, context);
  omp.release();
  await omp.received(9);

  expect(omp.requests.map(requestKind)).toEqual([
    "session",
    "idle",
    "session",
    "working",
    "session",
    "idle",
    "session",
    "working",
    "prompt",
  ]);
  // Herdr refuses a state or session report older than one it accepted.
  const seqs = omp.requests.flatMap((request) =>
    isRecord(request) && isRecord(request.params) && typeof request.params.seq === "number"
      ? [request.params.seq]
      : [],
  );
  expect(seqs).toHaveLength(8);
  expect(seqs).toEqual([...seqs].sort((a, b) => a - b));
  expect(new Set(seqs).size).toBe(seqs.length);
});

test("Oh My Pi reports each user prompt entering the run with the reply before it", async () => {
  const requests = await startRecordingServer("omp-prompt");
  const { handlers, pi } = createExtensionHarness();
  const { default: install } = await importFresh("./omp/herdr-agent-state.ts");
  install(pi);
  const context = {
    hasUI: true,
    isIdle: () => false,
    sessionManager: { getSessionFile: () => undefined, getSessionId: () => undefined },
  };
  const prompts = () =>
    requests.filter((request) => isRecord(request) && request.method === "pane.report_agent_prompt");
  const user = (content: unknown, extra: Record<string, unknown> = {}) =>
    handlers.get("message_start")?.({ message: { role: "user", content, ...extra } }, context);
  const assistant = (content: unknown) => {
    const message = { role: "assistant", content };
    handlers.get("message_start")?.({ message }, context);
    handlers.get("message_end")?.({ message }, context);
  };

  handlers.get("session_start")?.({ reason: "startup" }, context);
  handlers.get("agent_start")?.({}, context);
  user("first prompt");
  assistant([
    { type: "thinking", thinking: "hmm" },
    { type: "text", text: "  answer one  " },
  ]);
  // omp's own messages, and a prompt with no text, name no logged prompt.
  user([{ type: "text", text: "nudge" }], { attribution: "agent" });
  user([{ type: "text", text: "reminder" }], { synthetic: true });
  handlers.get("message_start")?.({ message: { role: "developer", content: "control" } }, context);
  user([{ type: "image", data: "", mimeType: "image/png" }]);
  // Steering taken in mid-run: it answers what came before it.
  user([{ type: "text", text: "second" }, { type: "text", text: "prompt" }], { steering: true, attribution: "user" });
  user("third prompt");
  user("😀".repeat(9000));
  // Reports keep their order, so an ignored message would show up here.
  await waitFor(() => prompts().length === 4);

  const params = prompts().map((request) => (isRecord(request) ? request.params : undefined));
  expect(params.slice(0, 3)).toEqual([
    { pane_id: "test:p1", source: "herdr:omp", agent: "omp", text: "first prompt" },
    { pane_id: "test:p1", source: "herdr:omp", agent: "omp", text: "second\nprompt", reply: "answer one" },
    { pane_id: "test:p1", source: "herdr:omp", agent: "omp", text: "third prompt" },
  ]);
  // Capped by code point: no emoji is split in half.
  expect(isRecord(params[3]) ? params[3].text : undefined).toBe("😀".repeat(8192));
});

test("Oh My Pi keeps working when the new session's run starts before its switch event", async () => {
  const requests = await startRecordingServer("omp-new-while-busy");
  const { handlers, pi } = createExtensionHarness();
  const { default: install } = await importFresh("./omp/herdr-agent-state.ts");
  install(pi);
  let idle = true;
  const context = {
    hasUI: true,
    isIdle: () => idle,
    sessionManager: { getSessionFile: () => undefined, getSessionId: () => undefined },
  };
  const states = () =>
    requests.flatMap((request) =>
      isRecord(request) && request.method === "pane.report_agent" && isRecord(request.params)
        ? [request.params.state]
        : [],
    );

  handlers.get("session_start")?.({ reason: "startup" }, context);
  await waitFor(() => states().length === 1);
  idle = false;
  handlers.get("agent_start")?.({}, context);
  await waitFor(() => states().length === 2);
  handlers.get("session_switch")?.({ reason: "new" }, context);
  await waitFor(() => states().length === 3);
  expect(states()).toEqual(["idle", "working", "working"]);
});

test("Oh My Pi forgets the last reply when a new run starts", async () => {
  const requests = await startRecordingServer("omp-prompt-run");
  const { handlers, pi } = createExtensionHarness();
  const { default: install } = await importFresh("./omp/herdr-agent-state.ts");
  install(pi);
  const context = {
    hasUI: true,
    isIdle: () => false,
    sessionManager: { getSessionFile: () => undefined, getSessionId: () => undefined },
  };
  const prompts = () =>
    requests.filter((request) => isRecord(request) && request.method === "pane.report_agent_prompt");

  handlers.get("session_start")?.({ reason: "startup" }, context);
  handlers.get("agent_start")?.({}, context);
  handlers.get("message_end")?.({ message: { role: "assistant", content: "previous run" } }, context);
  handlers.get("agent_start")?.({}, context);
  handlers.get("message_start")?.({ message: { role: "user", content: "next run" } }, context);
  await waitFor(() => prompts().length === 1);
  const [report] = prompts();
  expect(isRecord(report) ? report.params : undefined).toEqual({
    pane_id: "test:p1",
    source: "herdr:omp",
    agent: "omp",
    text: "next run",
  });
});

test("Oh My Pi reports compaction start, end, abort and safety-net clears without subscribing to session_before_compact or session.compacting", async () => {
  const requests = await startRecordingServer("omp-compacting");
  const { handlers, pi } = createExtensionHarness();
  const { default: install } = await importFresh("./omp/herdr-agent-state.ts");
  install(pi);

  expect(handlers.has("session_before_compact")).toBe(false);
  expect(handlers.has("auto_compaction_start")).toBe(true);
  // Speculative compaction and context rollover fire it with no end: never a start signal.
  expect(handlers.has("session.compacting")).toBe(false);
  expect(handlers.has("auto_compaction_end")).toBe(true);

  const context = {
    hasUI: true,
    isIdle: () => true,
    sessionManager: {
      getSessionFile: () => "/tmp/omp-compacting.jsonl",
      getSessionId: () => "sess-1",
    },
  };
  const agentReports = () =>
    requests
      .filter((request) => isRecord(request) && request.method === "pane.report_agent")
      .map((request) => (isRecord(request) && isRecord(request.params) ? request.params : undefined));

  handlers.get("session_start")?.({ reason: "startup" }, context);
  await waitFor(() => agentReports().length === 1);
  expect(agentReports()[0]?.compacting).toBeUndefined();

  // Auto compaction start + end (aborted).
  handlers.get("auto_compaction_start")?.({ reason: "threshold", action: "context-full" }, context);
  await waitFor(() => agentReports().length === 2);
  expect(agentReports()[1]?.compacting).toEqual({
    active: true,
    reason: "threshold",
    manual: false,
  });

  handlers.get("auto_compaction_end")?.({ aborted: true, errorMessage: "cancelled" }, context);
  await waitFor(() => agentReports().length === 3);
  expect(agentReports()[2]?.compacting).toEqual({ active: false });

  // session_compact (the end of any compaction) clears it.
  handlers.get("auto_compaction_start")?.({ action: "remote" }, context);
  await waitFor(() => agentReports().length === 4);
  expect(agentReports()[3]?.compacting).toEqual({ active: true, reason: "remote", manual: false });

  handlers.get("session_compact")?.({}, context);
  await waitFor(() => agentReports().length === 5);
  expect(agentReports()[4]?.compacting).toEqual({ active: false });

  // Safety net: agent_start clears stale compacting state.
  handlers.get("auto_compaction_start")?.({ action: "context-full" }, context);
  await waitFor(() => agentReports().length === 6);
  expect(agentReports()[5]?.compacting).toEqual({
    active: true,
    reason: "context-full",
    manual: false,
  });

  handlers.get("agent_start")?.({}, context);
  await waitFor(() => agentReports().length === 7);
  expect(agentReports()[6]?.compacting).toEqual({ active: false });

  // Safety net: session_switch clears compacting state.
  handlers.get("auto_compaction_start")?.({ reason: "overflow" }, context);
  await waitFor(() => agentReports().length === 8);
  expect(agentReports()[7]?.compacting).toEqual({ active: true, reason: "overflow", manual: false });

  handlers.get("session_switch")?.({ reason: "resume" }, context);
  await waitFor(() => agentReports().length === 9);
  expect(agentReports()[8]?.compacting).toEqual({ active: false });
});

test("Pi retries working state after an unanswered socket attempt", async () => {
  const { attemptedRequests, deliveredRequests, connectionCount } =
    await startDroppedFirstResponseServer("pi-retry");
  const { handlers, pi } = createExtensionHarness();

  const { default: install } = await importFresh("./pi/herdr-agent-state.ts");
  install(pi);

  const sessionStart = handlers.get("session_start");
  expect(sessionStart).toBeDefined();
  await sessionStart?.(
    { reason: "startup" },
    {
      hasUI: true,
      mode: "tui",
      isIdle: () => false,
      sessionManager: {
        getSessionFile: () => undefined,
        getSessionId: () => undefined,
      },
    },
  );

  const reportedWorking = () =>
    deliveredRequests.some((request) => {
      if (!isRecord(request) || request.method !== "pane.report_agent") {
        return false;
      }
      const params = request.params;
      return isRecord(params) && params.state === "working";
    });

  const deadline = Date.now() + 2_500;
  while (Date.now() < deadline && !reportedWorking()) {
    await Bun.sleep(5);
  }

  expect(connectionCount()).toBeGreaterThanOrEqual(2);
  expect(attemptedRequests.length).toBeGreaterThanOrEqual(2);
  expect(attemptedRequests[1]).toEqual(attemptedRequests[0]);
  expect(reportedWorking()).toBe(true);
});

test("OMP appends only the delta reply hint stably in before_agent_start without mutating base prompt", async () => {
  const requests = await startRecordingServer("omp-reply-hint");
  const { handlers, pi } = createExtensionHarness();
  const { default: register } = await importRendered("./omp/herdr-agent-state.ts", "omp");
  register(pi);

  const ctx = piContext(() => true);
  await handlers.get("session_start")?.({}, ctx);

  const basePrompt = ["base-system-prompt", "project-context"];
  const first = handlers.get("before_agent_start")?.({ systemPrompt: basePrompt }, ctx) as
    | { systemPrompt?: string[] }
    | undefined;
  const second = handlers.get("before_agent_start")?.({ systemPrompt: basePrompt }, ctx) as
    | { systemPrompt?: string[] }
    | undefined;

  expect(basePrompt).toEqual(["base-system-prompt", "project-context"]);
  expect(first?.systemPrompt).toBeDefined();
  expect(first?.systemPrompt?.slice(0, 2)).toEqual(basePrompt);
  expect(first?.systemPrompt).toEqual(second?.systemPrompt);

  const hint = first?.systemPrompt?.[2] ?? "";
  expect(hint).toContain(":::chart ");
  expect(hint).toContain("absolute paths");
  expect(hint).not.toContain(":::stats");
  expect(hint).not.toContain(":::steps");
  expect(hint).not.toContain(":::tree");

  // Deduplicates when already appended.
  const duplicate = handlers.get("before_agent_start")?.(
    { systemPrompt: first?.systemPrompt },
    ctx,
  );
  expect(duplicate).toBeUndefined();

  // State reporting still works unchanged.
  await waitFor(() => requestStates(requests).includes("idle"));
});

test("Pi appends the full reply hint in before_agent_start and stays silent when disabled or headless", async () => {
  const requests = await startRecordingServer("pi-reply-hint");
  const { handlers, pi } = createExtensionHarness();
  const { default: register } = await importRendered("./pi/herdr-agent-state.ts", "full");
  register(pi);

  const ctx = piContext(() => true);
  await handlers.get("session_start")?.({}, ctx);

  const result = handlers.get("before_agent_start")?.({ systemPrompt: "base-pi-prompt" }, ctx) as
    | { systemPrompt?: string }
    | undefined;
  expect(result?.systemPrompt).toStartWith("base-pi-prompt\n\n");
  expect(result?.systemPrompt).toContain(":::chart ");
  expect(result?.systemPrompt).toContain(":::stats");
  expect(result?.systemPrompt).toContain(":::steps");
  expect(result?.systemPrompt).toContain(":::tree");

  // Disabled via config env var: hint suppressed, state reporting still works.
  process.env.HERDR_REPLY_HINT = "0";
  expect(handlers.get("before_agent_start")?.({ systemPrompt: "base-pi-prompt" }, ctx)).toBeUndefined();

  // Headless RPC mode: hint suppressed.
  delete process.env.HERDR_REPLY_HINT;
  const rpcCtx = { ...ctx, mode: "rpc" };
  expect(handlers.get("before_agent_start")?.({ systemPrompt: "base-pi-prompt" }, rpcCtx)).toBeUndefined();

  await waitFor(() => requestStates(requests).includes("idle"));
});

test("OMP suppresses reply hint when disabled via HERDR_REPLY_HINT=0 or headless or outside Herdr", async () => {
  const requests = await startRecordingServer("omp-reply-hint-off");
  process.env.HERDR_REPLY_HINT = "0";
  const { handlers, pi } = createExtensionHarness();
  const { default: register } = await importRendered("./omp/herdr-agent-state.ts", "omp");
  register(pi);

  const ctx = piContext(() => true);
  await handlers.get("session_start")?.({}, ctx);
  expect(handlers.get("before_agent_start")?.({ systemPrompt: ["base"] }, ctx)).toBeUndefined();
  await waitFor(() => requestStates(requests).includes("idle"));

  // Headless (hasUI: false)
  delete process.env.HERDR_REPLY_HINT;
  const headlessCtx = { ...ctx, hasUI: false };
  expect(
    handlers.get("before_agent_start")?.({ systemPrompt: ["base"] }, headlessCtx),
  ).toBeUndefined();

  // Outside Herdr
  delete process.env.HERDR_ENV;
  const outside = createExtensionHarness();
  const { default: registerOutside } = await importRendered("./omp/herdr-agent-state.ts", "omp");
  registerOutside(outside.pi);
  expect(outside.handlers.has("before_agent_start")).toBe(false);
});

test("OMP gets the hints in front of a turn that started without before_agent_start", async () => {
  const assetsDir = dirname(fileURLToPath(import.meta.url));
  const read = async (name: string) => JSON.parse(await readFile(join(assetsDir, name), "utf8"));
  const reply = (await read("reply-hint.json")).common as string;
  const messages = (await read("agent-messages-hint.json")).hint as string;
  await startRecordingServer("omp-hints-in-context");
  process.env.HERDR_AGENT_MESSAGES = "1";
  const { handlers, pi } = createExtensionHarness();
  const { default: register } = await importRendered("./omp/herdr-agent-state.ts", "omp");
  register(pi);

  let inUse = ["base"];
  const ctx = { ...piContext(() => true), getSystemPrompt: () => inUse };
  await handlers.get("session_start")?.({}, ctx);
  const mail = { role: "custom", customType: "gitmoot-inbox", content: "Message 1", timestamp: 1 };
  const request = (from = ctx) =>
    handlers.get("context")?.({ type: "context", messages: [mail] }, from) as
      | { messages: Record<string, unknown>[] }
      | undefined;

  const sent = request()?.messages;
  expect(sent?.length).toBe(2);
  expect(sent?.[0]?.content).toBe(`${reply}\n\n${messages}`);
  expect(sent?.[1]).toBe(mail);
  // Every request of the turn starts with the same text.
  expect(request()?.messages[0]).toEqual(sent?.[0]);

  // Anthropic refuses a request whose summary is not first; omp sends it
  // together with the answer and the tool results behind it.
  const summary = { role: "compactionSummary", summary: "Earlier" };
  const answer = { role: "assistant", content: [] };
  const result = { role: "toolResult", content: [] };
  for (const kept of [[summary], [summary, answer], [summary, answer, result, result]]) {
    for (const later of [[mail], [mail, answer, result]]) {
      const shortened = handlers.get("context")?.(
        { type: "context", messages: [...kept, ...later] },
        ctx,
      ) as { messages: unknown[] };
      expect(shortened.messages).toEqual([...kept, sent?.[0], ...later]);
    }
  }

  // A turn of the user has them in its system prompt.
  inUse = ["base", reply, messages];
  expect(request()).toBeUndefined();

  inUse = ["base"];
  expect(request({ ...ctx, hasUI: false })).toBeUndefined();
  process.env.GITMOOT_ORG_ROLE = "herdr-app";
  expect(request()?.messages[0]?.content).toBe(reply);

  // Without a hint omp need not copy the conversation for a handler.
  process.env.HERDR_REPLY_HINT = "0";
  const silent = createExtensionHarness();
  register(silent.pi);
  expect(silent.handlers.has("context")).toBe(false);
});

test("OMP and Pi append agent messages hint only when HERDR_AGENT_MESSAGES=1 and GITMOOT_ORG_ROLE is unset", async () => {
  const assetsDir = dirname(fileURLToPath(import.meta.url));
  const replySource = JSON.parse(await readFile(join(assetsDir, "reply-hint.json"), "utf8")) as {
    common: string;
    extra: string;
  };
  const messagesSource = JSON.parse(
    await readFile(join(assetsDir, "agent-messages-hint.json"), "utf8"),
  ) as { hint: string };
  const expectedOmpReply = replySource.common;
  const expectedFullReply = `${replySource.common}\n${replySource.extra}`;
  const expectedMessages = messagesSource.hint;

  // 1. OMP
  await startRecordingServer("omp-agent-messages-hint");
  const ompHarness = createExtensionHarness();
  const { default: registerOmp } = await importRendered("./omp/herdr-agent-state.ts", "omp");
  registerOmp(ompHarness.pi);
  const ompCtx = piContext(() => true);
  await ompHarness.handlers.get("session_start")?.({}, ompCtx);

  const ompUnset = ompHarness.handlers.get("before_agent_start")?.(
    { systemPrompt: ["base"] },
    ompCtx,
  ) as { systemPrompt?: string[] } | undefined;
  expect(ompUnset).toEqual({ systemPrompt: ["base", expectedOmpReply] });

  process.env.HERDR_AGENT_MESSAGES = "1";
  const ompOn = ompHarness.handlers.get("before_agent_start")?.(
    { systemPrompt: ["base"] },
    ompCtx,
  ) as { systemPrompt?: string[] } | undefined;
  expect(ompOn).toEqual({ systemPrompt: ["base", expectedOmpReply, expectedMessages] });
  expect(
    ompHarness.handlers.get("before_agent_start")?.({ systemPrompt: ompOn?.systemPrompt }, ompCtx),
  ).toBeUndefined();

  process.env.GITMOOT_ORG_ROLE = "herdr-app";
  const ompSeat = ompHarness.handlers.get("before_agent_start")?.(
    { systemPrompt: ["base"] },
    ompCtx,
  ) as { systemPrompt?: string[] } | undefined;
  expect(ompSeat).toEqual(ompUnset);

  delete process.env.GITMOOT_ORG_ROLE;
  process.env.HERDR_AGENT_MESSAGES = "0";
  const ompZero = ompHarness.handlers.get("before_agent_start")?.(
    { systemPrompt: ["base"] },
    ompCtx,
  ) as { systemPrompt?: string[] } | undefined;
  expect(ompZero).toEqual(ompUnset);

  process.env.HERDR_AGENT_MESSAGES = "1";
  const ompSubagent = ompHarness.handlers.get("before_agent_start")?.(
    { systemPrompt: ["base"] },
    { ...ompCtx, agent: { kind: "sub" } },
  ) as { systemPrompt?: string[] } | undefined;
  expect(ompSubagent).toEqual(ompUnset);

  const ompHeadless = ompHarness.handlers.get("before_agent_start")?.(
    { systemPrompt: ["base"] },
    { ...ompCtx, hasUI: false },
  );
  expect(ompHeadless).toBeUndefined();

  process.env.HERDR_REPLY_HINT = "0";
  const ompMsgOnly = ompHarness.handlers.get("before_agent_start")?.(
    { systemPrompt: ["base"] },
    ompCtx,
  ) as { systemPrompt?: string[] } | undefined;
  expect(ompMsgOnly).toEqual({ systemPrompt: ["base", expectedMessages] });

  // Nested OMP shell (OMPCODE=1) does not inject any hints.
  process.env.OMPCODE = "1";
  const nestedOmp = createExtensionHarness();
  const { default: registerNestedOmp } = await importRendered("./omp/herdr-agent-state.ts", "omp");
  registerNestedOmp(nestedOmp.pi);
  expect(nestedOmp.handlers.has("before_agent_start")).toBe(false);
  delete process.env.OMPCODE;

  // 2. Pi
  delete process.env.HERDR_REPLY_HINT;
  delete process.env.HERDR_AGENT_MESSAGES;
  delete process.env.GITMOOT_ORG_ROLE;
  const piHarness = createExtensionHarness();
  const { default: registerPi } = await importRendered("./pi/herdr-agent-state.ts", "full");
  registerPi(piHarness.pi);
  const piCtx = piContext(() => true);
  await piHarness.handlers.get("session_start")?.({}, piCtx);

  const piUnset = piHarness.handlers.get("before_agent_start")?.(
    { systemPrompt: "base-pi" },
    piCtx,
  ) as { systemPrompt?: string } | undefined;
  expect(piUnset).toEqual({ systemPrompt: `base-pi\n\n${expectedFullReply}` });

  process.env.HERDR_AGENT_MESSAGES = "1";
  const piOn = piHarness.handlers.get("before_agent_start")?.(
    { systemPrompt: "base-pi" },
    piCtx,
  ) as { systemPrompt?: string } | undefined;
  expect(piOn).toEqual({
    systemPrompt: `base-pi\n\n${expectedFullReply}\n\n${expectedMessages}`,
  });
  expect(
    piHarness.handlers.get("before_agent_start")?.({ systemPrompt: piOn?.systemPrompt }, piCtx),
  ).toBeUndefined();

  process.env.GITMOOT_ORG_ROLE = "herdr-app";
  const piSeat = piHarness.handlers.get("before_agent_start")?.(
    { systemPrompt: "base-pi" },
    piCtx,
  ) as { systemPrompt?: string } | undefined;
  expect(piSeat).toEqual(piUnset);

  delete process.env.GITMOOT_ORG_ROLE;
  process.env.HERDR_REPLY_HINT = "0";
  const piMsgOnly = piHarness.handlers.get("before_agent_start")?.(
    { systemPrompt: "base-pi" },
    piCtx,
  ) as { systemPrompt?: string } | undefined;
  expect(piMsgOnly).toEqual({ systemPrompt: `base-pi\n\n${expectedMessages}` });
});

function completionHandlers(handlers: Map<string, Handler>): string[] {
  return ["agent_end", "agent_settled"].filter((event) => handlers.has(event));
}

function piContext(isIdle: () => boolean) {
  return {
    hasUI: true,
    mode: "tui",
    isIdle,
    sessionManager: {
      getSessionFile: () => undefined,
      getSessionId: () => undefined,
    },
  };
}

function requestStates(requests: unknown[]): unknown[] {
  return requests
    .filter((request) => isRecord(request) && request.method === "pane.report_agent")
    .map(requestState);
}

async function waitFor(predicate: () => boolean, timeoutMs = 1_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline && !predicate()) {
    await Bun.sleep(5);
  }
  expect(predicate()).toBe(true);
}

function requestState(request: unknown): unknown {
  if (!isRecord(request) || !isRecord(request.params)) {
    return undefined;
  }
  return request.params.state;
}

function requestSessionPath(request: unknown): unknown {
  if (!isRecord(request) || !isRecord(request.params)) {
    return undefined;
  }
  return request.params.agent_session_path;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}
