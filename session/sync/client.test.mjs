import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const clientSource = fs.readFileSync(path.join(here, "client.js"), "utf8");

class FakeBroadcastChannel {
  static instances = [];

  constructor(name) {
    this.name = name;
    this.listeners = {};
    this.closed = false;
    FakeBroadcastChannel.instances.push(this);
  }

  addEventListener(type, listener) {
    (this.listeners[type] ??= []).push(listener);
  }

  postMessage(message) {
    this.lastMessage = message;
  }

  close() {
    this.closed = true;
  }

  emitMessage(data) {
    for (const listener of this.listeners.message ?? []) {
      listener({ data });
    }
  }
}

class FakeEventSource {
  static last = null;

  constructor(url, options) {
    this.url = String(url);
    this.options = options;
    this.listeners = {};
    this.closed = false;
    FakeEventSource.last = this;
  }

  addEventListener(type, listener) {
    (this.listeners[type] ??= []).push(listener);
  }

  close() {
    this.closed = true;
  }
}

class FakeCustomEvent {
  constructor(type, init = {}) {
    this.type = type;
    this.detail = init.detail;
  }
}

async function waitFor(predicate, timeoutMs = 1000) {
  const started = Date.now();
  while (!predicate()) {
    if (Date.now() - started > timeoutMs) throw new Error("condition was not reached");
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

function loadClient({ fetchImpl } = {}) {
  FakeBroadcastChannel.instances = [];
  FakeEventSource.last = null;

  const storage = new Map();
  const globalListeners = {};
  const fetchCalls = [];
  const sandbox = {
    URL,
    Promise,
    JSON,
    Object,
    Array,
    Number,
    String,
    Error,
    Math,
    Date,
    console,
    setTimeout,
    clearTimeout,
    CustomEvent: FakeCustomEvent,
    BroadcastChannel: FakeBroadcastChannel,
    EventSource: FakeEventSource,
    location: {
      href: "https://app.example.com/dashboard",
      origin: "https://app.example.com",
    },
    localStorage: {
      getItem: (key) => (storage.has(key) ? storage.get(key) : null),
      setItem: (key, value) => storage.set(key, String(value)),
    },
    document: {
      currentScript: null,
      visibilityState: "visible",
      addEventListener() {},
      removeEventListener() {},
    },
    addEventListener(type, listener) {
      (globalListeners[type] ??= []).push(listener);
    },
    removeEventListener() {},
    dispatchEvent() {
      return true;
    },
    fetch: async (url, options) => {
      fetchCalls.push({ url: String(url), options });
      return fetchImpl ? fetchImpl(url, options) : {
        status: 200,
        ok: true,
        json: async () => ({ active: true, epoch: 3 }),
      };
    },
  };
  sandbox.window = sandbox;

  vm.runInNewContext(clientSource, sandbox, { filename: "client.js" });
  return {
    sandbox,
    fetchCalls,
    channels: FakeBroadcastChannel.instances,
    eventSource: () => FakeEventSource.last,
  };
}

test("same-origin client syncs state and reacts to another tab broadcast", async () => {
  const env = loadClient();
  const client = env.sandbox.KratosSessionSync.create({ pollIntervalMs: 1000 });
  const revokedDetails = [];
  client.on("revoked", (detail) => revokedDetails.push(detail));

  client.start();
  await waitFor(() => client.epoch === 3);
  assert.equal(client.revoked, false);
  assert.equal(env.fetchCalls[0].url, "https://app.example.com/sessions/sync/state");

  const channel = env.channels[0];
  assert.equal(channel.name, "kratos-session-sync");
  channel.emitMessage({ type: "revoked", epoch: 4, reason: "user_logout" });

  assert.equal(client.revoked, true);
  assert.equal(client.epoch, 4);
  assert.equal(revokedDetails.length, 1);
  assert.equal(revokedDetails[0].reason, "user_logout");
  assert.equal(channel.lastMessage.type, "revoked");
  client.stop();
});

test("cross-origin endpoint gets trailing slash and credentials streaming", async () => {
  const env = loadClient();
  const client = env.sandbox.KratosSessionSync.create({
    endpoint: "https://kratos.example/sessions/sync",
  });

  client.start();
  await waitFor(() => env.fetchCalls.length === 1);
  assert.equal(env.fetchCalls[0].url, "https://kratos.example/sessions/sync/state");
  await waitFor(() => env.eventSource() !== null);
  assert.equal(env.eventSource().url, "https://kratos.example/sessions/sync/events");
  assert.equal(env.eventSource().options.withCredentials, true);
  client.stop();
});

test("401 state response marks the tab revoked", async () => {
  const env = loadClient({
    fetchImpl: async () => ({
      status: 401,
      ok: false,
      json: async () => ({ active: false, reason: "session_inactive" }),
    }),
  });
  const client = env.sandbox.KratosSessionSync.create();
  const revoked = [];
  client.on("revoked", (detail) => revoked.push(detail));

  client.start();
  await waitFor(() => client.revoked);
  assert.equal(revoked[0].reason, "session_inactive");
  client.stop();
});

test("state transport failure enters degraded polling without marking revoked", async () => {
  const env = loadClient({
    fetchImpl: async () => {
      throw new Error("IdP gateway timeout");
    },
  });
  const client = env.sandbox.KratosSessionSync.create();
  const degraded = [];
  client.on("degraded", (detail) => degraded.push(detail));

  client.start();
  await waitFor(() => client.degraded);
  assert.equal(client.revoked, false);
  assert.match(degraded[0].error, /IdP gateway timeout/);
  assert.ok(degraded[0].nextPollMs >= 8000);
  client.stop();
});
