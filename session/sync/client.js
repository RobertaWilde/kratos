(function (global) {
  "use strict";

  var DEFAULT_PATH = "/sessions/sync";
  var CHANNEL_NAME = "kratos-session-sync";
  var STORAGE_KEY = "kratos.session.sync.epoch";
  var DEFAULT_POLL_INTERVAL_MS = 4000;
  var MAX_POLL_INTERVAL_MS = 15000;

  function resolveEndpoint(options) {
    var configured = options.endpoint ||
      global.KRATOS_SESSION_SYNC_ENDPOINT ||
      (document.currentScript && document.currentScript.dataset && document.currentScript.dataset.endpoint);
    if (configured) {
      return new URL(configured, global.location.href);
    }
    return new URL(DEFAULT_PATH, global.location.origin);
  }

  function baseURL(options) {
    var base = resolveEndpoint(options);
    if (base.pathname.charAt(base.pathname.length - 1) !== "/") {
      base.pathname = base.pathname + "/";
    }
    return base;
  }

  function createClient(options) {
    options = options || {};
    var endpoint = baseURL(options);
    var stateURL = new URL("state", endpoint);
    var eventsURL = new URL("events", endpoint);
    var channel = typeof BroadcastChannel !== "undefined" ? new BroadcastChannel(options.channel || CHANNEL_NAME) : null;
    var storage = global.localStorage || null;
    var epoch = 0;
    try {
      epoch = Number(storage && storage.getItem(options.storageKey || STORAGE_KEY)) || 0;
    } catch (error) {
      epoch = 0;
    }

    var revoked = false;
    var degraded = false;
    var stopped = false;
    var pollTimer = null;
    var pollDelay = DEFAULT_POLL_INTERVAL_MS;
    var eventSource = null;
    var listeners = Object.create(null);

    function persistEpoch(value) {
      epoch = Math.max(epoch, Number(value) || 0);
      if (!storage) return;
      try {
        storage.setItem(options.storageKey || STORAGE_KEY, String(epoch));
      } catch (error) {}
    }

    function emit(name, detail) {
      var event;
      try {
        event = new CustomEvent("kratos:session:" + name, { detail: detail });
        global.dispatchEvent(event);
      } catch (error) {}
      var callbacks = listeners[name] || [];
      callbacks.forEach(function (callback) {
        try { callback(detail); } catch (error) {}
      });
    }

    function clearTimers() {
      if (pollTimer !== null) {
        clearTimeout(pollTimer);
        pollTimer = null;
      }
    }

    function markRevoked(detail) {
      if (revoked || stopped) return;
      revoked = true;
      degraded = false;
      clearTimers();
      if (eventSource) {
        eventSource.close();
        eventSource = null;
      }
      if (detail && typeof detail.epoch !== "undefined") persistEpoch(detail.epoch);
      if (channel) {
        try { channel.postMessage({ type: "revoked", detail: detail || {} }); } catch (error) {}
      }
      emit("revoked", detail || { reason: "session_revoked" });
    }

    function schedulePoll(delay) {
      clearTimers();
      if (stopped) return;
      pollTimer = setTimeout(function () { check().then(function () {
        if (!revoked && !degraded) {
          pollDelay = DEFAULT_POLL_INTERVAL_MS;
          schedulePoll(pollDelay);
        }
      }); }, delay || pollDelay);
    }

    function applyState(data) {
      if (!data) return;
      if (data.active === false) {
        markRevoked(data);
        return;
      }
      persistEpoch(data.epoch);
      if (degraded) {
        degraded = false;
        pollDelay = DEFAULT_POLL_INTERVAL_MS;
        emit("recovered", data);
      }
      emit("state", data);
    }

    function check() {
      if (stopped || revoked) return Promise.resolve();
      return fetch(stateURL, {
        method: "GET",
        credentials: "include",
        cache: "no-store",
        headers: { Accept: "application/json" }
      }).then(function (response) {
        if (response.status === 401) {
          markRevoked({ reason: "session_inactive" });
          return null;
        }
        if (!response.ok) throw new Error("session state request failed: " + response.status);
        return response.json();
      }).then(function (data) {
        if (data) applyState(data);
      }).catch(function (error) {
        if (revoked || stopped) return;
        degraded = true;
        pollDelay = Math.min(pollDelay * 2, MAX_POLL_INTERVAL_MS);
        emit("degraded", { error: String(error && error.message || error), nextPollMs: pollDelay });
        schedulePoll(pollDelay);
      });
    }

    function connectEvents() {
      if (typeof EventSource === "undefined") {
        schedulePoll(DEFAULT_POLL_INTERVAL_MS);
        return;
      }
      try {
        eventSource = new EventSource(eventsURL.toString(), { withCredentials: true });
        eventSource.addEventListener("state", function (message) {
          try { applyState(JSON.parse(message.data)); } catch (error) {}
        });
        eventSource.addEventListener("revoked", function (message) {
          try { markRevoked(JSON.parse(message.data)); } catch (error) { markRevoked({}); }
        });
        eventSource.onerror = function () {
          if (eventSource) {
            eventSource.close();
            eventSource = null;
          }
          schedulePoll(Math.min(pollDelay, MAX_POLL_INTERVAL_MS));
        };
      } catch (error) {
        schedulePoll(DEFAULT_POLL_INTERVAL_MS);
      }
    }

    function onStorage(event) {
      if (event.key !== (options.storageKey || STORAGE_KEY) || !event.newValue) return;
      epoch = Number(event.newValue) || epoch;
    }

    function onChannelMessage(message) {
      if (message && message.data && message.data.type === "revoked") {
        markRevoked(message.data.detail || message.data);
      }
    }

    function onVisibility() {
      if (global.document && global.document.visibilityState === "visible") check();
    }

    function onFocus() { check(); }

    function start() {
      if (started) return client;
      started = true;
      check();
      if (channel) channel.addEventListener("message", onChannelMessage);
      global.addEventListener("storage", onStorage);
      global.addEventListener("focus", onFocus);
      if (global.document) document.addEventListener("visibilitychange", onVisibility);
      connectEvents();
      return client;
    }

    var started = false;
    var client = {
      start: start,
      check: check,
      revoke: markRevoked,
      stop: function () {
        stopped = true;
        clearTimers();
        if (eventSource) eventSource.close();
        if (channel) channel.close();
        global.removeEventListener("storage", onStorage);
        global.removeEventListener("focus", onFocus);
        if (global.document) document.removeEventListener("visibilitychange", onVisibility);
      },
      on: function (name, callback) {
        if (!listeners[name]) listeners[name] = [];
        listeners[name].push(callback);
        return function () {
          listeners[name] = (listeners[name] || []).filter(function (item) { return item !== callback; });
        };
      },
      get epoch() { return epoch; },
      get revoked() { return revoked; },
      get degraded() { return degraded; }
    };
    return client;
  }

  global.KratosSessionSync = { create: createClient };
  if (typeof document !== "undefined" && document.currentScript) {
    global.KratosSessionSync.client = createClient();
    global.KratosSessionSync.client.start();
  }
})(typeof window !== "undefined" ? window : globalThis);
