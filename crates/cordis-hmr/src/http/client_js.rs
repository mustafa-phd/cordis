/// Canonical MIME content type for the browser HMR client JavaScript runtime.
pub const JS_CONTENT_TYPE: &str = "application/javascript; charset=utf-8";

/// Self-contained browser HMR client and isolated Shadow DOM error overlay runtime
/// served at `GET /hmr/client.js`.
///
/// Security and performance invariants:
/// - Zero regular expressions (`RegExp` or regex literals).
/// - Zero `innerHTML` / `outerHTML` / `insertAdjacentHTML` / `document.write`; all dynamic
///   fields are inserted exclusively via `textContent` and text nodes.
/// - Styles are encapsulated inside a Shadow DOM custom element (`cordis-error-overlay`)
///   so host page styles are never mutated.
/// - Connects to `/hmr/events` via native `EventSource` with automatic `Last-Event-ID`
///   recovery and `SameSite=Strict` `HttpOnly` session cookie authentication.
#[doc(hidden)]
pub const HMR_CLIENT_JS: &str = r##"(function () {
  "use strict";

  if (typeof window === "undefined" || typeof document === "undefined") {
    return;
  }
  if (window.__CORDIS_HMR_CLIENT__) {
    return;
  }

  var listeners = new Map();
  var onceWrappers = new Map();

  function addListener(eventName, handler) {
    if (typeof eventName !== "string" || !eventName || typeof handler !== "function") {
      return;
    }
    var bucket = listeners.get(eventName);
    if (!bucket) {
      bucket = new Set();
      listeners.set(eventName, bucket);
    }
    bucket.add(handler);
  }

  function removeListener(eventName, handler) {
    if (typeof eventName !== "string" || !eventName || typeof handler !== "function") {
      return;
    }
    var bucket = listeners.get(eventName);
    if (bucket) {
      bucket.delete(handler);
    }
    var onceMap = onceWrappers.get(eventName);
    if (onceMap) {
      var wrapped = onceMap.get(handler);
      if (wrapped) {
        onceMap.delete(handler);
        if (bucket) {
          bucket.delete(wrapped);
        }
        if (onceMap.size === 0) {
          onceWrappers.delete(eventName);
        }
      }
    }
    if (bucket && bucket.size === 0) {
      listeners.delete(eventName);
    }
  }

  function addOnceListener(eventName, handler) {
    if (typeof eventName !== "string" || !eventName || typeof handler !== "function") {
      return;
    }
    var onceMap = onceWrappers.get(eventName);
    if (!onceMap) {
      onceMap = new Map();
      onceWrappers.set(eventName, onceMap);
    }
    if (onceMap.has(handler)) {
      return;
    }
    function wrapper(data, envelope) {
      removeListener(eventName, handler);
      handler(data, envelope);
    }
    onceMap.set(handler, wrapper);
    addListener(eventName, wrapper);
  }

  function dispatch(eventName, data, envelope) {
    var bucket = listeners.get(eventName);
    if (!bucket || bucket.size === 0) {
      return;
    }
    var snapshot = Array.from(bucket);
    for (var i = 0; i < snapshot.length; i += 1) {
      try {
        snapshot[i](data, envelope);
      } catch (err) {
        if (typeof console !== "undefined" && typeof console.error === "function") {
          console.error("[cordis-hmr] listener error for \"" + eventName + "\":", err);
        }
      }
    }
  }

  window.__CORDIS_HMR_CLIENT__ = Object.freeze({
    on: addListener,
    off: removeListener,
    once: addOnceListener
  });

  var OVERLAY_TAG = "cordis-error-overlay";
  var STATUS_TAG = "cordis-hmr-status";

  function resolveEventsUrl() {
    var scriptSrc =
      document.currentScript && typeof document.currentScript.src === "string"
        ? document.currentScript.src
        : "";
    if (!scriptSrc || typeof URL === "undefined") {
      return "/hmr/events";
    }
    try {
      var resolved = new URL("/hmr/events", scriptSrc);
      if (typeof window.location !== "undefined" && resolved.origin === window.location.origin) {
        return "/hmr/events";
      }
      return resolved.toString();
    } catch (_err) {
      return "/hmr/events";
    }
  }

  function resolveClientUrl() {
    var scriptSrc =
      document.currentScript && typeof document.currentScript.src === "string"
        ? document.currentScript.src
        : "";
    if (!scriptSrc || typeof URL === "undefined") {
      return "/hmr/client.js";
    }
    try {
      var resolved = new URL("/hmr/client.js", scriptSrc);
      if (typeof window.location !== "undefined" && resolved.origin === window.location.origin) {
        return "/hmr/client.js";
      }
      return resolved.toString();
    } catch (_err) {
      return "/hmr/client.js";
    }
  }

  var EVENTS_URL = resolveEventsUrl();
  var CLIENT_URL = resolveClientUrl();

  var STATUS_CSS = [
    ":host {",
    "  all: initial;",
    "  position: fixed;",
    "  right: 16px;",
    "  bottom: 16px;",
    "  z-index: 2147483646;",
    "  pointer-events: none;",
    "  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;",
    "}",
    ".pill {",
    "  display: inline-flex;",
    "  align-items: center;",
    "  gap: 8px;",
    "  padding: 7px 12px;",
    "  border-radius: 9999px;",
    "  background: rgba(20, 23, 31, 0.92);",
    "  border: 1px solid #303646;",
    "  box-shadow: 0 8px 24px rgba(0, 0, 0, 0.35);",
    "  color: #e5e7eb;",
    "  font-size: 12px;",
    "  line-height: 1.2;",
    "}",
    ".dot {",
    "  width: 8px;",
    "  height: 8px;",
    "  border-radius: 50%;",
    "  background: #f59e0b;",
    "  flex-shrink: 0;",
    "}"
  ].join("\n");

  var OVERLAY_CSS = [
    ":host {",
    "  all: initial;",
    "  position: fixed;",
    "  inset: 0;",
    "  z-index: 2147483647;",
    "  display: flex;",
    "  align-items: flex-start;",
    "  justify-content: center;",
    "  padding: 40px 20px;",
    "  box-sizing: border-box;",
    "  background: rgba(10, 12, 16, 0.78);",
    "  backdrop-filter: blur(4px);",
    "  font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;",
    "  color: #f3f4f6;",
    "  overflow: auto;",
    "}",
    ".panel {",
    "  width: 100%;",
    "  max-width: 820px;",
    "  background: #14171f;",
    "  border: 1px solid #303646;",
    "  border-top: 4px solid #ef4444;",
    "  border-radius: 10px;",
    "  box-shadow: 0 24px 64px rgba(0, 0, 0, 0.55);",
    "  overflow: hidden;",
    "}",
    ".header {",
    "  display: flex;",
    "  align-items: center;",
    "  justify-content: space-between;",
    "  gap: 12px;",
    "  padding: 14px 18px;",
    "  background: #1b1f2a;",
    "  border-bottom: 1px solid #2a3040;",
    "}",
    ".title-group {",
    "  display: flex;",
    "  align-items: center;",
    "  flex-wrap: wrap;",
    "  gap: 10px;",
    "  min-width: 0;",
    "}",
    ".badge {",
    "  display: inline-block;",
    "  padding: 3px 8px;",
    "  border-radius: 4px;",
    "  background: rgba(239, 68, 68, 0.18);",
    "  border: 1px solid rgba(239, 68, 68, 0.45);",
    "  color: #fca5a5;",
    "  font-size: 11px;",
    "  font-weight: 700;",
    "  text-transform: uppercase;",
    "  letter-spacing: 0.04em;",
    "}",
    ".title {",
    "  margin: 0;",
    "  font-size: 14px;",
    "  font-weight: 700;",
    "  color: #ffffff;",
    "}",
    ".dismiss {",
    "  appearance: none;",
    "  border: 1px solid #3a4256;",
    "  background: #232836;",
    "  color: #e5e7eb;",
    "  border-radius: 6px;",
    "  padding: 6px 12px;",
    "  font: inherit;",
    "  font-size: 12px;",
    "  cursor: pointer;",
    "  flex-shrink: 0;",
    "}",
    ".dismiss:hover {",
    "  background: #2d3446;",
    "  border-color: #525d78;",
    "}",
    ".body {",
    "  padding: 18px;",
    "  display: flex;",
    "  flex-direction: column;",
    "  gap: 14px;",
    "}",
    ".meta {",
    "  display: grid;",
    "  grid-template-columns: auto 1fr;",
    "  gap: 6px 14px;",
    "  font-size: 12px;",
    "  margin: 0;",
    "}",
    ".meta-label {",
    "  color: #9ca3af;",
    "  font-weight: 600;",
    "}",
    ".meta-value {",
    "  color: #e5e7eb;",
    "  word-break: break-all;",
    "}",
    ".message {",
    "  margin: 0;",
    "  padding: 14px;",
    "  border-radius: 6px;",
    "  background: #0d1017;",
    "  border: 1px solid #262c3a;",
    "  color: #fecaca;",
    "  font-size: 13px;",
    "  line-height: 1.55;",
    "  white-space: pre-wrap;",
    "  word-break: break-word;",
    "  overflow-x: auto;",
    "}",
    ".footer {",
    "  padding: 10px 18px;",
    "  background: #10131a;",
    "  border-top: 1px solid #232938;",
    "  font-size: 11px;",
    "  color: #9ca3af;",
    "}"
  ].join("\n");

  function addMetaRow(container, label, value) {
    if (!value) {
      return;
    }
    var labelEl = document.createElement("span");
    labelEl.className = "meta-label";
    labelEl.textContent = label;
    var valueEl = document.createElement("span");
    valueEl.className = "meta-value";
    valueEl.textContent = value;
    container.appendChild(labelEl);
    container.appendChild(valueEl);
  }

  function formatFiberIds(fiberIds) {
    if (!Array.isArray(fiberIds) || fiberIds.length === 0) {
      return "";
    }
    var parts = [];
    for (var i = 0; i < fiberIds.length; i += 1) {
      parts.push(String(fiberIds[i]));
    }
    return parts.join(", ");
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  if (typeof customElements !== "undefined" && !customElements.get(OVERLAY_TAG)) {
    class CordisErrorOverlay extends HTMLElement {
      constructor() {
        super();
        this._shadow = this.attachShadow({ mode: "open" });
        this._onKeyDown = this._handleKeyDown.bind(this);
      }

      connectedCallback() {
        window.addEventListener("keydown", this._onKeyDown);
      }

      disconnectedCallback() {
        window.removeEventListener("keydown", this._onKeyDown);
      }

      _handleKeyDown(ev) {
        if (ev && ev.key === "Escape") {
          this.remove();
        }
      }

      setError(err) {
        var root = this._shadow;
        clearNode(root);

        var style = document.createElement("style");
        style.textContent = OVERLAY_CSS;
        root.appendChild(style);

        var panel = document.createElement("div");
        panel.className = "panel";
        panel.setAttribute("role", "alertdialog");
        panel.setAttribute("aria-modal", "true");
        panel.setAttribute("aria-label", "Cordis HMR Error");

        var header = document.createElement("div");
        header.className = "header";

        var titleGroup = document.createElement("div");
        titleGroup.className = "title-group";

        var phase = err && typeof err.phase === "string" && err.phase ? err.phase : "error";
        var badge = document.createElement("span");
        badge.className = "badge";
        badge.textContent = phase;
        titleGroup.appendChild(badge);

        var pluginName =
          err && typeof err.plugin_name === "string" && err.plugin_name
            ? err.plugin_name
            : "unknown plugin";
        var title = document.createElement("h2");
        title.className = "title";
        title.textContent = "HMR Reload Failed: " + pluginName;
        titleGroup.appendChild(title);

        var dismissBtn = document.createElement("button");
        dismissBtn.type = "button";
        dismissBtn.className = "dismiss";
        dismissBtn.textContent = "Dismiss (Esc)";
        var self = this;
        dismissBtn.addEventListener("click", function () {
          self.remove();
        });

        header.appendChild(titleGroup);
        header.appendChild(dismissBtn);
        panel.appendChild(header);

        var body = document.createElement("div");
        body.className = "body";

        var meta = document.createElement("div");
        meta.className = "meta";
        addMetaRow(meta, "Phase", phase);
        addMetaRow(meta, "Plugin", pluginName);
        if (err && typeof err.path === "string" && err.path) {
          addMetaRow(meta, "Path", err.path);
        }
        var fiberText = err ? formatFiberIds(err.fiber_ids) : "";
        if (fiberText) {
          addMetaRow(meta, "Fibers", fiberText);
        }
        body.appendChild(meta);

        var msg = document.createElement("pre");
        msg.className = "message";
        msg.textContent =
          err && typeof err.message === "string" && err.message
            ? err.message
            : "Hot reload failed.";
        body.appendChild(msg);

        panel.appendChild(body);

        var footer = document.createElement("div");
        footer.className = "footer";
        footer.textContent =
          "Save a fix to clear this overlay automatically, or press Esc to dismiss.";
        panel.appendChild(footer);

        root.appendChild(panel);
      }
    }

    customElements.define(OVERLAY_TAG, CordisErrorOverlay);
  }

  if (typeof customElements !== "undefined" && !customElements.get(STATUS_TAG)) {
    class CordisHmrStatus extends HTMLElement {
      constructor() {
        super();
        this._shadow = this.attachShadow({ mode: "open" });
      }

      setStatus(text) {
        var root = this._shadow;
        clearNode(root);

        var style = document.createElement("style");
        style.textContent = STATUS_CSS;
        root.appendChild(style);

        var pill = document.createElement("div");
        pill.className = "pill";
        pill.setAttribute("role", "status");
        pill.setAttribute("aria-live", "polite");

        var dot = document.createElement("span");
        dot.className = "dot";
        pill.appendChild(dot);

        var label = document.createElement("span");
        label.textContent = text;
        pill.appendChild(label);

        root.appendChild(pill);
      }
    }

    customElements.define(STATUS_TAG, CordisHmrStatus);
  }

  function showReconnectingStatus(text) {
    var existing = document.querySelector(STATUS_TAG);
    var badge = existing || document.createElement(STATUS_TAG);
    if (typeof badge.setStatus === "function") {
      badge.setStatus(text);
    }
    if (!existing) {
      var mountTarget = document.body || document.documentElement;
      if (mountTarget) {
        mountTarget.appendChild(badge);
      }
    }
  }

  function hideReconnectingStatus() {
    var existing = document.querySelector(STATUS_TAG);
    if (existing) {
      existing.remove();
    }
  }

  function showOverlay(err) {
    var existing = document.querySelector(OVERLAY_TAG);
    var overlay = existing || document.createElement(OVERLAY_TAG);
    if (typeof overlay.setError === "function") {
      overlay.setError(err);
    }
    if (!existing) {
      var mountTarget = document.body || document.documentElement;
      if (mountTarget) {
        mountTarget.appendChild(overlay);
      }
    }
  }

  function clearOverlay() {
    var existing = document.querySelector(OVERLAY_TAG);
    if (existing) {
      existing.remove();
    }
  }

  function parsePayload(raw) {
    try {
      return JSON.parse(raw);
    } catch (_err) {
      return null;
    }
  }

  function pageBaseHref() {
    return window.location && typeof window.location.href === "string"
      ? window.location.href
      : "http://localhost/";
  }

  function normalizeStylesheetPathname(rawHref) {
    if (typeof rawHref !== "string") return "";
    var normalized = rawHref.trim().split("\\").join("/");
    if (!normalized) return "";
    if (typeof URL !== "undefined") {
      try { return new URL(normalized, pageBaseHref()).pathname; } catch (_err) {}
    }
    var hashIdx = normalized.indexOf("#");
    if (hashIdx !== -1) normalized = normalized.slice(0, hashIdx);
    var queryIdx = normalized.indexOf("?");
    if (queryIdx !== -1) normalized = normalized.slice(0, queryIdx);
    return normalized.charAt(0) === "/" ? normalized : "/" + normalized;
  }

  function buildCacheBustedHref(rawHref, timestampMs) {
    var stamp = String(timestampMs);
    if (typeof URL !== "undefined") {
      try {
        var parsed = new URL(rawHref, pageBaseHref());
        parsed.searchParams.set("t", stamp);
        return parsed.href;
      } catch (_err) {}
    }
    var hashIdx = rawHref.indexOf("#");
    var hash = hashIdx !== -1 ? rawHref.slice(hashIdx) : "";
    var base = hashIdx !== -1 ? rawHref.slice(0, hashIdx) : rawHref;
    return base + (base.indexOf("?") === -1 ? "?" : "&") + "t=" + encodeURIComponent(stamp) + hash;
  }

  function hotSwapStylesheet(targetHref, timestampMs) {
    var targetPathname = normalizeStylesheetPathname(targetHref);
    if (!targetPathname || typeof document.querySelectorAll !== "function") return 0;
    var links = document.querySelectorAll('link[rel="stylesheet"]');
    var matched = 0;
    for (var i = 0; i < links.length; i += 1) {
      var link = links[i];
      if (link.dataset && link.dataset.cordisHmrPending === "1") continue;
      var rawHref = typeof link.getAttribute === "function" ? link.getAttribute("href") : link.href;
      if (!rawHref || normalizeStylesheetPathname(rawHref) !== targetPathname || !link.parentNode) continue;
      var nextLink = link.cloneNode(false);
      if (nextLink.dataset) nextLink.dataset.cordisHmrPending = "1";
      nextLink.href = buildCacheBustedHref(rawHref, timestampMs);
      (function (oldEl, newEl) {
        var settled = false;
        newEl.onload = function () {
          if (settled) return;
          settled = true;
          if (newEl.dataset) delete newEl.dataset.cordisHmrPending;
          if (oldEl.parentNode) oldEl.parentNode.removeChild(oldEl);
        };
        newEl.onerror = function () {
          if (settled) return;
          settled = true;
          if (newEl.parentNode) newEl.parentNode.removeChild(newEl);
        };
      })(link, nextLink);
      link.parentNode.insertBefore(nextLink, link.nextSibling);
      matched += 1;
    }
    return matched;
  }

  if (typeof EventSource === "undefined") {
    return;
  }

  var RECONNECT_INITIAL_MS = 250;
  var RECONNECT_MAX_MS = 5000;
  var SKIP_REASON_DIGEST_UNCHANGED = "artifact digest unchanged";
  var activeErrors = new Map();
  var currentSource = null;
  var reconnectTimer = null;
  var reconnectDelayMs = RECONNECT_INITIAL_MS;
  var reconnecting = false;
  var knownServerEpoch = null;
  var lastEventId = null;

  function recordLastEventId(ev) {
    if (ev && typeof ev.lastEventId === "string" && ev.lastEventId) {
      lastEventId = ev.lastEventId;
    }
  }

  function buildEventsUrl(cursor) {
    if (!cursor) {
      return EVENTS_URL;
    }
    var sep = EVENTS_URL.indexOf("?") === -1 ? "?" : "&";
    return EVENTS_URL + sep + "last_event_id=" + encodeURIComponent(cursor);
  }

  function errorKeyFor(path, err) {
    if (typeof path === "string" && path) {
      return path;
    }
    if (err && typeof err.path === "string" && err.path) {
      return err.path;
    }
    if (err && typeof err.plugin_name === "string" && err.plugin_name) {
      return err.plugin_name;
    }
    return "__unknown__";
  }

  function refreshAndReconnect() {
    if (typeof fetch !== "function") {
      reconnecting = false;
      connect();
      return;
    }
    fetch(CLIENT_URL, {
      method: "HEAD",
      credentials: "include",
      cache: "no-store"
    })
      .then(function (resp) {
        if (resp && (resp.ok || resp.status === 204)) {
          reconnecting = false;
          connect();
        } else {
          reconnecting = false;
          scheduleReconnect();
        }
      })
      .catch(function () {
        reconnecting = false;
        scheduleReconnect();
      });
  }

  function scheduleReconnect() {
    if (reconnecting) {
      return;
    }
    reconnecting = true;
    if (currentSource) {
      currentSource.close();
      currentSource = null;
    }
    showReconnectingStatus("HMR reconnecting...");
    var delay = reconnectDelayMs;
    reconnectDelayMs = Math.min(reconnectDelayMs * 2, RECONNECT_MAX_MS);
    if (reconnectTimer !== null) {
      clearTimeout(reconnectTimer);
    }
    reconnectTimer = setTimeout(function () {
      reconnectTimer = null;
      refreshAndReconnect();
    }, delay);
  }

  function connect() {
    if (currentSource) {
      currentSource.close();
    }
    var sentCursor = Boolean(lastEventId);
    var source = new EventSource(buildEventsUrl(lastEventId), { withCredentials: true });
    currentSource = source;

    source.onerror = function () {
      if (currentSource !== source) {
        return;
      }
      scheduleReconnect();
    };

    source.addEventListener("connected", function (ev) {
      recordLastEventId(ev);
      reconnectDelayMs = RECONNECT_INITIAL_MS;
      hideReconnectingStatus();
      var payload = parsePayload(ev.data);
      if (!payload) {
        return;
      }
      var incomingEpoch =
        payload.event &&
        typeof payload.event.server_epoch === "string" &&
        payload.event.server_epoch
          ? payload.event.server_epoch
          : null;
      if (
        knownServerEpoch !== null &&
        incomingEpoch !== null &&
        incomingEpoch !== knownServerEpoch
      ) {
        dispatch("connected", payload.event, payload);
        window.location.reload();
        return;
      }
      if (incomingEpoch !== null) {
        knownServerEpoch = incomingEpoch;
      }
      if (!sentCursor) {
        activeErrors.clear();
        clearOverlay();
      }
      dispatch("connected", payload.event, payload);
    });

    source.addEventListener("failed", function (ev) {
      recordLastEventId(ev);
      var payload = parsePayload(ev.data);
      if (!payload || !payload.event) {
        return;
      }
      var err = payload.event.error || payload.event;
      if (err && !err.path && typeof payload.event.path === "string") {
        err = {
          phase: err.phase,
          plugin_name: err.plugin_name,
          path: payload.event.path,
          message: err.message,
          fiber_ids: err.fiber_ids
        };
      }
      var key = errorKeyFor(payload.event.path, err);
      activeErrors.set(key, err);
      showOverlay(err);
      dispatch("failed", payload.event, payload);
    });

    source.addEventListener("reloaded", function (ev) {
      recordLastEventId(ev);
      var payload = parsePayload(ev.data);
      if (!payload) {
        return;
      }
      if (payload.event && typeof payload.event.path === "string" && payload.event.path) {
        activeErrors.delete(payload.event.path);
      }
      if (activeErrors.size === 0) {
        clearOverlay();
      } else {
        showOverlay(activeErrors.values().next().value);
      }
      dispatch("reloaded", payload.event, payload);
    });

    source.addEventListener("skipped", function (ev) {
      recordLastEventId(ev);
      var payload = parsePayload(ev.data);
      if (!payload) {
        return;
      }
      if (
        payload.event &&
        payload.event.reason === SKIP_REASON_DIGEST_UNCHANGED &&
        typeof payload.event.path === "string" &&
        payload.event.path
      ) {
        activeErrors.delete(payload.event.path);
        if (activeErrors.size === 0) {
          clearOverlay();
        } else {
          showOverlay(activeErrors.values().next().value);
        }
      }
      dispatch("skipped", payload.event, payload);
    });

    source.addEventListener("full-reload", function (ev) {
      recordLastEventId(ev);
      var payload = parsePayload(ev.data);
      if (payload) {
        dispatch("full-reload", payload.event, payload);
      }
      window.location.reload();
    });

    source.addEventListener("custom", function (ev) {
      recordLastEventId(ev);
      var payload = parsePayload(ev.data);
      if (
        !payload ||
        !payload.event ||
        typeof payload.event.event !== "string" ||
        !payload.event.event
      ) {
        return;
      }
      var customName = payload.event.event;
      var customData = {
        event: customName,
        payload: typeof payload.event.payload === "string" ? payload.event.payload : ""
      };
      dispatch(customName, customData, payload);
      if (customName !== "custom") {
        dispatch("custom", customData, payload);
      }
    });

    source.addEventListener("css-update", function (ev) {
      recordLastEventId(ev);
      var payload = parsePayload(ev.data);
      if (!payload || !payload.event) return;
      var evData = payload.event;
      var targetHref =
        typeof evData.href === "string" && evData.href
          ? evData.href
          : typeof evData.path === "string" ? evData.path : "";
      var ts =
        typeof evData.timestamp_ms === "number"
          ? evData.timestamp_ms
          : typeof payload.timestamp_ms === "number" ? payload.timestamp_ms : Date.now();
      if (targetHref) hotSwapStylesheet(targetHref, ts);
      dispatch("css-update", evData, payload);
    });
  }

  connect();
})();
"##;
