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
pub const HMR_CLIENT_JS: &str = r#"(function () {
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

  var EVENTS_URL = resolveEventsUrl();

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

  if (typeof EventSource === "undefined") {
    return;
  }

  var source = new EventSource(EVENTS_URL, { withCredentials: true });

  source.addEventListener("connected", function (ev) {
    var payload = parsePayload(ev.data);
    if (!payload) {
      return;
    }
    dispatch("connected", payload.event, payload);
  });

  source.addEventListener("failed", function (ev) {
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
    showOverlay(err);
    dispatch("failed", payload.event, payload);
  });

  source.addEventListener("reloaded", function (ev) {
    clearOverlay();
    var payload = parsePayload(ev.data);
    if (!payload) {
      return;
    }
    dispatch("reloaded", payload.event, payload);
  });

  source.addEventListener("skipped", function (ev) {
    var payload = parsePayload(ev.data);
    if (!payload) {
      return;
    }
    dispatch("skipped", payload.event, payload);
  });

  source.addEventListener("full-reload", function (ev) {
    var payload = parsePayload(ev.data);
    if (payload) {
      dispatch("full-reload", payload.event, payload);
    }
    window.location.reload();
  });

  source.addEventListener("custom", function (ev) {
    var payload = parsePayload(ev.data);
    if (!payload || !payload.event || typeof payload.event.event !== "string" || !payload.event.event) {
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
})();
"#;
