// SPDX-FileCopyrightText: 2026 movblock
// SPDX-License-Identifier: LGPL-3.0-or-later

const { contextBridge, ipcRenderer } = require("electron");

const statusChannel = "PhantomLoader.Diagnostics.Status";
const recordChannel = "PhantomLoader.Diagnostics";
const maxInFlight = 64;

// Serialized into the page's main world: it cannot reference anything outside its own body.
function install(configuration, emit) {
    const hosts = configuration.hosts;
    const maxBody = configuration.maxBodyBytes;
    const encoder = new TextEncoder();

    const match = function (value) {
        const raw = typeof value === "string" ? value
            : value && typeof value.url === "string" ? value.url : "";
        if (!raw) return null;
        try {
            const url = new URL(raw, location.href);
            if (url.protocol !== "https:" && url.protocol !== "http:") return null;
            if (hosts.indexOf(url.hostname.toLowerCase()) < 0) return null;
            return url.href;
        } catch (error) { return null; }
    };

    const headers = function (source) {
        const result = {};
        try {
            if (!source) return result;
            if (typeof source.forEach === "function") source.forEach(function (value, name) { result[name] = String(value); });
            else Object.keys(source).forEach(function (name) { result[name] = String(source[name]); });
        } catch (error) { return {}; }
        return result;
    };

    const encode = function (value) {
        const buffer = new Uint8Array(Math.min(value.length * 3, maxBody));
        const { read, written } = encoder.encodeInto(value, buffer);
        return { bytes: buffer.subarray(0, written), truncated: read < value.length };
    };

    const body = function (value) {
        if (value == null) return Promise.resolve(null);
        if (typeof value === "string") return Promise.resolve(encode(value));
        if (typeof URLSearchParams !== "undefined" && value instanceof URLSearchParams)
            return Promise.resolve(encode(value.toString()));
        if (typeof Blob !== "undefined" && value instanceof Blob) {
            return value.slice(0, maxBody).arrayBuffer().then(function (buffer) {
                return { bytes: new Uint8Array(buffer), truncated: value.size > maxBody };
            });
        }
        if (value instanceof ArrayBuffer) value = new Uint8Array(value);
        if (ArrayBuffer.isView(value)) {
            const size = Math.min(value.byteLength, maxBody);
            const bytes = new Uint8Array(value.buffer, value.byteOffset, size).slice();
            return Promise.resolve({ bytes: bytes, truncated: size < value.byteLength });
        }
        if (typeof FormData !== "undefined" && value instanceof FormData) {
            const parts = [];
            value.forEach(function (entry, name) {
                parts.push(typeof entry === "string" ? name + "=" + entry
                    : name + "=file:" + (entry.name || "") + ":" + entry.size + ":" + (entry.type || ""));
            });
            return Promise.resolve(encode(parts.join("&")));
        }
        if (typeof ReadableStream !== "undefined" && value instanceof ReadableStream)
            return Promise.resolve({ error: "stream" });
        return Promise.resolve(null);
    };

    const concat = function (chunks, total) {
        const joined = new Uint8Array(total);
        let offset = 0;
        for (const chunk of chunks) { joined.set(chunk, offset); offset += chunk.length; }
        return joined;
    };

    const readCapped = function (stream, limit) {
        const reader = stream.getReader();
        const chunks = [];
        let total = 0;
        const pump = function () {
            return reader.read().then(function (step) {
                if (step.done) return { bytes: concat(chunks, total), truncated: false };
                const chunk = step.value;
                if (total + chunk.length > limit) {
                    chunks.push(chunk.subarray(0, limit - total));
                    reader.cancel().catch(function () {});
                    return { bytes: concat(chunks, limit), truncated: true };
                }
                chunks.push(chunk);
                total += chunk.length;
                return pump();
            });
        };
        return pump();
    };

    const record = function (meta, bytes) {
        try {
            const pending = emit(meta, bytes || null);
            if (pending && typeof pending.catch === "function") pending.catch(function () {});
        } catch (error) {}
    };

    const recordBody = function (meta, body) {
        const bytes = body?.bytes ?? null;
        meta.body = body?.error ? { error: body.error }
            : { bytes: bytes?.byteLength ?? 0, truncated: body?.truncated ?? false };
        record(meta, bytes);
    };

    record({ kind: "hello", top: window.top === window, href: location.href,
        hooks: ["fetch", "xhr", "beacon"], ts: Date.now() }, null);

    const originalFetch = window.fetch;
    if (typeof originalFetch === "function") {
        window.fetch = function fetch(input, init) {
            let captured = null;
            try {
                const url = match(input);
                if (url) {
                    const request = input && typeof input === "object" && typeof input.clone === "function" ? input : null;
                    const method = String((init && init.method) || (request && request.method) || "GET").toUpperCase();
                    const head = headers((init && init.headers) || (request && request.headers));
                    const upload = request?.body && init?.body == null
                        ? readCapped(request.clone().body, maxBody) : body(init?.body);
                    captured = { url: url, method: method, head: head, body: upload };
                }
            } catch (error) { captured = null; }
            const promise = originalFetch.apply(this, arguments);
            if (!captured) return promise;
            const start = performance.now();
            captured.body.then(function (result) {
                recordBody({ kind: "fetch", phase: "request", method: captured.method, url: captured.url,
                    headers: captured.head, ts: Date.now() }, result);
            }, function () {});
            promise.then(function (response) {
                const elapsed = Math.round(performance.now() - start);
                const base = { kind: "fetch", phase: "response", method: captured.method, url: captured.url,
                    status: response.status, ms: elapsed };
                try {
                    const length = Number(response.headers.get("content-length"));
                    if (Number.isFinite(length) && length > maxBody)
                        return record(Object.assign(base, { body: { bytes: length, error: "size" } }), null);
                    const clone = response.clone();
                    if (!clone.body) return record(Object.assign(base, { body: { bytes: 0 } }), null);
                    readCapped(clone.body, maxBody).then(function (result) {
                        recordBody(base, result);
                    }, function () { record(Object.assign(base, { body: { error: "read" } }), null); });
                } catch (error) { record(Object.assign(base, { body: { error: "read" } }), null); }
            }, function (error) {
                record({ kind: "fetch", phase: "response", method: captured.method, url: captured.url,
                    status: 0, error: String((error && error.message) || error) }, null);
            });
            return promise;
        };
    }

    const open = XMLHttpRequest.prototype.open;
    const send = XMLHttpRequest.prototype.send;
    const states = new WeakMap();
    XMLHttpRequest.prototype.open = function (method, url) {
        try { states.set(this, { method: String(method).toUpperCase(), url: match(url) }); } catch (error) {}
        return open.apply(this, arguments);
    };
    XMLHttpRequest.prototype.send = function (requestBody) {
        const state = states.get(this);
        if (state && state.url) {
            try {
                const target = this;
                const pending = body(requestBody);
                const start = performance.now();
                this.addEventListener("loadend", function () {
                    try {
                        const type = target.responseType;
                        let response;
                        if (type === "" || type === "text") response = body(target.responseText || "");
                        else if (type === "json") response = body(JSON.stringify(target.response));
                        else if (type === "arraybuffer" || type === "blob") response = body(target.response);
                        else response = Promise.resolve(null);
                        const elapsed = Math.round(performance.now() - start);
                        const status = target.status;
                        pending.then(function (result) {
                            recordBody({ kind: "xhr", phase: "request", method: state.method, url: state.url,
                                ts: Date.now() }, result);
                        }, function () {});
                        response.then(function (result) {
                            recordBody({ kind: "xhr", phase: "response", method: state.method, url: state.url,
                                status: status, ms: elapsed }, result);
                        }, function () {});
                    } catch (error) {}
                }, { once: true });
            } catch (error) {}
        }
        return send.apply(this, arguments);
    };

    if (typeof Navigator !== "undefined" && typeof Navigator.prototype.sendBeacon === "function") {
        const beacon = Navigator.prototype.sendBeacon;
        Navigator.prototype.sendBeacon = function (url, data) {
            const accepted = beacon.apply(this, arguments);
            try {
                const target = match(url);
                if (target) body(data).then(function (result) {
                    recordBody({ kind: "beacon", phase: "request", method: "POST", url: target, ts: Date.now(),
                        accepted: accepted === true }, result);
                }, function () {});
            } catch (error) {}
            return accepted;
        };
    }
}

exports.install = () => {
    let configuration;
    try { configuration = ipcRenderer.sendSync(statusChannel); } catch (error) { return; }
    if (!configuration || !Array.isArray(configuration.hosts) || !configuration.hosts.length) return;
    let sequence = 0, inFlight = 0, dropped = 0;
    const emit = (meta, bytes) => {
        if (inFlight >= maxInFlight) { dropped += 1; return Promise.resolve(); }
        inFlight += 1;
        meta.seq = ++sequence;
        if (dropped) { meta.dropped = dropped; dropped = 0; }
        return ipcRenderer.invoke(recordChannel, meta, bytes || null)
            .then(() => {}, () => {}).then(() => { inFlight -= 1; });
    };
    try { contextBridge.executeInMainWorld({ func: install, args: [configuration, emit] }); }
    catch (error) { console.log("[Preload] diagnostics hooks: ", error); }
};
