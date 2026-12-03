// SPDX-FileCopyrightText: 2026 movblock
// SPDX-License-Identifier: LGPL-3.0-or-later

const { PhantomLoader } = require("./api.js");
const { ipcMain } = require("electron");
const fs = require("node:fs");
const path = require("node:path");

const statusChannel = "PhantomLoader.Diagnostics.Status";
const recordChannel = "PhantomLoader.Diagnostics";
const hosts = Object.freeze([
    "galileotelemetry.tencent.com", "tpstelemetry.tencent.com",
    "otheve.beacon.qq.com", "svibeacon.onezapp.com", "oth.str.beacon.qq.com",
    "h.trace.qq.com", "htrace.wetvinfo.com", "report.gamecenter.qq.com"
]);
const maxBodyBytes = 4 * 1024 * 1024;
const maxUrlLength = 4096;
const maxHeaderFields = 64;

let armed = false;

exports.armDiagnostics = () => {
    if (armed) return;
    try {
        const native = PhantomLoader.api.native;
        const outputDirectory = path.join(PhantomLoader.path.data, "diagnostics");
        fs.mkdirSync(outputDirectory, { recursive: true });
        native.armDiagnostics(outputDirectory);
        armed = true;
        console.log("[PhantomLoader] diagnostics collector armed; output: " + outputDirectory);
    } catch (error) {
        console.error("[PhantomLoader] diagnostics collector failed to arm; continuing without it.", error);
    }
};

exports.getStatus = () => PhantomLoader.api.native.diagnosticsStatus();

ipcMain.on(statusChannel, event => {
    event.returnValue = armed ? { hosts: hosts, maxBodyBytes: maxBodyBytes } : null;
});

ipcMain.handle(recordChannel, (event, meta, bytes) => {
    if (!armed || !meta || typeof meta !== "object") return;
    try { write(event, meta, bytes); }
    catch (error) { console.error("[PhantomLoader] diagnostics record rejected.", error); }
});

function text(value, limit) {
    return typeof value === "string" ? value.slice(0, limit) : null;
}

function fields(source, limit) {
    const result = {};
    if (!source || typeof source !== "object") return result;
    for (const name of Object.keys(source).slice(0, limit)) {
        const value = source[name];
        if (typeof value === "string") result[name.slice(0, 128)] = value.slice(0, 1024);
    }
    return result;
}

function write(event, meta, bytes) {
    const url = text(meta.url, maxUrlLength);
    if (!url) return;
    let host;
    try { host = new URL(url).hostname.toLowerCase(); } catch (error) { return; }
    if (hosts.indexOf(host) < 0) return;

    const frame = event.senderFrame || null;
    const line = {
        seq: Number.isInteger(meta.seq) ? meta.seq : 0,
        id: event.sender.id + ":" + (Number.isInteger(meta.seq) ? meta.seq : 0),
        frame: {
            id: frame ? frame.frameTreeNodeId : null,
            url: frame ? String(frame.url).slice(0, maxUrlLength) : null,
            top: frame ? frame.parent === null : null
        },
        kind: text(meta.kind, 16),
        phase: text(meta.phase, 16),
        method: text(meta.method, 16),
        url: url,
        status: Number.isInteger(meta.status) ? meta.status : null,
        error: text(meta.error, 512),
        ts: Number.isFinite(meta.ts) ? Math.trunc(meta.ts) : null,
        ms: Number.isFinite(meta.ms) ? Math.trunc(meta.ms) : null,
        dropped: Number.isInteger(meta.dropped) ? meta.dropped : undefined,
        req_headers: meta.phase === "request" ? fields(meta.headers, maxHeaderFields) : undefined,
        resp_headers: meta.phase === "response" ? fields(meta.headers, maxHeaderFields) : undefined
    };

    const native = PhantomLoader.api.native;
    if (ArrayBuffer.isView(bytes) && bytes.byteLength) {
        const length = Math.min(maxBodyBytes, bytes.byteLength);
        const buffer = Buffer.from(bytes.buffer, bytes.byteOffset, length);
        const name = native.diagnosticsBlob(buffer);
        line.body = name
            ? { file: name, bytes: length, truncated: length < bytes.byteLength || meta.body?.truncated === true }
            : { error: "cap" };
    } else if (meta.body && typeof meta.body.error === "string") {
        line.body = { error: meta.body.error.slice(0, 32) };
    }

    const serialized = JSON.stringify(line);
    native.diagnosticsEvent("js", serialized.slice(1, -1));
}
