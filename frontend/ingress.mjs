// Small HTTP ingress that sits in front of the standalone Next.js server.
//
// The Next.js rewrite preserves any client-supplied X-Forwarded-For header,
// so the first layer has to overwrite forwarding headers from the real TCP
// socket before Next.js sees the request. The standalone server listens only
// on loopback inside this container; this ingress is the public listener.

import { spawn } from "node:child_process";
import http from "node:http";
import { isIP } from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "proxy-connection",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
]);

const SPOOFABLE_IDENTITY_HEADERS = new Set([
  "forwarded",
  "x-real-ip",
  "cf-connecting-ip",
  "true-client-ip",
  "x-client-ip",
  "x-cluster-client-ip",
]);

export function normalizeClientAddress(remoteAddress) {
  if (typeof remoteAddress !== "string") return null;
  let candidate = remoteAddress.trim();
  const zoneIndex = candidate.indexOf("%");
  if (zoneIndex !== -1) candidate = candidate.slice(0, zoneIndex);
  if (candidate.toLowerCase().startsWith("::ffff:")) {
    const mapped = candidate.slice("::ffff:".length);
    if (isIP(mapped) === 4) return mapped;
  }
  return isIP(candidate) ? candidate : null;
}

function connectionHeaderTokens(headers) {
  const rawValues = [];
  for (const [rawName, value] of Object.entries(headers)) {
    if (rawName.toLowerCase() !== "connection" || value === undefined) continue;
    rawValues.push(...(Array.isArray(value) ? value : [value]));
  }
  return new Set(
    rawValues
      .flatMap((value) => String(value).split(","))
      .map((token) => token.trim().toLowerCase())
      .filter(Boolean),
  );
}

function shouldStripRequestHeader(name, connectionTokens) {
  return (
    HOP_BY_HOP_HEADERS.has(name) ||
    connectionTokens.has(name) ||
    SPOOFABLE_IDENTITY_HEADERS.has(name) ||
    name.startsWith("x-forwarded-")
  );
}

export function buildUpstreamHeaders(incomingHeaders, remoteAddress) {
  const connectionTokens = connectionHeaderTokens(incomingHeaders);
  const headers = {};
  for (const [rawName, value] of Object.entries(incomingHeaders)) {
    if (value === undefined) continue;
    const name = rawName.toLowerCase();
    if (shouldStripRequestHeader(name, connectionTokens)) continue;
    headers[name] = value;
  }
  const clientAddress = normalizeClientAddress(remoteAddress);
  if (clientAddress) headers["x-forwarded-for"] = clientAddress;
  return headers;
}

export function sanitizeResponseHeaders(upstreamHeaders) {
  const connectionTokens = connectionHeaderTokens(upstreamHeaders);
  const headers = {};
  for (const [rawName, value] of Object.entries(upstreamHeaders)) {
    if (value === undefined) continue;
    const name = rawName.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(name) || connectionTokens.has(name)) continue;
    headers[name] = value;
  }
  return headers;
}

export function createIngressServer({
  upstreamHost = "127.0.0.1",
  upstreamPort,
}) {
  if (!Number.isInteger(upstreamPort) || upstreamPort < 1 || upstreamPort > 65535) {
    throw new Error("upstreamPort must be a valid TCP port");
  }
  return http.createServer((req, res) => {
    if (!req.url || !req.url.startsWith("/")) {
      res.writeHead(400, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Bad request");
      return;
    }
    const headers = buildUpstreamHeaders(req.headers, req.socket.remoteAddress);
    const upstreamReq = http.request(
      {
        host: upstreamHost,
        port: upstreamPort,
        method: req.method,
        path: req.url,
        headers,
      },
      (upstreamRes) => {
        res.writeHead(
          upstreamRes.statusCode || 502,
          sanitizeResponseHeaders(upstreamRes.headers),
        );
        upstreamRes.on("error", () => res.destroy());
        upstreamRes.pipe(res);
      },
    );
    let completed = false;
    res.on("finish", () => {
      completed = true;
    });
    res.on("close", () => {
      if (!res.writableEnded) upstreamReq.destroy();
    });
    upstreamReq.on("error", () => {
      if (completed) return;
      if (!res.headersSent) {
        res.writeHead(502, { "Content-Type": "text/plain; charset=utf-8" });
      }
      if (!res.writableEnded) res.end("Bad gateway");
    });
    req.on("error", () => upstreamReq.destroy());
    req.pipe(upstreamReq);
  });
}

function parsePort(raw, fallback, name) {
  const text = (raw ?? "").trim();
  const port = text ? Number(text) : fallback;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`${name} must be a valid TCP port`);
  }
  return port;
}

function startIngress() {
  const publicHost = (process.env.INGRESS_HOST || "0.0.0.0").trim();
  const publicPort = parsePort(process.env.PORT, 3000, "PORT");
  const upstreamPort = parsePort(
    process.env.INGRESS_UPSTREAM_PORT,
    3100,
    "INGRESS_UPSTREAM_PORT",
  );
  if (publicPort === upstreamPort) {
    throw new Error("PORT and INGRESS_UPSTREAM_PORT must differ");
  }

  const here = path.dirname(fileURLToPath(import.meta.url));
  const server = createIngressServer({ upstreamPort });
  const child = spawn(process.execPath, [path.join(here, "server.js")], {
    cwd: here,
    env: {
      ...process.env,
      HOSTNAME: "127.0.0.1",
      PORT: String(upstreamPort),
    },
    stdio: "inherit",
  });

  let stopping = false;
  const stop = (signal) => {
    if (stopping) return;
    stopping = true;
    server.close();
    if (child.exitCode === null && child.signalCode === null) {
      child.kill(signal);
    }
    setTimeout(() => process.exit(0), 5000).unref();
  };
  process.once("SIGTERM", () => stop("SIGTERM"));
  process.once("SIGINT", () => stop("SIGINT"));

  child.once("error", (error) => {
    console.error(
      "Frontend ingress could not start Next.js:",
      error instanceof Error ? error.message : "unknown error",
    );
    process.exit(1);
  });
  child.once("exit", (code, signal) => {
    server.close();
    if (stopping) process.exit(0);
    process.exit(code ?? (signal ? 1 : 1));
  });
  server.once("error", (error) => {
    console.error(
      "Frontend ingress listener failed:",
      error instanceof Error ? error.message : "unknown error",
    );
    if (child.exitCode === null && child.signalCode === null) {
      child.kill("SIGTERM");
    }
    process.exit(1);
  });
  server.listen(publicPort, publicHost);
}

const isMain =
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  try {
    startIngress();
  } catch (error) {
    console.error(
      "Frontend ingress configuration error:",
      error instanceof Error ? error.message : "unknown error",
    );
    process.exit(1);
  }
}
