// @vitest-environment node
import http from "node:http";

import { afterEach, describe, expect, it } from "vitest";

import {
  buildUpstreamHeaders,
  createIngressServer,
  normalizeClientAddress,
  sanitizeResponseHeaders,
} from "./ingress.mjs";

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve(server.address().port));
  });
}

function close(server) {
  return new Promise((resolve) => {
    server.close(() => resolve());
    server.closeAllConnections?.();
  });
}

let openServers = [];

afterEach(async () => {
  await Promise.all(openServers.map((server) => close(server)));
  openServers = [];
});

describe("frontend ingress header sanitization", () => {
  it("strips spoofed forwarding headers and uses the socket address", () => {
    const headers = buildUpstreamHeaders(
      {
        Host: "example.test",
        Cookie: "access_token=abc",
        "Content-Length": "12",
        "X-Forwarded-For": "203.0.113.99",
        "X-Forwarded-Host": "spoofed.test",
        "X-Forwarded-Proto": "https",
        "X-Forwarded-Port": "443",
        "X-Real-IP": "203.0.113.98",
        Forwarded: "for=203.0.113.97",
        "CF-Connecting-IP": "203.0.113.96",
        "X-Client-IP": "203.0.113.95",
        Connection: "keep-alive, X-Custom-Hop",
        "X-Custom-Hop": "remove-me",
      },
      "::ffff:203.0.113.7",
    );

    expect(headers).toEqual({
      host: "example.test",
      cookie: "access_token=abc",
      "content-length": "12",
      "x-forwarded-for": "203.0.113.7",
    });
  });

  it("normalizes IPv4-mapped IPv6 and ignores invalid socket addresses", () => {
    expect(normalizeClientAddress("::ffff:203.0.113.7")).toBe("203.0.113.7");
    expect(normalizeClientAddress("2001:db8::5")).toBe("2001:db8::5");
    expect(normalizeClientAddress("fe80::1%eth0")).toBe("fe80::1");
    expect(normalizeClientAddress("not-an-address")).toBeNull();

    const headers = buildUpstreamHeaders(
      { "x-forwarded-for": "203.0.113.99" },
      "not-an-address",
    );
    expect(headers).toEqual({});
  });

  it("sanitizes response headers without removing cookies", () => {
    const headers = sanitizeResponseHeaders({
      "content-type": "text/plain",
      "set-cookie": ["access_token=abc; HttpOnly; Path=/"],
      connection: "close",
      "transfer-encoding": "chunked",
    });
    expect(headers).toEqual({
      "content-type": "text/plain",
      "set-cookie": ["access_token=abc; HttpOnly; Path=/"],
    });
  });
});

describe("frontend ingress proxy", () => {
  it("overwrites X-Forwarded-For before forwarding to Next.js", async () => {
    let seen = null;
    const upstream = http.createServer((req, res) => {
      let body = "";
      req.setEncoding("utf8");
      req.on("data", (chunk) => {
        body += chunk;
      });
      req.on("end", () => {
        seen = {
          method: req.method,
          url: req.url,
          headers: req.headers,
          body,
        };
        res.writeHead(200, {
          "content-type": "text/plain",
          "set-cookie": "access_token=test; HttpOnly; Path=/",
          connection: "close",
        });
        res.end("proxied");
      });
    });
    const upstreamPort = await listen(upstream);
    openServers.push(upstream);

    const ingress = createIngressServer({ upstreamPort });
    const ingressPort = await listen(ingress);
    openServers.push(ingress);

    const response = await fetch(
      `http://127.0.0.1:${ingressPort}/api/scan?x=1`,
      {
        method: "POST",
        headers: {
          "content-type": "application/json",
          cookie: "access_token=test",
          "x-forwarded-for": "203.0.113.99",
          "x-forwarded-host": "spoofed.test",
          "x-real-ip": "203.0.113.98",
          forwarded: "for=203.0.113.97",
        },
        body: JSON.stringify({ hello: "world" }),
      },
    );

    expect(response.status).toBe(200);
    expect(await response.text()).toBe("proxied");
    expect(response.headers.get("set-cookie")).toContain("access_token=test");
    expect(seen).not.toBeNull();
    expect(seen.method).toBe("POST");
    expect(seen.url).toBe("/api/scan?x=1");
    expect(JSON.parse(seen.body)).toEqual({ hello: "world" });
    expect(seen.headers["x-forwarded-for"]).toBe("127.0.0.1");
    expect(seen.headers["x-forwarded-host"]).toBeUndefined();
    expect(seen.headers["x-real-ip"]).toBeUndefined();
    expect(seen.headers.forwarded).toBeUndefined();
    expect(seen.headers.cookie).toBe("access_token=test");
  });
});
