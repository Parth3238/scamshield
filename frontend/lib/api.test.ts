import { afterEach, describe, expect, it, vi } from "vitest";
import {
  AI_UNAVAILABLE_MESSAGE,
  ApiError,
  explainScan,
  getScan,
  postScan,
} from "./api";

function mockFetch(status: number, headers: Record<string, string> = {}) {
  const res = new Response(null, { status, headers });
  vi.stubGlobal(
    "fetch",
    vi.fn().mockResolvedValue(res) as unknown as typeof fetch
  );
  return vi.mocked(fetch);
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("api wrapper", () => {
  it("sends cookies with requests", async () => {
    const scan = {
      scan_id: "1",
      type: "url",
      risk_score: 0,
      verdict: "safe",
      summary: "ok",
      findings: [],
      redirect_chain: [],
      notes: [],
    };
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify(scan), { status: 200 })
      ) as unknown as typeof fetch
    );
    const fetchMock = vi.mocked(fetch);
    await postScan({ type: "url", input: "https://example.com" });
    expect(fetchMock).toHaveBeenCalledOnce();
    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(init.credentials).toBe("include");
  });

  it("turns 429 into a wait message using Retry-After", async () => {
    mockFetch(429, { "Retry-After": "30" });
    try {
      await getScan("abc");
      expect.unreachable("should have thrown");
    } catch (e) {
      expect(e).toBeInstanceOf(ApiError);
      expect((e as ApiError).message).toContain("30 seconds");
    }
  });

  it("never shows raw server text on 500", async () => {
    const res = new Response("Traceback: secret stack trace", { status: 500 });
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(res) as unknown as typeof fetch
    );
    try {
      await getScan("abc");
      expect.unreachable("should have thrown");
    } catch (e) {
      expect(e).toBeInstanceOf(ApiError);
      expect((e as ApiError).message).not.toContain("Traceback");
      expect((e as ApiError).message).toContain("try again later");
    }
  });

  it("reports unreachable servers kindly", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockRejectedValue(new Error("boom")) as unknown as typeof fetch
    );
    try {
      await postScan({ type: "upi", input: "a@b" });
      expect.unreachable("should have thrown");
    } catch (e) {
      expect(e).toBeInstanceOf(ApiError);
      expect((e as ApiError).message).toContain("Could not reach the server");
    }
  });

  it("posts to the optional AI explain endpoint and returns its JSON", async () => {
    const explanation = {
      scan_id: "scan 1",
      risk_score: 85,
      verdict: "dangerous",
      simple_explanation: "This link looks dangerous.",
      why_findings_matter: ["Risky domain."],
      similar_scam_patterns: ["Fake KYC links."],
      recommended_actions: ["Do not open the link."],
      source_references: [],
      uncertainty_statement: null,
    };
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify(explanation), { status: 200 })
    );
    vi.stubGlobal("fetch", fetchMock as unknown as typeof fetch);

    const result = await explainScan("scan 1");

    expect(result).toEqual(explanation);
    expect(fetchMock).toHaveBeenCalledOnce();
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe("/api/scan/scan%201/explain");
    expect(init.method).toBe("POST");
    expect(init.credentials).toBe("include");
  });

  it("adds a language query only for non-default explanation languages", async () => {
    const fetchMock = vi.fn().mockImplementation(
      () =>
        new Promise<Response>((resolve) => {
          resolve(
            new Response(JSON.stringify({}), { status: 200 })
          );
        })
    );
    vi.stubGlobal("fetch", fetchMock as unknown as typeof fetch);

    await explainScan("scan 1", "hi");

    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe("/api/scan/scan%201/explain?language=hi");
    expect(init.method).toBe("POST");
    expect(init.credentials).toBe("include");

    await explainScan("scan 1");
    const [defaultUrl] = fetchMock.mock.calls[1] as [string];
    expect(defaultUrl).toBe("/api/scan/scan%201/explain");
  });

  it("turns AI 503 failures into a friendly unavailable message", async () => {
    mockFetch(503);
    try {
      await explainScan("abc");
      expect.unreachable("should have thrown");
    } catch (e) {
      expect(e).toBeInstanceOf(ApiError);
      expect((e as ApiError).status).toBe(503);
      expect((e as ApiError).message).toBe(AI_UNAVAILABLE_MESSAGE);
    }
  });

  it("uses an AI-specific 429 message while keeping Retry-After", async () => {
    mockFetch(429, { "Retry-After": "30" });
    try {
      await explainScan("abc");
      expect.unreachable("should have thrown");
    } catch (e) {
      expect(e).toBeInstanceOf(ApiError);
      expect((e as ApiError).status).toBe(429);
      expect((e as ApiError).message).toBe(
        "Too many AI explanation requests. Please wait 30 seconds and try again."
      );
    }
  });
});
