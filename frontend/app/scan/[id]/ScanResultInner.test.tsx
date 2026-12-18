import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { ScanExplanation, ScanResponse } from "@/lib/api";
import ScanResultInner from "./ScanResultInner";

vi.mock("next/navigation", () => ({
  useParams: () => ({ id: "scan-1" }),
}));

const scan: ScanResponse = {
  scan_id: "scan-1",
  type: "url",
  risk_score: 85,
  verdict: "dangerous",
  summary: "Several warning signs were found.",
  findings: [
    {
      rule_code: "SUSPICIOUS_TLD",
      severity: 15,
      explanation: "This link ends with a risky suffix.",
    },
  ],
  redirect_chain: ["https://evil.xyz/path"],
  notes: ["Saved to your history."],
};

const explanation: ScanExplanation = {
  scan_id: "scan-1",
  risk_score: 85,
  verdict: "dangerous",
  simple_explanation: "This link looks dangerous.",
  why_findings_matter: ["It matches a risky domain pattern."],
  similar_scam_patterns: ["Fake KYC links"],
  recommended_actions: ["Do not open the link."],
  source_references: [
    {
      reference_id: "S1",
      source_type: "community_indicator",
      source_id: "1",
      title: "Community indicator (domain): evil.xyz",
      detail: "Exact match with an indicator reported by the community.",
      source_url: "https://example.org/guide",
    },
  ],
  uncertainty_statement: null,
};

function jsonResponse(body: unknown) {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  });
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("ScanResultInner AI explanation", () => {
  it("loads the scan once, waits for a click, and keeps verdict/findings intact", async () => {
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      if (url === "/api/scan/scan-1" && !init?.method) {
        return jsonResponse(scan);
      }
      if (url === "/api/scan/scan-1/explain" && init?.method === "POST") {
        return jsonResponse(explanation);
      }
      throw new Error(`unexpected request ${init?.method ?? "GET"} ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock as unknown as typeof fetch);

    const { container } = render(<ScanResultInner />);

    expect(await screen.findByText("Likely a scam")).toBeInTheDocument();
    expect(screen.getByText("Risk score 85 out of 100")).toBeInTheDocument();
    expect(
      screen.getByText("This link ends with a risky suffix.")
    ).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(
      screen.getByRole("button", { name: "Explain with AI" })
    ).toBeInTheDocument();
    expect(screen.queryByText("This link looks dangerous.")).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Explain with AI" }));

    expect(
      await screen.findByText("This link looks dangerous.")
    ).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(2);
    const [explainUrl, explainInit] = fetchMock.mock.calls[1] as [
      string,
      RequestInit,
    ];
    expect(explainUrl).toBe("/api/scan/scan-1/explain");
    expect(explainInit.method).toBe("POST");

    // Existing verdict card and warning findings are unchanged.
    expect(screen.getByText("Likely a scam")).toBeInTheDocument();
    expect(screen.getByText("Risk score 85 out of 100")).toBeInTheDocument();
    expect(
      screen.getByText("This link ends with a risky suffix.")
    ).toBeInTheDocument();
    expect(screen.getByText("Fake KYC links")).toBeInTheDocument();
    expect(
      screen.getByText("Community indicator (domain): evil.xyz")
    ).toBeInTheDocument();
    expect(screen.getByText("hxxps://example[.]org/guide")).toBeInTheDocument();
    expect(container.querySelectorAll("a")).toHaveLength(1); // only "Check another"
  });
});
