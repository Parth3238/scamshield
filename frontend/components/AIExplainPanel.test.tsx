import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { ScanExplanation } from "@/lib/api";
import AIExplainPanel from "./AIExplainPanel";

function sampleExplanation(simple: string): ScanExplanation {
  return {
    scan_id: "scan-1",
    risk_score: 85,
    verdict: "dangerous",
    simple_explanation: simple,
    why_findings_matter: ["It matches a risky domain pattern."],
    similar_scam_patterns: ["Fake KYC links"],
    recommended_actions: ["Do not open the link."],
    source_references: [],
    uncertainty_statement: null,
  };
}

function jsonResponse(body: unknown, status = 200, headers = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("AIExplainPanel", () => {
  it("does not call the AI endpoint until the button is pressed", () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock as unknown as typeof fetch);

    render(<AIExplainPanel scanId="scan-1" />);

    expect(fetchMock).not.toHaveBeenCalled();
    const button = screen.getByRole("button", { name: "Explain with AI" });
    expect(button).toBeEnabled();
    expect(button).toHaveAttribute("type", "button");
    expect(button).toHaveAttribute("aria-controls", "ai-explain-output");
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
  });

  it("shows loading, ignores repeated clicks, and renders the result", async () => {
    let resolveFetch!: (response: Response) => void;
    const fetchMock = vi.fn().mockImplementation((url: string) => {
      if (url === "/api/scan/scan-1/explain") {
        return new Promise<Response>((resolve) => {
          resolveFetch = resolve;
        });
      }
      return Promise.reject(new Error(`unexpected url ${url}`));
    });
    vi.stubGlobal("fetch", fetchMock as unknown as typeof fetch);

    render(<AIExplainPanel scanId="scan-1" />);
    fireEvent.click(screen.getByRole("button", { name: "Explain with AI" }));

    expect(screen.getByRole("status")).toHaveTextContent(
      "Asking AI to explain this result"
    );
    const loadingButton = screen.getByRole("button", {
      name: "Asking AI…",
    });
    expect(loadingButton).toBeDisabled();
    expect(loadingButton).toHaveAttribute("aria-busy", "true");
    fireEvent.click(loadingButton);
    expect(fetchMock).toHaveBeenCalledTimes(1);

    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe("/api/scan/scan-1/explain");
    expect(init.method).toBe("POST");
    expect(init.credentials).toBe("include");

    resolveFetch(jsonResponse(sampleExplanation("This link looks dangerous.")));

    expect(
      await screen.findByText("This link looks dangerous.")
    ).toBeInTheDocument();
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Explain again with AI" })
    ).toBeEnabled();
  });

  it("allows asking again after a successful explanation", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse(sampleExplanation("First explanation.")))
      .mockResolvedValueOnce(
        jsonResponse(sampleExplanation("Second explanation."))
      );
    vi.stubGlobal("fetch", fetchMock as unknown as typeof fetch);

    render(<AIExplainPanel scanId="scan-1" />);
    fireEvent.click(screen.getByRole("button", { name: "Explain with AI" }));
    expect(await screen.findByText("First explanation.")).toBeInTheDocument();

    fireEvent.click(
      screen.getByRole("button", { name: "Explain again with AI" })
    );
    expect(
      await screen.findByText("Second explanation.")
    ).toBeInTheDocument();
    expect(screen.queryByText("First explanation.")).not.toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("shows a friendly unavailable state and allows retrying", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response("secret server details", { status: 503 })
      )
      .mockResolvedValueOnce(jsonResponse(sampleExplanation("It worked later.")));
    vi.stubGlobal("fetch", fetchMock as unknown as typeof fetch);

    render(<AIExplainPanel scanId="scan-1" />);
    fireEvent.click(screen.getByRole("button", { name: "Explain with AI" }));

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(
      "AI explanation is not available right now. Please try again later."
    );
    expect(alert).not.toHaveTextContent("secret server details");
    expect(
      screen.getByRole("button", { name: "Try AI explanation again" })
    ).toBeEnabled();

    fireEvent.click(
      screen.getByRole("button", { name: "Try AI explanation again" })
    );
    expect(await screen.findByText("It worked later.")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("does not leave a stale explanation visible when a retry fails", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse(sampleExplanation("Old answer.")))
      .mockResolvedValueOnce(
        new Response("secret server details", { status: 503 })
      );
    vi.stubGlobal("fetch", fetchMock as unknown as typeof fetch);

    render(<AIExplainPanel scanId="scan-1" />);
    fireEvent.click(screen.getByRole("button", { name: "Explain with AI" }));
    expect(await screen.findByText("Old answer.")).toBeInTheDocument();

    fireEvent.click(
      screen.getByRole("button", { name: "Explain again with AI" })
    );
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent(
      "AI explanation is not available right now. Please try again later."
    );
    expect(screen.queryByText("Old answer.")).not.toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Try AI explanation again" })
    ).toBeEnabled();
  });

  it("does not fetch automatically when the language changes and sends it explicitly", async () => {
    const fetchMock = vi.fn().mockImplementation((url: string) => {
      if (url === "/api/scan/scan-1/explain?language=hi") {
        return Promise.resolve(
          jsonResponse(sampleExplanation("यह लिंक खतरनाक लगता है।"))
        );
      }
      return Promise.reject(new Error(`unexpected url ${url}`));
    });
    vi.stubGlobal("fetch", fetchMock as unknown as typeof fetch);

    render(<AIExplainPanel scanId="scan-1" />);
    const languageSelect = screen.getByLabelText("Explanation language");
    expect(languageSelect).toHaveValue("en");
    fireEvent.change(languageSelect, { target: { value: "hi" } });
    expect(fetchMock).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: "Explain with AI" }));
    expect(
      await screen.findByText("यह लिंक खतरनाक लगता है।")
    ).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url] = fetchMock.mock.calls[0] as [string];
    expect(url).toBe("/api/scan/scan-1/explain?language=hi");
  });

  it("shows a friendly rate-limit message with the wait time", async () => {
    vi.stubGlobal(
      "fetch",
      vi
        .fn()
        .mockResolvedValue(
          new Response(null, { status: 429, headers: { "Retry-After": "45" } })
        ) as unknown as typeof fetch
    );

    render(<AIExplainPanel scanId="scan-1" />);
    fireEvent.click(screen.getByRole("button", { name: "Explain with AI" }));

    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Too many AI explanation requests. Please wait 45 seconds and try again."
    );
  });
});
