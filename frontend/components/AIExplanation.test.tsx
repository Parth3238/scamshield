import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { ScanExplanation } from "@/lib/api";
import AIExplanation from "./AIExplanation";

function sampleExplanation(
  overrides: Partial<ScanExplanation> = {}
): ScanExplanation {
  return {
    scan_id: "scan-1",
    risk_score: 85,
    verdict: "dangerous",
    language: "en",
    executive_summary:
      "This link pretends to be a bank login page and tries to collect your details.",
    simple_explanation: "This link looks dangerous.",
    why_findings_matter: [
      "It matches a risky domain pattern.",
      "The link tries to look like a bank page.",
    ],
    potential_risks: [
      "Your bank login details could be stolen.",
      "You could lose money through a fake payment request.",
    ],
    similar_scam_patterns: [
      "Fake KYC links",
      "Lottery prize links",
    ],
    recommended_actions: [
      "Do not open the link.",
      "Do not share your OTP.",
    ],
    technical_indicators: [
      {
        rule_code: "SUSPICIOUS_TLD",
        severity: 15,
        explanation: "This link ends with a risky suffix.",
      },
    ],
    evidence: [
      {
        reference_id: "S1",
        source_type: "community_indicator",
        source_id: "1",
        title: "Community indicator (domain): evil.xyz",
        detail: "Exact match with an indicator reported by the community.",
        source_url: null,
        publisher: "ScamShield community",
        published_at: "2026-01-01",
        document_type: "indicator",
        scam_categories: ["phishing"],
        language: "en",
        approval_status: "verified",
        reference_title: "Evil domain indicator",
        license: null,
        excerpt: "Check the website address carefully before logging in.",
      },
    ],
    verified_similar_patterns: [
      {
        reference_id: "S3",
        pattern_type: "campaign",
        title: "Fake KYC campaign",
        detail: "Matched a verified campaign that targets bank customers.",
        scam_type: "phishing",
        report_count: 12,
      },
    ],
    evidence_confidence: {
      level: "medium",
      score: 65,
      basis: "scan_and_knowledge",
      signals: ["The scan found warning signs.", "A curated guide was retrieved."],
      limitations: [
        "This explanation does not change the scan verdict.",
        "Similar patterns are not proof that this exact link is malicious.",
      ],
    },
    retrieval_summary: {
      basis: "scan_and_knowledge",
      mode: "hybrid",
      reason: "ok",
      visible_chunks: 10,
      candidate_chunks: 3,
      selected_chunks: 1,
      source_count: 1,
      exact_indicator_matches: 0,
      campaign_matches: 1,
      top_score: 0.8,
      embedder_model: "scamshield-hashing-v1",
      embedding_error: null,
      retrieval_error: null,
    },
    source_references: [
      {
        reference_id: "S1",
        source_type: "community_indicator",
        source_id: "1",
        title: "Community indicator (domain): evil.xyz",
        detail: "Exact match with an indicator reported by the community.",
        source_url: null,
      },
      {
        reference_id: "S2",
        source_type: "curated_document",
        source_id: "doc-1",
        title: "Phishing links guide",
        detail: "Curated guidance document reviewed by ScamShield.",
        source_url: "https://example.org/guide",
      },
    ],
    uncertainty_statement: null,
    ...overrides,
  };
}

describe("AIExplanation", () => {
  it("renders the explanation, why findings matter, actions, cards and sources", () => {
    const { container } = render(
      <AIExplanation explanation={sampleExplanation()} />
    );

    expect(screen.getByText("In simple words")).toBeInTheDocument();
    expect(screen.getByText("This link looks dangerous.")).toBeInTheDocument();
    expect(
      screen.getByText("Why these warning signs matter")
    ).toBeInTheDocument();
    expect(
      screen.getByText("It matches a risky domain pattern.")
    ).toBeInTheDocument();
    expect(screen.getByText("Similar scam patterns")).toBeInTheDocument();
    expect(container.querySelectorAll(".ai-pattern-card")).toHaveLength(2);
    expect(screen.getByText("Fake KYC links")).toBeInTheDocument();
    expect(screen.getByText("Lottery prize links")).toBeInTheDocument();
    expect(
      screen.getByText("Recommended safety actions")
    ).toBeInTheDocument();
    expect(screen.getByText("Do not open the link.")).toBeInTheDocument();
    expect(screen.getByText("Do not share your OTP.")).toBeInTheDocument();
    expect(screen.getByText("Sources used")).toBeInTheDocument();
    expect(screen.getAllByText("S1")).toHaveLength(2);
    expect(screen.getAllByText("Community indicator")).toHaveLength(2);
    expect(screen.getByText("Curated guide")).toBeInTheDocument();
    expect(
      screen.getAllByText("Community indicator (domain): evil.xyz")
    ).toHaveLength(2);
    expect(screen.getByText("hxxps://example[.]org/guide")).toBeInTheDocument();
    const links = container.querySelectorAll("a");
    expect(links).toHaveLength(1);
    expect(links[0]).toHaveAttribute("href", "https://example.org/guide");
    expect(links[0]).toHaveAttribute("target", "_blank");
    expect(links[0]).toHaveAttribute(
      "rel",
      "noopener noreferrer nofollow"
    );
    expect(screen.getByText("Quick summary")).toBeInTheDocument();
    expect(screen.getByText("Potential risks")).toBeInTheDocument();
    expect(screen.getByText("Evidence cards")).toBeInTheDocument();
    expect(screen.getByText("Verified similar patterns")).toBeInTheDocument();
    expect(screen.getByText("Fake KYC campaign")).toBeInTheDocument();
    expect(screen.getByText("Evidence confidence")).toBeInTheDocument();
    expect(screen.getByText("Limitations")).toBeInTheDocument();
    expect(screen.getByText("Technical details")).toBeInTheDocument();
    expect(screen.getByText("SUSPICIOUS_TLD")).toBeInTheDocument();
    expect(screen.queryByText("Evidence may be limited")).not.toBeInTheDocument();
  });

  it("keeps non-curated source URLs defanged and non-clickable", () => {
    const { container } = render(
      <AIExplanation
        explanation={sampleExplanation({
          evidence: [],
          verified_similar_patterns: [],
          evidence_confidence: undefined,
          technical_indicators: [],
          potential_risks: [],
          executive_summary: undefined,
          source_references: [
            {
              reference_id: "S1",
              source_type: "approved_report",
              source_id: "report-1",
              title: "Reported link",
              detail: "Approved community report.",
              source_url: "https://evil.example/path?token=secret",
            },
          ],
        })}
      />
    );

    expect(
      screen.getByText("hxxps://evil[.]example/path?token=secret")
    ).toBeInTheDocument();
    expect(container.querySelectorAll("a")).toHaveLength(0);
  });

  it("never turns an unsafe URL on a curated reference into a link", () => {
    const { container } = render(
      <AIExplanation
        explanation={sampleExplanation({
          evidence: [],
          source_references: [
            {
              reference_id: "S2",
              source_type: "curated_document",
              source_id: "doc-1",
              title: "Bad URL guide",
              detail: "Curated guidance.",
              source_url: "javascript:alert(1)",
            },
          ],
        })}
      />
    );

    expect(container.querySelectorAll("a")).toHaveLength(0);
    expect(screen.getByText("javascript:alert(1)")).toBeInTheDocument();
  });

  it("renders generated markup as literal plain text and never creates elements", () => {
    const evil = '<img src=x onerror=alert(1)><script>alert(1)</script>';
    const { container } = render(
      <AIExplanation
        explanation={sampleExplanation({
          simple_explanation: evil,
          why_findings_matter: [evil],
          similar_scam_patterns: [evil],
          recommended_actions: [evil],
        })}
      />
    );

    expect(screen.getAllByText(evil).length).toBeGreaterThanOrEqual(4);
    expect(container.querySelector("script")).toBeNull();
    expect(container.querySelector("img")).toBeNull();
  });

  it("shows the uncertainty note and empty-sources message when needed", () => {
    render(
      <AIExplanation
        explanation={sampleExplanation({
          source_references: [],
          uncertainty_statement:
            "There is not enough verified evidence for a specific pattern.",
        })}
      />
    );

    expect(screen.getByText("Evidence may be limited")).toBeInTheDocument();
    expect(
      screen.getByText(
        "There is not enough verified evidence for a specific pattern."
      )
    ).toBeInTheDocument();
    expect(
      screen.getByText("No retrieved sources were used for this explanation.")
    ).toBeInTheDocument();
  });
});
