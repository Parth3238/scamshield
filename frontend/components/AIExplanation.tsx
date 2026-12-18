import type {
  EvidenceCard,
  ScanExplanation,
  SourceReference,
  VerifiedPattern,
} from "@/lib/api";
import { defangUrl } from "@/lib/defang";

const SOURCE_TYPE_LABELS: Record<string, string> = {
  community_indicator: "Community indicator",
  campaign: "Scam campaign",
  curated_document: "Curated guide",
  approved_report: "Approved community report",
};

const BASIS_LABELS: Record<string, string> = {
  scan_and_knowledge: "Scan warning signs and retrieved guidance",
  knowledge_only: "Retrieved guidance only",
  scan_only: "Scan warning signs only",
  none: "No supporting evidence",
};

const CONFIDENCE_LABELS: Record<string, string> = {
  low: "Low confidence",
  medium: "Medium confidence",
  high: "High confidence",
};

function sourceLabel(sourceType: string): string {
  return SOURCE_TYPE_LABELS[sourceType] ?? "Retrieved source";
}

function textValue(value: unknown): string {
  return typeof value === "string" ? value.trim() : "";
}

// Only safe http(s) URLs from curated documents can be clickable. All other
// source addresses (for example community indicators or reports) stay plain
// defanged text, never links.
function curatedHref(reference: SourceReference | EvidenceCard): string | null {
  if (reference.source_type !== "curated_document") {
    return null;
  }
  const raw = textValue(reference.source_url);
  if (!raw) {
    return null;
  }
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    if (!parsed.hostname || parsed.username || parsed.password) {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

function ReferenceMetadata({
  reference,
}: {
  reference: SourceReference | EvidenceCard;
}) {
  const rows: { label: string; value: string }[] = [];
  const publisher = textValue(reference.publisher);
  const publishedAt = textValue(reference.published_at);
  const documentType = textValue(reference.document_type);
  const approvalStatus = textValue(reference.approval_status);
  const language = textValue(reference.language);
  const referenceTitle = textValue(reference.reference_title);
  const license = textValue(reference.license);
  const categories = Array.isArray(reference.scam_categories)
    ? reference.scam_categories.filter(
        (item): item is string => typeof item === "string" && item.trim() !== ""
      )
    : [];

  if (publisher) rows.push({ label: "Publisher", value: publisher });
  if (publishedAt) rows.push({ label: "Published", value: publishedAt });
  if (documentType) rows.push({ label: "Type", value: documentType });
  if (approvalStatus) rows.push({ label: "Status", value: approvalStatus });
  if (language) rows.push({ label: "Language", value: language });
  if (referenceTitle) {
    rows.push({ label: "Original title", value: referenceTitle });
  }
  if (categories.length > 0) {
    rows.push({ label: "Categories", value: categories.join(", ") });
  }
  if (license) rows.push({ label: "License", value: license });

  if (rows.length === 0) {
    return null;
  }
  return (
    <dl className="ai-meta-list">
      {rows.map((row) => (
        <div className="ai-meta-row" key={row.label}>
          <dt>{row.label}</dt>
          <dd>{row.value}</dd>
        </div>
      ))}
    </dl>
  );
}

function SourceAddress({
  reference,
}: {
  reference: SourceReference | EvidenceCard;
}) {
  const raw = textValue(reference.source_url);
  if (!raw) {
    return null;
  }
  const href = curatedHref(reference);
  if (href !== null) {
    const linkLabel =
      textValue(reference.reference_title) ||
      textValue(reference.title) ||
      "Open official source";
    return (
      <p className="ai-source-url">
        <a
          className="ai-source-link"
          href={href}
          target="_blank"
          rel="noopener noreferrer nofollow"
        >
          <span className="ai-source-link-label">{linkLabel}</span>
          <span className="ai-source-link-url defanged">
            {defangUrl(raw)}
          </span>
        </a>
      </p>
    );
  }
  return (
    <p className="ai-source-url">
      <span>Source address (not clickable): </span>
      <code className="defanged">{defangUrl(raw)}</code>
    </p>
  );
}

function VerifiedPatternCard({ pattern }: { pattern: VerifiedPattern }) {
  const meta: string[] = [];
  const scamType = textValue(pattern.scam_type);
  if (scamType) {
    meta.push(`Scam type: ${scamType}`);
  }
  if (typeof pattern.report_count === "number") {
    meta.push(`Reports: ${pattern.report_count}`);
  }
  return (
    <li className="ai-verified-card">
      <p className="ai-source-heading">
        <span className="ai-ref-badge">{pattern.reference_id}</span>
        <span className="ai-source-type">
          {pattern.pattern_type === "campaign"
            ? "Verified campaign"
            : "Community indicator"}
        </span>
      </p>
      <h4>{pattern.title}</h4>
      <p>{pattern.detail}</p>
      {meta.length > 0 && (
        <p className="ai-pattern-meta">{meta.join(" · ")}</p>
      )}
    </li>
  );
}

// Renders the optional AI explanation as plain text. React escapes every
// string child, so model output is never interpreted as HTML. Only curated
// source-reference URLs become links; all other URLs stay defanged text.
export default function AIExplanation({
  explanation,
}: {
  explanation: ScanExplanation;
}) {
  const uncertainty = textValue(explanation.uncertainty_statement);
  const executiveSummary = textValue(explanation.executive_summary);
  const potentialRisks = explanation.potential_risks ?? [];
  const technicalIndicators = explanation.technical_indicators ?? [];
  const evidenceCards = explanation.evidence ?? [];
  const verifiedPatterns = explanation.verified_similar_patterns ?? [];
  const confidence = explanation.evidence_confidence;

  return (
    <article className="ai-explanation" aria-label="AI explanation details">
      <p className="ai-disclaimer">
        AI-generated explanation. AI can make mistakes, and this does not
        change the risk score, verdict or warning signs shown above.
      </p>

      {executiveSummary.length > 0 && (
        <div className="ai-block ai-summary-block">
          <h3>Quick summary</h3>
          <p className="ai-summary-text">{executiveSummary}</p>
        </div>
      )}

      <div className="ai-block">
        <h3>In simple words</h3>
        <p className="ai-simple-text">{explanation.simple_explanation}</p>
      </div>

      <div className="ai-block">
        <h3>Why these warning signs matter</h3>
        <ul className="ai-why-list">
          {explanation.why_findings_matter.map((item, index) => (
            <li key={index}>{item}</li>
          ))}
        </ul>
      </div>

      {potentialRisks.length > 0 && (
        <div className="ai-block">
          <h3>Potential risks</h3>
          <ul className="ai-risks-list">
            {potentialRisks.map((risk, index) => (
              <li key={index}>{risk}</li>
            ))}
          </ul>
        </div>
      )}

      {explanation.similar_scam_patterns.length > 0 && (
        <div className="ai-block">
          <h3>Similar scam patterns</h3>
          <div className="ai-pattern-grid">
            {explanation.similar_scam_patterns.map((pattern, index) => (
              <div className="ai-pattern-card" key={index}>
                <h4>Pattern {index + 1}</h4>
                <p>{pattern}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {technicalIndicators.length > 0 && (
        <details className="ai-technical-details">
          <summary>Technical details</summary>
          <p className="ai-technical-note">
            These warning signs were actually produced by the scan checks that
            ran.
          </p>
          <ul className="ai-indicator-list">
            {technicalIndicators.map((indicator, index) => (
              <li
                className="ai-indicator-item"
                key={`${indicator.rule_code}-${index}`}
              >
                <p className="ai-indicator-head">
                  <code className="ai-indicator-code">
                    {indicator.rule_code}
                  </code>
                  <span className="ai-indicator-severity">
                    Risk weight: {indicator.severity}
                  </span>
                </p>
                <p className="ai-indicator-explanation">
                  {indicator.explanation}
                </p>
              </li>
            ))}
          </ul>
        </details>
      )}

      <div className="ai-block">
        <h3>Evidence cards</h3>
        {evidenceCards.length === 0 ? (
          <p className="char-count">
            No evidence cards were retrieved for this explanation.
          </p>
        ) : (
          <ul className="ai-evidence-list">
            {evidenceCards.map((card) => (
              <li
                className="ai-evidence-card"
                key={`${card.reference_id}-${card.source_type}-${card.source_id}`}
              >
                <p className="ai-source-heading">
                  <span className="ai-ref-badge">{card.reference_id}</span>
                  <span className="ai-source-type">
                    {sourceLabel(card.source_type)}
                  </span>
                </p>
                <p className="ai-source-title">{card.title}</p>
                <p className="ai-source-detail">{card.detail}</p>
                {textValue(card.excerpt).length > 0 && (
                  <p className="ai-evidence-excerpt">{card.excerpt}</p>
                )}
                <ReferenceMetadata reference={card} />
                <SourceAddress reference={card} />
              </li>
            ))}
          </ul>
        )}
      </div>

      {verifiedPatterns.length > 0 && (
        <div className="ai-block">
          <h3>Verified similar patterns</h3>
          <ul className="ai-verified-list">
            {verifiedPatterns.map((pattern) => (
              <VerifiedPatternCard
                key={`${pattern.reference_id}-${pattern.pattern_type}-${pattern.title}`}
                pattern={pattern}
              />
            ))}
          </ul>
        </div>
      )}

      <div className="ai-block">
        <h3>Recommended safety actions</h3>
        <ol className="ai-actions-list">
          {explanation.recommended_actions.map((action, index) => (
            <li key={index}>{action}</li>
          ))}
        </ol>
      </div>

      {confidence && (
        <div className="ai-block ai-confidence">
          <h3>Evidence confidence</h3>
          <p className="ai-confidence-summary">
            <strong>
              {CONFIDENCE_LABELS[confidence.level] ?? "Confidence"}
            </strong>
            <span>Score: {confidence.score} out of 100</span>
            <span>
              Based on:{" "}
              {BASIS_LABELS[confidence.basis] ?? confidence.basis}
            </span>
          </p>
          {confidence.signals.length > 0 && (
            <>
              <h4>What supports this explanation</h4>
              <ul className="ai-signals-list">
                {confidence.signals.map((signal, index) => (
                  <li key={index}>{signal}</li>
                ))}
              </ul>
            </>
          )}
          {confidence.limitations.length > 0 && (
            <>
              <h4>Limitations</h4>
              <ul className="ai-limitations-list">
                {confidence.limitations.map((limitation, index) => (
                  <li key={index}>{limitation}</li>
                ))}
              </ul>
            </>
          )}
        </div>
      )}

      {uncertainty.length > 0 && (
        <div className="ai-uncertainty" role="note">
          <h3>Evidence may be limited</h3>
          <p>{uncertainty}</p>
        </div>
      )}

      <div className="ai-block">
        <h3>Sources used</h3>
        {explanation.source_references.length === 0 ? (
          <p className="char-count">
            No retrieved sources were used for this explanation.
          </p>
        ) : (
          <ul className="ai-sources-list">
            {explanation.source_references.map((reference) => (
              <li
                className="ai-source-item"
                key={`${reference.reference_id}-${reference.source_type}-${reference.source_id}`}
              >
                <p className="ai-source-heading">
                  <span className="ai-ref-badge">
                    {reference.reference_id}
                  </span>
                  <span className="ai-source-type">
                    {sourceLabel(reference.source_type)}
                  </span>
                </p>
                <p className="ai-source-title">{reference.title}</p>
                <p className="ai-source-detail">{reference.detail}</p>
                <ReferenceMetadata reference={reference} />
                <SourceAddress reference={reference} />
              </li>
            ))}
          </ul>
        )}
      </div>
    </article>
  );
}
