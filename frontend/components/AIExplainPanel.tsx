"use client";

import { useEffect, useRef, useState } from "react";
import AIExplanation from "@/components/AIExplanation";
import {
  AI_UNAVAILABLE_MESSAGE,
  ApiError,
  EXPLANATION_LANGUAGES,
  explainScan,
  type ScanExplanation,
} from "@/lib/api";

// Optional AI explanation flow. Nothing is requested until the user presses
// the button. Repeated clicks are ignored while a request is in flight, and
// the user can ask again after a result or a friendly error. Changing the
// language never fetches automatically; the user must press the button.
export default function AIExplainPanel({ scanId }: { scanId: string }) {
  const [language, setLanguage] = useState("en");
  const [explanation, setExplanation] = useState<ScanExplanation | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const mountedRef = useRef(true);
  const requestRef = useRef(0);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      requestRef.current += 1;
    };
  }, []);

  function onLanguageChange(nextLanguage: string) {
    requestRef.current += 1;
    setLanguage(nextLanguage);
    setExplanation(null);
    setError(null);
    setLoading(false);
  }

  async function onExplain() {
    if (loading) {
      return;
    }
    const requestId = ++requestRef.current;
    setLoading(true);
    setError(null);
    // Do not leave a previous answer visible as if it were the new response.
    setExplanation(null);
    try {
      const result = await explainScan(scanId, language);
      if (!mountedRef.current || requestId !== requestRef.current) {
        return;
      }
      setExplanation(result);
    } catch (e) {
      if (!mountedRef.current || requestId !== requestRef.current) {
        return;
      }
      setError(e instanceof ApiError ? e.message : AI_UNAVAILABLE_MESSAGE);
    } finally {
      if (mountedRef.current && requestId === requestRef.current) {
        setLoading(false);
      }
    }
  }

  const buttonText = loading
    ? "Asking AI…"
    : explanation !== null
      ? "Explain again with AI"
      : error !== null
        ? "Try AI explanation again"
        : "Explain with AI";

  return (
    <section className="ai-panel" aria-labelledby="ai-panel-heading">
      <h2 id="ai-panel-heading">AI explanation</h2>
      <p id="ai-explain-note" className="ai-explain-note">
        Optional. Ask AI to explain this same result in simpler words. It will
        not change your risk score, verdict or warning signs above.
      </p>
      <div className="ai-language-row">
        <label htmlFor="ai-explain-language">Explanation language</label>
        <select
          id="ai-explain-language"
          className="ai-language-select"
          value={language}
          onChange={(event) => onLanguageChange(event.target.value)}
          disabled={loading}
          aria-describedby="ai-explain-note"
        >
          {EXPLANATION_LANGUAGES.map((option) => (
            <option key={option.code} value={option.code}>
              {option.label}
            </option>
          ))}
        </select>
      </div>
      <button
        type="button"
        className="btn btn-primary ai-explain-btn"
        onClick={() => void onExplain()}
        disabled={loading}
        aria-busy={loading}
        aria-describedby="ai-explain-note"
        aria-controls="ai-explain-output"
      >
        {buttonText}
      </button>

      <div id="ai-explain-output" className="ai-explain-output">
        {loading && (
          <p className="ai-loading" role="status">
            <span className="ai-spinner" aria-hidden="true" />
            Asking AI to explain this result. This may take a few seconds.
          </p>
        )}

        {error !== null && !loading && (
          <div className="ai-error-box" role="alert">
            <p>{error}</p>
            <p className="ai-error-help">
              Your scan result above is still available. You can try again
              later.
            </p>
          </div>
        )}

        {explanation !== null && !loading && (
          <AIExplanation explanation={explanation} />
        )}
      </div>
    </section>
  );
}
