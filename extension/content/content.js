/**
 * content.js
 * Runs in the page context at document_start. Responsibilities:
 *  1. Extract URL features locally (fast, no network round trip needed for this part).
 *  2. Run lightweight DOM/behavior heuristics once the DOM is ready.
 *  3. Send the combined signal to the background service worker, which
 *     orchestrates the full backend scan and owns the risk-report cache.
 */

(function () {
  const currentUrl = window.location.href;
  let scanPanel;
  let scanPanelContent;

  function showScanResult(result) {
    if (!document.documentElement) return;

    if (!scanPanel) {
      scanPanel = document.createElement("div");
      scanPanel.id = "shield-ai-scan-panel";
      scanPanel.style.cssText = "position:fixed;right:16px;bottom:16px;z-index:2147483647;";

      const shadow = scanPanel.attachShadow({ mode: "closed" });
      const style = document.createElement("style");
      style.textContent = `
        :host { all: initial; }
        .card { width: min(320px, calc(100vw - 32px)); box-sizing: border-box; padding: 14px 16px; border: 1px solid #d8e0e6; border-left: 4px solid var(--accent); border-radius: 8px; background: #fff; color: #17212b; box-shadow: 0 8px 28px #0b152533; font: 14px/1.4 system-ui, sans-serif; }
        .card[data-level="high"] { --accent: #c93636; }
        .card[data-level="medium"] { --accent: #b87500; }
        .card[data-level="low"] { --accent: #16805d; }
        .card[data-level="unknown"] { --accent: #546779; }
        .top { display: flex; align-items: center; justify-content: space-between; }
        .brand { font-size: 13px; font-weight: 700; }
        .close { border: 0; padding: 2px 6px; background: transparent; color: #526170; font: 20px/1 system-ui, sans-serif; cursor: pointer; }
        .domain { margin: 8px 0 6px; color: #526170; font-size: 12px; overflow-wrap: anywhere; }
        .result { display: flex; align-items: baseline; gap: 8px; }
        .score { font-size: 30px; font-weight: 750; line-height: 1; }
        .level { color: var(--accent); font-size: 13px; font-weight: 700; }
        .reason { margin: 10px 0 0; color: #354554; font-size: 12px; overflow-wrap: anywhere; }
        .source { display: block; margin-top: 8px; color: #687887; font-size: 11px; }
        @media (max-width: 480px) { :host { right: 12px; bottom: 12px; } }
      `;

      const card = document.createElement("section");
      card.className = "card";
      card.setAttribute("role", "status");
      card.setAttribute("aria-live", "polite");

      const top = document.createElement("div");
      top.className = "top";
      const brand = document.createElement("strong");
      brand.className = "brand";
      brand.textContent = "Shield AI scan";
      const close = document.createElement("button");
      close.className = "close";
      close.type = "button";
      close.setAttribute("aria-label", "Dismiss scan result");
      close.textContent = "×";
      close.addEventListener("click", () => {
        scanPanel.remove();
        scanPanel = null;
        scanPanelContent = null;
      });
      top.append(brand, close);

      const domain = document.createElement("div");
      domain.className = "domain";
      const resultRow = document.createElement("div");
      resultRow.className = "result";
      const score = document.createElement("strong");
      score.className = "score";
      const level = document.createElement("span");
      level.className = "level";
      resultRow.append(score, level);
      const reason = document.createElement("p");
      reason.className = "reason";
      const source = document.createElement("small");
      source.className = "source";
      card.append(top, domain, resultRow, reason, source);
      shadow.append(style, card);
      document.documentElement.append(scanPanel);
      scanPanelContent = { card, domain, score, level, reason, source };
    }

    const level = result.threat_level || "Unknown";
    const levelKey = ["high", "medium", "low"].includes(level.toLowerCase()) ? level.toLowerCase() : "unknown";
    scanPanelContent.card.dataset.level = levelKey;
    scanPanelContent.domain.textContent = new URL(currentUrl).hostname;
    scanPanelContent.score.textContent = String(Math.round(Number(result.risk_score) || 0));
    scanPanelContent.level.textContent = `${level} risk`;
    scanPanelContent.reason.textContent = Array.isArray(result.reasons) ? result.reasons.slice(0, 2).join(" | ") : "";
    scanPanelContent.source.textContent = (result.source || "").startsWith("extension_ml")
      ? "In-Extension ML Model"
      : (result.source || "").startsWith("local")
        ? "Local heuristic only"
        : (result.source || "").startsWith("manual:")
          ? "Manual local test rule"
          : "Backend scan";
  }

  chrome.runtime.onMessage.addListener((message) => {
    if (message.type === "SCAN_RESULT" && message.url === currentUrl && message.result) {
      showScanResult(message.result);
    }
  });

  function collectBehaviorSignals() {
    const forms = Array.from(document.querySelectorAll("form"));
    const passwordFields = document.querySelectorAll('input[type="password"]');
    const iframes = Array.from(document.querySelectorAll("iframe"));

    const hiddenLoginForm = Array.from(passwordFields).some((el) => {
      const style = window.getComputedStyle(el);
      return style.display === "none" || style.visibility === "hidden" || el.offsetParent === null;
    });

    const invisibleIframes = iframes.filter((f) => {
      const style = window.getComputedStyle(f);
      return (parseInt(style.width) <= 1 || parseInt(style.height) <= 1) || style.opacity === "0";
    }).length;

    const externalFormActions = forms.filter((f) => {
      try {
        const actionHost = new URL(f.action, window.location.href).hostname;
        return actionHost && actionHost !== window.location.hostname;
      } catch {
        return false;
      }
    }).length;

    return {
      form_count: forms.length,
      password_field_count: passwordFields.length,
      hidden_login_form: hiddenLoginForm,
      iframe_count: iframes.length,
      invisible_iframe_count: invisibleIframes,
      external_form_action_count: externalFormActions,
      // Deeper checks (clipboard hijack, crypto-mining JS signatures,
      // auto-download triggers) run server-side against the fetched page
      // source in behavior_service.py — the content script only reports
      // what's cheaply observable in the live DOM.
    };
  }

  function sendToBackground() {
    const features = window.ShieldAI?.extractUrlFeatures
      ? window.ShieldAI.extractUrlFeatures(currentUrl)
      : { valid: false };

    const behavior = document.readyState === "loading" ? null : collectBehaviorSignals();

    chrome.runtime.sendMessage({
      type: "PAGE_SIGNALS",
      url: currentUrl,
      urlFeatures: features,
      behavior
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", sendToBackground);
  } else {
    sendToBackground();
  }
})();
