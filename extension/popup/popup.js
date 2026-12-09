/**
 * popup.js — Shield AI popup dashboard controller
 * Handles rendering the risk score ring, metrics, reasons accordion,
 * score bar, recommendation banner and action buttons.
 */

// SVG ring: circumference = 2 * PI * r(50) ≈ 314.16
const RING_CIRC = 314.16;

/* ─── helpers ─── */
function levelClass(level) {
  return (level || '').toLowerCase();
}

function colorForScore(score) {
  if (score >= 70) return 'var(--red)';
  if (score >= 40) return 'var(--amber)';
  return 'var(--green)';
}

function setRing(score) {
  const fill   = document.getElementById('ringFill');
  const glow   = document.getElementById('ringGlowCircle');
  const label  = document.getElementById('ringScore');
  const color  = colorForScore(score);

  const offset = RING_CIRC - (RING_CIRC * Math.min(score, 100)) / 100;
  fill.style.strokeDashoffset = offset;
  fill.style.stroke  = color;
  glow.style.stroke  = color;
  label.textContent  = Math.round(score);
  label.style.color  = color;
  label.style.textShadow = `0 0 20px ${color}`;
}

function setScoreBar(score) {
  const pct   = Math.min(score, 100);
  const fill  = document.getElementById('scoreBarFill');
  const thumb = document.getElementById('scoreBarThumb');
  fill.style.width   = `${pct}%`;
  fill.style.opacity = '1';
  thumb.style.left   = `${pct}%`;
  thumb.style.opacity = '1';
}

function setTlsBadge(sslStatus) {
  const badge = document.getElementById('tlsBadge');
  const text  = sslStatus || '—';
  badge.textContent = text;
  badge.className   = 'tls-badge';
  if (/valid/i.test(text))        badge.classList.add('valid');
  else if (/invalid|unavail/i.test(text)) badge.classList.add('invalid');
}

function setRecommendation(result) {
  const banner = document.getElementById('recBanner');
  const icon   = document.getElementById('recIcon');
  const text   = document.getElementById('recText');

  banner.className = 'rec-banner';
  const level = (result.threat_level || '').toLowerCase();

  if (level === 'high') {
    banner.classList.add('danger');
    icon.textContent = '🚨';
  } else if (level === 'medium') {
    banner.classList.add('medium');
    icon.textContent = '⚠️';
  } else {
    icon.textContent = '✅';
  }
  text.textContent = result.recommendation || 'No recommendation available.';
}

function buildReasons(reasons) {
  const wrap   = document.getElementById('reasonsWrap');
  const list   = document.getElementById('reasonsList');
  const count  = document.getElementById('reasonsCount');

  list.innerHTML = '';
  if (!reasons || reasons.length === 0) {
    wrap.style.display = 'none';
    return;
  }
  wrap.style.display = 'flex';
  count.textContent  = `${reasons.length} finding${reasons.length !== 1 ? 's' : ''}`;
  reasons.forEach((r, i) => {
    const li = document.createElement('li');
    li.textContent = r;
    li.style.animationDelay = `${i * 40}ms`;
    list.appendChild(li);
  });
}

/* accordion toggle */
document.getElementById('reasonsToggle').addEventListener('click', () => {
  const list     = document.getElementById('reasonsList');
  const chevron  = document.getElementById('toggleChevron');
  const isOpen   = list.classList.contains('open');
  list.classList.toggle('open', !isOpen);
  chevron.classList.toggle('open', !isOpen);
});

/* ─── main render ─── */
function renderResult(result, tab) {
  // Site info
  const host = (() => { try { return new URL(tab.url).hostname; } catch { return tab.url; } })();
  document.getElementById('siteName').textContent = tab?.title || host;
  document.getElementById('siteUrl').textContent  = host;
  if (tab.favIconUrl) document.getElementById('siteFavicon').src = tab.favIconUrl;

  // Hide scanning chip
  document.getElementById('scanningChip').classList.remove('visible');

  if (!result) {
    document.getElementById('ringScore').textContent  = '--';
    document.getElementById('threatPill').textContent = 'No scan yet';
    document.getElementById('recText').textContent    = 'Open a website to trigger a scan.';
    document.getElementById('recBanner').classList.add('loading');
    document.getElementById('statusText').textContent = 'Waiting for scan…';
    return;
  }

  /* ── score ring ── */
  setRing(result.risk_score ?? 0);
  setScoreBar(result.risk_score ?? 0);

  /* ── threat pill ── */
  const pill = document.getElementById('threatPill');
  pill.textContent = `${result.threat_level || 'Unknown'} Risk`;
  pill.className   = `threat-pill ${levelClass(result.threat_level)}`;

  /* ── quick metrics ── */
  document.getElementById('qmConfidence').textContent =
    result.confidence != null ? `${Math.round(result.confidence * 100)}%` : '--';
  document.getElementById('qmSsl').textContent    = result.ssl_status    || '--';
  document.getElementById('qmAge').textContent    = result.domain_age    || '--';
  document.getElementById('qmIntel').textContent  = result.threat_intel_status || '--';

  /* ── TLS badge ── */
  setTlsBadge(result.ssl_status);

  /* ── recommendation ── */
  setRecommendation(result);

  /* ── reasons ── */
  buildReasons(result.reasons);

  /* ── footer model tag ── */
  const modelParts = (result.source || '').split(':');
  const model = modelParts.length > 1 ? modelParts[1] : (result.model_used || '');
  if (model) document.getElementById('footerModel').textContent = model;

  /* ── status bar ── */
  const dot  = document.getElementById('statusDot');
  const stxt = document.getElementById('statusText');
  if ((result.source || '').startsWith('extension_ml')) {
    dot.className  = 'status-dot online';
    const d = result.scanned_at ? new Date(result.scanned_at) : null;
    stxt.textContent = d ? `Local ML • ${d.toLocaleTimeString()}` : 'In-extension ML active';
  } else if ((result.source || '').startsWith('local')) {
    dot.className  = 'status-dot offline';
    stxt.textContent = 'Offline — local heuristic';
  } else {
    dot.className  = 'status-dot online';
    const d = result.scanned_at ? new Date(result.scanned_at) : null;
    stxt.textContent = d ? `Scanned ${d.toLocaleTimeString()}` : 'Scan complete';
  }
}

/* ─── init ─── */
async function init() {
  // Show scanning chip immediately
  document.getElementById('scanningChip').classList.add('visible');
  document.getElementById('recBanner').classList.add('loading');

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });

  if (!tab || !tab.url || !/^https?:/.test(tab.url)) {
    document.getElementById('siteName').textContent = 'Nothing to scan here';
    document.getElementById('siteUrl').textContent  = 'Open a web page first';
    document.getElementById('scanningChip').classList.remove('visible');
    return;
  }

  // Set initial site info while waiting
  const host = (() => { try { return new URL(tab.url).hostname; } catch { return tab.url; } })();
  document.getElementById('siteName').textContent = tab.title || host;
  document.getElementById('siteUrl').textContent  = host;
  if (tab.favIconUrl) document.getElementById('siteFavicon').src = tab.favIconUrl;

  chrome.runtime.sendMessage({ type: 'GET_LATEST_SCAN', tabId: tab.id }, (result) => {
    renderResult(result, tab);
    if (!result) {
      chrome.runtime.sendMessage({ type: 'REQUEST_SCAN', tabId: tab.id, url: tab.url });
      let attempts = 0;
      const poll = setInterval(() => {
        attempts++;
        chrome.runtime.sendMessage({ type: 'GET_LATEST_SCAN', tabId: tab.id }, (latest) => {
          if (latest && latest.scanned_at) {
            clearInterval(poll);
            renderResult(latest, tab);
          }
        });
        if (attempts >= 24) clearInterval(poll);
      }, 500);
    }
  });
}

/* ─── button handlers ─── */
document.getElementById('settingsBtn').addEventListener('click', () => {
  chrome.runtime.openOptionsPage();
});

document.getElementById('rescanBtn').addEventListener('click', async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.url) return;

  document.getElementById('scanningChip').classList.add('visible');
  document.getElementById('ringScore').textContent = '--';
  document.getElementById('threatPill').textContent = 'Scanning…';
  document.getElementById('threatPill').className = 'threat-pill';

  // Ask background to rescan immediately
  chrome.scripting.executeScript({
    target: { tabId: tab.id },
    func: () => document.dispatchEvent(new CustomEvent('shieldai-rescan'))
  }).catch(() => {});

  // Poll for fresh result
  let attempts = 0;
  const poll = setInterval(async () => {
    attempts++;
    chrome.runtime.sendMessage({ type: 'GET_LATEST_SCAN', tabId: tab.id }, (result) => {
      if (result && result.scanned_at) {
        clearInterval(poll);
        renderResult(result, tab);
      }
    });
    if (attempts > 20) clearInterval(poll);
  }, 500);
});

document.getElementById('historyBtn').addEventListener('click', async () => {
  const { localHistory = [] } = await chrome.storage.local.get('localHistory');
  if (localHistory.length === 0) {
    alert('No scan history yet.');
    return;
  }
  const lines = localHistory.slice(0, 10).map(
    (h, i) => `${i + 1}. [${h.threat_level}] ${h.url.slice(0, 60)} — Score: ${Math.round(h.risk_score)}`
  );
  alert('Recent scans:\n\n' + lines.join('\n'));
});

document.getElementById('reportBtn').addEventListener('click', async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const category = prompt(
    'Report this site as:\nphishing / scam / malware / fake_shopping / crypto_scam / spam'
  );
  if (!category) return;
  try {
    await self.ShieldAI.API.report({ url: tab.url, category });
    alert('✅ Report submitted — thank you!');
  } catch {
    alert('Could not submit report (backend unreachable).');
  }
});

init();
