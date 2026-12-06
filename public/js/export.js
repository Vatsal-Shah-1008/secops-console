const CONSENT_STATEMENT = 'Use only on systems you own or have written permission to test.';

export function exportReportJson(scanState) {
  const payload = {
    generatedAt: new Date().toISOString(),
    target: scanState.target || null,
    portScanConsentGiven: Boolean(scanState.consent),
    consentStatement: CONSENT_STATEMENT,
    riskSummary: scanState.summary || null,
    modules: scanState.modules || {},
    requestLog: scanState.logs || []
  };

  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  const safeTarget = (scanState.target || 'idle').replace(/[^a-z0-9.-]/gi, '_');
  a.href = url;
  a.download = `secops-report-${safeTarget}.json`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function printReport(scanState) {
  const targetEl = document.getElementById('print-target');
  const generatedEl = document.getElementById('print-generated');
  const ratingEl = document.getElementById('print-rating');
  const consentEl = document.getElementById('print-consent');

  if (targetEl) targetEl.textContent = scanState.target || 'Not scanned';
  if (generatedEl) generatedEl.textContent = new Date().toLocaleString();
  if (ratingEl) {
    ratingEl.textContent = scanState.summary
      ? `${scanState.summary.rating} Risk (Score: ${scanState.summary.gaugeScore ?? '-'}/100, ${scanState.summary.completedCount}/${scanState.summary.totalModules} modules)`
      : 'No scan completed';
  }
  if (consentEl) {
    consentEl.textContent = `${CONSENT_STATEMENT} Port Scan Consent: ${scanState.consent ? 'Confirmed' : 'Not confirmed'}.`;
  }

  // Temporarily expand all <details> panels inside scanned cards so the PDF contains complete data
  const detailsEls = Array.from(document.querySelectorAll('.panel-card[data-module]:not([data-state="idle"]) details.details-panel'));
  const prevOpen = detailsEls.map((d) => d.open);
  detailsEls.forEach((d) => { d.open = true; });

  const restore = () => {
    detailsEls.forEach((d, idx) => { d.open = prevOpen[idx]; });
    window.removeEventListener('afterprint', restore);
  };
  window.addEventListener('afterprint', restore);

  window.print();
}
