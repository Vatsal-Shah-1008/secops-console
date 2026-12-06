/**
 * Safe DOM helpers — strictly uses textContent, never innerHTML with untrusted data.
 */
export function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined) continue;
    if (k === 'className') {
      node.className = v;
    } else if (k === 'text') {
      node.textContent = String(v);
    } else {
      node.setAttribute(k, String(v));
    }
  }
  const list = Array.isArray(children) ? children : [children];
  for (const child of list) {
    if (child === null || child === undefined) continue;
    if (typeof child === 'string' || typeof child === 'number') {
      node.appendChild(document.createTextNode(String(child)));
    } else {
      node.appendChild(child);
    }
  }
  return node;
}

export function clearEl(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

export function kvGrid(items) {
  const grid = el('div', { className: 'kv-grid' });
  for (const [label, value] of items) {
    grid.appendChild(
      el('div', { className: 'kv-item' }, [
        el('span', { className: 'kv-label', text: label }),
        el('span', { className: 'kv-value', text: value ?? '-' })
      ])
    );
  }
  return grid;
}

export function dataTable(headers, rows) {
  const wrap = el('div', { className: 'table-wrap' });
  const table = el('table', { className: 'data-table' });
  const thead = el('thead');
  const headRow = el('tr');
  for (const h of headers) {
    headRow.appendChild(el('th', { text: h }));
  }
  thead.appendChild(headRow);
  table.appendChild(thead);

  const tbody = el('tbody');
  if (!rows || rows.length === 0) {
    tbody.appendChild(
      el('tr', {}, el('td', { colspan: String(headers.length), className: 'muted', text: 'None observed.' }))
    );
  } else {
    for (const row of rows) {
      const tr = el('tr');
      for (const cell of row) {
        tr.appendChild(el('td', { className: 'mono', text: cell ?? '-' }));
      }
      tbody.appendChild(tr);
    }
  }
  table.appendChild(tbody);
  wrap.appendChild(table);
  return wrap;
}

export function noticeBanner(text, variant = 'warn') {
  return el('div', { className: `alert alert-${variant}`, text });
}

const STATE_TO_ST = {
  idle: '',
  loading: 'run',
  success: 'done',
  warn: 'warn',
  error: 'bad'
};

const STATE_TO_DOT = {
  idle: '',
  loading: 'run',
  success: 'done',
  warn: 'warn',
  error: 'bad'
};

export function setCardState(cardId, state, { badgeText, source, timestamp } = {}) {
  const card = document.getElementById(cardId);
  if (!card) return;
  card.setAttribute('data-state', state);

  const stClass = STATE_TO_ST[state] || '';
  const badge = card.querySelector('[data-role="badge"]');
  if (badge) {
    badge.className = stClass ? `st ${stClass}` : 'st';
    badge.textContent = badgeText || state;
  }

  const srcEl = card.querySelector('[data-role="source"]');
  if (srcEl && source !== undefined) {
    srcEl.textContent = `Source: ${source}`;
  }

  const tsEl = card.querySelector('[data-role="timestamp"]');
  if (tsEl && timestamp !== undefined) {
    tsEl.textContent = `Timestamp: ${timestamp}`;
  }

  const modId = card.getAttribute('data-module');
  if (modId) {
    const dot = document.querySelector(`[data-dot="${modId}"]`);
    if (dot) {
      const dotClass = STATE_TO_DOT[state] || '';
      dot.className = dotClass ? `dot ${dotClass}` : 'dot';
    }
    const tileSt = document.querySelector(`[data-tile-st="${modId}"]`);
    if (tileSt) {
      tileSt.className = stClass ? `st ${stClass}` : 'st';
      tileSt.textContent = badgeText || (state === 'idle' ? 'Idle' : state);
    }
    const tilePb = document.querySelector(`[data-tile-pb="${modId}"]`);
    if (tilePb) {
      tilePb.style.width = state === 'loading' ? '55%' : state === 'idle' ? '0%' : '100%';
      tilePb.style.background =
        state === 'error' ? 'var(--bad)' : state === 'warn' ? 'var(--warn)' : state === 'success' ? 'var(--ok)' : 'var(--accent)';
    }
  }
}

export function getCardBody(cardId) {
  const card = document.getElementById(cardId);
  return card ? card.querySelector('[data-role="body"]') : null;
}
