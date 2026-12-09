const INFO_ICON = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="flex-shrink:0;margin-top:2px;color:var(--accent-light)"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>`;

const PAGES = [
  {
    id: 'Dashboard',
    icon: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/></svg>`,
    subtitle: 'Cluster overview & context-aware telemetry',
  },
  {
    id: 'Workloads',
    icon: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/></svg>`,
    subtitle: 'Live pod metrics, processes & network egress',
  },
  {
    id: 'GitOps Monitoring',
    icon: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="18" cy="18" r="3"/><circle cx="6" cy="6" r="3"/><path d="M13 6h3a2 2 0 0 1 2 2v7"/><line x1="6" y1="9" x2="6" y2="21"/></svg>`,
    subtitle: 'Approved Git digests vs running containers',
  },
  {
    id: 'Threat Detection',
    icon: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>`,
    subtitle: 'Weighted correlation rules & risk scoring',
  },
  {
    id: 'Security Alerts',
    icon: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>`,
    subtitle: 'Flagged workloads requiring analyst triage',
  },
  {
    id: 'Incident Response',
    icon: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>`,
    subtitle: 'Simulated NetworkPolicy containment & recovery',
  },
  {
    id: 'Incident History',
    icon: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>`,
    subtitle: 'Immutable local audit trail of actions',
  },
];

const state = {
  page: 'Dashboard',
  pods: [],
  history: [],
  search: '',
  filter: 'all',
  inspectedPod: null,
};

function escapeHtml(str) {
  return String(str ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function toast(message, type = 'info') {
  const container = document.getElementById('toast-container');
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => el.remove(), 3400);
}

function meterColor(value, invert = false) {
  if (invert) {
    if (value >= 60) return 'green';
    if (value >= 20) return 'amber';
    return 'red';
  }
  if (value >= 80) return 'red';
  if (value >= 50) return 'amber';
  return 'green';
}

function severityBadge(pod) {
  const map = {
    Critical: 'badge-critical',
    High: 'badge-high',
    Medium: 'badge-medium',
    Low: 'badge-low',
  };
  return `<span class="badge ${map[pod.severity] || 'badge-neutral'}">${escapeHtml(pod.severity)} • ${pod.score}/100</span>`;
}

function statusBadge(status) {
  if (status === 'Isolated') {
    return '<span class="badge badge-isolated">Isolated</span>';
  }
  return `<span class="badge badge-running">${escapeHtml(status)}</span>`;
}

async function fetchData() {
  const [podsRes, histRes] = await Promise.all([
    fetch('/api/pods'),
    fetch('/api/history'),
  ]);
  state.pods = await podsRes.json();
  state.history = await histRes.json();
}

function renderNav() {
  const activeAlerts = state.pods.filter((p) => p.alert && p.status !== 'Isolated').length;
  const nav = document.getElementById('nav');
  nav.innerHTML = PAGES.map((p) => {
    const showBadge =
      (p.id === 'Security Alerts' || p.id === 'Incident Response') && activeAlerts > 0;
    return `
      <button class="nav-btn ${state.page === p.id ? 'active' : ''}" onclick="navigate('${p.id}')">
        <span class="nav-label"><span>${p.icon}</span><span>${p.id}</span></span>
        ${showBadge ? `<span class="nav-badge">${activeAlerts}</span>` : ''}
      </button>
    `;
  }).join('');
}

function renderDashboard() {
  const pods = state.pods;
  const alerts = pods.filter((p) => p.alert);
  const activeThreats = alerts.filter((p) => p.status !== 'Isolated');
  const isolatedCount = pods.filter((p) => p.status === 'Isolated').length;
  const gitopsSynced = pods.filter((p) => !p.drift).length;

  const batchJob = pods.find((p) => p.name === 'batch-job');
  const paymentWorker = pods.find((p) => p.name === 'payment-worker');

  const kpis = `
    <div class="kpi-grid">
      <div class="kpi-card">
        <span class="kpi-label">Total Workloads</span>
        <span class="kpi-value">${pods.length}</span>
        <span class="kpi-meta">Across ${new Set(pods.map((p) => p.namespace)).size} namespaces</span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">Active Threats</span>
        <span class="kpi-value" style="color:${activeThreats.length ? 'var(--red)' : 'var(--green)'}">${activeThreats.length}</span>
        <span class="kpi-meta">${alerts.length} total flagged workloads</span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">Isolated Pods</span>
        <span class="kpi-value" style="color:var(--accent-light)">${isolatedCount}</span>
        <span class="kpi-meta">Simulated NetworkPolicy active</span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">GitOps Image Matches</span>
        <span class="kpi-value">${gitopsSynced}/${pods.length}</span>
        <span class="kpi-meta">${pods.length - gitopsSynced} digest drift detected</span>
      </div>
    </div>
  `;

  const comparison =
    batchJob && paymentWorker
      ? `
    <div class="panel">
      <div class="panel-header">
        <div>
          <h3 class="panel-title">Context-Aware Detection Spotlight</h3>
          <div class="panel-subtitle">Why high CPU alone does not establish cryptojacking</div>
        </div>
        <button class="btn btn-sm btn-ghost" onclick="navigate('Threat Detection')">View correlation rules →</button>
      </div>
      <div class="grid-2" style="margin-bottom:0">
        <div class="compare-card safe">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px">
            <strong>${escapeHtml(batchJob.name)}</strong>
            ${severityBadge(batchJob)}
          </div>
          <div style="font-size:12.5px;color:var(--text-muted);margin-bottom:10px">
            Namespace <span class="mono">${escapeHtml(batchJob.namespace)}</span> • Process <span class="mono">${escapeHtml(batchJob.process)}</span>
          </div>
          <div class="meter-row" style="margin-bottom:6px">
            <span style="width:92px;font-size:12px;color:var(--text-muted)">CPU</span>
            <div class="meter-track"><div class="meter-fill red" style="width:${batchJob.cpu}%"></div></div>
            <span class="mono" style="width:36px;text-align:right">${batchJob.cpu}%</span>
          </div>
          <div class="meter-row" style="margin-bottom:10px">
            <span style="width:92px;font-size:12px;color:var(--text-muted)">Legit Activity</span>
            <div class="meter-track"><div class="meter-fill green" style="width:${batchJob.activity}%"></div></div>
            <span class="mono" style="width:36px;text-align:right">${batchJob.activity}%</span>
          </div>
          <div class="chip-list">
            <span class="chip">Approved egress (${escapeHtml(batchJob.network_dest)})</span>
            <span class="chip">Below alert threshold</span>
          </div>
        </div>

        <div class="compare-card danger">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px">
            <strong>${escapeHtml(paymentWorker.name)}</strong>
            ${severityBadge(paymentWorker)}
          </div>
          <div style="font-size:12.5px;color:var(--text-muted);margin-bottom:10px">
            Namespace <span class="mono">${escapeHtml(paymentWorker.namespace)}</span> • Process <span class="mono">${escapeHtml(paymentWorker.process)}</span>
          </div>
          <div class="meter-row" style="margin-bottom:6px">
            <span style="width:92px;font-size:12px;color:var(--text-muted)">CPU</span>
            <div class="meter-track"><div class="meter-fill red" style="width:${paymentWorker.cpu}%"></div></div>
            <span class="mono" style="width:36px;text-align:right">${paymentWorker.cpu}%</span>
          </div>
          <div class="meter-row" style="margin-bottom:10px">
            <span style="width:92px;font-size:12px;color:var(--text-muted)">Legit Activity</span>
            <div class="meter-track"><div class="meter-fill red" style="width:${paymentWorker.activity}%"></div></div>
            <span class="mono" style="width:36px;text-align:right">${paymentWorker.activity}%</span>
          </div>
          <div class="chip-list">
            ${paymentWorker.evidence.map((e) => `<span class="chip alert">${escapeHtml(e)}</span>`).join('')}
          </div>
        </div>
      </div>
    </div>
  `
      : '';

  const telemetryRows = pods
    .map(
      (p) => `
      <tr class="clickable-row" onclick="openInspector('${escapeHtml(p.name)}')">
        <td>
          <strong>${escapeHtml(p.name)}</strong>
          <div style="font-size:11.5px;color:var(--text-dim)">${escapeHtml(p.namespace)} • ${escapeHtml(p.node)}</div>
        </td>
        <td>
          <div class="meter-row">
            <div class="meter-track"><div class="meter-fill ${meterColor(p.cpu)}" style="width:${p.cpu}%"></div></div>
            <span class="mono">${p.cpu}%</span>
          </div>
        </td>
        <td>
          <div class="meter-row">
            <div class="meter-track"><div class="meter-fill ${meterColor(p.activity, true)}" style="width:${p.activity}%"></div></div>
            <span class="mono">${p.activity}%</span>
          </div>
        </td>
        <td><span class="mono">${escapeHtml(p.process)}</span></td>
        <td>${severityBadge(p)}</td>
        <td>${statusBadge(p.status)}</td>
      </tr>
    `
    )
    .join('');

  const recentEvents = state.history
    .slice(0, 5)
    .map(
      (h) => `
      <div style="display:flex;justify-content:space-between;gap:12px;padding:10px 0;border-bottom:1px solid var(--border)">
        <div>
          <strong style="font-size:13px">${escapeHtml(h.pod)}</strong>
          <span style="color:var(--text-muted)"> — ${escapeHtml(h.action)}</span>
          ${h.details ? `<div style="font-size:12px;color:var(--text-dim)">${escapeHtml(h.details)}</div>` : ''}
        </div>
        <span class="mono" style="color:var(--text-dim);white-space:nowrap">${escapeHtml(h.time)}</span>
      </div>
    `
    )
    .join('');

  return `
    ${kpis}
    ${comparison}
    <div class="panel">
      <div class="panel-header">
        <div>
          <h3 class="panel-title">Workload Telemetry & Risk Matrix</h3>
          <div class="panel-subtitle">Click any workload to inspect rule evidence and analyst notes</div>
        </div>
        <button class="btn btn-sm btn-ghost" onclick="navigate('Workloads')">Full workload view →</button>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Workload</th>
              <th>CPU</th>
              <th>Legit Activity</th>
              <th>Process</th>
              <th>Risk Score</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>${telemetryRows}</tbody>
        </table>
      </div>
    </div>
    <div class="panel">
      <div class="panel-header">
        <h3 class="panel-title">Recent Audit Events</h3>
        <button class="btn btn-sm btn-ghost" onclick="navigate('Incident History')">All history →</button>
      </div>
      ${recentEvents || '<p style="color:var(--text-muted)">No events recorded yet.</p>'}
    </div>
  `;
}

function renderWorkloads() {
  const q = state.search.trim().toLowerCase();
  const filtered = state.pods.filter((p) => {
    const matchesSearch =
      !q ||
      p.name.toLowerCase().includes(q) ||
      p.namespace.toLowerCase().includes(q) ||
      p.process.toLowerCase().includes(q);
    const matchesFilter =
      state.filter === 'all' ||
      (state.filter === 'flagged' && p.alert) ||
      (state.filter === 'isolated' && p.status === 'Isolated') ||
      (state.filter === 'drift' && p.drift);
    return matchesSearch && matchesFilter;
  });

  const rows = filtered
    .map(
      (p) => `
      <tr class="clickable-row" onclick="openInspector('${escapeHtml(p.name)}')">
        <td>
          <strong>${escapeHtml(p.name)}</strong>
          <div style="font-size:11.5px;color:var(--text-dim)">${escapeHtml(p.namespace)} • ${escapeHtml(p.node)}</div>
        </td>
        <td class="mono">${p.cpu}%</td>
        <td class="mono">${p.memory}%</td>
        <td class="mono">${escapeHtml(p.process)}</td>
        <td>
          <span class="badge ${p.network === 'unapproved' ? 'badge-high' : 'badge-low'}">${escapeHtml(p.network)}</span>
          <div class="mono" style="color:var(--text-dim);margin-top:3px">${escapeHtml(p.network_dest)}</div>
        </td>
        <td class="mono">${p.activity}%</td>
        <td>${severityBadge(p)}</td>
        <td>${statusBadge(p.status)}</td>
      </tr>
    `
    )
    .join('');

  return `
    <div class="panel">
      <div class="panel-header">
        <div class="toolbar">
          <input class="input" type="search" placeholder="Search pod, namespace, process..." value="${escapeHtml(state.search)}" oninput="updateSearch(this.value)" />
          <div class="filter-tabs">
            ${[
              ['all', 'All'],
              ['flagged', 'Flagged'],
              ['isolated', 'Isolated'],
              ['drift', 'GitOps Drift'],
            ]
              .map(
                ([k, label]) =>
                  `<button class="filter-tab ${state.filter === k ? 'active' : ''}" onclick="setFilter('${k}')">${label}</button>`
              )
              .join('')}
          </div>
        </div>
        <span style="font-size:12px;color:var(--text-muted)">${filtered.length} of ${state.pods.length} workloads</span>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Pod</th>
              <th>CPU</th>
              <th>Memory</th>
              <th>Process</th>
              <th>Network Egress</th>
              <th>Activity</th>
              <th>Risk</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            ${rows || '<tr><td colspan="8" style="text-align:center;color:var(--text-muted)">No matching workloads.</td></tr>'}
          </tbody>
        </table>
      </div>
    </div>
  `;
}

function renderGitOps() {
  const rows = state.pods
    .map(
      (p) => `
      <tr class="clickable-row" onclick="openInspector('${escapeHtml(p.name)}')">
        <td>
          <strong>${escapeHtml(p.name)}</strong>
          <div style="font-size:11.5px;color:var(--text-dim)">${escapeHtml(p.namespace)}</div>
        </td>
        <td class="mono">${escapeHtml(p.git_commit)}</td>
        <td class="mono">${escapeHtml(p.approved)}</td>
        <td class="mono">${escapeHtml(p.running)}</td>
        <td>
          ${
            p.drift
              ? '<span class="badge badge-medium">Image Drift</span>'
              : '<span class="badge badge-match">Digest Match</span>'
          }
        </td>
        <td>${severityBadge(p)}</td>
      </tr>
    `
    )
    .join('');

  return `
    <div class="panel">
      <div class="panel-header">
        <div>
          <h3 class="panel-title">GitOps Manifest vs Running Digest</h3>
          <div class="panel-subtitle">Simulated Argo CD / Flux image verification</div>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Workload</th>
              <th>Git Commit</th>
              <th>Approved Digest</th>
              <th>Running Digest</th>
              <th>Comparison</th>
              <th>Runtime Risk</th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    </div>
    <div class="notice">
      ${INFO_ICON}
      <div>
        <strong>Key Insight:</strong> Matching GitOps image digests do not guarantee safe runtime behavior (for example, <span class="mono">payment-worker</span> matches its approved digest yet executes <span class="mono">unexpected-miner</span> via post-deploy compromise). Demo context only — not connected to a live Argo CD instance.
      </div>
    </div>
  `;
}

function renderThreatDetection() {
  const rules = [
    ['High CPU Utilization', '+20 pts', 'CPU >= 80%'],
    ['Unexpected Process', '+35 pts', 'Known miner / rogue binary'],
    ['Unapproved Network Egress', '+25 pts', 'Destination outside allowlist'],
    ['Low Legitimate Activity', '+15 pts', 'Business/request activity < 10%'],
    ['GitOps Image Drift', '+5 pts', 'Running digest != GitOps digest'],
  ];

  const rows = state.pods
    .map(
      (p) => `
      <tr class="clickable-row" onclick="openInspector('${escapeHtml(p.name)}')">
        <td><strong>${escapeHtml(p.name)}</strong></td>
        <td>${severityBadge(p)}</td>
        <td>
          <div class="chip-list">
            ${
              p.evidence.length
                ? p.evidence.map((e) => `<span class="chip ${p.alert ? 'alert' : ''}">${escapeHtml(e)}</span>`).join('')
                : '<span style="color:var(--text-dim)">No indicators triggered</span>'
            }
          </div>
        </td>
        <td>
          ${
            p.alert
              ? '<span class="badge badge-high">Suspected Cryptojacking</span>'
              : '<span class="badge badge-low">Below Threshold (&lt; 60)</span>'
          }
        </td>
      </tr>
    `
    )
    .join('');

  return `
    <div class="panel">
      <div class="panel-header">
        <div>
          <h3 class="panel-title">Correlation Rule Weights</h3>
          <div class="panel-subtitle">Alert threshold: 60 / 100 • Illustrative local heuristics</div>
        </div>
      </div>
      <div class="chip-list">
        ${rules
          .map(
            ([name, pts, desc]) =>
              `<div class="chip" style="padding:8px 12px"><strong>${name}</strong> <span class="mono" style="color:var(--accent-light)">${pts}</span><div style="font-size:11px;color:var(--text-dim)">${desc}</div></div>`
          )
          .join('')}
      </div>
    </div>
    <div class="panel">
      <div class="panel-header">
        <h3 class="panel-title">Workload Risk Assessment</h3>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Workload</th>
              <th>Score & Severity</th>
              <th>Triggered Evidence</th>
              <th>Decision</th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    </div>
    <div class="notice">
      ${INFO_ICON}
      <div><strong>Engine Status:</strong> Deterministic rule-based correlation active. Live cluster eBPF and audit log streams are not connected in this local lab.</div>
    </div>
  `;
}

function renderAlerts() {
  const alerts = state.pods.filter((p) => p.alert);
  if (!alerts.length) {
    return '<div class="panel"><p style="color:var(--text-muted)">No workloads currently exceed the alert threshold (60/100).</p></div>';
  }

  return alerts
    .map(
      (p) => `
      <div class="panel" style="border-color: rgba(251, 113, 133, 0.35)">
        <div class="panel-header">
          <div>
            <h3 class="panel-title" style="color:var(--red)">Suspected Cryptojacking — ${escapeHtml(p.name)}</h3>
            <div class="panel-subtitle">${escapeHtml(p.namespace)} • ${escapeHtml(p.node)} • Process: <span class="mono">${escapeHtml(p.process)}</span></div>
          </div>
          <div style="display:flex;gap:8px;align-items:center">
            ${severityBadge(p)}
            ${statusBadge(p.status)}
          </div>
        </div>
        <div style="margin-bottom:14px">
          ${p.evidence_details
            .map(
              (d) =>
                `<div style="display:flex;justify-content:space-between;padding:7px 0;border-bottom:1px solid var(--border)">
                  <span><strong>${escapeHtml(d.rule)}</strong> — <span style="color:var(--text-muted)">${escapeHtml(d.detail)}</span></span>
                  <span class="mono" style="color:var(--red)">+${d.points}</span>
                </div>`
            )
            .join('')}
        </div>
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px">
          <span style="font-size:12px;color:var(--text-dim)">Local lab mode: live Kubernetes audit log stream not connected.</span>
          <div style="display:flex;gap:8px">
            <button class="btn btn-sm" onclick="openInspector('${escapeHtml(p.name)}')">Inspect Workload</button>
            <button class="btn btn-sm btn-primary" onclick="navigate('Incident Response')">Review Response →</button>
          </div>
        </div>
      </div>
    `
    )
    .join('');
}

function networkPolicyYaml(pod) {
  return `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: kubeguard-quarantine-${pod.name}
  namespace: ${pod.namespace}
spec:
  podSelector:
    matchLabels:
      app: ${pod.name}
  policyTypes:
    - Ingress
    - Egress
  ingress: []
  egress: []`;
}

function renderIncidentResponse() {
  const alerts = state.pods.filter((p) => p.alert);
  if (!alerts.length) {
    return '<div class="panel"><p style="color:var(--text-muted)">No flagged workloads require containment.</p></div>';
  }

  return alerts
    .map(
      (p) => `
      <div class="panel">
        <div class="panel-header">
          <div>
            <h3 class="panel-title">${escapeHtml(p.name)} <span style="color:var(--text-dim);font-weight:400">(${escapeHtml(p.namespace)})</span></h3>
            <div class="panel-subtitle">Recommended: Simulated NetworkPolicy isolation, followed by reviewed Git remediation</div>
          </div>
          <div style="display:flex;gap:8px;align-items:center">
            ${severityBadge(p)}
            ${statusBadge(p.status)}
          </div>
        </div>
        <details style="margin-bottom:14px">
          <summary style="cursor:pointer;color:var(--accent-light);font-size:13px">Preview generated Kubernetes NetworkPolicy (simulation)</summary>
          <div class="code-block">${escapeHtml(networkPolicyYaml(p))}</div>
        </details>
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px">
          <div style="font-size:12.5px;color:var(--text-muted)">
            ${
              p.status === 'Isolated'
                ? 'Containment active in local lab. Verify GitOps manifest before restoring.'
                : 'Requires explicit analyst approval before applying simulated quarantine.'
            }
          </div>
          <div style="display:flex;gap:8px">
            <button class="btn btn-sm" onclick="openInspector('${escapeHtml(p.name)}')">Details & Notes</button>
            ${
              p.status === 'Isolated'
                ? `<button class="btn btn-sm" onclick="confirmRestore('${escapeHtml(p.name)}')">Restore Workload</button>`
                : `<button class="btn btn-sm btn-danger" onclick="confirmIsolate('${escapeHtml(p.name)}')">Approve Simulated Isolation</button>`
            }
          </div>
        </div>
      </div>
    `
    )
    .join('');
}

function renderHistory() {
  const rows = state.history
    .map(
      (h) => `
      <tr>
        <td><strong>${escapeHtml(h.pod)}</strong></td>
        <td><span class="badge badge-neutral">${escapeHtml(h.actor || 'Analyst')}</span></td>
        <td>${escapeHtml(h.action)}</td>
        <td style="color:var(--text-muted);font-size:12.5px">${escapeHtml(h.details || '—')}</td>
        <td class="mono" style="color:var(--text-dim)">${escapeHtml(h.time)}</td>
      </tr>
    `
    )
    .join('');

  return `
    <div class="panel">
      <div class="panel-header">
        <div>
          <h3 class="panel-title">Incident & Audit Log</h3>
          <div class="panel-subtitle">${state.history.length} recorded events</div>
        </div>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Workload</th>
              <th>Actor</th>
              <th>Action</th>
              <th>Details</th>
              <th>UTC Time</th>
            </tr>
          </thead>
          <tbody>
            ${rows || '<tr><td colspan="5" style="text-align:center;color:var(--text-muted)">No history records.</td></tr>'}
          </tbody>
        </table>
      </div>
    </div>
  `;
}

function render() {
  renderNav();
  const pageMeta = PAGES.find((p) => p.id === state.page) || PAGES[0];
  document.getElementById('page-title').textContent = pageMeta.id;
  document.getElementById('page-subtitle').textContent = pageMeta.subtitle;

  const content = document.getElementById('content');
  switch (state.page) {
    case 'Dashboard':
      content.innerHTML = renderDashboard();
      break;
    case 'Workloads':
      content.innerHTML = renderWorkloads();
      break;
    case 'GitOps Monitoring':
      content.innerHTML = renderGitOps();
      break;
    case 'Threat Detection':
      content.innerHTML = renderThreatDetection();
      break;
    case 'Security Alerts':
      content.innerHTML = renderAlerts();
      break;
    case 'Incident Response':
      content.innerHTML = renderIncidentResponse();
      break;
    case 'Incident History':
      content.innerHTML = renderHistory();
      break;
  }
}

async function navigate(page) {
  state.page = page;
  await fetchData();
  render();
}

function updateSearch(val) {
  state.search = val;
  render();
}

function setFilter(f) {
  state.filter = f;
  render();
}

function openModal(title, bodyHtml, footerHtml) {
  document.getElementById('modal-title').textContent = title;
  document.getElementById('modal-body').innerHTML = bodyHtml;
  document.getElementById('modal-footer').innerHTML = footerHtml;
  document.getElementById('modal-backdrop').classList.add('open');
}

function closeModal() {
  document.getElementById('modal-backdrop').classList.remove('open');
  state.inspectedPod = null;
}

function openInspector(podName) {
  const p = state.pods.find((x) => x.name === podName);
  if (!p) return;
  state.inspectedPod = p.name;

  const body = `
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:14px;flex-wrap:wrap;gap:8px">
      <div>
        <div class="mono" style="color:var(--text-muted)">${escapeHtml(p.namespace)} / ${escapeHtml(p.node)}</div>
        <div class="mono" style="color:var(--text-dim);font-size:11.5px">Git: ${escapeHtml(p.git_commit)}</div>
      </div>
      <div style="display:flex;gap:8px">
        ${severityBadge(p)}
        ${statusBadge(p.status)}
      </div>
    </div>
    <div class="grid-2" style="margin-bottom:14px">
      <div class="compare-card">
        <div style="font-size:12px;color:var(--text-muted)">CPU / Memory</div>
        <div class="mono" style="font-size:15px;margin-top:4px">${p.cpu}% CPU • ${p.memory}% Mem</div>
      </div>
      <div class="compare-card">
        <div style="font-size:12px;color:var(--text-muted)">Process & Legit Activity</div>
        <div class="mono" style="font-size:15px;margin-top:4px">${escapeHtml(p.process)} • ${p.activity}%</div>
      </div>
    </div>
    <div style="margin-bottom:14px">
      <div style="font-size:12.5px;color:var(--text-muted);margin-bottom:6px">Network Egress</div>
      <div class="mono">${escapeHtml(p.network.toUpperCase())} → ${escapeHtml(p.network_dest)}</div>
    </div>
    <div style="margin-bottom:14px">
      <div style="font-size:12.5px;color:var(--text-muted);margin-bottom:6px">Triggered Rules</div>
      <div class="chip-list">
        ${
          p.evidence_details.length
            ? p.evidence_details
                .map((d) => `<span class="chip alert">${escapeHtml(d.rule)} (+${d.points})</span>`)
                .join('')
            : '<span class="chip">No risk rules triggered</span>'
        }
      </div>
    </div>
    <div>
      <label style="display:block;font-size:12.5px;color:var(--text-muted);margin-bottom:6px">Analyst Investigation Note</label>
      <textarea id="inspector-note" class="textarea" placeholder="Add triage notes or remediation context...">${escapeHtml(p.analyst_note || '')}</textarea>
    </div>
  `;

  const footer = `
    <button class="btn btn-ghost" onclick="closeModal()">Close</button>
    <button class="btn btn-primary" onclick="savePodNote('${escapeHtml(p.name)}')">Save Note</button>
  `;
  openModal(`Workload Inspector — ${p.name}`, body, footer);
}

async function savePodNote(name) {
  const note = document.getElementById('inspector-note').value;
  const res = await fetch(`/api/pods/${encodeURIComponent(name)}/note`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ note }),
  });
  if (res.ok) {
    toast(`Saved investigation note for ${name}`, 'success');
    closeModal();
    await fetchData();
    render();
  } else {
    toast('Failed to save note', 'error');
  }
}

function confirmIsolate(name) {
  const body = `
    <p style="margin-top:0;color:var(--text-muted)">
      You are about to apply a <strong>simulated NetworkPolicy isolation</strong> to <span class="mono">${escapeHtml(name)}</span>.
      In this local lab, no real Kubernetes cluster is modified.
    </p>
    <label style="display:block;font-size:12.5px;color:var(--text-muted);margin-bottom:6px">Optional Containment Note</label>
    <textarea id="isolate-note" class="textarea" placeholder="Reason for containment (recorded in Incident History)..."></textarea>
  `;
  const footer = `
    <button class="btn btn-ghost" onclick="closeModal()">Cancel</button>
    <button class="btn btn-danger" onclick="executeIsolate('${escapeHtml(name)}')">Confirm Isolation</button>
  `;
  openModal(`Approve Isolation — ${name}`, body, footer);
}

async function executeIsolate(name) {
  const note = document.getElementById('isolate-note').value;
  const res = await fetch('/api/isolate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name, approved: true, note }),
  });
  closeModal();
  if (res.ok) {
    toast(`${name} isolated (simulated NetworkPolicy)`, 'success');
    await fetchData();
    render();
  } else {
    const err = await res.json().catch(() => ({}));
    toast(err.error || 'Isolation failed', 'error');
  }
}

function confirmRestore(name) {
  const body = `<p style="margin:0;color:var(--text-muted)">Restore <span class="mono">${escapeHtml(name)}</span> from simulated NetworkPolicy quarantine back to <span class="mono">Running</span>?</p>`;
  const footer = `
    <button class="btn btn-ghost" onclick="closeModal()">Cancel</button>
    <button class="btn btn-primary" onclick="executeRestore('${escapeHtml(name)}')">Restore Workload</button>
  `;
  openModal(`Restore Workload — ${name}`, body, footer);
}

async function executeRestore(name) {
  const res = await fetch('/api/restore', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name, approved: true }),
  });
  closeModal();
  if (res.ok) {
    toast(`${name} restored to Running`, 'info');
    await fetchData();
    render();
  } else {
    toast('Restore failed', 'error');
  }
}

async function simulateScenario(scenario) {
  const res = await fetch('/api/simulate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ scenario }),
  });
  if (res.ok) {
    toast(
      scenario === 'cryptojacker'
        ? 'Injected simulated rogue-miner-01 threat!'
        : 'Simulated GitOps drift on web-api!',
      'info'
    );
    await fetchData();
    render();
  } else {
    toast('Simulation failed', 'error');
  }
}

function confirmReset() {
  const body = `<p style="margin:0;color:var(--text-muted)">Reset all simulated workloads and incident history back to the initial baseline?</p>`;
  const footer = `
    <button class="btn btn-ghost" onclick="closeModal()">Cancel</button>
    <button class="btn btn-danger" onclick="executeReset()">Reset Demo</button>
  `;
  openModal('Reset Local Lab', body, footer);
}

async function executeReset() {
  const res = await fetch('/api/reset', { method: 'POST' });
  closeModal();
  if (res.ok) {
    state.search = '';
    state.filter = 'all';
    state.page = 'Dashboard';
    toast('Demo baseline restored', 'success');
    await fetchData();
    render();
  }
}

(async function init() {
  await fetchData();
  render();
})();
