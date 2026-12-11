const state = {
  events: [],
  quarantine: [],
  policy: null
};

async function api(path, options = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...options
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || "Request failed");
  return data;
}

function esc(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

async function refreshAll() {
  try {
    const [status, events, quarantine] = await Promise.all([
      api("/api/status"),
      api("/api/events"),
      api("/api/quarantine")
    ]);
    state.events = events;
    state.quarantine = quarantine;

    document.getElementById("m-watched").textContent = status.watchedDirCount;
    document.getElementById("m-events").textContent = status.totalEvents;
    document.getElementById("m-pending").textContent = status.pendingDecisions;
    document.getElementById("m-quarantine").textContent = status.activeQuarantine;

    const watchPill = document.getElementById("watch-pill");
    watchPill.textContent = status.watching ? "WATCHING LIVE" : "PAUSED";

    renderEvents(events);
    renderQuarantine(quarantine);
  } catch (err) {
    document.getElementById("watch-pill").textContent = "DISCONNECTED";
  }
}

function renderEvents(events) {
  const pendingHost = document.getElementById("pending-container");
  const listHost = document.getElementById("events-list");

  const pending = events.filter(e => e.decision === "NOTIFY_USER");
  if (pending.length > 0) {
    pendingHost.innerHTML = `
      <div class="card" style="margin-bottom:14px;border-color:rgba(255,184,0,0.45)">
        <div class="card-header">
          <h2>ACTION REQUIRED — USER DECISION (${pending.length})</h2>
          <span class="muted">Low/medium confidence items await your choice</span>
        </div>
        <div class="stack">${pending.map(renderEventCard).join("")}</div>
      </div>`;
  } else {
    pendingHost.innerHTML = "";
  }

  if (events.length === 0) {
    listHost.innerHTML = `<div class="muted">No events recorded yet. Run an on-demand scan or drop a file into a watched folder.</div>`;
    return;
  }
  listHost.innerHTML = events.map(renderEventCard).join("");
}

function renderEventCard(e) {
  const actionButtons = e.decision === "NOTIFY_USER"
    ? `<div class="event-actions">
         <button class="btn btn-lime" onclick="decide('${esc(e.id)}', false)">ALLOW &amp; TRUST</button>
         <button class="btn btn-danger" onclick="decide('${esc(e.id)}', true)">QUARANTINE</button>
       </div>`
    : "";

  const indicators = (e.indicators || []).length > 0 ? e.indicators.join(", ") : "NONE";

  return `
    <div class="event-card sev-${esc(e.severity)}">
      <div class="event-top">
        <div class="event-path">${esc(e.targetPath)}</div>
        <div>
          <span class="badge badge-${esc(e.severity)}">${esc(e.severity)} • ${e.riskScore}/100</span>
        </div>
      </div>
      <div class="event-explain">${esc(e.aiExplanation)}</div>
      <div class="event-meta">
        <span>DECISION: ${esc(e.decision)}</span>
        <span>SOURCE: ${esc(e.source)}</span>
        <span>ENTROPY: ${Number(e.entropy).toFixed(2)}</span>
        <span>INDICATORS: ${esc(indicators)}</span>
      </div>
      ${actionButtons}
    </div>
  `;
}

function renderQuarantine(records) {
  const host = document.getElementById("quarantine-list");
  if (records.length === 0) {
    host.innerHTML = `<div class="muted">Ective Shield vault is empty.</div>`;
    return;
  }
  host.innerHTML = records.map(r => `
    <div class="event-card ${r.restored ? "sev-SAFE" : "sev-CRITICAL"}">
      <div class="event-top">
        <div class="event-path">${esc(r.originalPath)}</div>
        <span class="badge ${r.restored ? "badge-SAFE" : "badge-CRITICAL"}">
          ${r.restored ? "RESTORED" : "CONTAINED"}
        </span>
      </div>
      <div class="event-explain">${esc(r.reason)}</div>
      <div class="event-meta">
        <span>ID: ${esc(r.quarantineId)}</span>
        <span>SIZE: ${r.originalSizeBytes} B</span>
        <span>SHA-256: ${esc(r.sha256.slice(0, 16))}…</span>
      </div>
      ${r.restored ? "" : `
        <div class="event-actions">
          <button class="btn btn-lime" onclick="restoreItem('${esc(r.quarantineId)}')">RESTORE FILE</button>
        </div>`}
    </div>
  `).join("");
}

async function loadProcesses() {
  const procs = await api("/api/processes");
  const tbody = document.getElementById("processes-body");
  tbody.innerHTML = procs.map(p => `
    <tr>
      <td class="mono">${p.pid}</td>
      <td><span class="badge ${p.suspicious ? "badge-CRITICAL" : "badge-SAFE"}">${p.suspicious ? "SUSPICIOUS" : "OK"}</span></td>
      <td>${esc(p.user)}</td>
      <td class="mono">${esc(p.commandLine || p.command)}${p.suspicious ? `<div class="muted">${esc(p.reason)}</div>` : ""}</td>
    </tr>
  `).join("");
}

async function loadPolicy() {
  const p = await api("/api/policy");
  state.policy = p;
  document.getElementById("p-notify").value = p.notifyThreshold;
  document.getElementById("p-contain").value = p.autoContainThreshold;
  document.getElementById("p-entropy").value = p.highEntropyThreshold;
  document.getElementById("p-burst").value = p.ransomwareBurstLimit;
  document.getElementById("p-dirs").value = (p.watchedDirectories || []).join("\n");
  document.getElementById("p-autocontain").checked = Boolean(p.autoContainConfirmedThreats);
}

window.decide = async (eventId, quarantine) => {
  await api("/api/decide", {
    method: "POST",
    body: JSON.stringify({ eventId, quarantine })
  });
  await refreshAll();
};

window.restoreItem = async (quarantineId) => {
  await api("/api/quarantine/restore", {
    method: "POST",
    body: JSON.stringify({ quarantineId })
  });
  await refreshAll();
};

document.querySelectorAll(".tab").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach(t => t.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach(p => p.classList.remove("active"));
    btn.classList.add("active");
    const target = btn.dataset.tab;
    document.getElementById(`tab-${target}`).classList.add("active");
    if (target === "processes") loadProcesses();
    if (target === "policy") loadPolicy();
  });
});

document.getElementById("scan-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const input = document.getElementById("scan-path");
  const fb = document.getElementById("scan-feedback");
  fb.textContent = "Inspecting locally...";
  try {
    const res = await api("/api/scan", {
      method: "POST",
      body: JSON.stringify({ path: input.value.trim() })
    });
    fb.textContent = `Inspected ${res.scanned} file(s). Results added to Event Stream.`;
    await refreshAll();
  } catch (err) {
    fb.textContent = `Error: ${err.message}`;
  }
});

document.getElementById("policy-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const fb = document.getElementById("policy-feedback");
  const updated = {
    ...(state.policy || {}),
    notifyThreshold: Number(document.getElementById("p-notify").value),
    autoContainThreshold: Number(document.getElementById("p-contain").value),
    highEntropyThreshold: Number(document.getElementById("p-entropy").value),
    ransomwareBurstLimit: Number(document.getElementById("p-burst").value),
    autoContainConfirmedThreats: document.getElementById("p-autocontain").checked,
    watchedDirectories: document.getElementById("p-dirs").value
      .split(/\r?\n/)
      .map(s => s.trim())
      .filter(Boolean)
  };
  try {
    await api("/api/policy", {
      method: "POST",
      body: JSON.stringify(updated)
    });
    fb.textContent = "Saved locally.";
    await refreshAll();
  } catch (err) {
    fb.textContent = `Error: ${err.message}`;
  }
});

document.getElementById("refresh-btn").addEventListener("click", refreshAll);
document.getElementById("refresh-procs-btn").addEventListener("click", loadProcesses);

refreshAll();
setInterval(refreshAll, 5000);
