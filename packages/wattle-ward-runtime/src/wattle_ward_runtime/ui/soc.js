// Wattle Ward SOC Operations Console — Real-Time SSE Graph, Workflow Stream & Top 10 Tracker

const SVG_NS = "http://www.w3.org/2000/svg";

const NODE_COLORS = {
  application: "#818cf8",
  environment: "#6366f1",
  project: "#94a3b8",
  service: "#60a5fa",
  endpoint: "#38bdf8",
  deployment: "#93c5fd",
  vulnerability: "#ff4757",
  oracle: "#00d2d3",
  control: "#10b981",
  pr: "#e8b931",
  ticket: "#f59e0b",
  threat_model: "#c084fc",
  adr: "#a78bfa",
};

const NODE_COLUMN_HINTS = {
  application: 0.12,
  project: 0.12,
  environment: 0.24,
  service: 0.40,
  endpoint: 0.54,
  deployment: 0.54,
  vulnerability: 0.70,
  oracle: 0.84,
  control: 0.84,
  pr: 0.90,
  ticket: 0.90,
  threat_model: 0.24,
  adr: 0.24,
};

const STAGE_ORDER = ["detected", "validated", "verified", "mitigated", "remediated"];

const state = {
  nodes: new Map(), // node_id -> { raw, x, y, vx, vy, pulseUntil }
  edges: [],
  topVulns: [],
  workflowStream: [],
  stageCounts: {},
  stats: {},
  selectedNodeId: null,
  streamFilter: "all",
  camera: { x: 0, y: 0, scale: 1 },
  draggingNodeId: null,
  panning: false,
  panStart: { x: 0, y: 0 },
  simulating: false,
  eventSource: null,
};

const el = {
  svg: document.getElementById("graph-svg"),
  viewport: document.getElementById("graph-viewport"),
  camera: document.getElementById("graph-camera"),
  edgesLayer: document.getElementById("graph-edges"),
  pulsesLayer: document.getElementById("graph-pulses"),
  nodesLayer: document.getElementById("graph-nodes"),
  graphEmpty: document.getElementById("graph-empty"),
  graphNote: document.getElementById("graph-activity-note"),
  inspector: document.getElementById("node-inspector"),
  inspType: document.getElementById("insp-type"),
  inspId: document.getElementById("insp-id"),
  inspHash: document.getElementById("insp-hash"),
  inspBody: document.getElementById("insp-body"),
  top10List: document.getElementById("top10-list"),
  top10Total: document.getElementById("top10-total"),
  streamFeed: document.getElementById("stream-feed"),
  sseBadge: document.getElementById("sse-status"),
  sseLabel: document.getElementById("sse-label"),
  statGraph: document.getElementById("stat-graph"),
  statFifo: document.getElementById("stat-fifo"),
  btnSimulate: document.getElementById("btn-simulate"),
  btnFit: document.getElementById("btn-fit"),
  btnClearFocus: document.getElementById("btn-clear-focus"),
  btnCloseInspector: document.getElementById("btn-close-inspector"),
  toastStack: document.getElementById("toast-stack"),
};

function showToast(msg) {
  const div = document.createElement("div");
  div.className = "toast";
  div.textContent = msg;
  el.toastStack.appendChild(div);
  setTimeout(() => div.remove(), 4200);
}

function escapeHtml(raw) {
  return String(raw ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function shortTime(iso) {
  if (!iso) return "--:--:--";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? String(iso) : d.toTimeString().slice(0, 8);
}

function applySnapshot(snapshot) {
  const now = performance.now();
  const rect = el.viewport.getBoundingClientRect();
  const width = Math.max(rect.width, 720);
  const height = Math.max(rect.height, 460);

  const incomingNodes = snapshot.graph?.nodes || [];
  const incomingIds = new Set();

  incomingNodes.forEach((raw, idx) => {
    incomingIds.add(raw.node_id);
    const existing = state.nodes.get(raw.node_id);
    if (!existing) {
      const col = NODE_COLUMN_HINTS[raw.node_type] ?? 0.5;
      const jitterX = (Math.sin(idx * 2.1) * 0.04) * width;
      const bandY = 90 + (((idx * 79) % Math.max(180, height - 180)));
      state.nodes.set(raw.node_id, {
        raw,
        x: col * width + jitterX,
        y: bandY,
        vx: 0,
        vy: 0,
        pulseUntil: now + 3500,
      });
    } else {
      const changed = existing.raw.state_version_hash !== raw.state_version_hash;
      existing.raw = raw;
      if (changed) existing.pulseUntil = now + 3000;
    }
  });

  for (const id of Array.from(state.nodes.keys())) {
    if (!incomingIds.has(id)) state.nodes.delete(id);
  }

  state.edges = snapshot.graph?.edges || [];
  state.topVulns = snapshot.top_vulnerabilities || [];
  state.workflowStream = snapshot.workflow_stream || [];
  state.stageCounts = snapshot.stage_counts || {};
  state.stats = snapshot.stats || {};

  renderHeaderStats(snapshot);
  renderTop10();
  renderWorkflowStream();
  renderInspector();
  el.graphEmpty.classList.toggle("hidden", state.nodes.size > 0);
}

function renderHeaderStats(snapshot) {
  const c = state.stageCounts;
  for (const stage of STAGE_ORDER) {
    const node = document.getElementById(`count-${stage}`);
    if (node) node.textContent = String(c[stage] ?? 0);
  }
  const s = state.stats;
  el.statGraph.textContent = `${s.node_count ?? 0}N / ${s.edge_count ?? 0}E`;
  const fq = s.fact_queue || {};
  el.statFifo.textContent = `${fq.pending ?? 0}P / ${fq.acked ?? 0}A`;
  el.top10Total.textContent = `${snapshot.all_vulnerabilities_count ?? state.topVulns.length} TRACKED`;
  el.btnSimulate.style.display = s.env && s.env !== "dev" ? "none" : "inline-flex";
}

function renderTop10() {
  if (!state.topVulns.length) {
    el.top10List.innerHTML = `<div class="list-empty">No vulnerabilities tracked yet.</div>`;
    return;
  }

  el.top10List.innerHTML = state.topVulns
    .map((v) => {
      const rankStr = String(v.rank ?? 0).padStart(2, "0");
      const score = Number(v.priority_score || 0);
      const scoreClass = score >= 85 ? "score-crit" : score >= 65 ? "score-high" : "score-med";
      const stageIdx = STAGE_ORDER.indexOf(v.stage);
      const railHtml = STAGE_ORDER.map((st, idx) => {
        const active = stageIdx >= idx && stageIdx >= 0;
        return `<span class="rail-step ${active ? `done-${st}` : ""}" title="${st}"></span>`;
      }).join("");
      const canRollback = v.enforcement_state === "enforced";
      const isSelected = state.selectedNodeId === v.vuln_id;

      return `
        <article class="vuln-card ${isSelected ? "selected" : ""}" data-vuln-id="${escapeHtml(v.vuln_id)}">
          <div class="vuln-rank">#${rankStr}</div>
          <div class="vuln-main">
            <div class="vuln-head">
              <span class="vuln-cve">${escapeHtml(v.cve_id || v.vuln_id)}</span>
              ${v.cwe_id ? `<span class="vuln-cwe">${escapeHtml(v.cwe_id)}</span>` : ""}
              <span class="vuln-cwe">CVSS ${Number(v.cwe_severity || 0).toFixed(1)}</span>
            </div>
            <div class="vuln-meta">${escapeHtml(v.affected_service)} · ${escapeHtml(v.trust_ring)} · ${escapeHtml(v.repro_status)}</div>
            <div class="stage-rail">${railHtml}</div>
          </div>
          <div class="vuln-right">
            <span class="score-pill ${scoreClass}">${score.toFixed(0)}</span>
            <span class="stage-tag tag-${escapeHtml(v.stage)}">${escapeHtml(v.stage)}</span>
            ${
              canRollback
                ? `<button class="btn-rollback" data-rollback-vuln="${escapeHtml(v.vuln_id)}" type="button">ROLLBACK</button>`
                : ""
            }
          </div>
        </article>
      `;
    })
    .join("");

  el.top10List.querySelectorAll(".vuln-card").forEach((card) => {
    card.addEventListener("click", (ev) => {
      const rbBtn = ev.target.closest("[data-rollback-vuln]");
      if (rbBtn) {
        ev.stopPropagation();
        triggerZeroAuthRollback(rbBtn.dataset.rollbackVuln);
        return;
      }
      focusNode(card.dataset.vulnId);
    });
  });
}

function renderWorkflowStream() {
  const items = state.workflowStream.filter(
    (item) => state.streamFilter === "all" || item.stage === state.streamFilter
  );

  if (!items.length) {
    el.streamFeed.innerHTML = `<div class="list-empty">No events matching filter "${escapeHtml(state.streamFilter)}".</div>`;
    return;
  }

  el.streamFeed.innerHTML = items
    .slice(0, 50)
    .map(
      (item) => `
      <article class="stream-item border-${escapeHtml(item.stage)}" data-node-id="${escapeHtml(item.node_id)}">
        <div class="stream-top">
          <span class="stage-tag tag-${escapeHtml(item.stage)}">${escapeHtml(item.stage)}</span>
          <span class="stream-time">${shortTime(item.timestamp)}</span>
        </div>
        <div class="stream-summary">${escapeHtml(item.summary)}</div>
        <div class="stream-hash">${escapeHtml((item.state_version_hash || "").slice(0, 26))}…</div>
      </article>
    `
    )
    .join("");

  el.streamFeed.querySelectorAll(".stream-item").forEach((row) => {
    row.addEventListener("click", () => focusNode(row.dataset.nodeId));
  });
}

function renderInspector() {
  const entry = state.selectedNodeId ? state.nodes.get(state.selectedNodeId) : null;
  if (!entry) {
    el.inspector.classList.add("hidden");
    return;
  }
  const n = entry.raw;
  el.inspector.classList.remove("hidden");
  el.inspType.textContent = `${n.node_type} · v${n.version}`;
  el.inspId.textContent = n.node_id;
  el.inspHash.textContent = n.state_version_hash || "";

  const skip = new Set(["node_id", "node_type", "schema_version", "version", "state_version_hash", "created_at", "updated_at", "extensions"]);
  const rows = Object.entries(n)
    .filter(([k, v]) => !skip.has(k) && v !== null && v !== "" && !(Array.isArray(v) && v.length === 0))
    .slice(0, 14)
    .map(([k, v]) => {
      const formatted = typeof v === "object" ? JSON.stringify(v) : String(v);
      return `<div class="insp-row"><span class="insp-k">${escapeHtml(k)}</span><span class="insp-v">${escapeHtml(formatted)}</span></div>`;
    });

  const connected = state.edges.filter((e) => e.source_id === n.node_id || e.target_id === n.node_id);
  if (connected.length) {
    rows.push(
      `<div class="insp-row"><span class="insp-k">edges (${connected.length})</span><span class="insp-v">${connected
        .slice(0, 6)
        .map((e) => `${e.edge_type}:${e.source_id === n.node_id ? e.target_id : e.source_id}`)
        .join(", ")}</span></div>`
    );
  }
  el.inspBody.innerHTML = rows.join("");
}

function focusNode(nodeId) {
  if (!nodeId || !state.nodes.has(nodeId)) return;
  state.selectedNodeId = nodeId;
  const entry = state.nodes.get(nodeId);
  entry.pulseUntil = performance.now() + 2600;
  const rect = el.viewport.getBoundingClientRect();
  state.camera.x = rect.width / 2 - entry.x * state.camera.scale;
  state.camera.y = rect.height / 2 - entry.y * state.camera.scale;
  renderTop10();
  renderInspector();
}

function fitGraphToView() {
  if (!state.nodes.size) return;
  const rect = el.viewport.getBoundingClientRect();
  let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
  for (const n of state.nodes.values()) {
    minX = Math.min(minX, n.x);
    maxX = Math.max(maxX, n.x);
    minY = Math.min(minY, n.y);
    maxY = Math.max(maxY, n.y);
  }
  const spanX = Math.max(180, maxX - minX + 140);
  const spanY = Math.max(160, maxY - minY + 140);
  const scale = Math.min(1.2, Math.max(0.45, Math.min(rect.width / spanX, rect.height / spanY)));
  state.camera.scale = scale;
  state.camera.x = rect.width / 2 - ((minX + maxX) / 2) * scale;
  state.camera.y = rect.height / 2 - ((minY + maxY) / 2) * scale;
}

// Smooth force-directed physics with gentle horizontal stratum guidance
function stepPhysics() {
  const nodesArr = Array.from(state.nodes.values());
  if (!nodesArr.length) return;
  const rect = el.viewport.getBoundingClientRect();
  const width = Math.max(rect.width, 720);
  const height = Math.max(rect.height, 460);

  // Pairwise repulsion
  for (let i = 0; i < nodesArr.length; i++) {
    for (let j = i + 1; j < nodesArr.length; j++) {
      const a = nodesArr[i];
      const b = nodesArr[j];
      const dx = b.x - a.x || 0.5;
      const dy = b.y - a.y || 0.5;
      const distSq = dx * dx + dy * dy + 24;
      const dist = Math.sqrt(distSq);
      const force = 2600 / distSq;
      const fx = (dx / dist) * force;
      const fy = (dy / dist) * force;
      a.vx -= fx;
      a.vy -= fy;
      b.vx += fx;
      b.vy += fy;
    }
  }

  // Edge springs
  for (const edge of state.edges) {
    const a = state.nodes.get(edge.source_id);
    const b = state.nodes.get(edge.target_id);
    if (!a || !b) continue;
    const dx = b.x - a.x;
    const dy = b.y - a.y;
    const dist = Math.sqrt(dx * dx + dy * dy) || 1;
    const targetLen = 135;
    const force = (dist - targetLen) * 0.012;
    const fx = (dx / dist) * force;
    const fy = (dy / dist) * force;
    a.vx += fx;
    a.vy += fy;
    b.vx -= fx;
    b.vy -= fy;
  }

  // Stratum x-attraction + vertical centering + damping
  for (const n of nodesArr) {
    if (n.raw.node_id === state.draggingNodeId) continue;
    const targetX = (NODE_COLUMN_HINTS[n.raw.node_type] ?? 0.5) * width;
    n.vx += (targetX - n.x) * 0.008;
    n.vy += (height * 0.5 - n.y) * 0.004;
    n.vx *= 0.82;
    n.vy *= 0.82;
    n.x += Math.max(-8, Math.min(8, n.vx));
    n.y += Math.max(-8, Math.min(8, n.vy));
  }
}

function glyphPathForNode(nodeType) {
  if (nodeType === "vulnerability") return "M 0 -17 L 17 0 L 0 17 L -17 0 Z"; // Diamond
  if (nodeType === "control") return "M 0 -17 L 14 -10 L 13 6 L 0 18 L -13 6 L -14 -10 Z"; // Shield
  if (nodeType === "application" || nodeType === "environment") {
    return "M 0 -17 L 15 -8.5 L 15 8.5 L 0 17 L -15 8.5 L -15 -8.5 Z"; // Hexagon
  }
  return null;
}

function renderGraphFrame() {
  stepPhysics();
  el.camera.setAttribute(
    "transform",
    `translate(${state.camera.x.toFixed(1)}, ${state.camera.y.toFixed(1)}) scale(${state.camera.scale.toFixed(3)})`
  );

  const now = performance.now();
  const focusNeighbors = new Set();
  if (state.selectedNodeId) {
    focusNeighbors.add(state.selectedNodeId);
    for (const e of state.edges) {
      if (e.source_id === state.selectedNodeId) focusNeighbors.add(e.target_id);
      if (e.target_id === state.selectedNodeId) focusNeighbors.add(e.source_id);
    }
  }

  // Render edges
  const edgeFrag = document.createDocumentFragment();
  for (const e of state.edges) {
    const a = state.nodes.get(e.source_id);
    const b = state.nodes.get(e.target_id);
    if (!a || !b) continue;
    const highlighted =
      state.selectedNodeId && (e.source_id === state.selectedNodeId || e.target_id === state.selectedNodeId);
    const dim = state.selectedNodeId && !highlighted;

    const line = document.createElementNS(SVG_NS, "line");
    line.setAttribute("x1", a.x.toFixed(1));
    line.setAttribute("y1", a.y.toFixed(1));
    line.setAttribute("x2", b.x.toFixed(1));
    line.setAttribute("y2", b.y.toFixed(1));
    line.setAttribute(
      "class",
      `edge-line edge-${e.edge_type} ${highlighted ? "edge-highlighted" : ""} ${dim ? "edge-dim" : ""}`
    );
    const marker = highlighted
      ? "url(#arrow-active)"
      : e.edge_type === "mitigates"
      ? "url(#arrow-mitigate)"
      : e.edge_type === "affects"
      ? "url(#arrow-vuln)"
      : "url(#arrow-default)";
    line.setAttribute("marker-end", marker);
    edgeFrag.appendChild(line);

    const lbl = document.createElementNS(SVG_NS, "text");
    lbl.setAttribute("x", ((a.x + b.x) / 2).toFixed(1));
    lbl.setAttribute("y", ((a.y + b.y) / 2 - 4).toFixed(1));
    lbl.setAttribute("class", "edge-label");
    if (dim) lbl.setAttribute("opacity", "0.15");
    lbl.textContent = e.edge_type;
    edgeFrag.appendChild(lbl);
  }
  el.edgesLayer.replaceChildren(edgeFrag);

  // Render ripples & nodes
  const pulseFrag = document.createDocumentFragment();
  const nodeFrag = document.createDocumentFragment();

  for (const entry of state.nodes.values()) {
    const n = entry.raw;
    const color = NODE_COLORS[n.node_type] || "#94a3b8";
    const selected = state.selectedNodeId === n.node_id;
    const dim = state.selectedNodeId && !focusNeighbors.has(n.node_id);

    if (entry.pulseUntil > now || selected) {
      const ripple = document.createElementNS(SVG_NS, "circle");
      ripple.setAttribute("cx", entry.x.toFixed(1));
      ripple.setAttribute("cy", entry.y.toFixed(1));
      ripple.setAttribute("class", "node-ripple");
      ripple.style.stroke = selected ? "#e8b931" : color;
      pulseFrag.appendChild(ripple);
    }

    const g = document.createElementNS(SVG_NS, "g");
    g.setAttribute("transform", `translate(${entry.x.toFixed(1)}, ${entry.y.toFixed(1)})`);
    g.setAttribute("class", `node-group ${dim ? "node-dim" : ""}`);
    g.dataset.nodeId = n.node_id;

    const pathD = glyphPathForNode(n.node_type);
    if (pathD) {
      const p = document.createElementNS(SVG_NS, "path");
      p.setAttribute("d", pathD);
      p.setAttribute("fill", "rgba(12, 16, 24, 0.94)");
      p.setAttribute("stroke", selected ? "#e8b931" : color);
      p.setAttribute("stroke-width", selected ? "2.6" : "1.8");
      if (selected) p.setAttribute("filter", "url(#glow-gold)");
      g.appendChild(p);
    } else if (n.node_type === "oracle") {
      const c1 = document.createElementNS(SVG_NS, "circle");
      c1.setAttribute("r", "15");
      c1.setAttribute("fill", "rgba(12, 16, 24, 0.94)");
      c1.setAttribute("stroke", selected ? "#e8b931" : color);
      c1.setAttribute("stroke-width", "1.8");
      const c2 = document.createElementNS(SVG_NS, "circle");
      c2.setAttribute("r", "9");
      c2.setAttribute("fill", "none");
      c2.setAttribute("stroke", color);
      c2.setAttribute("stroke-dasharray", "3 2");
      g.appendChild(c1);
      g.appendChild(c2);
    } else {
      const r = document.createElementNS(SVG_NS, "rect");
      r.setAttribute("x", "-16");
      r.setAttribute("y", "-13");
      r.setAttribute("width", "32");
      r.setAttribute("height", "26");
      r.setAttribute("rx", "5");
      r.setAttribute("fill", "rgba(12, 16, 24, 0.94)");
      r.setAttribute("stroke", selected ? "#e8b931" : color);
      r.setAttribute("stroke-width", selected ? "2.6" : "1.7");
      g.appendChild(r);
    }

    // Center accent dot
    const core = document.createElementNS(SVG_NS, "circle");
    core.setAttribute("r", "3.2");
    core.setAttribute("fill", color);
    g.appendChild(core);

    const shortLabel =
      n.cve_id || n.name || n.path || n.node_id.split(":").slice(1).join(":") || n.node_id;
    const lbl = document.createElementNS(SVG_NS, "text");
    lbl.setAttribute("y", "28");
    lbl.setAttribute("class", "node-label");
    lbl.textContent = shortLabel.length > 22 ? `${shortLabel.slice(0, 20)}…` : shortLabel;
    g.appendChild(lbl);

    const sub = document.createElementNS(SVG_NS, "text");
    sub.setAttribute("y", "39");
    sub.setAttribute("class", "node-sublabel");
    sub.textContent =
      n.node_type === "vulnerability"
        ? `P:${Number(n.priority_score || 0).toFixed(0)} · ${n.repro_status}`
        : n.node_type === "control"
        ? n.enforcement_state
        : n.node_type;
    g.appendChild(sub);

    g.addEventListener("mousedown", (ev) => {
      ev.stopPropagation();
      state.draggingNodeId = n.node_id;
      state.selectedNodeId = n.node_id;
      renderTop10();
      renderInspector();
    });

    nodeFrag.appendChild(g);
  }

  el.pulsesLayer.replaceChildren(pulseFrag);
  el.nodesLayer.replaceChildren(nodeFrag);
  requestAnimationFrame(renderGraphFrame);
}

async function triggerZeroAuthRollback(vulnId) {
  try {
    const resp = await fetch(`/emergency/rollback/${encodeURIComponent(vulnId)}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ reason: "soc_console_zero_auth_override" }),
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.detail || "Rollback failed");
    showToast(`ZERO-AUTH ROLLBACK OK (${data.duration_ms}ms) — ${vulnId}`);
    await refreshSnapshotOnce();
  } catch (err) {
    showToast(`Rollback error: ${err.message}`);
  }
}

async function runLiveSimulation() {
  if (state.simulating) return;
  state.simulating = true;
  el.btnSimulate.disabled = true;
  showToast("Starting live multi-CVE attack → verification → mitigation → remediation simulation…");
  try {
    const resp = await fetch("/api/soc/simulate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ step_delay_ms: 260 }),
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.detail || "Simulation error");
    showToast("Live simulation complete — click any CVE to inspect or test ZERO-AUTH ROLLBACK.");
    await refreshSnapshotOnce();
    fitGraphToView();
  } catch (err) {
    showToast(`Simulation error: ${err.message}`);
  } finally {
    state.simulating = false;
    el.btnSimulate.disabled = false;
  }
}

async function refreshSnapshotOnce() {
  try {
    const resp = await fetch("/api/soc/snapshot");
    if (resp.ok) applySnapshot(await resp.json());
  } catch (_err) {
    // SSE reconnect loop handles offline recovery
  }
}

function connectSSE() {
  if (state.eventSource) state.eventSource.close();
  el.sseBadge.dataset.state = "connecting";
  el.sseLabel.textContent = "CONNECTING";

  const es = new EventSource("/api/soc/stream");
  state.eventSource = es;

  es.onopen = () => {
    el.sseBadge.dataset.state = "live";
    el.sseLabel.textContent = "LIVE SSE";
  };

  es.addEventListener("snapshot", (ev) => {
    const payload = JSON.parse(ev.data);
    applySnapshot(payload);
  });

  es.addEventListener("workflow_event", (ev) => {
    const item = JSON.parse(ev.data);
    el.graphNote.textContent = `LIVE: ${item.summary}`;
    const existing = state.nodes.get(item.node_id);
    if (existing) existing.pulseUntil = performance.now() + 3000;
  });

  es.onerror = () => {
    el.sseBadge.dataset.state = "disconnected";
    el.sseLabel.textContent = "RECONNECTING";
    es.close();
    setTimeout(connectSSE, 2500);
  };
}

// Viewport pan, zoom & drag controls
el.viewport.addEventListener("mousedown", (ev) => {
  if (ev.target.closest(".node-inspector") || ev.target.closest(".graph-legend")) return;
  state.panning = true;
  state.panStart = { x: ev.clientX - state.camera.x, y: ev.clientY - state.camera.y };
});

window.addEventListener("mousemove", (ev) => {
  if (state.draggingNodeId) {
    const entry = state.nodes.get(state.draggingNodeId);
    if (entry) {
      const rect = el.viewport.getBoundingClientRect();
      entry.x = (ev.clientX - rect.left - state.camera.x) / state.camera.scale;
      entry.y = (ev.clientY - rect.top - state.camera.y) / state.camera.scale;
      entry.vx = 0;
      entry.vy = 0;
    }
    return;
  }
  if (state.panning) {
    state.camera.x = ev.clientX - state.panStart.x;
    state.camera.y = ev.clientY - state.panStart.y;
  }
});

window.addEventListener("mouseup", () => {
  state.draggingNodeId = null;
  state.panning = false;
});

el.viewport.addEventListener(
  "wheel",
  (ev) => {
    ev.preventDefault();
    const factor = ev.deltaY < 0 ? 1.09 : 0.92;
    state.camera.scale = Math.max(0.35, Math.min(2.2, state.camera.scale * factor));
  },
  { passive: false }
);

// Wire filter chips & topbar pills
document.querySelectorAll("[data-filter]").forEach((btn) => {
  btn.addEventListener("click", () => {
    state.streamFilter = btn.dataset.filter;
    document.querySelectorAll("[data-filter]").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    renderWorkflowStream();
  });
});

document.querySelectorAll("[data-stage-filter]").forEach((pill) => {
  pill.addEventListener("click", () => {
    const target = pill.dataset.stageFilter;
    state.streamFilter = state.streamFilter === target ? "all" : target;
    document.querySelectorAll("[data-filter]").forEach((b) => {
      b.classList.toggle("active", b.dataset.filter === state.streamFilter);
    });
    renderWorkflowStream();
  });
});

el.btnSimulate.addEventListener("click", runLiveSimulation);
el.btnFit.addEventListener("click", fitGraphToView);
el.btnClearFocus.addEventListener("click", () => {
  state.selectedNodeId = null;
  renderTop10();
  renderInspector();
});
el.btnCloseInspector.addEventListener("click", () => {
  state.selectedNodeId = null;
  renderTop10();
  renderInspector();
});

// Boot
refreshSnapshotOnce().then(() => fitGraphToView());
connectSSE();
requestAnimationFrame(renderGraphFrame);
