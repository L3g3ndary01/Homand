/* Homand front-end application */
"use strict";

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(typeof sel === "string" ? document.querySelectorAll(sel) : sel);

const state = {
  consent: false,
  jobWS: null,
  currentScanId: null,
  currentResults: null,
  selectedAccounts: new Set(),
  currentToolJob: null,
  runGen: 0,
  toolForms: {},
  photoId: null,
  photoUrl: null,
  chatSessionId: null,
  chatSending: false,
  chatSkipLoad: false,
  chatActions: [],
  chatAgentJob: null,
  lastToolRun: null,
  chatFindings: [],
  findingCurrent: null,
};

/* ---------------- utilities ---------------- */
function esc(s) {
  return String(s == null ? "" : s)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

async function api(path, opts = {}) {
  const r = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...opts,
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  if (r.status === 403) {
    showConsentGate();
    throw new Error("Consent required");
  }
  if (!r.ok) {
    let msg = r.statusText;
    try { const j = await r.json(); msg = j.detail || msg; } catch (e) {}
    throw new Error(msg);
  }
  return r.json();
}

function addLine(el, text, cls = "log-line") {
  const d = document.createElement("div");
  d.className = cls;
  d.textContent = text;
  el.appendChild(d);
  el.scrollTop = el.scrollHeight;
}

function toast(msg) {
  // minimal: use confirm bar hint or console
  console.log("[Homand]", msg);
}

/* ---------------- markdown ---------------- */
function mdToHtml(md) {
  if (!md) return "";
  const lines = md.replace(/\r\n/g, "\n").split("\n");
  let html = "";
  let list = null;
  let inCode = false;
  let codeBuf = [];
  let inTable = false;
  let tableRows = [];

  const inline = (t) => {
    let s = esc(t);
    s = s.replace(/`([^`]+)`/g, "<code>$1</code>");
    s = s.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
    s = s.replace(/\*([^*]+)\*/g, "<em>$1</em>");
    s = s.replace(/!\[([^\]]*)\]\(([^)]+)\)/g, '<img src="$2" alt="$1" loading="lazy" style="max-width:130px;border-radius:8px;border:1px solid var(--border);margin:4px">');
    s = s.replace(/\[([^\]]+)\]\((https?:[^)]+)\)/g, '<a href="$2" target="_blank" rel="noopener">$1</a>');
    return s;
  };

  const closeList = () => { if (list) { html += `</${list}>`; list = null; } };
  const closeTable = () => {
    if (!inTable) return;
    const head = tableRows[0].map((c) => `<th>${inline(c)}</th>`).join("");
    const body = tableRows.slice(2).map((r) => `<tr>${r.map((c) => `<td>${inline(c)}</td>`).join("")}</tr>`).join("");
    html += `<table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>`;
    inTable = false; tableRows = [];
  };

  for (const raw of lines) {
    const l = raw;
    if (l.trim().startsWith("```")) {
      if (inCode) { html += `<pre>${esc(codeBuf.join("\n"))}</pre>`; codeBuf = []; inCode = false; }
      else inCode = true;
      continue;
    }
    if (inCode) { codeBuf.push(l); continue; }

    if (/^\|/.test(l.trim())) {
      closeList();
      tableRows.push(l.trim().split("|").slice(1, -1).map((c) => c.trim()));
      if (tableRows.length === 2) inTable = true;
      if (inTable && tableRows.length >= 3) {
        const head = tableRows[0].map((c) => `<th>${inline(c)}</th>`).join("");
        const rows = tableRows.slice(2).map((r) => `<tr>${r.map((c) => `<td>${inline(c)}</td>`).join("")}</tr>`).join("");
        html += `<table><thead><tr>${head}</tr></thead><tbody>${rows}</tbody></table>`;
        inTable = false; tableRows = [];
      }
      continue;
    }
    if (inTable) closeTable();

    if (/^#{1,6}\s/.test(l)) {
      closeList();
      const level = l.match(/^#+/)[0].length;
      html += `<h${level}>${inline(l.replace(/^#+\s*/, ""))}</h${level}>`;
    } else if (/^-\s/.test(l) || /^\*\s/.test(l)) {
      if (list !== "ul") { closeList(); html += "<ul>"; list = "ul"; }
      html += `<li>${inline(l.replace(/^[-*]\s+/, ""))}</li>`;
    } else if (/^\d+\.\s/.test(l)) {
      if (list !== "ol") { closeList(); html += "<ol>"; list = "ol"; }
      html += `<li>${inline(l.replace(/^\d+\.\s+/, ""))}</li>`;
    } else if (/^>\s/.test(l)) {
      closeList();
      html += `<blockquote>${inline(l.replace(/^>\s?/, ""))}</blockquote>`;
    } else if (/^---+$/.test(l) || /^\*\*\*+$/.test(l)) {
      closeList();
      html += "<hr>";
    } else if (l.trim() === "") {
      closeList();
    } else {
      closeList();
      html += `<p>${inline(l)}</p>`;
    }
  }
  closeList(); closeTable();
  if (inCode) html += `<pre>${esc(codeBuf.join("\n"))}</pre>`;
  return html;
}

/* ---------------- tabs ---------------- */
function switchTab(name) {
  $$(".tab").forEach((t) => t.classList.toggle("active", t.id === "tab-" + name));
  $$(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
  const titles = { dashboard: "Dashboard", assistant: "AI Assistant", identity: "Identity Search", tools: "Security Tools", wordlists: "Wordlists", evidence: "Evidence", settings: "Settings" };
  $("#pageTitle").textContent = titles[name] || name;
  if (name === "dashboard") loadDashboard();
  if (name === "assistant") loadAssistant();
  if (name === "tools") loadTools();
  if (name === "wordlists") loadWordlists();
  if (name === "evidence") loadEvidence();
  if (name === "settings") loadSettings();
}

/* ---------------- consent ---------------- */
function showConsentGate() {
  $("#consentGate").classList.remove("hidden");
}
function hideConsentGate() {
  $("#consentGate").classList.add("hidden");
}

async function checkConsent() {
  try {
    const c = await api("/api/consent");
    state.consent = c.accepted;
    if (c.accepted) hideConsentGate();
    else showConsentGate();
    renderConsentStatus();
  } catch (e) { showConsentGate(); }
}

async function acceptConsent() {
  const name = ($("#gateName").value || $("#legalName").value || "").trim();
  await api("/api/consent", { method: "POST", body: { accepted: true, legal_name: name } });
  state.consent = true;
  hideConsentGate();
  renderConsentStatus();
  toast("Consent accepted");
}

async function revokeConsent() {
  await api("/api/consent", { method: "POST", body: { accepted: false, legal_name: "" } });
  state.consent = false;
  showConsentGate();
  renderConsentStatus();
}

function renderConsentStatus() {
  const el = $("#consentStatus");
  el.innerHTML = `<span class="dot ${state.consent ? "green" : "red"}"></span>${state.consent ? "Consent OK" : "No consent"}`;
}

/* ---------------- websockets ---------------- */
async function pollJob(jid, onEvent, onClose) {
  let cursor = { log: 0, steps: 0, events: 0, status: null };
  for (let i = 0; i < 600; i++) {
    try {
      const j = await fetch(`/api/jobs/${jid}`).then((r) => r.json());
      const steps = j.steps || [];
      const log = j.log || [];
      const evs = j.events || [];
      for (; cursor.steps < steps.length; cursor.steps++) onEvent({ type: "step", text: steps[cursor.steps] });
      for (; cursor.log < log.length; cursor.log++) onEvent({ type: "log", text: log[cursor.log] });
      for (; cursor.events < evs.length; cursor.events++) {
        const ev = evs[cursor.events];
        if (ev.type !== "step" && ev.type !== "log" && ev.type !== "status") onEvent(ev);
      }
      if (j.status && j.status !== cursor.status) {
        cursor.status = j.status;
        onEvent({ type: "status", status: j.status });
      }
      if (j.status === "completed" || j.status === "failed" || j.status === "cancelled") {
        if (onClose) onClose(j.status);
        return;
      }
    } catch (e) { /* transient */ }
    await new Promise((r) => setTimeout(r, 1000));
  }
  if (onClose) onClose("timeout");
}

function connectStream(jid, onEvent, onClose) {
  const cursor = { log: 0, steps: 0, events: 0, status: null };
  let lastEventAt = Date.now();
  let lastHeartbeatAt = Date.now();
  let done = false;
  const terminal = (s) => s === "completed" || s === "failed" || s === "cancelled";
  const emit = (ev) => { lastEventAt = Date.now(); onEvent(ev); };

  const pump = async () => {
    if (done) return;
    try {
      const j = await fetch(`/api/jobs/${jid}`).then((r) => r.json());
      const steps = j.steps || [], log = j.log || [], evs = j.events || [];
      for (; cursor.steps < steps.length;) emit({ type: "step", text: steps[cursor.steps++] });
      for (; cursor.log < log.length;) emit({ type: "log", text: log[cursor.log++] });
      for (; cursor.events < evs.length;) {
        const ev = evs[cursor.events++];
        if (ev.type !== "step" && ev.type !== "log" && ev.type !== "status") emit(ev);
      }
      if (j.status && j.status !== cursor.status) { cursor.status = j.status; emit({ type: "status", status: j.status }); }
      if (j.status && terminal(j.status)) {
        done = true;
        clearInterval(pollTimer);
        clearInterval(heartbeatTimer);
        if (onClose) onClose(j.status);
      }
    } catch (e) { /* transient */ }
  };
  const pollTimer = setInterval(pump, 700);
  pump();

  const heartbeatTimer = setInterval(() => {
    if (done) return;
    if (Date.now() - lastEventAt >= 12000 && Date.now() - lastHeartbeatAt >= 12000) {
      lastHeartbeatAt = Date.now();
      onEvent({ type: "log", text: "[*] still running - waiting for more output\n" });
    }
  }, 4000);

  return pollTimer;
}

function endStream(el, status) {
  if (status === "failed") addLine(el, "[!] scan failed");
  else if (status === "cancelled") addLine(el, "[!] scan cancelled");
  else if (status === "timeout") addLine(el, "[!] stream did not finish in time");
}

function connectEvents() {
  let ws;
  const open = () => {
    ws = new WebSocket(`ws://${location.host}/ws/events`);
    ws.onmessage = (ev) => {
      const d = JSON.parse(ev.data);
      if (d.type === "job_list") {
        if ($("#tab-dashboard").classList.contains("active")) loadDashboard();
        loadActiveJobs();
        if ($("#tab-evidence").classList.contains("active")) loadEvidence();
      }
    };
    ws.onclose = () => setTimeout(open, 3000);
    ws.onerror = () => ws.close();
  };
  open();
}

/* ---------------- dashboard ---------------- */
async function loadDashboard() {
  try {
    const d = await api("/api/dashboard");
    const s = d.stats;
    $("#statCards").innerHTML = [
      { n: s.scans, l: "Total Scans" },
      { n: s.identities, l: "Identity Reports" },
      { n: s.tools, l: "Tool Runs" },
      { n: s.wordlists, l: "Wordlists" },
    ].map((c) => `<div class="card"><div class="num">${c.n}</div><div class="lbl">${c.l}</div></div>`).join("");

    const jobs = d.jobs || [];
    $("#liveJobs").innerHTML = jobs.length
      ? jobs.map((j) => {
          const color = j.status === "completed" ? "green" : j.status === "running" ? "cyan" : j.status === "failed" ? "red" : "warn";
          const openable = j.status === "running" || j.status === "completed" || j.status === "failed";
          const title = esc(j.title || j.id).replace(/'/g, "\\'");
          return `<div class="row-between" style="padding:6px 0;border-bottom:1px solid rgba(31,42,63,.5)">
            <span class="mono small" style="cursor:pointer" title="Reopen output window" onclick="openJobWindow('${j.id}','${title}')">${esc(j.title)}</span>
            <span>${openable ? `<button class="btn ghost" style="font-size:11px;padding:3px 8px" onclick="openJobWindow('${j.id}','${title}')">view</button>` : ""}<span class="badge ${color}">${esc(j.status)}</span></span></div>`;
        }).join("")
      : `<div class="muted">No jobs yet. Start an Identity Search or a tool.</div>`;

    const scans = await api("/api/scans?limit=10");
    $("#recentScans").innerHTML = scans.length
      ? `<table class="table"><thead><tr><th>ID</th><th>Type</th><th>Query</th><th>Status</th><th>Date</th></tr></thead><tbody>` +
        scans.map((r) => `<tr><td>${r.id}</td><td class="mono small">${esc(r.kind)}</td><td>${esc(r.query.slice(0, 50))}</td>
          <td><span class="badge ${r.status === "completed" ? "ok" : "warn"}">${esc(r.status)}</span></td>
          <td class="muted small">${esc((r.created_at || "").slice(0, 19))}</td></tr>`).join("") +
        "</tbody></table>"
      : `<div class="muted">No scans yet.</div>`;
  } catch (e) { console.error(e); }
}

/* ---------------- identity search ---------------- */
async function uploadPhoto(file) {
  if (!state.consent) { showConsentGate(); return null; }
  const fd = new FormData();
  fd.append("file", file);
  const r = await fetch("/api/photo", { method: "POST", body: fd });
  if (r.status === 403) { showConsentGate(); throw new Error("Consent required"); }
  if (!r.ok) {
    let msg = r.statusText;
    try { const j = await r.json(); msg = j.detail || msg; } catch (e) {}
    throw new Error(msg);
  }
  return r.json();
}

async function onPhotoPicked(e) {
  const file = e.target.files[0];
  e.target.value = "";
  if (!file) return;
  const el = $("#idPhotoState");
  el.textContent = "Uploading photo...";
  try {
    const p = await uploadPhoto(file);
    state.photoId = p.photo_id;
    state.photoUrl = p.url;
    el.textContent = `Photo loaded (${p.has_face ? "face detected" : "no face detected - will still compare"})`;
    const prev = $("#idPhotoPreview");
    prev.classList.remove("hidden");
    prev.innerHTML = `<img src="${esc(p.url)}" alt="uploaded photo">`;
    toast(`Photo uploaded: ${p.photo_id}`);
  } catch (err) {
    state.photoId = null;
    state.photoUrl = null;
    el.textContent = "Upload failed: " + err.message;
  }
}

function clearPhoto() {
  state.photoId = null;
  state.photoUrl = null;
  const prev = $("#idPhotoPreview");
  prev.classList.add("hidden");
  prev.innerHTML = "";
  $("#idPhotoState").textContent = "";
}

async function startIdentity() {
  if (!state.consent) { showConsentGate(); return; }
  const query = $("#idQuery").value.trim();
  if (!query) { toast("Enter a query"); return; }
  const mode = $("#idMode").value;
  const extra = $("#idExtra").value.split(",").map((s) => s.trim()).filter(Boolean);
  const hints = $("#idHints").value.trim();
  $("#candidatesPanel").classList.add("hidden");
  $("#deepDivePanel").classList.add("hidden");
  const err = $("#idError");
  if (err) err.classList.add("hidden");
  const prog = $("#identityProgress");
  prog.classList.remove("hidden");
  prog.innerHTML = "";
  addLine(prog, `[*] Starting identity scan for: ${query}`, "step-line");
  state.selectedAccounts = new Set();
  try {
    const body = { query, mode, extra_usernames: extra, hints };
    if (state.photoId) body.photo_id = state.photoId;
    const r = await api("/api/scan/identity", { method: "POST", body });
    connectStream(r.job_id, (ev) => {
      if (ev.type === "step") addLine(prog, ev.text, "step-line");
      else if (ev.type === "log") addLine(prog, ev.text);
      else if (ev.type === "progress") {
        addLine(prog, `  progress ${ev.value}/${ev.total}`, "log-line");
      } else if (ev.type === "candidates") {
        renderCandidates(ev.results, ev.scan_id);
      } else if (ev.type === "status") {
        if (ev.status === "failed" || ev.status === "cancelled") {
          showIdentityError(ev.status === "cancelled"
            ? "Identity scan was cancelled."
            : "Identity scan failed. Please try again - check your network, then click Start Search.");
        }
      }
    }, (status) => {
      if (status === "failed") showIdentityError("Identity scan failed. Please try again - check your network, then click Start Search.");
      else if (status === "cancelled") showIdentityError("Identity scan was cancelled.");
      else if (status === "timeout") showIdentityError("Identity scan did not respond in time. Please try again.");
    });
  } catch (e) { addLine(prog, `[!] ${e.message}`); showIdentityError("Could not start the identity scan. Please try again."); }
}

function showIdentityError(msg) {
  const el = $("#idError");
  if (!el) return;
  el.classList.remove("hidden");
  el.querySelector(".msg").textContent = msg;
}

function renderIntelSummary(results) {
  const email = results.email || {};
  const phone = results.phone || {};
  const parts = [];

  if (email.email) {
    const s = email.summary || {};
    const grav = email.gravatar || {};
    const names = (s.names || []).slice(0, 6);
    const usernames = (s.usernames || []).slice(0, 12);
    const photos = (s.photos || []).filter((p) => p.url).slice(0, 8);
    const locations = (s.locations || []).slice(0, 4);
    const breaches = email.breaches || [];
    const ms = email.microsoft || {};
    const rep = email.reputation || {};
    const linkedin = (email.linkedin || []).filter((li) => !li.error);
    const links = (s.links || []).slice(0, 10);
    const cands = results.candidates || [];

    const avatar = (grav.avatar || (photos.length ? photos[0].url : ""));
    const badges = [];
    if (ms.exists != null) badges.push(`<span class="badge ${ms.exists ? "ok" : "no"}">Microsoft${ms.exists ? "" : ": not found"}</span>`);
    if (ms.exists) badges.push(`<span class="badge cyan">Microsoft Teams</span>`);
    if (rep.reputation) badges.push(`<span class="badge ${rep.reputation === "good" ? "ok" : rep.reputation === "risky" ? "no" : "warn"}">emailrep: ${esc(rep.reputation)}${rep.references ? " · " + rep.references + " refs" : ""}</span>`);
    if (grav.display_name) badges.push(`<span class="badge cyan">Gravatar: ${esc(grav.display_name)}</span>`);
    if (results.name_derived && results.name_derived.length) badges.push(`<span class="badge warn">name derived from email</span>`);

    let h = `<div class="panel inner" style="margin-top:14px">
      <div class="row-between" style="margin-bottom:12px"><b>Profile Summary</b><span class="badge cyan">email analysis</span></div>
      <div style="display:flex;gap:14px;align-items:flex-start">
        ${avatar ? `<img src="${esc(avatar)}" alt="" style="width:64px;height:64px;border-radius:12px;object-fit:cover;background:var(--bg);flex:none">` : ""}
        <div style="flex:1;min-width:0">
          ${names.length ? `<div style="font-size:17px;font-weight:800">${names.map(esc).join(", ")}</div>` : ""}
          <div class="muted small">${esc(email.email)}</div>
          ${locations.length ? `<div class="small" style="margin-top:4px"><b>Location:</b> ${locations.map(esc).join(", ")}</div>` : ""}
          ${usernames.length ? `<div class="small" style="margin-top:4px"><b>Usernames:</b> <span class="mono">${usernames.map(esc).join(", ")}</span></div>` : ""}
          ${badges.length ? `<div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:8px">${badges.join("")}</div>` : ""}
        </div>
      </div>`;

    if (photos.length) {
      h += `<div class="small" style="margin-top:14px"><b>Profile Pictures</b> <span class="muted">(${photos.length})</span></div>
        <div class="photo-strip">${photos.map((p) => `<img src="${esc(p.url)}" alt="" loading="lazy" title="${esc(p.source || "")}" onerror="this.remove()">`).join("")}</div>`;
    }

    if (breaches.length) {
      h += `<div class="small" style="margin-top:14px"><b>Data Breach Exposure</b> <span class="badge no">${breaches.length} breach(es)</span>
        <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:6px">${breaches.slice(0, 12).map((b) => `<span class="badge no">${esc(b)}</span>`).join("")}</div></div>`;
    } else if (email.breaches != null) {
      h += `<div class="small" style="margin-top:14px"><b>Data Breach Exposure</b> <span class="badge ok">none found (HIBP)</span></div>`;
    }

    if (links.length) {
      h += `<div class="small" style="margin-top:14px"><b>Digital Footprint</b> <span class="muted">(${links.length} links)</span>` +
        links.map((l) => `<div style="margin:3px 0;padding-left:12px"><a href="${esc(l.url)}" target="_blank" rel="noopener">${esc(l.url.replace(/^https?:\/\//, ""))}</a> <span class="muted">${esc(l.source || "")}</span></div>`).join("") + `</div>`;
    }
    h += `</div>`;

    let accRows = "";
    linkedin.forEach((li) => {
      const row = [
        li.avatar ? `<img src="${esc(li.avatar)}" alt="" loading="lazy" onerror="this.remove()">` : `<div style="width:42px;height:42px;border-radius:9px;background:var(--bg);border:1px solid var(--border);display:flex;align-items:center;justify-content:center;color:var(--muted);font-weight:800">${esc((li.name || "LI")[0])}</div>`,
        `<div style="flex:1;min-width:0">
          <div class="pl">LinkedIn</div>
          <div class="nm">${esc(li.name || "")}</div>
          <div class="sub">${esc((li.headline || "").slice(0, 90))}</div>
          <div class="sub">${[li.company, li.location].filter(Boolean).map(esc).join(" · ")}</div>
        </div>`,
        `<a class="btn ghost" style="font-size:11px;padding:4px 10px" href="${esc(li.url)}" target="_blank" rel="noopener">view</a>`
      ].join("");
      accRows += `<div class="acc-row">${row}</div>`;
    });

    const seenPlat = new Set(linkedin.map((l) => l.platform));
    const extraAccs = [];
    cands.forEach((c) => {
      const p = c.platform || "";
      if (p === "LinkedIn") return;
      if (seenPlat.has(p)) return;
      if (extraAccs.length >= 4) return;
      extraAccs.push(c);
      seenPlat.add(p);
    });
    extraAccs.forEach((c) => {
      const short = (c.snippet || "").slice(0, 90);
      accRows += `<div class="acc-row">
        ${c.avatar ? `<img src="${esc(c.avatar)}" alt="" loading="lazy" onerror="this.remove()">` : ""}
        <div style="flex:1;min-width:0">
          <div class="pl">${esc(c.platform)}</div>
          <div class="nm">${esc(c.username)}</div>
          ${short ? `<div class="sub">${esc(short)}</div>` : ""}
        </div>
        ${c.url ? `<a class="btn ghost" style="font-size:11px;padding:4px 10px" href="${esc(c.url)}" target="_blank" rel="noopener">view</a>` : ""}
      </div>`;
    });

    if (accRows) {
      h += `<div class="panel inner" style="margin-top:14px"><b>Accounts &amp; Platforms</b>
        <div style="margin-top:4px">${accRows}</div></div>`;
    }

    const expParts = [];
    linkedin.forEach((li) => {
      const edu = (li.educations || []).map((e) =>
        `<div class="sub">${esc(e.degree ? e.degree + " · " : "")}${esc(e.school || "")}</div>`).join("");
      const skills = (li.skills || []).map((s) => `<span class="skill-chip">${esc(s)}</span>`).join("");
      if (li.company) {
        expParts.push(`<div class="acc-row"><div style="flex:1;min-width:0"><div class="pl">Experience</div>
          <div class="nm">${esc(li.company)}</div><div class="sub">${esc((li.headline || "").slice(0, 90))}</div></div></div>`);
      }
      if (edu) expParts.push(`<div class="acc-row"><div style="flex:1;min-width:0"><div class="pl">Education</div>${edu}</div></div>`);
      if (skills) expParts.push(`<div class="acc-row"><div style="flex:1;min-width:0"><div class="pl">Skills</div>
        <div style="margin-top:4px">${skills}</div></div></div>`);
    });
    if (expParts.length) {
      h += `<div class="panel inner" style="margin-top:14px"><b>Experience · Education · Skills</b>
        <div style="margin-top:4px">${expParts.join("")}</div></div>`;
    }

    if (cands.length) {
      h += `<div class="panel inner" style="margin-top:14px"><b>Registered Accounts</b> <span class="muted">(${cands.length} accounts found)</span>
        <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:8px">${cands.map((c) =>
          `<span class="skill-chip"><b>${esc(c.platform)}</b> ${esc(c.username)}</span>`).join("")}</div></div>`;
    }

    parts.push(h);
  }

  if (phone.analysis && phone.analysis.international) {
    const a = phone.analysis;
    let h = `<div class="panel inner" style="margin-top:14px">
      <div class="row-between" style="margin-bottom:10px"><b>Phone Summary</b><span class="badge cyan">phone analysis</span></div>
      <div style="font-size:16px;font-weight:700">${esc(a.international)}</div>
      <div class="muted small">${esc(a.country || "")}${a.carrier ? " · " + esc(a.carrier) : ""}${a.carrier_type ? " · " + esc(a.carrier_type) : ""}</div>
      <div style="margin-top:8px">${phone.whatsapp && phone.whatsapp.registered ? `<span class="badge ok">WhatsApp registered</span>` : `<span class="badge no">WhatsApp: ${esc((phone.whatsapp && phone.whatsapp.note) || "not registered")}</span>`}</div>`;
    const plinks = (results.search || phone.search_results || []).slice(0, 6);
    if (plinks.length) {
      h += `<div class="small" style="margin-top:12px"><b>References</b>` + plinks.map((l) => `<div style="margin:3px 0;padding-left:12px"><a href="${esc(l.url)}" target="_blank" rel="noopener">${esc(l.title || l.url)}</a></div>`).join("") + `</div>`;
    }
    h += `</div>`;
    parts.push(h);
  }

  return parts.join("");
}

function renderCandidates(results, scanId) {
  state.currentResults = results;
  state.currentScanId = scanId;
  state.selectedAccounts = new Set();
  $("#identityProgress").classList.add("hidden");
  $("#candidatesPanel").classList.remove("hidden");

  const groupsEl = $("#aiGroups");
  const groups = results.groups || [];
  groupsEl.innerHTML = "";
  if (groups.length) {
    const heading = document.createElement("div");
    heading.className = "muted";
    heading.textContent = results.ai_available
      ? `AI grouped ${results.candidates.length} candidate account(s) into ${groups.length} potential identit${groups.length === 1 ? "y" : "ies"}.`
      : `AI is offline (no OpenCode, local model or API key) - all candidates grouped together. Install OpenCode (Big Pickle) or add another provider in Settings for smart grouping.`;
    groupsEl.appendChild(heading);
    groups.forEach((g, i) => {
      const accs = (g.accounts || []).length;
      const conf = g.confidence;
      const confCls = conf == null ? "mid" : conf >= 70 ? "high" : conf >= 40 ? "mid" : "low";
      const box = document.createElement("div");
      box.className = "group-box";
      box.innerHTML = `
        <div class="group-head">
          <div><b>Group ${i + 1}</b> &mdash; ${esc(g.label || "Candidate identity")}
            <div class="muted small">${accs} account(s)${g.reasoning ? " · " + esc(g.reasoning) : ""}</div></div>
          <span class="conf ${confCls}">${conf == null ? "n/a" : conf + "%"}</span>
        </div>`;
      groupsEl.appendChild(box);
    });
  }

  const meth = results.methodology || [];
  if (meth.length) {
    const mEl = document.createElement("div");
    mEl.className = "panel inner";
    mEl.style.marginBottom = "12px";
    mEl.innerHTML = `<b>Search methodology</b> <span class="muted small">phases followed to find this person</span>
      <div style="margin-top:6px">` +
      meth.map((m) => {
        const st = m.status || "";
        const badge = st === "found" ? `<span class="badge ok">found</span>`
          : st === "none" ? `<span class="badge no">none</span>`
          : st.indexOf("skip") === 0 ? `<span class="badge warn">skipped</span>`
          : st === "done" ? `<span class="badge cyan">done</span>`
          : `<span class="badge cyan">${esc(st)}</span>`;
        return `<div class="small" style="display:flex;justify-content:space-between;gap:10px;padding:3px 0;border-bottom:1px solid rgba(31,42,63,.35)">
          <span>${esc(m.phase)}${m.n ? ` <span class="muted">(${m.n})</span>` : ""}</span><span>${badge}</span></div>`;
      }).join("") + `</div>`;
    groupsEl.appendChild(mEl);
  }

  const intel = renderIntelSummary(results);
  if (intel) {
    const wrap = document.createElement("div");
    wrap.style.marginTop = "14px";
    wrap.innerHTML = intel;
    groupsEl.appendChild(wrap);
  }

  const grid = $("#candidatesGrid");
  let cands = results.candidates || [];
  if (results.scored) cands = cands.slice().sort((a, b) => (b.score || 0) - (a.score || 0));
  grid.innerHTML = "";
  if (!cands.length) {
    grid.innerHTML = `<div class="muted">No accounts found. Try a different username variant or check the raw search results (email/phone/name sections) in the scan detail.</div>`;
    $("#idConfirm").disabled = true;
    return;
  }
  const photoUsed = !!(results.photo && results.photo.photo_id);
  cands.forEach((c, idx) => {
    const key = `${c.platform}::${c.username}`;
    const card = document.createElement("div");
    card.className = "cand" + (idx === 0 && results.scored && (c.score || 0) >= 55 ? " top-match" : "");
    card.dataset.key = key;
    const score = c.score;
    const scoreCls = score == null ? "" : score >= 70 ? "high" : score >= 45 ? "mid" : "low";
    const sim = c.photo_sim;
    const simBadge = sim != null
      ? `<span class="sim ${sim >= 0.72 ? "same" : sim >= 0.5 ? "mid" : "low"}">${sim >= 0.72 ? "same face " : ""}${Math.round(sim * 100)}%</span>`
      : "";
    const vBadge = c.verified
      ? `<span class="badge ok" title="name confirmed on the profile page">VERIFIED</span>`
      : "";
    card.innerHTML = `
      <div class="check"></div>
      ${score != null ? `<span class="score ${scoreCls}">${score}</span>` : ""}
      ${simBadge}
      ${vBadge}
      ${c.avatar ? `<img class="av" src="${esc(c.avatar)}" alt="" onerror="this.remove()">` : ""}
      <div class="pl">${esc(c.platform)}</div>
      <div class="un">${esc(c.username)}</div>
      ${c.url ? `<a class="link small" href="${esc(c.url)}" target="_blank" rel="noopener">view profile</a>` : ""}
      ${c.snippet ? `<div class="snip">${esc(c.snippet)}</div>` : ""}
      ${c.verify_note && !c.verified ? `<div class="snip warn">${esc(c.verify_note)}</div>` : ""}
    `;
    card.onclick = () => toggleSelect(card, key);
    grid.appendChild(card);
  });
  $("#idConfirm").disabled = cands.length === 0;
  if (photoUsed && results.scored) {
    const note = $("#aiGroups");
    const n = document.createElement("div");
    n.className = "muted";
    n.style.marginTop = "10px";
    const sameFace = results.photo && results.photo.same_face;
    const top = cands[0];
    let html = `Ranked by face match + name/clue overlap. Highest match: <b>${esc(top.platform)}/${esc(top.username)}</b> (${top.score != null ? top.score + "/100" : ""}${top.photo_sim != null ? " · face " + Math.round(top.photo_sim * 100) + "%" : ""}).`;
    if (sameFace) {
      const names = cands.filter((c) => (c.photo_sim || 0) >= 0.72).slice(0, 6)
        .map((c) => `<b>${esc(c.platform)}</b>/${esc(c.username)}`).join(", ");
      html += `<br><span class="badge ok" style="margin-top:6px">${sameFace} account(s) share the SAME FACE as the upload</span> ${names}`;
    }
    n.innerHTML = html;
    note.appendChild(n);
  }
}

function toggleSelect(card, key) {
  if (state.selectedAccounts.has(key)) {
    state.selectedAccounts.delete(key);
    card.classList.remove("selected");
  } else {
    state.selectedAccounts.add(key);
    card.classList.add("selected");
  }
  $("#idConfirm").disabled = state.selectedAccounts.size === 0;
  $("#confirmHint").textContent = `${state.selectedAccounts.size} account(s) selected`;
}

function selectAllCandidates() {
  $$("#candidatesGrid .cand").forEach((c) => {
    state.selectedAccounts.add(c.dataset.key);
    c.classList.add("selected");
  });
  $("#idConfirm").disabled = state.selectedAccounts.size === 0;
  $("#confirmHint").textContent = `${state.selectedAccounts.size} account(s) selected`;
}

function selectTopGroup() {
  const g = (state.currentResults?.groups || [])[0];
  if (!g || !g.accounts || !g.accounts.length) return;
  state.selectedAccounts = new Set();
  $$("#candidatesGrid .cand").forEach((c) => {
    const [p, u] = c.dataset.key.split("::");
    const inGroup = g.accounts.some((a) => a.platform === p && a.username === u);
    if (inGroup) { state.selectedAccounts.add(c.dataset.key); c.classList.add("selected"); }
    else c.classList.remove("selected");
  });
  $("#idConfirm").disabled = state.selectedAccounts.size === 0;
  $("#confirmHint").textContent = `${state.selectedAccounts.size} account(s) selected (top AI group)`;
}

async function confirmDeepDive() {
  const selected = [];
  state.selectedAccounts.forEach((key) => {
    const [platform, username] = key.split("::");
    selected.push({ platform, username });
  });
  $("#deepDivePanel").classList.remove("hidden");
  $("#deepProgress").innerHTML = "";
  $("#reportArea").innerHTML = "";
  addLine($("#deepProgress"), "[*] Confirming target and running deep dive...", "step-line");
  try {
    const r = await api("/api/scan/confirm", { method: "POST", body: { scan_id: state.currentScanId, selected } });
    connectStream(r.job_id, (ev) => {
      if (ev.type === "step") addLine($("#deepProgress"), ev.text, "step-line");
      else if (ev.type === "log") addLine($("#deepProgress"), ev.text);
      else if (ev.type === "report") renderReport(ev.scan_id, ev.report, ev.results);
    }, (status) => endStream($("#deepProgress"), status));
  } catch (e) { addLine($("#deepProgress"), `[!] ${e.message}`); }
}

function renderReport(scanId, report, results) {
  const area = $("#reportArea");
  let evidence = "";
  const deep = (results && results.deep) || [];
  const photos = deep.filter((d) => d.avatar_local).map((d) => d.avatar_local);
  if (photos.length) {
    evidence = `<h4>Collected Profile Photos</h4><div class="evidence-grid">` +
      photos.map((p) => `<img src="/api/evidence/${scanId}/avatars/${esc(p.split("/").pop())}" alt="avatar">`).join("") +
      `</div>`;
  }
  const attrs = (results && results.attributes) || {};
  const prof = (results && results.profile) || {};
  let profBlock = "";
  if (prof && Object.keys(prof).some((k) => prof[k])) {
    const rows = [];
    const addRow = (k, v) => { if (v) rows.push(`<tr><td>${k}</td><td>${esc(v)}</td></tr>`); };
    addRow("Full name", prof.full_name);
    addRow("Age", prof.age != null ? (prof.birth_year ? `~${prof.age} (born ${prof.birth_year})` : `~${prof.age}`) : null);
    addRow("Country", prof.country);
    addRow("City", prof.city);
    addRow("Occupation", prof.occupation);
    addRow("Employer", prof.employer);
    (prof.education || []).forEach((e) => addRow("Education", e));
    if (prof.skills && prof.skills.length) addRow("Skills", prof.skills.join(", "));
    if (prof.interests && prof.interests.length) addRow("Interests / hobbies", prof.interests.join(", "));
    if (prof.languages && prof.languages.length) addRow("Languages", prof.languages.join(", "));
    (prof.websites || []).forEach((w) => addRow("Website", w));
    const c = prof.contact || {};
    (c.emails || []).slice(0, 4).forEach((e) => addRow("Contact email", e));
    (c.phones || []).slice(0, 3).forEach((p) => addRow("Contact phone", p));
    if (prof.summary) addRow("Summary", prof.summary);
    if (prof.confidence) addRow("Confidence", prof.confidence);
    if (rows.length) {
      profBlock = `<h4>Identity Profile</h4><table class="table"><tbody>${rows.join("")}</tbody></table>`;
    }
  }
  const attrRows = [];
  if (attrs.age) attrRows.push(`<span class="badge cyan">age ~${esc(attrs.age)}${attrs.birth_year ? " (born " + esc(attrs.birth_year) + ")" : ""}</span>`);
  (attrs.emails || []).slice(0, 5).forEach((e) => attrRows.push(`<span class="badge warn">${esc(e)}</span>`));
  (attrs.phones || []).slice(0, 3).forEach((p) => attrRows.push(`<span class="badge warn">${esc(p)}</span>`));
  (attrs.hobbies || []).slice(0, 6).forEach((h) => attrRows.push(`<span class="skill-chip">${esc(h)}</span>`));
  (attrs.locations || []).slice(0, 3).forEach((l) => attrRows.push(`<span class="badge ok">${esc(l)}</span>`));
  let attrBlock = "";
  if (attrRows.length) {
    attrBlock = `<h4>Mined Attributes</h4><div style="display:flex;gap:6px;flex-wrap:wrap">${attrRows.join("")}</div>`;
  }
  const gallery = (results && results.gallery) || [];
  let galleryBlock = "";
  if (gallery.length) {
    galleryBlock = `<h4>Collected Images (profiles + shared)</h4><div class="evidence-grid">` +
      gallery.map((g) => `<img src="/api/evidence/${scanId}/gallery/${esc(g.split("/").pop())}" alt="image" loading="lazy">`).join("") +
      `</div>`;
  }
  const deepCards = deep.map((d) => {
    const uname = d.username || "";
    const img = d.avatar_local
      ? `<img src="/api/evidence/${scanId}/avatars/${esc(d.avatar_local.split("/").pop())}" alt="avatar" style="width:64px;height:64px;border-radius:50%;object-fit:cover;border:2px solid var(--accent)">`
      : "";
    const desc = d.bio || d.description || d.summary || d.headline || d.status || "";
    const stats = [];
    const st = [["followers", "followers"], ["followers_count", "followers"], ["following", "following"], ["following_count", "following"], ["public_repos", "repos"], ["link_karma", "link karma"], ["comment_karma", "comment karma"]];
    st.forEach(([k, l]) => { if (d[k] != null) stats.push(`${l}: ${d[k]}`); });
    const fields = [];
    [["name", "Real name"], ["location", "Location"], ["company", "Company"], ["email", "Email"], ["blog", "Website"], ["country", "Country"], ["joined", "Joined"], ["created_at", "Joined"], ["status", "Status"], ["last_online", "Last online"]].forEach(([k, l]) => { if (d[k]) fields.push(`<span class="badge">${esc(l)}: ${esc(d[k])}</span>`); });
    const posts = (d.posts || []).slice(0, 6).map((p) =>
      `<li><b>${esc(p.title || p.type || "post")}${p.date ? " · " + esc(p.date) : ""}</b><br>${esc((p.text || "").slice(0, 140))}</li>`).join("");
    const pa = d.posts_analysis || {};
    const chips = [];
    (pa.topics || []).slice(0, 8).forEach((t) => chips.push(`<span class="skill-chip">${esc(t)}</span>`));
    (pa.hashtags || []).slice(0, 6).forEach((t) => chips.push(`<span class="skill-chip">#${esc(t)}</span>`));
    (pa.emails || []).slice(0, 3).forEach((e) => chips.push(`<span class="badge warn">${esc(e)}</span>`));
    return `<div class="deep-card">
      <div class="deep-card-head">
        ${img}
        <div>
          <b>${esc(d.platform)}</b> — <code>${esc(uname)}</code>
          ${d.url ? `<br><a href="${esc(d.url)}" target="_blank" rel="noopener">${esc(d.url)}</a>` : ""}
        </div>
        ${stats.length ? `<div class="deep-stats">${stats.map((s) => `<span class="badge cyan">${esc(s)}</span>`).join("")}</div>` : ""}
      </div>
      ${desc ? `<div class="deep-desc">${esc(desc)}</div>` : ""}
      ${fields.length ? `<div style="display:flex;gap:6px;flex-wrap:wrap;margin:6px 0">${fields.join("")}</div>` : ""}
      ${posts ? `<div class="deep-posts"><b>Recent public posts:</b><ul>${posts}</ul></div>` : ""}
      ${chips.length ? `<div style="display:flex;gap:6px;flex-wrap:wrap">${chips.join("")}</div>` : ""}
    </div>`;
  }).join("");
  const deepBlock = deepCards ? `<h4>Account Deep Analysis</h4>${deepCards}` : "";
  area.innerHTML = `
    <div class="row-between" style="margin-top:14px">
      <h4 style="color:var(--accent)">Digital Footprint Report #${scanId}</h4>
      <div class="act">
        <a class="btn ghost" href="/api/scans/${scanId}/report/download" download>Download .md</a>
        <button class="btn ghost" onclick="downloadJSON(${scanId})">Download JSON</button>
      </div>
    </div>
    ${deepBlock}
    ${evidence}
    ${profBlock}
    ${attrBlock}
    ${galleryBlock}
    <div class="report">${mdToHtml(report.replace(/\(evidence\/avatars\//g, `(/api/evidence/${scanId}/avatars/`))}</div>`;
  area.scrollIntoView({ behavior: "smooth", block: "start" });
}

async function downloadJSON(scanId) {
  const scan = await api(`/api/scans/${scanId}`);
  const blob = new Blob([JSON.stringify(scan.result, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `homand_scan_${scanId}.json`;
  a.click();
}

/* ---------------- tools ---------------- */
const TOOL_FIELDS = {
  pc: [
    { name: "action", label: "Action", type: "select", options: [
      ["open_app", "Open an application"],
      ["open_url", "Open a link in the browser"],
      ["open_path", "Open a file or folder"],
      ["list_dir", "List a folder"],
      ["system_info", "System information"],
      ["list_processes", "List running processes"],
      ["run_command", "Run a local command (guarded)"],
    ], val: "system_info" },
    { name: "target", label: "Target (app name, URL, path or command)", type: "text", full: true, placeholder: "e.g. notepad, https://example.com, ~/Downloads, or: whoami" },
    { name: "cwd", label: "Working folder (run_command only, optional)", type: "text", placeholder: "~" },
    { name: "timeout", label: "Timeout seconds (run_command, max 120)", type: "number", val: 30 },
  ],
  webhunt: [
    { name: "url", label: "Website URL (authorized target)", type: "text", placeholder: "https://your-site.example", full: true },
    { name: "depth", label: "Depth", type: "select", options: [
      ["light", "Light (home page + quick checks)"],
      ["normal", "Normal (crawl up to 8 pages + probes)"],
      ["deep", "Deep (20 pages, more JS + parameter probes)"],
    ], val: "normal" },
    { name: "download_apps", label: "Download and analyze the app packages found (.apk, .exe, .msi, ...)", type: "check", full: true, val: true },
  ],
  appscan: [
    { name: "url", label: "App download URL (.apk, .exe, .msi, .elf, ...)", type: "text", placeholder: "https://your-site.example/app.apk", full: true },
    { name: "file", label: "or a local file already in data/downloads", type: "text", placeholder: "app.apk", full: true },
  ],
  nmap: [
    { name: "target", label: "Target (IP, host or CIDR)", type: "text", placeholder: "scanme.nmap.org or 10.0.0.0/24", full: true },
    { name: "preset", label: "Preset", type: "select", options: [
      ["default", "Default (safe)"],
      ["quick", "Quick scan (-T4 -F)"],
      ["intense", "Intense (-A -T4)"],
      ["full_tcp", "Full TCP port range (-p-)"],
      ["os_version", "OS + version detection (-O -sV, needs root)"],
      ["syn_stealth", "SYN stealth scan (-sS -T4, needs root)"],
    ]},
    { name: "custom_args", label: "Extra nmap args (advanced)", type: "text", full: true },
    { name: "sudo_password", label: "Sudo password (only needed for root presets)", type: "password", full: true, placeholder: "Used only to elevate this scan", showWhen: { field: "preset", values: ["os_version", "syn_stealth"] } },
  ],
  sqlmap: [
    { name: "url", label: "Target URL", type: "text", placeholder: "http://target.com/page?id=1", full: true },
    { name: "level", label: "Level (1-3)", type: "number", val: 1 },
    { name: "risk", label: "Risk (1-3)", type: "number", val: 1 },
    { name: "threads", label: "Threads", type: "number", val: 1 },
    { name: "crawl", label: "Crawl depth (0=off)", type: "number", val: 0 },
    { name: "tamper", label: "Tamper script (e.g. space2comment)", type: "text", full: true },
    { name: "dump", label: "Dump database contents", type: "check", full: true },
    { name: "forms", label: "Test POST forms", type: "check", full: true },
    { name: "custom_args", label: "Extra sqlmap args (advanced)", type: "text", full: true },
  ],
  ffuf: [
    { name: "url", label: "URL with FUZZ keyword", type: "text", placeholder: "https://194.195.119.177/FUZZ or https://FUZZ.site.com", full: true },
    { name: "wordlist_path", label: "Wordlist path (e.g. wordlists/commn.txt:FUZZ)", type: "text", placeholder: "wordlists/commn.txt:FUZZ", full: true },
    { name: "wordlist_id", label: "Saved wordlist (optional)", type: "wordlist" },
    { name: "extensions", label: "Extensions (comma, e.g. php,asp)", type: "text" },
    { name: "threads", label: "Threads", type: "number", val: 40 },
    { name: "mc", label: "Match status codes", type: "text", val: "200,204,301,302,307,401,403" },
    { name: "recursion", label: "Recursive scanning", type: "check", full: true },
    { name: "custom_args", label: "Extra ffuf args (advanced)", type: "text", full: true },
  ],
  cupp: [
    { name: "firstname", label: "First name", type: "text" },
    { name: "surname", label: "Surname", type: "text" },
    { name: "nickname", label: "Nickname", type: "text" },
    { name: "birthdate", label: "Birthdate (DDMMYYYY)", type: "text" },
    { name: "partner", label: "Partner name", type: "text" },
    { name: "kid1", label: "Kids / family names", type: "text" },
    { name: "pet", label: "Pet name", type: "text" },
    { name: "company", label: "Company", type: "text" },
    { name: "phone", label: "Phone", type: "text" },
    { name: "email", label: "Email", type: "text" },
    { name: "username", label: "Username", type: "text" },
    { name: "keywords", label: "Keywords (comma separated)", type: "text", full: true },
  ],
  crunch: [
    { name: "charset", label: "Charset", type: "text", val: "abcdefghijklmnopqrstuvwxyz0123456789", full: true },
    { name: "minlen", label: "Min length", type: "number", val: 4 },
    { name: "maxlen", label: "Max length", type: "number", val: 6 },
    { name: "cap", label: "Max combos (cap)", type: "number", val: 20000000 },
  ],
  recon: [
    { name: "domain", label: "Domain", type: "text", placeholder: "example.com", full: true },
  ],
  vulnscan: [
    { name: "url", label: "Target URL", type: "text", placeholder: "https://your-authorized-target.com", full: true },
    { name: "depth", label: "Scan depth", type: "select", options: [["full", "Full (dir/API brute force + crawl)"], ["quick", "Quick (headers/TLS/exposed files only)"]] },
    { name: "admin_brute", label: "Try default creds on admin panels", type: "select", options: [["false", "No"], ["true", "Yes (authorized targets)"]] },
    { name: "idor_scan", label: "Check object references (IDOR / broken access control)", type: "select", options: [["true", "Yes (recommended)"], ["false", "No"]] },
  ],
  webtest: [
    { name: "url", label: "Target URL (your site)", type: "text", placeholder: "https://your-authorized-target.com", full: true },
    { name: "method", label: "Method", type: "select", options: [["GET", "GET"], ["POST", "POST"], ["PUT", "PUT"], ["PATCH", "PATCH"], ["HEAD", "HEAD"]] },
    { name: "post_data", label: "POST body (for POST/PUT)", type: "text", full: true, placeholder: "username=admin&password=test" },
    { name: "requests", label: "Requests (max 100000)", type: "number", val: 500 },
    { name: "duration", label: "Duration (seconds, 0 = use request count)", type: "number", val: 0 },
    { name: "concurrency", label: "Concurrency (max 500)", type: "number", val: 25 },
    { name: "ua_mode", label: "User-Agent", type: "select", options: [["default", "Default (HomandStress)"], ["rotate", "Rotate browser UAs"]] },
    { name: "ua_custom", label: "Custom User-Agent (optional)", type: "text", full: true },
    { name: "spoof_ip", label: "IP-spoofing headers (X-Forwarded-For etc.)", type: "check", full: true },
    { name: "proxy_list", label: "Proxy list (one per line, http/socks)", type: "text", full: true, placeholder: "http://user:pass@proxy1:8080\nsocks5://proxy2:1080" },
    { name: "jitter", label: "Jitter (ms random delay, max 5000)", type: "number", val: 0 },
    { name: "timeout", label: "Request timeout (s)", type: "number", val: 15 },
  ],
  hydra: [
    { name: "target", label: "Target (host, host:port or full login URL)", type: "text", placeholder: "192.168.1.10 or https://site.com/login.php", full: true },
    { name: "service", label: "Service", type: "select", options: [["ssh", "SSH"], ["ftp", "FTP"], ["http-get", "HTTP basic auth"], ["http-post-form", "HTTP POST login form"], ["rdp", "RDP"], ["smb", "SMB"], ["mysql", "MySQL"], ["postgres", "PostgreSQL"], ["telnet", "Telnet"], ["vnc", "VNC"], ["smtp", "SMTP"]] },
    { name: "login", label: "Username (single user)", type: "text" },
    { name: "userlist_id", label: "Username wordlist (optional, overrides single user)", type: "wordlist" },
    { name: "wordlist_id", label: "Select the password wordlist (from Wordlists tab)", type: "wordlist", showWhen: { field: "pw_mode", values: ["wordlist"] } },
    { name: "pw_mode", label: "Password mode", type: "select", options: [["wordlist", "Wordlist"], ["brute", "Brute-force (character set)"]] },
    { name: "cs_lower", label: "Character set: lowercase a-z", type: "check", showWhen: { field: "pw_mode", values: ["brute"] } },
    { name: "cs_upper", label: "Character set: uppercase A-Z", type: "check", showWhen: { field: "pw_mode", values: ["brute"] } },
    { name: "cs_digits", label: "Character set: digits 0-9", type: "check", showWhen: { field: "pw_mode", values: ["brute"] } },
    { name: "cs_symbols", label: "Character set: symbols !@#$%^&* etc.", type: "check", showWhen: { field: "pw_mode", values: ["brute"] } },
    { name: "cs_custom", label: "Custom extra characters", type: "text", full: true, placeholder: "extra chars, e.g. a space or specific symbols", showWhen: { field: "pw_mode", values: ["brute"] } },
    { name: "min_len", label: "Min password length", type: "number", val: 4, showWhen: { field: "pw_mode", values: ["brute"] } },
    { name: "max_len", label: "Max password length", type: "number", val: 6, showWhen: { field: "pw_mode", values: ["brute"] } },
    { name: "_est", label: "", type: "est", full: true, est: {
      checkboxes: [
        { name: "cs_lower", chars: "abcdefghijklmnopqrstuvwxyz" },
        { name: "cs_upper", chars: "ABCDEFGHIJKLMNOPQRSTUVWXYZ" },
        { name: "cs_digits", chars: "0123456789" },
        { name: "cs_symbols", chars: "!@#$%^&*()-_=+[]{};:.,<>?/~" }
      ],
      custom: "cs_custom", min: "min_len", max: "max_len"
    }, showWhen: { field: "pw_mode", values: ["brute"] } },
    { name: "form", label: "HTTP POST login form string", type: "text", full: true, placeholder: "/login.php:username=^USER^&password=^PASS^:F=Invalid login" },
    { name: "failure_texts", label: "Failure / error texts (one per line) - login is treated as failed when ANY appears", type: "multitext", full: true, placeholder: "Invalid username or password\nLogin failed\nIncorrect credentials" },
    { name: "_picker", label: "Visual login-form picker", type: "picker" },
    { name: "port", label: "Port (optional)", type: "text" },
    { name: "threads", label: "Threads", type: "number", val: 16 },
    { name: "skip_marker_check", label: "Skip failure-marker check (I know my F= text is right)", type: "check", full: true },
    { name: "show_attempts", label: "Show each password attempt live (can flood the log on large spaces)", type: "check", full: true, val: true },
    { name: "custom_args", label: "Extra hydra args (advanced)", type: "text", full: true },
  ],
  nikto: [
    { name: "url", label: "Target URL", type: "text", placeholder: "http://your-authorized-target.com", full: true },
    { name: "tuning", label: "Tuning", type: "select", options: [["default", "Default checks"], ["1", "Only interesting files"], ["3", "XSS + interesting files"], ["5", "Only dangerous files"], ["all", "All checks"]] },
    { name: "custom_args", label: "Extra nikto args (advanced)", type: "text", full: true },
  ],
  wpscan: [
    { name: "url", label: "WordPress site URL", type: "text", placeholder: "https://your-wordpress-site.com", full: true },
    { name: "enum", label: "Enumerate", type: "select", options: [["none", "Off"], ["vp", "Plugins"], ["u", "Users"], ["vuln", "Known vulnerabilities"], ["ap,at,u", "Everything (slow)"]] },
    { name: "custom_args", label: "Extra wpscan args (advanced)", type: "text", full: true },
  ],
  masscan: [
    { name: "target", label: "Target (IP or CIDR)", type: "text", placeholder: "192.168.1.0/24", full: true },
    { name: "ports", label: "Ports", type: "text", val: "1-1000" },
    { name: "rate", label: "Packets/sec", type: "number", val: 1000 },
    { name: "custom_args", label: "Extra masscan args (advanced)", type: "text", full: true },
    { name: "sudo_password", label: "Sudo password (masscan needs root)", type: "password", full: true, placeholder: "Used only to elevate this scan" },
  ],
  searchsploit: [
    { name: "term", label: "Search term", type: "text", placeholder: "Apache 2.4.49", full: true },
    { name: "custom_args", label: "Extra searchsploit args (advanced)", type: "text", full: true },
  ],
  shellgen: [
    { name: "host", label: "Listener IP / domain", type: "text", placeholder: "YOUR-ATTACK-IP", full: true },
    { name: "port", label: "Listener port", type: "number", val: 4444 },
  ],
  cracker: [
    { name: "hash", label: "Hash to crack", type: "text", placeholder: "5f4dcc3b5aa765d61d8327deb882cf99", full: true },
    { name: "hashtype", label: "Hash type", type: "select", options: [["auto", "Auto-detect"], ["md5", "MD5"], ["ntlm", "NTLM (Windows)"], ["sha1", "SHA1"], ["sha256", "SHA256"], ["sha512", "SHA512"], ["sha3_256", "SHA3-256"], ["blake2b", "Blake2b"], ["bcrypt", "bcrypt"], ["md5crypt", "md5crypt ($1$)"], ["sha256crypt", "sha256crypt ($5$)"], ["sha512crypt", "sha512crypt ($6$)"] ] },
    { name: "wordlist_id", label: "Select the wordlist to use (from Wordlists tab)", type: "wordlist", showWhen: { field: "pw_mode", values: ["wordlist"] } },
    { name: "pw_mode", label: "Crack mode", type: "select", options: [["wordlist", "Wordlist"], ["brute", "Brute-force (character set)"]] },
    { name: "cs_lower", label: "Character set: lowercase a-z", type: "check", showWhen: { field: "pw_mode", values: ["brute"] } },
    { name: "cs_upper", label: "Character set: uppercase A-Z", type: "check", showWhen: { field: "pw_mode", values: ["brute"] } },
    { name: "cs_digits", label: "Character set: digits 0-9", type: "check", showWhen: { field: "pw_mode", values: ["brute"] } },
    { name: "cs_symbols", label: "Character set: symbols !@#$%^&* etc.", type: "check", showWhen: { field: "pw_mode", values: ["brute"] } },
    { name: "cs_custom", label: "Custom extra characters", type: "text", full: true, placeholder: "extra chars, e.g. a space or specific symbols", showWhen: { field: "pw_mode", values: ["brute"] } },
    { name: "min_len", label: "Min password length", type: "number", val: 4, showWhen: { field: "pw_mode", values: ["brute"] } },
    { name: "max_len", label: "Max password length", type: "number", val: 6, showWhen: { field: "pw_mode", values: ["brute"] } },
    { name: "cap", label: "Max combos (auto-filled with the full space; lower it only to stop early)", type: "number", val: 0, showWhen: { field: "pw_mode", values: ["brute"] } },
    { name: "_est", label: "", type: "est", full: true, est: {
      checkboxes: [
        { name: "cs_lower", chars: "abcdefghijklmnopqrstuvwxyz" },
        { name: "cs_upper", chars: "ABCDEFGHIJKLMNOPQRSTUVWXYZ" },
        { name: "cs_digits", chars: "0123456789" },
        { name: "cs_symbols", chars: "!@#$%^&*()-_=+[]{};:.,<>?/~" }
      ],
      custom: "cs_custom", min: "min_len", max: "max_len", cap: "cap"
    }, showWhen: { field: "pw_mode", values: ["brute"] } },
    { name: "show_attempts", label: "Show passwords being tried (updates live)", type: "check", full: true, val: true },
  ],
  ddos: [
    { name: "target", label: "Target (host:port or full URL)", type: "text", placeholder: "camp-website.com:8080 or https://camp-website.com", full: true },
    { name: "port", label: "Port (auto if URL given)", type: "number", val: 80 },
    { name: "atk_type", label: "Attack type", type: "select", options: [
      ["mixed", "Mixed DDoS - all layers (most powerful)"],
      ["http", "HTTP flood (no root needed)"],
      ["slowloris", "Slowloris (no root needed)"],
      ["tcp", "TCP connect flood (no root needed)"],
      ["udp", "UDP flood (no root needed)"],
      ["syn", "SYN flood (needs root)"],
      ["icmp", "ICMP flood (needs root)"],
    ]},
    { name: "duration", label: "Duration (seconds, up to 3600)", type: "number", val: 600 },
    { name: "concurrency", label: "Threads per engine (scaled down automatically if too many terminals)", type: "number", val: 500 },
    { name: "rate", label: "Rate cap (packets/s, 0 = unlimited)", type: "number", val: 0 },
    { name: "engine", label: "HTTP engine", type: "select", options: [
      ["auto", "Auto (MAX POWER raw sockets on http, adaptive on https)"],
      ["fast", "MAX POWER (raw sockets, http only)"],
      ["adaptive", "Adaptive httpx (https safe, evades rate limiters)"],
    ], showWhen: { field: "atk_type", values: ["http", "mixed"] } },
    { name: "method", label: "HTTP method (http flood)", type: "select", options: [["GET", "GET"], ["POST", "POST"]] },
    { name: "ua_mode", label: "User-Agent", type: "select", options: [["rotate", "Rotate browser UAs"], ["default", "Default"]] },
    { name: "spoof_ip", label: "Spoof X-Forwarded-For headers (http flood)", type: "check", full: true, val: true },
    { name: "spoof_src", label: "Raw source-IP spoofing (syn/udp only, needs root)", type: "check", full: true, val: true },
    { name: "sources", label: "Background terminals (1-64; each runs the full attack as its own source)", type: "number", val: 64, full: true },
    { name: "source_mode", label: "Per-terminal source identity", type: "select", options: [
      ["spoof", "Sticky fake IP per terminal"],
      ["spoof", "Sticky fake IP per terminal"],
      ["tor", "Tor exit node per terminal (TCP-based engines only)"],
    ], full: true },
    { name: "proxy_list", label: "Proxy list (http flood, one per line)", type: "text", full: true, placeholder: "http://user:pass@proxy1:8080" },
    { name: "sudo_password", label: "Sudo password (only needed for SYN / ICMP / Mixed)", type: "password", full: true, placeholder: "Used only to run raw-socket engines", showWhen: { field: "atk_type", values: ["syn", "icmp", "mixed"] } },
  ],
  wpa: [
    { name: "handshake_id", label: "Step 1 - upload the handshake capture", type: "handshake", full: true },
    { name: "ssid", label: "SSID (network name, case-sensitive - auto-filled from the capture)", type: "text", full: true, placeholder: "auto-detect if in capture" },
    { name: "mode", label: "Attack mode", type: "select", options: [["wordlist", "Wordlist"], ["brute", "Brute-force (character set)"]] },
    { name: "wordlist_id", label: "Select the password wordlist (from Wordlists tab)", type: "wordlist", showWhen: { field: "mode", values: ["wordlist"] } },
    { name: "cs_lower", label: "Character set: lowercase a-z", type: "check", showWhen: { field: "mode", values: ["brute"] } },
    { name: "cs_upper", label: "Character set: uppercase A-Z", type: "check", showWhen: { field: "mode", values: ["brute"] } },
    { name: "cs_digits", label: "Character set: digits 0-9", type: "check", showWhen: { field: "mode", values: ["brute"] } },
    { name: "cs_symbols", label: "Character set: symbols !@#$%^&* etc.", type: "check", showWhen: { field: "mode", values: ["brute"] } },
    { name: "cs_custom", label: "Custom extra characters", type: "text", full: true, placeholder: "extra chars, e.g. a space or specific symbols", showWhen: { field: "mode", values: ["brute"] } },
    { name: "min_len", label: "Min password length (real WPA = 8)", type: "number", val: 8, showWhen: { field: "mode", values: ["brute"] } },
    { name: "max_len", label: "Max password length (real WPA = 63)", type: "number", val: 8, showWhen: { field: "mode", values: ["brute"] } },
    { name: "cap", label: "Max combos (auto-filled with the full space; lower it only to stop early)", type: "number", val: 0, showWhen: { field: "mode", values: ["brute"] } },
    { name: "_est", label: "", type: "est", full: true, est: {
      checkboxes: [
        { name: "cs_lower", chars: "abcdefghijklmnopqrstuvwxyz" },
        { name: "cs_upper", chars: "ABCDEFGHIJKLMNOPQRSTUVWXYZ" },
        { name: "cs_digits", chars: "0123456789" },
        { name: "cs_symbols", chars: "!@#$%^&*()-_=+[]{};:.,<>?/~" }
      ],
      custom: "cs_custom", min: "min_len", max: "max_len", cap: "cap"
    }, showWhen: { field: "mode", values: ["brute"] } },
    { name: "workers", label: "CPU threads (1-16; ~1,400 keys/s at 8 threads on a typical box)", type: "number", val: 8 },
    { name: "show_attempts", label: "Show passwords being tried (updates live)", type: "check", full: true, val: true },
  ],
};

async function loadTools() {
  try {
    const tools = await api("/api/tools");
    $("#toolCards").innerHTML = tools.map((t) => {
      const needLibs = t.needs_install;
      const badge = t.available ? "installed" : (t.native && !needLibs ? "built-in" : (needLibs ? "install needed" : "missing"));
      const badgeCls = t.available ? "ok" : (t.native && !needLibs ? "ok" : "no");
      const depLine = (t.missing_deps && t.missing_deps.length)
        ? `<div class="muted small" style="margin-top:6px">libraries needed: <code>${esc(t.missing_deps.join(", "))}</code></div>` : "";
      const metaLine = [t.phase, t.risk ? `risk: ${t.risk}` : ""].filter(Boolean).join(" · ");
      let btns = "";
      if (t.available && !needLibs) {
        btns = `<button class="btn primary" onclick="openTool('${t.name}')">Configure</button>`;
      } else {
        btns = `<button class="btn primary" onclick="installTool('${t.name}')">Install</button>`;
      }
      return `
      <div class="card">
        <div class="lbl" style="margin-bottom:6px">${esc(t.label)}</div>
        <div class="muted" style="min-height:34px;margin-bottom:10px">${esc(t.desc)}</div>
        ${metaLine ? `<div class="muted small" style="margin-bottom:6px">${esc(metaLine)}</div>` : ""}
        ${depLine}
        <div class="row-between" style="margin-top:10px">
          <span class="badge ${badgeCls}">${badge}</span>
          ${btns}
        </div>
      </div>`;
    }).join("");
  } catch (e) { console.error(e); }
}

function getRunEls() {
  const modal = $("#toolRunModal");
  if (modal) {
    return {
      modal,
      title: $("#runTitle"),
      statusText: $("#runStatusText"),
      spinner: $("#runSpinner"),
      copy: $("#runCopy"),
      cancel: $("#runCancel"),
      out: $("#runOutput"),
      inline: false,
    };
  }
  return {
    modal: $("#toolOutputPanel"),
    title: $("#toolOutputTitle"),
    statusText: null,
    spinner: null,
    copy: null,
    cancel: $("#toolCancel"),
    out: $("#toolOutput"),
    inline: true,
  };
}

function openRunWindow(title) {
  const el = getRunEls();
  state.runGen++;
  if (el.title) el.title.textContent = title;
  if (el.statusText) {
    el.statusText.textContent = "Starting...";
    el.statusText.style.color = "";
  }
  if (el.spinner) el.spinner.classList.remove("done");
  if (el.copy) el.copy.classList.add("hidden");
  if (el.cancel) el.cancel.classList.remove("hidden");
  const anBtn = $("#runAnalyze");
  if (anBtn) anBtn.classList.add("hidden");
  if (el.out) el.out.textContent = "";
  const endBtn = $("#runEnd");
  if (endBtn) { endBtn.classList.add("hidden"); endBtn.classList.remove("pulse"); }
  const sudoRow = $("#runSudoRow");
  if (sudoRow) sudoRow.classList.add("hidden");
  if (el.modal) el.modal.classList.remove("hidden");
  if (el.inline) switchTab("tools");
}

function armStopButton(armed) {
  const endBtn = $("#runEnd");
  const cancelBtn = $("#runCancel");
  if (!endBtn) return;
  if (armed) {
    endBtn.classList.remove("hidden");
    endBtn.classList.add("pulse");
    if (cancelBtn) cancelBtn.classList.add("hidden");
  } else {
    endBtn.classList.add("hidden");
    endBtn.classList.remove("pulse");
    if (cancelBtn) cancelBtn.classList.remove("hidden");
  }
}

function setRunStatus(text, done) {
  const el = getRunEls();
  if (done) {
    armStopButton(false);
    const c = $("#runCancel");
    if (c) { c.disabled = false; c.textContent = "Cancel"; }
    const e = $("#runEnd");
    if (e) e.textContent = "STOP ATTACK";
  }
  if (el.statusText) {
    el.statusText.textContent = text;
    if (done) {
      el.spinner.classList.add("done");
      el.cancel.classList.remove("hidden");
      el.copy.classList.remove("hidden");
    }
  } else if (done && el.out && text) {
    const line = document.createElement("div");
    line.textContent = "[#] " + text;
    line.className = "log-line";
    el.out.appendChild(line);
  }
}

function closeRunWindow() {
  const el = getRunEls();
  if (el) el.modal.classList.add("hidden");
}

async function installTool(name) {
  openRunWindow("Installing " + name.toUpperCase());
  const gen = state.runGen;
  const out = getRunEls().out;
  out.innerHTML = "";
  const row = $("#runSudoRow");
  const pw = $("#runSudoPw");
  if (row) row.classList.remove("hidden");
  if (pw) { pw.value = ""; pw.focus(); }
  setRunStatus("Enter the sudo password if the system asks for one.");
  $("#runSudoInstall").onclick = async () => {
    row.classList.add("hidden");
    setRunStatus("Detecting OS / package manager and installing...");
    addLine(out, `[*] Detecting OS / package manager and installing ${name}...`, "step-line");
    let finished = false;
    try {
      const r = await api(`/api/tools/${name}/install`,
        { method: "POST", body: pw.value ? { sudo_password: pw.value } : {} });
      connectStream(r.job_id, (ev) => {
        if (gen !== state.runGen) return;
        if (ev.type === "log") addLine(out, ev.text);
        else if (ev.type === "step") addLine(out, ev.text, "step-line");
        else if (ev.type === "status") {
          if (ev.status === "completed") { setRunStatus("Install finished.", true); finished = true; loadTools(); }
          else if (ev.status === "failed" || ev.status === "cancelled") {
            setRunStatus("Install " + ev.status + ".", true);
            finished = true;
            if (row) row.classList.remove("hidden");
          }
          addLine(out, `\n[#] install ${ev.status}`, ev.status === "completed" ? "step-line" : "log-line");
        }
      }, () => { if (gen === state.runGen && !finished) setRunStatus("Stream closed.", true); });
    } catch (e) {
      addLine(out, `[!] ${e.message}`);
      setRunStatus("Install failed.", true);
      if (row) row.classList.remove("hidden");
    }
  };
}

function openTool(name, prefill) {
  const fields = TOOL_FIELDS[name] || [];
  $("#modalTitle").textContent = name.toUpperCase();
  $("#modalDesc").textContent = "";
  if (prefill && typeof prefill === "object" && Object.keys(prefill).length) {
    $("#modalDesc").textContent = "Pre-filled by the AI assistant - review every field before running.";
  }
  const form = $("#toolForm");
  form.innerHTML = "";
  const grid = document.createElement("div");
  grid.className = "form-grid";
  const estCalcs = [];
  const showWhenBindings = [];
  fields.forEach((f) => {
    const wrap = document.createElement("label");
    if (f.full) wrap.className = "full";
    wrap.textContent = f.label;
    if (f.type === "select") {
      const sel = document.createElement("select");
      sel.className = "input";
      sel.name = f.name;
      (f.options || []).forEach(([v, l]) => {
        const o = document.createElement("option");
        o.value = v; o.textContent = l;
        sel.appendChild(o);
      });
      wrap.appendChild(sel);
    } else if (f.type === "check") {
      const box = document.createElement("input");
      box.type = "checkbox"; box.name = f.name; box.className = "tool-check";
      if (f.val) box.checked = true;
      wrap.innerHTML = "";
      wrap.className = "tool-check" + (f.full ? " full" : "");
      const lab = document.createElement("span");
      lab.textContent = f.label;
      wrap.appendChild(box); wrap.appendChild(lab);
    } else if (f.type === "wordlist") {
      const sel = document.createElement("select");
      sel.className = "input";
      sel.name = f.name;
      sel.innerHTML = `<option value="">\u2014 select a saved wordlist from the Wordlists tab \u2014 (built-in if empty)</option>`;
      loadWordlists().then((wls) => {
        wls.forEach((w) => {
          if (!w.id) return;
          const o = document.createElement("option");
          o.value = w.id; o.textContent = w.name + (w.rows ? ` (${w.rows} rows)` : "");
          sel.appendChild(o);
        });
      });
      wrap.appendChild(sel);
    } else if (f.type === "picker") {
      wrap.innerHTML = "";
      wrap.className = "full";
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn";
      btn.textContent = "Open visual login-form picker";
      btn.style.marginTop = "4px";
      btn.onclick = () => openFormPicker(name);
      wrap.appendChild(btn);
    } else if (f.type === "est") {
      wrap.innerHTML = "";
      wrap.className = "full";
      const div = document.createElement("div");
      div.className = "est-box";
      wrap.appendChild(div);
      let capAuto = true;
      const calc = () => {
        let charset = "";
        (f.est.checkboxes || []).forEach((cb) => {
          const el = grid.querySelector(`[name="${cb.name}"]`);
          if (el && el.checked) charset += cb.chars;
        });
        const cust = grid.querySelector(`[name="${f.est.custom}"]`);
        if (cust) charset += cust.value;
        charset = [...new Set(charset)].join("");
        const minEl = grid.querySelector(`[name="${f.est.min}"]`);
        const maxEl = grid.querySelector(`[name="${f.est.max}"]`);
        const min = parseInt(minEl ? minEl.value : "4", 10) || 1;
        const max = parseInt(maxEl ? maxEl.value : "6", 10) || 1;
        const lo = Math.max(1, Math.min(min, max));
        const hi = Math.max(lo, Math.max(min, max));
        let total = 0n;
        const cl = BigInt(charset.length);
        let pw = 1n;
        for (let n = 1; n <= hi; n++) {
          pw *= cl;
          if (n >= lo) total += pw;
        }
        const s = total.toString();
        const pretty = s.length > 15
          ? s.slice(0, 15) + "\u2026 (~" + s.length + " digits)"
          : Number(s).toLocaleString();
        if (f.est.cap) {
          const capEl = grid.querySelector(`[name="${f.est.cap}"]`);
          if (capEl && capAuto) capEl.value = s;
        }
        let msg = `Will try ${pretty} passwords (${charset.length || 0} chars, length ${lo}-${hi})`;
        if (total > 1000000000n) msg += " \u2014 large space, cracking all of it takes a while";
        div.textContent = msg;
      };
      const watchNames = (f.est.checkboxes || []).map((c) => c.name)
        .concat([f.est.custom, f.est.min, f.est.max]);
      watchNames.forEach((n) => {
        const el = grid.querySelector(`[name="${n}"]`);
        if (!el) return;
        el.addEventListener("input", calc);
        el.addEventListener("change", calc);
      });
      if (f.est.cap) {
        const capEl = grid.querySelector(`[name="${f.est.cap}"]`);
        if (capEl) capEl.addEventListener("input", () => { capAuto = false; });
      }
      calc();
      estCalcs.push(calc);
    } else if (f.type === "password") {
      const inp = document.createElement("input");
      inp.type = "password";
      inp.className = "input";
      inp.name = f.name;
      inp.autocomplete = "off";
      if (f.placeholder) inp.placeholder = f.placeholder;
      wrap.appendChild(inp);
    } else if (f.type === "handshake") {
      wrap.innerHTML = "";
      wrap.className = "full";
      const lab = document.createElement("div");
      lab.className = "lbl";
      lab.textContent = f.label;
      wrap.appendChild(lab);
      const row = document.createElement("div");
      row.className = "row";
      const file = document.createElement("input");
      file.type = "file";
      file.accept = ".cap,.pcap,.pcapng";
      file.style.display = "none";
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn";
      btn.textContent = "Upload .cap / .pcap capture";
      const badge = document.createElement("span");
      badge.className = "badge no";
      badge.textContent = "not uploaded";
      const hid = document.createElement("input");
      hid.type = "hidden";
      hid.name = f.name;
      const status = document.createElement("div");
      status.className = "muted small";
      status.style.marginTop = "6px";
      status.style.whiteSpace = "pre-line";
      status.textContent = "Upload a monitor-mode capture that contains the 4-way handshake (and ideally a beacon for auto-SSID).";
      btn.onclick = () => file.click();
      file.addEventListener("change", async () => {
        const f0 = file.files[0];
        if (!f0) return;
        badge.className = "badge no";
        badge.textContent = "parsing...";
        status.textContent = "Uploading and parsing capture...";
        try {
          const fd = new FormData();
          fd.append("file", f0);
          const r = await fetch("/api/tools/wpa/handshake", { method: "POST", body: fd });
          if (!r.ok) {
            let msg = r.statusText;
            try { msg = (await r.json()).detail || msg; } catch (e) {}
            throw new Error(msg);
          }
          const j = await r.json();
          hid.value = j.handshake_id || "";
          badge.className = "badge " + (j.ready ? "ok" : "no");
          badge.textContent = j.ready ? "handshake OK" : "handshake missing";
          if (j.ready) {
            status.innerHTML = `SSID: <b>${esc(j.ssid || "?")}</b> | AP <b>${esc(j.ap)}</b> | ${j.messages} EAPOL msg(s).`;
          } else {
            status.textContent = j.note || "No complete handshake found.";
            if (j.ssid) status.innerHTML += `\nDetected SSID: <b>${esc(j.ssid)}</b>`;
          }
          const ssidEl = grid.querySelector('[name="ssid"]');
          if (ssidEl && j.ssid && !ssidEl.value) { ssidEl.value = j.ssid; }
        } catch (e) {
          badge.className = "badge no";
          badge.textContent = "failed";
          status.textContent = "Upload failed: " + e.message;
        }
      });
      row.appendChild(btn);
      row.appendChild(badge);
      row.appendChild(file);
      wrap.appendChild(row);
      wrap.appendChild(hid);
      wrap.appendChild(status);
    } else if (f.type === "multitext") {
      const ta = document.createElement("textarea");
      ta.className = "input";
      ta.rows = 3;
      ta.name = f.name;
      ta.style.width = "100%";
      ta.style.resize = "vertical";
      if (f.val != null) ta.value = f.val;
      if (f.placeholder) ta.placeholder = f.placeholder;
      wrap.appendChild(ta);
    } else {
      const inp = document.createElement("input");
      inp.className = "input";
      inp.type = f.type === "number" ? "number" : "text";
      inp.name = f.name;
      if (f.val != null) inp.value = f.val;
      if (f.placeholder) inp.placeholder = f.placeholder;
      wrap.appendChild(inp);
    }
    grid.appendChild(wrap);
    if (f.showWhen) {
      wrap.style.display = "none";
      showWhenBindings.push({ wrap, field: f.showWhen.field, values: f.showWhen.values });
    }
  });
  const applyShowWhen = () => {
    showWhenBindings.forEach((b) => {
      const target = grid.querySelector(`[name="${b.field}"]`);
      if (target) b.wrap.style.display = b.values.includes(target.value) ? "" : "none";
    });
  };
  showWhenBindings.forEach((b) => {
    const target = grid.querySelector(`[name="${b.field}"]`);
    if (target) target.addEventListener("change", applyShowWhen);
  });
  applyShowWhen();
  const savedKey = "homand_toolPrev_" + name;
  let saved = null;
  try { saved = JSON.parse(localStorage.getItem(savedKey) || "null"); } catch (e) { saved = null; }

  const prevRow = document.createElement("div");
  prevRow.className = "full";
  const usePrev = document.createElement("button");
  usePrev.type = "button";
  usePrev.className = "btn";
  usePrev.textContent = "Use previous settings";
  usePrev.style.marginRight = "8px";
  if (!saved) usePrev.classList.add("hidden");
  const clearPrev = document.createElement("button");
  clearPrev.type = "button";
  clearPrev.className = "btn danger";
  clearPrev.textContent = "Clear saved settings";
  if (!saved) clearPrev.classList.add("hidden");
  prevRow.appendChild(usePrev);
  prevRow.appendChild(clearPrev);
  grid.appendChild(prevRow);

  const applySaved = () => {
    saved = JSON.parse(localStorage.getItem(savedKey) || "null");
    if (!saved) return;
    for (const k in saved) {
      const el = grid.querySelector(`[name="${k}"]`);
      if (!el) continue;
      if (el.type === "checkbox") { el.checked = !!saved[k]; continue; }
      if (el.tagName === "SELECT") {
        if ([...el.options].some((o) => o.value === String(saved[k]))) {
          el.value = String(saved[k]);
          el.dispatchEvent(new Event("change"));
          continue;
        }
        loadWordlists().then(() => {
          if ([...el.options].some((o) => o.value === String(saved[k]))) {
            el.value = String(saved[k]);
            el.dispatchEvent(new Event("change"));
          }
        });
      } else { el.value = saved[k]; }
    }
    estCalcs.forEach((c) => c());
  };
  usePrev.onclick = applySaved;
  clearPrev.onclick = () => {
    localStorage.removeItem(savedKey);
    saved = null;
    usePrev.classList.add("hidden");
    clearPrev.classList.add("hidden");
  };

  const submit = document.createElement("button");
  submit.type = "submit";
  submit.className = "btn primary";
  submit.textContent = "Run " + name.toUpperCase();
  submit.style.gridColumn = "1 / -1";
  grid.appendChild(submit);
  form.appendChild(grid);
  if (prefill && typeof prefill === "object") {
    Object.keys(prefill).forEach((k) => {
      const el = grid.querySelector(`[name="${k}"]`);
      if (!el) return;
      const v = prefill[k];
      if (el.type === "checkbox") {
        el.checked = v === true || v === "true" || v === 1 || v === "1";
      } else if (el.tagName === "SELECT") {
        if ([...el.options].some((o) => o.value === String(v))) {
          el.value = String(v);
          el.dispatchEvent(new Event("change"));
        }
      } else {
        el.value = String(v);
        el.dispatchEvent(new Event("change"));
      }
    });
    estCalcs.forEach((c) => c());
  }
  $("#toolModal").classList.remove("hidden");
  form.onsubmit = (e) => {
    e.preventDefault();
    const params = {};
    new FormData(form).forEach((v, k) => { if (v !== "") params[k] = v; });
    form.querySelectorAll('input[type="checkbox"]').forEach((cb) => { params[cb.name] = cb.checked; });
    localStorage.setItem(savedKey, JSON.stringify(params));
    $("#toolModal").classList.add("hidden");
    runTool(name, params);
  };
}

function closeToolModal() { $("#toolModal").classList.add("hidden"); }

/* ---------------- visual login-form picker (hydra http-post-form) ---------------- */
let pickerJobUrl = null;
let pickerPick = null;

function openFormPicker(name) {
  const modal = $("#pickerModal");
  if (!modal) return;
  modal.classList.remove("hidden");
  pickerJobUrl = name;
  pickerPick = null;
  const url = $("#pickerUrl");
  const prev = $("#toolForm").querySelector('[name="target"]');
  if (prev && prev.value) url.value = prev.value;
  $("#pickerStatus").textContent = "Enter the login page URL and click Load page.";
  $("#pickerUse").classList.add("hidden");
  $("#pickerFrame").removeAttribute("srcdoc");
  $("#pickerFrame").contentWindow.location.replace("about:blank");
}

function closePickerModal() { $("#pickerModal").classList.add("hidden"); }

async function loadPickerPage() {
  const url = $("#pickerUrl").value.trim();
  if (!url) return;
  const statusEl = $("#pickerStatus");
  const useBtn = $("#pickerUse");
  statusEl.textContent = "Fetching page...";
  useBtn.classList.add("hidden");
  try {
    const r = await api("/api/tools/hydra/formscan", { method: "POST", body: { url } });
    const frame = $("#pickerFrame");
    frame.srcdoc = r.html;
    statusEl.textContent = "Page loaded. Click '1. Pick username', then click the username box, etc. Finish with Generate.";
  } catch (e) {
    statusEl.textContent = "Error: " + e.message;
  }
}

function applyPickerToForm() {
  if (!pickerPick) return;
  const form = $("#toolForm");
  let field = form.querySelector('[name="form"]');
  if (!field) {
    field = document.createElement("input");
    field.type = "hidden";
    field.name = "form";
    form.appendChild(field);
  }
  field.value = pickerPick.form;
  closePickerModal();
}

function initPickerModal() {
  const modal = $("#pickerModal");
  if (!modal) return;
  $("#pickerLoad").addEventListener("click", loadPickerPage);
  $("#pickerUrl").addEventListener("keydown", (e) => { if (e.key === "Enter") loadPickerPage(); });
  $("#pickerUse").addEventListener("click", applyPickerToForm);
  $("#pickerClose").addEventListener("click", closePickerModal);
  $("#pickerCancel").addEventListener("click", closePickerModal);
  modal.addEventListener("click", (e) => { if (e.target.id === "pickerModal") closePickerModal(); });
  window.addEventListener("message", (ev) => {
    const d = ev.data;
    if (d && d.source === "homand-hydra-visual") {
      pickerPick = d;
      $("#pickerStatus").textContent =
        "Captured: " + d.form + "  (user=" + d.user + ", pass=" + d.pass + ", err=" + d.err + ")";
      const useBtn = $("#pickerUse");
      if (useBtn) useBtn.classList.remove("hidden");
    }
  });
}


function showAnalyzeButton() {
  const btn = $("#runAnalyze");
  const out = $("#runOutput");
  if (btn && state.lastToolRun && out && (out.textContent || "").trim()) {
    btn.classList.remove("hidden");
  }
}

async function runTool(name, params) {
  switchTab("tools");
  openRunWindow(name.toUpperCase() + " output");
  state.lastToolRun = { tool: name, params };
  const gen = state.runGen;
  if (name === "webtest" || name === "ddos") armStopButton(true);
  const out = getRunEls().out;
  addLine(out, `[*] Launching ${name}...`, "step-line");
  let finished = false;
  try {
    const r = await api(`/api/tools/${name}/run`, { method: "POST", body: { params } });
    state.currentToolJob = r.job_id;
    connectStream(r.job_id, (ev) => {
      if (gen !== state.runGen) return;
      if (ev.type === "log") addLine(out, ev.text);
      else if (ev.type === "step") addLine(out, ev.text, "step-line");
      else if (ev.type === "status") {
        const terminalEnded = ev.status === "completed" || ev.status === "failed" || ev.status === "cancelled";
        if (ev.status === "completed") {
          setRunStatus("Done - result below.", true);
          finished = true;
          if (name === "cupp" || name === "crunch") { loadWordlists(); }
        } else if (ev.status === "failed" || ev.status === "cancelled") {
          setRunStatus("Tool " + ev.status + ".", true);
          finished = true;
        } else {
          setRunStatus("Running...");
        }
        if (terminalEnded) {
          addLine(out, `\n[#] ${ev.status}`, ev.status === "completed" ? "step-line" : "log-line");
          showAnalyzeButton();
        }
      }
    }, (status) => {
      if (gen !== state.runGen) return;
      if (!finished) {
        if (status === "timeout" && !out.textContent.trim()) addLine(out, "[!] No output received (check the server log).", "log-line");
        setRunStatus("Finished (" + status + ").", true);
        finished = true;
        showAnalyzeButton();
      }
    });
  } catch (e) {
    addLine(out, `[!] ${e.message}`);
    setRunStatus("Failed to start.", true);
    finished = true;
  }
}

function cancelTool() {
  const jid = state.currentToolJob;
  const el = getRunEls();
  if (!jid) {
    if (el.out) addLine(el.out, "[!] Nothing is running to stop.", "log-line");
    return;
  }
  const endBtn = $("#runEnd");
  const useEnd = endBtn && !endBtn.classList.contains("hidden");
  const btn = useEnd ? endBtn : (el.cancel || $("#runCancel"));
  if (btn) { btn.disabled = true; btn.textContent = "Stopping..."; }
  if (el.statusText) el.statusText.textContent = "Stopping...";
  if (el.out) addLine(el.out, "\n[!] Stopping the tool now...\n", "log-line");
  api(`/api/jobs/${jid}/cancel`, { method: "POST" })
    .catch(() => {
      if (btn) { btn.disabled = false; btn.textContent = useEnd ? "STOP ATTACK" : "Cancel"; }
      if (el.statusText) el.statusText.textContent = "Failed to stop - retrying...";
    });
}

/* ---------------- active jobs (background tool runs) ---------------- */
async function loadActiveJobs() {
  try {
    const jobs = await api("/api/jobs");
    const running = jobs.filter((j) => j.status === "running");
    const list = $("#activeJobsList");
    if (!list) return;
    if (!running.length) {
      const panel = $("#activeJobs");
      if (panel) panel.classList.add("hidden");
      list.innerHTML = "";
      return;
    }
    const panel = $("#activeJobs");
    if (panel) panel.classList.remove("hidden");
    list.innerHTML = running.map((j) => `
      <div class="row-between" style="padding:7px 0;border-bottom:1px solid rgba(31,42,63,.5)">
        <div style="min-width:0">
          <div class="mono small">${esc(j.title || j.type || j.id)}</div>
          <div class="muted smaller">${esc(j.type || "")}${j.progress ? " · " + esc(j.progress) : ""}</div>
        </div>
        <div style="display:flex;gap:8px;align-items:center;flex:none">
          <span class="badge cyan">running</span>
          <button class="btn ghost" onclick="openJobWindow('${j.id}','${esc(j.title || j.type || "Job " + j.id).replace(/'/g, "\\'")}')">Open window</button>
        </div>
      </div>`).join("");
  } catch (e) { console.error(e); }
}

function openJobWindow(jid, title) {
  openRunWindow(title || "Job " + jid);
  const gen = state.runGen;
  const out = getRunEls().out;
  out.innerHTML = "";
  setRunStatus("Connecting...");
  state.currentToolJob = jid;
  let finished = false;
  connectStream(jid, (ev) => {
    if (gen !== state.runGen) return;
    if (ev.type === "log") addLine(out, ev.text);
    else if (ev.type === "step") addLine(out, ev.text, "step-line");
    else if (ev.type === "status") {
      const terminal = ev.status === "completed" || ev.status === "failed" || ev.status === "cancelled";
      if (terminal) {
        setRunStatus("Job " + ev.status + ".", true);
        addLine(out, `\n[#] ${ev.status}`, ev.status === "completed" ? "step-line" : "log-line");
        finished = true;
        loadActiveJobs();
      } else {
        setRunStatus("Running in background...");
      }
    }
  }, (status) => {
    if (gen !== state.runGen) return;
    if (!finished) setRunStatus("Finished (" + status + ").", true);
  });
}

/* ---------------- wordlists ---------------- */
async function loadWordlists() {
  const rows = await api("/api/wordlists");
  const tbody = $("#wlTable tbody");
  tbody.innerHTML = rows.map((w) => `
    <tr>
      <td class="mono">${esc(w.name)}</td>
      <td><span class="badge cyan">${esc(w.source)}</span></td>
      <td class="mono">${w.rows == null ? "-" : w.rows.toLocaleString()}</td>
      <td class="act">
        ${w.id ? `<button class="btn ghost" onclick="previewWl(${w.id})">Preview</button>
                  <a class="btn ghost" href="/api/wordlists/${w.id}/download">Download</a>
                  <button class="btn danger" onclick="deleteWl(${w.id})">Delete</button>`
              : `<button class="btn ghost" onclick="previewBuiltin()">Preview</button>`}
      </td>
    </tr>`).join("") || `<tr><td colspan="4" class="muted">No wordlists yet.</td></tr>`;
  return rows;
}

async function previewWl(id) {
  const r = await api(`/api/wordlists/${id}/preview`);
  $("#wlPreview").textContent = (r.preview || []).join("\n") + (r.preview && r.preview.length ? "\n...\n" : "");
}

async function previewBuiltin() {
  try {
    const r = await api("/api/wordlists/builtin/preview");
    $("#wlPreview").textContent = (r.preview || []).join("\n");
  } catch (e) { $("#wlPreview").textContent = "Built-in list preview unavailable."; }
}

async function deleteWl(id) {
  if (!confirm("Delete this wordlist file?")) return;
  await api(`/api/wordlists/${id}`, { method: "DELETE" });
  loadWordlists();
}

async function uploadWl(file) {
  const fd = new FormData();
  fd.append("file", file);
  await fetch("/api/wordlists/upload", { method: "POST", body: fd });
  loadWordlists();
}

/* ---------------- evidence ---------------- */
async function loadEvidence() {
  const scans = await api("/api/scans");
  $("#evCount").textContent = scans.length;
  $("#evDeleteAll").classList.toggle("hidden", scans.length === 0);
  try {
    const jobs = await api("/api/jobs");
    const running = jobs.filter((j) => j.status === "running");
    const activeBox = $("#activeScans");
    const activeList = $("#activeScansList");
    if (activeBox && activeList) {
      if (running.length) {
        activeBox.classList.remove("hidden");
        activeList.innerHTML = running.map((j) => {
          const title = esc(j.title || j.id).replace(/'/g, "\\'");
          return `<div class="row-between" style="padding:6px 0;border-bottom:1px solid rgba(31,42,63,.5)">
            <span class="mono small">${esc(j.title)}</span>
            <span style="display:flex;gap:8px;align-items:center">
              <span class="badge cyan">running</span>
              <button class="btn ghost" onclick="openJobWindow('${j.id}','${title}')">Open live window</button>
            </span></div>`;
        }).join("");
      } else {
        activeBox.classList.add("hidden");
        activeList.innerHTML = "";
      }
    }
  } catch (e) { /* jobs endpoint optional */ }
  $("#evTable tbody").innerHTML = scans.map((s) => {
    const isTool = s.kind.startsWith("tool:");
    const isId = s.kind === "identity";
    return `
    <tr>
      <td class="mono">${s.id}</td>
      <td class="mono small">${esc(s.kind)}</td>
      <td>${esc((s.query || "").slice(0, 60))}</td>
      <td><span class="badge ${s.status === "completed" ? "ok" : s.status === "awaiting_confirmation" ? "warn" : "no"}">${esc(s.status)}</span></td>
      <td class="mono">${s.account_count}</td>
      <td class="muted small">${esc((s.created_at || "").slice(0, 19))}</td>
      <td class="act">
        <button class="btn ghost" onclick="viewScan(${s.id})">${isTool ? "View" : "View"}</button>
        ${isId && s.status === "completed" ? `<a class="btn ghost" href="/api/scans/${s.id}/report/download" download>Report</a>` : ""}
        ${isTool ? `<a class="btn ghost" href="/api/scans/${s.id}/report/download" download>Download</a>` : ""}
        <button class="btn danger" onclick="deleteScan(${s.id})">Delete</button>
      </td>
    </tr>`;
  }).join("") || `<tr><td colspan="7" class="muted">No evidence yet.</td></tr>`;
}

function viewScan(id) {
  api(`/api/scans/${id}`).then((scan) => {
    if (scan.kind && scan.kind.startsWith("tool:")) {
      return viewToolScan(scan);
    }
    switchTab("identity");
    $("#candidatesPanel").classList.add("hidden");
    $("#identityProgress").classList.remove("hidden");
    $("#identityProgress").innerHTML = "";
    $("#deepDivePanel").classList.remove("hidden");
    $("#deepProgress").innerHTML = "";
    $("#reportArea").innerHTML = "";
    addLine($("#identityProgress"), "[*] Loading saved scan...", "step-line");
    if (scan.report) {
      renderReport(scan.id, scan.report, scan.result);
      addLine($("#identityProgress"), `[+] Report for scan #${scan.id} loaded.`, "step-line");
    } else {
      addLine($("#identityProgress"), `[!] Scan #${scan.id} has no report yet (status: ${scan.status}).`, "step-line");
    }
  }).catch((e) => toast("Error: " + e.message));
}

function viewToolScan(scan) {
  openRunWindow("EVIDENCE #" + scan.id + " - " + scan.kind.replace("tool:", ""));
  setRunStatus("Saved tool output (" + scan.status + ").");
  const out = getRunEls().out;
  out.innerHTML = "";
  const params = scan.result && scan.result.params ? scan.result.params : {};
  addLine(out, `[#] Evidence #${scan.id}  |  kind: ${scan.kind}  |  ${scan.created_at || ""}`, "step-line");
  addLine(out, "[*] Parameters:", "step-line");
  try {
    const lines = JSON.stringify(params, null, 2).split("\n");
    lines.forEach((l) => addLine(out, "    " + l, "log-line"));
  } catch (e) { addLine(out, "    " + esc(JSON.stringify(params)), "log-line"); }
  addLine(out, "\n[*] Tool output:", "step-line");
  const output = (scan.result && scan.result.output) || scan.report || "";
  output.split("\n").forEach((l) => addLine(out, l, "log-line"));
  if (!output.trim()) addLine(out, "[!] No captured output for this scan.", "log-line");
  getRunEls().copy.classList.remove("hidden");
  getRunEls().cancel.classList.add("hidden");
  const endBtn = $("#runEnd");
  if (endBtn) endBtn.classList.add("hidden");
  state.lastToolRun = { tool: scan.kind.replace("tool:", ""), params };
  showAnalyzeButton();
}

async function deleteScan(id) {
  if (!confirm("Delete this evidence record?")) return;
  await api(`/api/scans/${id}`, { method: "DELETE" });
  loadEvidence();
}

async function deleteAllScans() {
  if (!confirm("Delete ALL evidence records? This cannot be undone.")) return;
  await api("/api/scans", { method: "DELETE" });
  loadEvidence();
}

/* ---------------- AI assistant ---------------- */
function chatActionButtons(actions) {
  if (!actions || !actions.length) return "";
  return `<div class="chat-actions">` + actions.map((a) => {
    state.chatActions.push(a);
    const idx = state.chatActions.length - 1;
    const label = a.label || ((a.tool || "tool") + " settings");
    return `<button class="btn ghost" onclick="openChatAction(${idx})">Open ${esc(label)}</button>`;
  }).join("") + `</div>`;
}

function openChatAction(idx) {
  const a = state.chatActions[idx];
  if (!a) return;
  if (!TOOL_FIELDS[a.tool]) { alert("Unknown tool: " + a.tool); return; }
  switchTab("tools");
  openTool(a.tool, a.params || {});
}

function jsonStringField(text, key) {
  const m = new RegExp('"' + key + '"\\s*:\\s*"').exec(text);
  if (!m) return "";
  let i = m.index + m[0].length, out = "";
  const map = { n: "\n", t: "\t", r: "\r", b: "\b", f: "\f", '"': '"', "\\": "\\", "/": "/" };
  while (i < text.length) {
    const ch = text[i];
    if (ch === "\\") {
      const nxt = text[i + 1];
      if (nxt === "u" && /^[0-9a-fA-F]{4}$/.test(text.slice(i + 2, i + 6))) {
        out += String.fromCharCode(parseInt(text.slice(i + 2, i + 6), 16));
        i += 6;
        continue;
      }
      if (nxt in map) { out += map[nxt]; i += 2; continue; }
      out += "\\" + (nxt || "");
      i += 2;
      continue;
    }
    if (ch === '"') break;
    out += ch;
    i += 1;
  }
  return out.trim();
}

function cleanAssistantText(text) {
  const s = String(text == null ? "" : text).trim();
  if (!s) return "";
  const inner = s.replace(/^```[^\n]*\n?/, "").replace(/```\s*$/, "").trim();
  const planShaped = /^\{/.test(inner) && /"(thought|final|actions|actions_list|done)"\s*:/.test(inner.slice(0, 600));
  const planFence = /^```\s*homand/i.test(s);
  if (planShaped || planFence) {
    return jsonStringField(inner, "final") || jsonStringField(inner, "message") || "";
  }
  return s.replace(/\n?```\s*homand[-_]?actions[\s\S]*$/i, "").trim();
}

function visibleStreamText(text) {
  const s = String(text || "");
  const t = s.replace(/^\s+/, "");
  if (!t) return "";
  if (t[0] === "{" || t[0] === "[") return "";
  if (/^```/.test(t)) {
    const nl = t.indexOf("\n");
    const head = (nl >= 0 ? t.slice(0, nl) : t).toLowerCase();
    if (/```\s*(homand|json)/.test(head)) {
      const body = nl >= 0 ? t.slice(nl + 1).replace(/^\s+/, "") : "";
      if (!body || body[0] === "{" || body[0] === "[") return "";
    }
  }
  const m = s.search(/```\s*homand[-_]?(?:actions|agent|plan)/i);
  return (m >= 0 ? s.slice(0, m) : s).trim();
}

function renderChatMessages(messages, pendingText) {
  const box = $("#chatMessages");
  if (!box) return;
  state.chatActions = [];
  if (!messages || !messages.length) {
    box.innerHTML = `<div class="chat-welcome"><b>HOMAND Copilot</b><br>Tell me what you want to do. Try: <i>"Hunt this website for vulnerabilities and check the apps on it: https://your-site.example"</i>.<br><br>In <b>Autopilot</b> mode I write a plan, research with web search and page reading, run the HOMAND tools myself (web hunt, app analysis, scans and more), read the real output, dig deeper into every finding, and keep trying until your goal is done. Confirmed vulnerabilities appear in the <b>Findings</b> panel below in real time - click one for the full explanation. I can also open apps, files, folders and links on this computer (PC Control). Press <b>Stop</b> at any time.<br><br>Turn Autopilot off to only chat and get advice with pre-filled tool settings. I use OpenCode Big Pickle first (through your installed opencode), then local Ollama and free cloud keys.</div>`;
  } else {
    box.innerHTML = messages.map((m) => {
      if (m.role === "user") {
        return `<div class="chat-msg user"><div class="chat-role">You</div>${esc(m.content)}</div>`;
      }
      return `<div class="chat-msg assistant"><div class="chat-role">HOMAND Copilot</div>
        <div class="report">${mdToHtml(cleanAssistantText(m.content || ""))}</div>${chatActionButtons(m.actions || [])}</div>`;
    }).join("");
  }
  if (pendingText) {
    box.insertAdjacentHTML("beforeend", `<div class="chat-msg assistant pending"><div class="chat-role">HOMAND Copilot</div>${esc(pendingText)}</div>`);
  }
  box.scrollTop = box.scrollHeight;
}

function setChatStatus(text, color) {
  const el = $("#chatStatus");
  if (!el) return;
  el.textContent = text || "";
  el.style.color = color || "";
}

async function loadChatSessions(selectedId) {
  try {
    const sessions = await api("/api/assistant/sessions");
    const sel = $("#chatSessions");
    if (!sel) return;
    const cur = selectedId || state.chatSessionId || "";
    sel.innerHTML = `<option value="">New chat</option>` + sessions.map((s) =>
      `<option value="${s.id}">${esc((s.title || "Chat").slice(0, 48))}${s.message_count ? " (" + s.message_count + ")" : ""}</option>`).join("");
    sel.value = cur ? String(cur) : "";
  } catch (e) { /* session list is optional */ }
}

async function openChatSession(id) {
  if (!id) { state.chatSessionId = null; $("#chatSessions").value = ""; renderChatMessages([]); await loadFindings(); return; }
  try {
    const s = await api(`/api/assistant/sessions/${id}`);
    state.chatSessionId = s.id;
    renderChatMessages(s.messages || []);
    $("#chatSessions").value = String(s.id);
    setChatStatus("");
    await loadFindings();
  } catch (e) { setChatStatus("Could not load chat: " + e.message, "var(--red)"); }
}

async function loadAssistant() {
  let sessions = [];
  try { sessions = await api("/api/assistant/sessions"); } catch (e) { sessions = []; }
  if (state.chatSkipLoad) {
    state.chatSkipLoad = false;
    await loadChatSessions(state.chatSessionId);
    return;
  }
  if (state.chatSending) return;
  if (state.chatSessionId && !sessions.some((s) => s.id === state.chatSessionId)) state.chatSessionId = null;
  if (!state.chatSessionId && sessions.length) state.chatSessionId = sessions[0].id;
  await loadChatSessions(state.chatSessionId);
  if (state.chatSending) return;
  if (state.chatSessionId) await openChatSession(state.chatSessionId);
  else renderChatMessages([]);
}

async function newChat() {
  state.chatSessionId = null;
  const sel = $("#chatSessions");
  if (sel) sel.value = "";
  renderChatMessages([]);
  setChatStatus("");
  state.chatFindings = [];
  renderFindings();
  loadFindings();
  const input = $("#chatInput");
  if (input) input.focus();
}

async function deleteChat() {
  const id = state.chatSessionId;
  if (!id) { newChat(); return; }
  if (!confirm("Delete this conversation?")) return;
  try {
    await api(`/api/assistant/sessions/${id}`, { method: "DELETE" });
    state.chatSessionId = null;
    await loadAssistant();
    if (!state.chatSessionId) renderChatMessages([]);
  } catch (e) { setChatStatus("Delete failed: " + e.message, "var(--red)"); }
}

async function sendChat(message, toolContext) {
  const text = (message || "").trim();
  if (!text || state.chatSending) return;
  state.chatSending = true;
  const sendBtn = $("#chatSend");
  if (sendBtn) sendBtn.disabled = true;
  const box = $("#chatMessages");
  if (!state.chatSessionId) {
    box.innerHTML = "";
    state.chatFindings = [];
    renderFindings();
  }
  const userEl = document.createElement("div");
  userEl.className = "chat-msg user";
  userEl.innerHTML = `<div class="chat-role">You</div>${esc(text)}`;
  box.appendChild(userEl);
  box.insertAdjacentHTML("beforeend", `<div id="chatPending" class="chat-msg assistant pending"><div class="chat-role">HOMAND Copilot</div><div class="report" id="chatStream"></div><div class="muted small" id="chatWorking">Thinking...</div></div>`);
  box.scrollTop = box.scrollHeight;
  setChatStatus("Waiting for the AI engine (OpenCode Big Pickle first, then local Ollama / free cloud)...");
  let gotFinal = false;
  try {
    const body = { message: text };
    if (state.chatSessionId) body.session_id = state.chatSessionId;
    if (toolContext) body.tool_context = toolContext;
    const r = await api("/api/assistant/chat/start", { method: "POST", body });
    state.chatSessionId = r.session_id;
    state.chatJob = r.job_id;
    let streamed = "";
    const onEvent = (ev) => {
      if (ev.type === "chat_delta") {
        streamed += ev.text || "";
        const streamEl = $("#chatStream");
        const visible = visibleStreamText(streamed);
        if (streamEl) streamEl.innerHTML = visible ? mdToHtml(visible) : "";
        const work = $("#chatWorking");
        if (work) work.textContent = visible ? "Writing..." : "Thinking...";
        box.scrollTop = box.scrollHeight;
      } else if (ev.type === "chat_final") {
        gotFinal = true;
        const pending = $("#chatPending");
        if (pending) {
          pending.classList.remove("pending");
          const who = ev.provider ? ` · ${esc(aiProviderLabel(ev.provider, ev.model))}` : "";
          pending.innerHTML = `<div class="chat-role">HOMAND Copilot${who}</div>
            <div class="report">${mdToHtml(cleanAssistantText(ev.reply || ""))}</div>${chatActionButtons(ev.actions || [])}`;
        }
        box.scrollTop = box.scrollHeight;
        if (ev.ai_available) {
          setChatStatus(ev.provider ? `Answered by ${aiProviderLabel(ev.provider, ev.model)}` : "", "var(--green)");
        } else {
          setChatStatus(ev.error ? "AI unavailable: " + ev.error : "AI unavailable - install or update OpenCode (Big Pickle), or configure another provider in Settings.", "var(--yellow)");
        }
        if (ev.provider) refreshAiStatus();
      }
    };
    connectStream(r.job_id, onEvent, async (status) => {
      state.chatJob = null;
      state.chatSending = false;
      if (sendBtn) sendBtn.disabled = false;
      if (!gotFinal) {
        const pending = $("#chatPending");
        if (pending) {
          pending.classList.remove("pending");
          const work = $("#chatWorking");
          if (work) work.textContent = status === "failed" ? "The AI request failed. Check the AI provider in Settings." : "";
        }
        if (status === "failed") setChatStatus("Request failed.", "var(--red)");
      }
      const sid = state.chatSessionId;
      await loadChatSessions(sid);
      if (sid && !state.chatSending) await openChatSession(sid);
    });
  } catch (e) {
    state.chatSending = false;
    if (sendBtn) sendBtn.disabled = false;
    const pending = $("#chatPending");
    if (pending) {
      pending.classList.remove("pending");
      pending.innerHTML = `<div class="chat-role">HOMAND Copilot</div><div class="muted">Error: ${esc(e.message)}</div>`;
    }
    setChatStatus("Request failed: " + e.message, "var(--red)");
  }
}

function setAgentBusy(busy) {
  state.chatSending = busy;
  const sendBtn = $("#chatSend");
  if (sendBtn) sendBtn.disabled = busy;
  const stopBtn = $("#chatStop");
  if (stopBtn) stopBtn.classList.toggle("hidden", !busy);
}

async function stopAgent() {
  const jid = state.chatAgentJob;
  if (!jid) return;
  setChatStatus("Stopping Autopilot...", "var(--yellow)");
  try { await api(`/api/jobs/${jid}/cancel`, { method: "POST" }); } catch (e) { /* ignore */ }
}

function submitChat(text, toolContext) {
  const autoEl = $("#chatAutoMode");
  const auto = autoEl && autoEl.checked;
  if (auto && !toolContext) return sendAgent(text);
  return sendChat(text, toolContext);
}

async function sendAgent(goal) {
  const text = (goal || "").trim();
  if (!text || state.chatSending) return;
  setAgentBusy(true);
  const box = $("#chatMessages");
  if (!state.chatSessionId) {
    box.innerHTML = "";
    state.chatFindings = [];
    renderFindings();
  }
  const userEl = document.createElement("div");
  userEl.className = "chat-msg user";
  userEl.innerHTML = `<div class="chat-role">You</div>${esc(text)}`;
  box.appendChild(userEl);
  box.insertAdjacentHTML("beforeend", `<div id="agentRun" class="chat-msg assistant pending"><div class="chat-role">HOMAND Copilot &middot; Autopilot</div><div id="agentPlan" class="agent-plan hidden"></div><div id="agentSteps" class="agent-steps"></div><div id="agentFinal" class="report"></div></div>`);
  box.scrollTop = box.scrollHeight;
  setChatStatus("Autopilot is planning...");
  let actCounter = 0;
  let liveFinal = "";
  let livePlan = [];
  let liveNotes = "";
  const renderPlan = () => {
    const el = $("#agentPlan");
    if (!el) return;
    if (!livePlan.length && !liveNotes) { el.classList.add("hidden"); return; }
    el.classList.remove("hidden");
    const items = livePlan.map((item) => {
      const raw = String(item || "");
      const done = /^\[[xX]\]/.test(raw);
      const text = raw.replace(/^\[[ xX]\]\s*/, "");
      return `<li class="${done ? "done" : ""}">${esc(text)}</li>`;
    }).join("");
    const notesHtml = liveNotes
      ? `<details class="agent-notes"><summary>Working memory</summary><pre>${esc(liveNotes)}</pre></details>` : "";
    el.innerHTML = (livePlan.length ? `<div class="agent-plan-title">Plan</div><ul class="agent-plan-list">${items}</ul>` : "") + notesHtml;
  };
  const stepsEl = () => $("#agentSteps");
  const scrollBox = () => { box.scrollTop = box.scrollHeight; };
  const dropThinking = (step) => {
    const th = document.getElementById("think-" + step);
    if (th) th.remove();
  };

  const onEvent = (ev) => {
    const host = stepsEl();
    if (!host) return;
    if (ev.type === "agent_plan") {
      livePlan = Array.isArray(ev.plan) ? ev.plan : [];
      renderPlan();
      scrollBox();
    } else if (ev.type === "agent_notes") {
      liveNotes = String(ev.notes || "");
      renderPlan();
      scrollBox();
    } else if (ev.type === "agent_thinking") {
      setChatStatus(`Autopilot step ${ev.step}: AI is planning the next step...`);
      if (!document.getElementById("think-" + ev.step)) {
        host.insertAdjacentHTML("beforeend",
          `<div class="agent-step muted small" id="think-${ev.step}"><span class="spinner small"></span> Step ${ev.step}: planning...</div>`);
      }
      scrollBox();
    } else if (ev.type === "agent_delta") {
      if (ev.reset) liveFinal = "";
      liveFinal += ev.text || "";
      const fin = $("#agentFinal");
      const shown = visibleStreamText(liveFinal);
      if (fin) fin.innerHTML = shown ? mdToHtml(shown) : "";
      scrollBox();
    } else if (ev.type === "agent_step") {
      dropThinking(ev.step);
      const msg = ev.message || (ev.thought ? ev.thought.slice(0, 140) : "Planning...");
      setChatStatus(`Autopilot step ${ev.step}: ${msg}`);
      host.insertAdjacentHTML("beforeend",
        `<div class="agent-step"><div class="agent-step-head"><span class="agent-step-num">Step ${ev.step}</span>${esc(msg)}</div>` +
        (ev.thought && ev.thought !== ev.message ? `<div class="muted small agent-thought">${esc(ev.thought)}</div>` : "") +
        `</div>`);
      scrollBox();
    } else if (ev.type === "agent_action_start") {
      dropThinking(ev.step);
      actCounter += 1;
      host.insertAdjacentHTML("beforeend",
        `<div class="agent-action" data-act="${actCounter}" data-tool="${esc(ev.tool || "")}">` +
        `<div class="agent-action-head"><span class="spinner small"></span><b>${esc(ev.label || ev.tool)}</b> <span class="muted small">${esc(ev.tool || "")}</span></div>` +
        `<pre class="agent-params">${esc(JSON.stringify(ev.params || {}, null, 2))}</pre>` +
        `<pre class="agent-output hidden"></pre></div>`);
      setChatStatus(`Autopilot step ${ev.step}: running ${ev.tool}...`);
      scrollBox();
    } else if (ev.type === "agent_action_end") {
      const cards = $$("#agentSteps .agent-action");
      let card = null;
      for (let i = cards.length - 1; i >= 0; i--) {
        if (cards[i].dataset.tool === (ev.tool || "") && !cards[i].dataset.done) { card = cards[i]; break; }
      }
      if (!card && cards.length) card = cards[cards.length - 1];
      if (card) {
        card.dataset.done = "1";
        const spin = card.querySelector(".spinner");
        if (spin) { spin.classList.remove("spinner", "small"); }
        const head = card.querySelector(".agent-action-head");
        if (head) head.insertAdjacentHTML("beforeend", ` <span class="badge ${ev.status === "completed" ? "ok" : "warn"}">${esc(ev.status || "completed")}</span>`);
        const out = card.querySelector(".agent-output");
        if (out) {
          out.textContent = String(ev.output || "(no output)").slice(0, 6000);
          out.classList.remove("hidden");
          out.classList.add("open");
        }
      }
      setChatStatus(`Autopilot step ${ev.step}: ${ev.tool} finished (${ev.status || "completed"})`);
      scrollBox();
    } else if (ev.type === "finding") {
      addFinding(ev.finding);
      if (ev.finding) setChatStatus(`New ${ev.finding.severity} finding: ${ev.finding.title}`);
      scrollBox();
    } else if (ev.type === "task_log") {
      const openCards = $$("#agentSteps .agent-action").filter((c) => !c.dataset.done);
      const card = openCards[openCards.length - 1];
      if (card) {
        let live = card.querySelector(".agent-live");
        if (!live) {
          live = document.createElement("pre");
          live.className = "agent-live";
          card.insertBefore(live, card.querySelector(".agent-output"));
        }
        live.textContent = (live.textContent + String(ev.text || "")).slice(-1400);
        scrollBox();
      }
    } else if (ev.type === "agent_final") {
      liveFinal = "";
      const fin = $("#agentFinal");
      if (fin) fin.innerHTML = mdToHtml(cleanAssistantText(ev.reply || ""));
      const run = $("#agentRun");
      if (run) run.classList.remove("pending");
      setChatStatus(ev.status === "cancelled" ? "Autopilot stopped." : "Autopilot finished.", ev.status === "cancelled" ? "var(--yellow)" : "var(--green)");
      scrollBox();
    }
  };

  try {
    const body = { goal: text };
    if (state.chatSessionId) body.session_id = state.chatSessionId;
    const ms = parseInt(($("#agentMaxSteps") || {}).value || "0", 10);
    if (!Number.isNaN(ms)) body.max_steps = Math.max(0, Math.min(500, ms));
    const r = await api("/api/assistant/autopilot", { method: "POST", body });
    state.chatSessionId = r.session_id;
    state.chatAgentJob = r.job_id;
    await loadChatSessions(state.chatSessionId);
    connectStream(r.job_id, onEvent, async (status) => {
      state.chatAgentJob = null;
      setAgentBusy(false);
      if (status === "failed" && !($("#agentFinal") || {}).innerHTML) {
        setChatStatus("Autopilot failed.", "var(--red)");
      }
      const sid = state.chatSessionId;
      await loadChatSessions(sid);
      if (sid && !state.chatSending) await openChatSession(sid);
    });
  } catch (e) {
    state.chatAgentJob = null;
    setAgentBusy(false);
    const fin = $("#agentFinal");
    if (fin) fin.innerHTML = `<div class="muted">Error: ${esc(e.message)}</div>`;
    const run = $("#agentRun");
    if (run) run.classList.remove("pending");
    setChatStatus("Autopilot failed: " + e.message, "var(--red)");
  }
}

/* ---------------- findings (live + detail modal) ---------------- */
const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

function findingCardHtml(f) {
  const sev = String(f.severity || "info").toLowerCase();
  return `<button type="button" class="finding-card sev-${esc(sev)}" data-fid="${f.id}">
    <span class="sev-badge sev-${esc(sev)}">${esc(sev)}</span>
    <span class="finding-title">${esc(f.title || "Finding")}</span>
    <span class="finding-loc">${esc(String(f.location || f.target || "").slice(0, 90))}</span>
  </button>`;
}

function renderFindings() {
  const box = $("#findingsList");
  if (!box) return;
  const items = (state.chatFindings || []).slice().sort((a, b) =>
    ((SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9)) || ((a.id || 0) - (b.id || 0)));
  const cnt = $("#findingsCount");
  if (cnt) cnt.textContent = items.length ? `(${items.length})` : "";
  if (!items.length) {
    box.innerHTML = `<div class="muted small">No findings yet. Run the Autopilot on an authorized website or app - confirmed vulnerabilities appear here in real time.</div>`;
    return;
  }
  box.innerHTML = items.map(findingCardHtml).join("");
  box.querySelectorAll(".finding-card").forEach((el) => {
    el.onclick = () => openFinding(parseInt(el.dataset.fid, 10));
  });
}

function addFinding(f) {
  if (!f || !f.id) return;
  const i = state.chatFindings.findIndex((x) => x.id === f.id);
  if (i >= 0) state.chatFindings[i] = f; else state.chatFindings.push(f);
  renderFindings();
}

async function loadFindings() {
  try {
    const q = state.chatSessionId ? `session_id=${state.chatSessionId}` : "session_id=none";
    state.chatFindings = await api(`/api/findings?${q}&limit=300`);
  } catch (e) { state.chatFindings = []; }
  renderFindings();
}

function findingSection(title, md) {
  if (!md) return "";
  return `<div class="finding-section"><h4>${esc(title)}</h4><div class="report">${mdToHtml(md)}</div></div>`;
}

function openFindingModal(f) {
  state.findingCurrent = f;
  const body = $("#findingBody");
  if (!body) return;
  const sev = String(f.severity || "info").toLowerCase();
  body.innerHTML = `
    <div class="finding-head"><span class="sev-badge sev-${esc(sev)}">${esc(sev)}</span><h3 class="finding-modal-title">${esc(f.title || "")}</h3></div>
    <div class="finding-meta">
      <span><b>Severity:</b> ${esc(sev.toUpperCase())}</span>
      ${f.cwe ? `<span><b>CWE:</b> ${esc(f.cwe)}</span>` : ""}
      ${f.cvss ? `<span><b>CVSS:</b> ${esc(f.cvss)}</span>` : ""}
      ${f.category ? `<span><b>Category:</b> ${esc(f.category)}</span>` : ""}
      ${f.tool ? `<span><b>Found by:</b> ${esc(f.tool)}</span>` : ""}
    </div>
    <div class="finding-meta">
      ${f.target ? `<span><b>Target:</b> ${esc(f.target)}</span>` : ""}
      ${f.location ? `<span><b>Location:</b> <code>${esc(f.location)}</code></span>` : ""}
    </div>
    ${findingSection("What is it?", f.description || "No description recorded.")}
    ${f.evidence ? `<div class="finding-section"><h4>Evidence</h4><pre class="terminal short">${esc(f.evidence)}</pre></div>` : ""}
    ${findingSection("How to use it (reproduce / verify)", f.how_to_use || "No verification steps recorded.")}
    ${findingSection("What a hacker can do with this", f.impact || "No impact recorded.")}
    ${findingSection("How to fix it", f.remediation || "No remediation recorded.")}
    <div class="finding-section">
      <div class="row-between"><h4>AI deep explanation</h4><button class="btn ghost" id="findingExplain">${f.ai_explain ? "Re-run AI explanation" : "Explain with AI"}</button></div>
      <div id="findingExplainOut">${f.ai_explain ? `<div class="report">${mdToHtml(f.ai_explain)}</div>` : `<div class="muted small">Ask the AI to explain this finding for your exact target: what it is, how to verify it, attack scenarios and the fix.</div>`}</div>
    </div>`;
  $("#findingModal").classList.remove("hidden");
  const box = body.closest(".modal-box");
  if (box) box.scrollTop = 0;
  const btn = $("#findingExplain");
  if (btn) btn.onclick = () => explainFinding(f.id);
}

async function openFinding(fid) {
  let f = (state.chatFindings || []).find((x) => x.id === fid);
  if (!f) {
    try { f = await api(`/api/findings/${fid}`); } catch (e) { return; }
  }
  openFindingModal(f);
}

function closeFinding() {
  const m = $("#findingModal");
  if (m) m.classList.add("hidden");
  state.findingCurrent = null;
}

async function explainFinding(fid) {
  const out = $("#findingExplainOut");
  const btn = $("#findingExplain");
  if (btn) btn.disabled = true;
  if (out) out.innerHTML = `<div class="muted small"><span class="spinner small"></span> AI is reading the finding...</div>`;
  try {
    const r = await api(`/api/findings/${fid}/explain`, { method: "POST", body: {} });
    const f = (state.chatFindings || []).find((x) => x.id === fid);
    if (f) f.ai_explain = r.explain;
    if (out) out.innerHTML = `<div class="report">${mdToHtml(r.explain || "")}</div>`;
  } catch (e) {
    if (out) out.innerHTML = `<div class="muted" style="color:var(--yellow)">${esc(e.message)}</div>`;
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function analyzeCurrentRun() {
  const info = state.lastToolRun;
  const out = ($("#runOutput").textContent || "").trim();
  if (!info || !out) return;
  closeRunWindow();
  state.chatSkipLoad = true;
  state.chatSessionId = null;
  switchTab("assistant");
  await newChat();
  const msg = `Analyze the result of this ${info.tool.toUpperCase()} run for an authorized security engagement. Explain what the output means, list the key findings, assess the risk, and give the exact next steps (including which HOMAND tool to use next).`;
  const excerpt = out.length > 8000 ? out.slice(0, 8000) : out;
  sendChat(msg, { tool: info.tool, params: info.params || {}, output: excerpt });
}

/* ---------------- settings ---------------- */
function aiProviderLabel(provider, model) {
  if (!provider) return "";
  if (provider === "opencode") {
    const m = model || "opencode/big-pickle";
    return /big[-_ ]?(pickle|packle)/i.test(m) ? "Big Pickle (OpenCode)" : `${m} (OpenCode)`;
  }
  if (provider === "ollama") return `Ollama (${model || "local"})`;
  return `${provider}${model ? " (" + model + ")" : ""}`;
}

async function loadSettings() {
  const s = await api("/api/settings");
  $("#setProvider").value = s.ai_provider || "opencode";
  if ($("#setOpencodeModel")) $("#setOpencodeModel").value = s.opencode_model || "opencode/big-pickle";
  if ($("#setOpencodePath")) $("#setOpencodePath").value = s.opencode_path || "";
  $("#setGemini").value = s.gemini_api_key || "";
  $("#setModel").value = s.gemini_model || "";
  $("#setGroq").value = s.groq_api_key || "";
  $("#setGroqModel").value = s.groq_model || "";
  $("#setOr").value = s.openrouter_api_key || "";
  $("#setOrModel").value = s.openrouter_model || "";
  $("#setDs").value = s.deepseek_api_key || "";
  $("#setDsModel").value = s.deepseek_model || "";
  $("#setOllamaUrl").value = s.ollama_base_url || "http://127.0.0.1:11434";
  $("#setOllamaModel").value = s.ollama_model || "";
  $("#setHibp").value = s.hibp_api_key || "";
  $("#setLiCookie").value = s.linkedin_cookie || "";
  $("#setCountry").value = s.phone_default_country || "";
  $("#setTimeout").value = s.http_timeout || 12;
  $("#setThreads").value = s.max_threads || 24;
  const pcToggle = $("#setPcControl");
  if (pcToggle) pcToggle.checked = s.pc_control_enabled !== false;
  try {
    const c = await api("/api/consent");
    $("#legalName").value = c.legal_name || "";
    $("#gateName").value = c.legal_name || "";
  } catch (e) {}
  refreshAiStatus();
  refreshLocalAiStatus();
  refreshOpencodeStatus();
}

async function saveSettings() {
  try {
    const body = {
      ai_provider: $("#setProvider").value,
      opencode_model: ($("#setOpencodeModel") ? $("#setOpencodeModel").value.trim() : "") || "opencode/big-pickle",
      opencode_path: $("#setOpencodePath") ? $("#setOpencodePath").value.trim() : "",
      gemini_api_key: $("#setGemini").value.trim(),
      gemini_model: $("#setModel").value.trim(),
      groq_api_key: $("#setGroq").value.trim(),
      groq_model: $("#setGroqModel").value.trim(),
      openrouter_api_key: $("#setOr").value.trim(),
      openrouter_model: $("#setOrModel").value.trim(),
      deepseek_api_key: $("#setDs").value.trim(),
      deepseek_model: $("#setDsModel").value.trim(),
      ollama_base_url: $("#setOllamaUrl").value.trim(),
      ollama_model: $("#setOllamaModel").value.trim(),
      hibp_api_key: $("#setHibp").value.trim(),
      linkedin_cookie: $("#setLiCookie").value.trim(),
      phone_default_country: $("#setCountry").value.trim().toUpperCase(),
      http_timeout: parseInt($("#setTimeout").value, 10),
      max_threads: parseInt($("#setThreads").value, 10),
      pc_control_enabled: !!($("#setPcControl") || {}).checked,
    };
    const r = await api("/api/settings", { method: "POST", body });
    if (r.ai_error) {
      $("#setStatus").textContent = "Settings saved. AI API reports: " + r.ai_error;
      $("#setStatus").style.color = "var(--red)";
    } else {
      $("#setStatus").textContent = r.model_available ? "Settings saved. AI engine is ONLINE. Press Test AI connection to check a real answer." : "Settings saved. AI unavailable - check OpenCode or your API key.";
      $("#setStatus").style.color = r.model_available ? "var(--green)" : "var(--yellow)";
    }
    const ts = $("#testAiStatus");
    if (ts) ts.textContent = "";
    refreshAiStatus();
    refreshLocalAiStatus();
    refreshOpencodeStatus(true);
  } catch (e) { $("#setStatus").textContent = "Error: " + e.message; }
}

async function refreshAiStatus() {
  const el = $("#aiStatus");
  if (!el) return;
  try {
    const s = await api("/api/settings");
    const used = s.ai_used;
    const ocReady = !!(s.opencode && s.opencode.found);
    if (s.ai_error) {
      el.innerHTML = `<span class="dot red"></span>AI: error (check Settings)`;
      el.title = s.ai_error;
    } else if (used && used.provider) {
      el.innerHTML = `<span class="dot green"></span>AI: ${esc(aiProviderLabel(used.provider, used.model))}`;
      el.title = "Last successful AI call used this provider";
    } else if (ocReady || (s.local_ai && s.local_ai.up) || s.gemini_api_key || s.groq_api_key || s.openrouter_api_key || s.deepseek_api_key) {
      el.innerHTML = `<span class="dot yellow"></span>AI: ready, not used yet`;
      el.title = ocReady ? "OpenCode found. Press Test AI connection in Settings to check a real answer." : "";
    } else {
      el.innerHTML = `<span class="dot gray"></span>AI offline (no OpenCode, local AI or key)`;
    }
  } catch (e) { el.innerHTML = `<span class="dot gray"></span>AI offline`; }
}

async function refreshOpencodeStatus(refresh) {
  const el = $("#opencodeStatus");
  if (!el) return;
  try {
    const s = await api("/api/settings" + (refresh ? "?refresh=1" : ""));
    const oc = s.opencode || {};
    const model = oc.model || s.opencode_model || "opencode/big-pickle";
    if (oc.found) {
      const ver = oc.version ? ` version ${esc(oc.version)}` : "";
      const old = oc.major && oc.major < 2
        ? ` <b style="color:var(--yellow)">This is OpenCode 1; the free Big Pickle model needs OpenCode 2. In a terminal run <code>opencode upgrade --major</code>.</b>`
        : "";
      const err = oc.error ? ` <span style="color:var(--red)">(${esc(oc.error)})</span>` : "";
      el.innerHTML = `<span class="dot green" style="display:inline-block;margin-right:6px"></span>OpenCode found${ver}: <code>${esc(oc.path)}</code> · model <code>${esc(model)}</code>${old}${err}`;
    } else {
      el.innerHTML = `<span class="dot red" style="display:inline-block;margin-right:6px"></span>OpenCode was not found on this PC. Install OpenCode 2 from <code>opencode.ai</code>, or paste the full path to <code>opencode.exe</code> / <code>opencode.cmd</code> above. HOMAND will use the next provider until then.`;
    }
  } catch (e) { el.textContent = ""; }
}

async function testAiConnection() {
  const btn = $("#testAiBtn");
  const st = $("#testAiStatus");
  if (!st) return;
  if (btn) btn.disabled = true;
  st.style.color = "";
  st.textContent = "Testing the AI engine with a real request... this can take up to a minute.";
  try {
    const r = await api("/api/ai/test", { method: "POST", body: {} });
    if (r.ok) {
      st.style.color = "var(--green)";
      st.innerHTML = `Working: ${esc(aiProviderLabel(r.provider, r.model))} answered "${esc(r.reply || "OK")}".`;
    } else {
      st.style.color = "var(--red)";
      st.textContent = "Failed: " + (r.error || "no answer");
    }
  } catch (e) {
    st.style.color = "var(--red)";
    st.textContent = "Failed: " + e.message;
  } finally {
    if (btn) btn.disabled = false;
    refreshAiStatus();
  }
}

async function refreshLocalAiStatus() {
  const el = $("#localAiStatus");
  if (!el) return;
  try {
    const s = await api("/api/settings");
    const loc = s.local_ai || {};
    if (loc.up) {
      el.innerHTML = `<span class="dot green" style="display:inline-block;margin-right:6px"></span>Local AI is running. Models: ${esc((loc.models || []).join(", ") || "none pulled yet - run ollama pull qwen2.5:7b")}`;
    } else {
      el.innerHTML = `<span class="dot gray" style="display:inline-block;margin-right:6px"></span>Local AI is not reachable. Start Ollama (<code>ollama serve</code>) and pull a model (<code>ollama pull qwen2.5:7b</code>).`;
    }
  } catch (e) { el.textContent = ""; }
}

/* ---------------- boot ---------------- */
function wireEvents() {
  $$(".nav-item").forEach((b) => b.addEventListener("click", () => switchTab(b.dataset.tab)));
  $("#idStart").addEventListener("click", startIdentity);
  $("#idQuery").addEventListener("keydown", (e) => { if (e.key === "Enter") startIdentity(); });
  $("#idPhotoBtn").addEventListener("click", () => $("#idPhoto").click());
  $("#idPhoto").addEventListener("change", onPhotoPicked);
  $("#idPhotoPreview").addEventListener("click", clearPhoto);
  $("#selectAll").addEventListener("click", selectAllCandidates);
  $("#selectTopGroup").addEventListener("click", selectTopGroup);
  $("#idConfirm").addEventListener("click", confirmDeepDive);
  $("#modalClose").addEventListener("click", closeToolModal);
  $("#toolModal").addEventListener("click", (e) => { if (e.target.id === "toolModal") closeToolModal(); });
  $("#runCancel").addEventListener("click", cancelTool);
  $("#runEnd").addEventListener("click", cancelTool);
  $("#runClose").addEventListener("click", closeRunWindow);
  $("#toolRunModal").addEventListener("click", (e) => { if (e.target.id === "toolRunModal") closeRunWindow(); });
  $("#runCopy").addEventListener("click", () => {
    const text = $("#runOutput").textContent;
    if (navigator.clipboard) navigator.clipboard.writeText(text).then(() => toast("Copied"));
  });
  const _tc = $("#toolCancel");
  if (_tc) _tc.addEventListener("click", cancelTool);
  const _tx = $("#toolClose");
  if (_tx) _tx.addEventListener("click", closeRunWindow);
  $("#setSave").addEventListener("click", saveSettings);
  const testAiBtn = $("#testAiBtn");
  if (testAiBtn) testAiBtn.addEventListener("click", testAiConnection);
  const chatSendBtn = $("#chatSend");
  if (chatSendBtn) chatSendBtn.addEventListener("click", () => {
    const input = $("#chatInput");
    const v = input.value;
    if (!v.trim()) return;
    input.value = "";
    submitChat(v);
  });
  const chatStopBtn = $("#chatStop");
  if (chatStopBtn) chatStopBtn.addEventListener("click", stopAgent);
  const chatInputEl = $("#chatInput");
  if (chatInputEl) chatInputEl.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); $("#chatSend").click(); }
  });
  const chatNewBtn = $("#chatNew");
  if (chatNewBtn) chatNewBtn.addEventListener("click", newChat);
  const chatDeleteBtn = $("#chatDelete");
  if (chatDeleteBtn) chatDeleteBtn.addEventListener("click", deleteChat);
  const chatSessionsSel = $("#chatSessions");
  if (chatSessionsSel) chatSessionsSel.addEventListener("change", (e) => {
    const id = e.target.value ? parseInt(e.target.value, 10) : 0;
    openChatSession(id);
  });
  $$("#chatQuick .chip").forEach((b) => b.addEventListener("click", () => submitChat(b.dataset.prompt)));
  const runAnalyzeBtn = $("#runAnalyze");
  if (runAnalyzeBtn) runAnalyzeBtn.addEventListener("click", analyzeCurrentRun);
  $("#acceptConsent").addEventListener("click", acceptConsent);
  $("#revokeConsent").addEventListener("click", revokeConsent);
  $("#gateAccept").addEventListener("click", acceptConsent);
  $("#gateName").addEventListener("keydown", (e) => { if (e.key === "Enter") acceptConsent(); });
  $("#wlUploadBtn").addEventListener("click", () => $("#wlUpload").click());
  $("#wlUpload").addEventListener("change", (e) => { if (e.target.files[0]) uploadWl(e.target.files[0]); e.target.value = ""; });
  $("#wlRefresh").addEventListener("click", loadWordlists);
  $("#evRefresh").addEventListener("click", loadEvidence);
  $("#evDeleteAll").addEventListener("click", deleteAllScans);
  initPickerModal();
  const fClose = $("#findingClose");
  if (fClose) fClose.addEventListener("click", closeFinding);
  const fModal = $("#findingModal");
  if (fModal) fModal.addEventListener("click", (e) => { if (e.target.id === "findingModal") closeFinding(); });
}

async function boot() {
  wireEvents();
  connectEvents();
  refreshAiStatus();
  await checkConsent();
  await loadDashboard();
  loadActiveJobs();
  loadEvidence();
}

document.addEventListener("DOMContentLoaded", boot);
