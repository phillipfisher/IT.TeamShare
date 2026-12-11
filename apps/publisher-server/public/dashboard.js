/* global document, fetch, setInterval */
// TeamShare Publisher dashboard. No build step; the DOM is built with textContent only (no HTML
// injection). Mutations send the double-submit CSRF token obtained from /api/session.

let csrf = "";
let isAdmin = false;

const $ = (id) => document.getElementById(id);
const fmtBytes = (n) => {
  if (n === null || n === undefined) return "n/a";
  const u = ["B", "KiB", "MiB", "GiB", "TiB"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) {
    n /= 1024;
    i++;
  }
  return `${n.toFixed(i ? 1 : 0)} ${u[i]}`;
};
const fmtTime = (s) =>
  s
    ? new Intl.DateTimeFormat(undefined, { dateStyle: "short", timeStyle: "short" }).format(
        new Date(s * 1000),
      )
    : "";

async function api(method, path, body) {
  const init = { method, credentials: "same-origin", headers: {} };
  if (method !== "GET") init.headers["x-csrf-token"] = csrf;
  if (body !== undefined) {
    init.headers["content-type"] = "application/json";
    init.body = JSON.stringify(body);
  }
  const res = await fetch(path, init);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function cell(tr, text) {
  const td = document.createElement("td");
  td.textContent = text;
  tr.appendChild(td);
  return td;
}

function button(td, label, onClick) {
  const b = document.createElement("button");
  b.type = "button";
  b.textContent = label;
  b.addEventListener("click", onClick);
  td.appendChild(b);
}

function slider(id, value) {
  const input = $(id);
  const out = $(`${id}Out`);
  input.value = String(value);
  out.textContent = String(value);
  input.oninput = () => (out.textContent = input.value);
}

async function refresh() {
  const d = await api("GET", "/api/dashboard");
  const warn = $("warnings");
  warn.replaceChildren();
  const all = [...d.warnings];
  for (const p of d.publications)
    for (const w of p.warnings) all.push(`${p.title || p.publication}: ${w}`);
  if (all.length === 0) {
    const li = document.createElement("li");
    li.textContent = "None";
    warn.appendChild(li);
  }
  for (const w of all) {
    const li = document.createElement("li");
    li.className = "warn";
    li.textContent = w;
    warn.appendChild(li);
  }

  const m = $("metrics");
  m.replaceChildren();
  const metric = (k, v) => {
    const dt = document.createElement("dt");
    dt.textContent = k;
    const dd = document.createElement("dd");
    dd.textContent = v;
    m.append(dt, dd);
  };
  metric("Storage used", `${fmtBytes(d.storage.usedBytes)} of ${fmtBytes(d.storage.quotaBytes)}`);
  metric("Disk free", fmtBytes(d.storage.diskFreeBytes));
  metric("Catalog sequence", String(d.catalogSeq));
  metric("Verified agents", String(d.agents));
  metric(
    "Jobs",
    Object.entries(d.jobs)
      .map(([k, v]) => `${k}: ${v}`)
      .join(", ") || "none",
  );
  if (d.seeding) {
    metric("Seeding connections", String(d.seeding.connections));
    metric("Seeded to agents", fmtBytes(d.seeding.bytesServed));
  }

  const pubs = $("pubs");
  pubs.replaceChildren();
  for (const p of d.publications) {
    const tr = document.createElement("tr");
    cell(tr, p.title || p.publication);
    cell(tr, `${p.kind}${p.private ? " (private)" : ""}`);
    cell(
      tr,
      p.released
        ? "released"
        : p.release === "scheduled"
          ? `scheduled ${fmtTime(p.publishAt)}`
          : p.release,
    );
    cell(tr, p.serverCopy.complete ? `verified ${fmtTime(p.serverCopy.verifiedAt)}` : "MISSING");
    cell(tr, `${p.verifiedReplicas} / ${d.settings.minReplicas}`);
    cell(tr, p.warnings.join(", "));
    const act = cell(tr, "");
    if (isAdmin)
      button(act, "Delete", async () => {
        if (!globalThis.confirm(`Delete ${p.title || p.publication}? Agents will remove it.`))
          return;
        await api("POST", `/api/publications/${p.publication}/tombstone`).catch((e) =>
          globalThis.alert(e.message),
        );
        void refresh();
      });
    pubs.appendChild(tr);
  }

  const { jobs } = await api("GET", "/api/jobs");
  const jt = $("jobs");
  jt.replaceChildren();
  for (const j of jobs) {
    const tr = document.createElement("tr");
    cell(tr, j.spec.title);
    cell(tr, j.status);
    cell(tr, j.stage);
    cell(tr, `${Math.round(j.progress * 100)}%`);
    cell(tr, j.error || "");
    const act = cell(tr, "");
    if (["queued", "running", "waiting"].includes(j.status))
      button(act, "Cancel", async () => {
        await api("POST", `/api/jobs/${j.id}/cancel`).catch((e) => globalThis.alert(e.message));
        void refresh();
      });
    jt.appendChild(tr);
  }
}

async function main() {
  let s;
  try {
    s = await api("GET", "/api/session");
  } catch {
    $("user").textContent = "Not signed in.";
    $("login").hidden = false;
    return;
  }
  csrf = s.csrf;
  isAdmin = s.isAdmin;
  $("user").textContent = `${s.user.display} (${s.user.roles.join(", ") || "no roles"})`;
  if (!s.canPublish) {
    $("login").hidden = false;
    return;
  }
  const pol = await api("GET", "/api/policy");
  slider("minReplicas", pol.replication.minReplicas);
  slider("maxExtra", pol.replication.maxExtraReplicas);
  slider("recentDays", pol.replication.recentWindowDays);
  $("savePolicy").disabled = !isAdmin;
  $("policy").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    try {
      await api("PUT", "/api/policy", {
        replication: {
          minReplicas: Number($("minReplicas").value),
          maxExtraReplicas: Number($("maxExtra").value),
          recentWindowDays: Number($("recentDays").value),
        },
      });
      $("policyStatus").textContent = "Saved";
    } catch (e) {
      $("policyStatus").textContent = e.message;
    }
  });
  await refresh();
  setInterval(() => void refresh().catch(() => undefined), 5000);
}

void main();
