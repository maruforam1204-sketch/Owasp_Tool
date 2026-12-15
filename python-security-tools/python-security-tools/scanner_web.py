"""
OWASP Top 10 Scanner - web dashboard
====================================
A local website around `owasp_top10_scanner.Scanner`.

    python scanner_web.py            # then open http://127.0.0.1:5000

It gives you the whole scanner in a browser:

* enter a target URL and scan it (with a permission checkbox),
* live crawl/scan progress,
* severity dashboard (High / Medium / Low / Info) and OWASP category coverage,
* filterable findings table with the evidence and the fix for each one,
* JSON download and a printable report page,
* history of the scans run in this session.

The site is built with the Python standard library only, so the project still
depends on just `requests` + `beautifulsoup4`. It listens on 127.0.0.1, never
on a public interface.

Only scan websites you own or have written permission to test.
"""

import argparse
import html
import json
import secrets
import threading
import webbrowser
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from owasp_top10_scanner import OWASP_NAMES, Scanner, is_local

MAX_JOBS = 30
MAX_BODY = 64 * 1024

# ---------------------------------------------------------------------------
# Scan jobs (in memory, one process)
# ---------------------------------------------------------------------------

JOBS = {}
JOBS_LOCK = threading.Lock()


def _prune_jobs():
    """Keep the memory bounded: drop the oldest finished scans."""
    with JOBS_LOCK:
        if len(JOBS) <= MAX_JOBS:
            return
        finished = sorted(
            (job["started"], job_id)
            for job_id, job in JOBS.items()
            if job["status"] != "running"
        )
        for _, job_id in finished[: len(JOBS) - MAX_JOBS]:
            JOBS.pop(job_id, None)


def _run_scan(job):
    def progress(percent, message):
        with JOBS_LOCK:
            job["progress"] = percent
            job["message"] = message

    try:
        scanner = Scanner(
            job["target"],
            max_pages=job["max_pages"],
            timeout=job["timeout"],
            progress=progress,
        )
        report = scanner.scan()
        with JOBS_LOCK:
            job["report"] = report
            job["status"] = "done"
            job["progress"] = 100
            job["message"] = f"Done - {len(report['findings'])} finding(s)"
    except Exception as error:  # never let a scan kill the server
        with JOBS_LOCK:
            job["status"] = "error"
            job["error"] = f"{type(error).__name__}: {error}"
            job["message"] = "Scan failed"


def start_scan(url, max_pages, timeout):
    job_id = secrets.token_hex(4)
    job = {
        "id": job_id,
        "target": url if "://" in url else "http://" + url,
        "status": "running",
        "progress": 0,
        "message": "Queued",
        "started": datetime.now().isoformat(timespec="seconds"),
        "max_pages": max_pages,
        "timeout": timeout,
        "report": None,
        "error": None,
    }
    with JOBS_LOCK:
        JOBS[job_id] = job

    _prune_jobs()
    threading.Thread(target=_run_scan, args=(job,), daemon=True).start()
    return job_id


def public_job(job, include_report=False):
    """The JSON the browser is allowed to see for one job."""
    data = {
        "id": job["id"],
        "target": job["target"],
        "status": job["status"],
        "progress": job["progress"],
        "message": job["message"],
        "started": job["started"],
        "error": job["error"],
        "total": len(job["report"]["findings"]) if job["report"] else 0,
        "counts": job["report"]["counts"] if job["report"] else None,
    }
    if include_report:
        data["report"] = job["report"]
    return data


# ---------------------------------------------------------------------------
# Dashboard page
# ---------------------------------------------------------------------------

DASHBOARD = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>OWASP Top 10 Scanner</title>
<style>
  :root {
    --bg: #0b1220; --panel: #121c2e; --panel-2: #0f1727; --line: #1f2d45;
    --text: #e6edf7; --muted: #8ca0bd; --accent: #38d39f;
    --high: #ff5c6c; --medium: #ffb020; --low: #58a6ff; --info: #8b98ad;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; background: var(--bg); color: var(--text);
    font: 15px/1.5 -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  }
  a { color: var(--accent); }
  .hidden { display: none !important; }
  .topbar {
    display: flex; justify-content: space-between; align-items: center;
    padding: 18px 28px; border-bottom: 1px solid var(--line); background: #0d1626;
  }
  .brand { display: flex; gap: 14px; align-items: center; }
  .logo {
    width: 40px; height: 40px; border-radius: 10px; display: grid; place-items: center;
    background: linear-gradient(135deg, #1f6f5c, #38d39f); color: #04231a;
    font-size: 22px; font-weight: 700;
  }
  h1 { font-size: 17px; margin: 0; letter-spacing: .2px; }
  .brand p { margin: 2px 0 0; font-size: 12px; color: var(--muted); }
  .badge-local {
    font-size: 12px; color: var(--muted); border: 1px solid var(--line);
    padding: 6px 10px; border-radius: 999px; background: var(--panel-2);
  }
  .layout {
    display: grid; grid-template-columns: minmax(0, 1fr) 310px;
    gap: 20px; max-width: 1240px; margin: 24px auto; padding: 0 24px;
  }
  @media (max-width: 900px) { .layout { grid-template-columns: 1fr; } }
  .card {
    background: var(--panel); border: 1px solid var(--line); border-radius: 14px;
    padding: 18px; margin-bottom: 18px;
  }
  .card h2 { font-size: 13px; text-transform: uppercase; letter-spacing: .8px;
    color: var(--muted); margin: 0 0 14px; }
  label.field { display: block; font-size: 12px; color: var(--muted); margin-bottom: 6px; }
  .row { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
  input[type=text], input[type=number], #search {
    background: var(--panel-2); border: 1px solid var(--line); color: var(--text);
    border-radius: 9px; padding: 11px 12px; font-size: 14px; outline: none;
  }
  input[type=text]:focus, input[type=number]:focus, #search:focus {
    border-color: var(--accent); box-shadow: 0 0 0 3px rgba(56,211,159,.12);
  }
  #target { flex: 1; min-width: 240px; }
  .opts { margin-top: 12px; }
  .opts label { font-size: 12px; color: var(--muted); display: flex; gap: 6px; align-items: center; }
  .opts input[type=number] { width: 76px; padding: 7px 9px; }
  .check { margin-left: auto; }
  .check input { accent-color: var(--accent); }
  .btn {
    border: 0; border-radius: 9px; padding: 11px 20px; font-size: 14px; font-weight: 600;
    background: var(--accent); color: #04231a; cursor: pointer; text-decoration: none;
    display: inline-block;
  }
  .btn:disabled { opacity: .55; cursor: progress; }
  .btn.ghost {
    background: transparent; color: var(--text); border: 1px solid var(--line); font-weight: 500;
  }
  .error { color: #ffb3ba; background: rgba(255,92,108,.1); border: 1px solid rgba(255,92,108,.35);
    padding: 10px 12px; border-radius: 9px; font-size: 13px; margin: 12px 0 0; }
  .progress-head { display: flex; justify-content: space-between; font-size: 13px;
    color: var(--muted); margin-bottom: 10px; }
  .progress-head span:last-child { color: var(--accent); font-variant-numeric: tabular-nums; }
  .bar { height: 8px; border-radius: 999px; background: var(--panel-2); overflow: hidden; }
  #progress-fill {
    height: 100%; width: 0; border-radius: 999px;
    background: linear-gradient(90deg, #1f6f5c, var(--accent)); transition: width .35s ease;
  }
  .summary-grid { display: flex; gap: 26px; align-items: center; flex-wrap: wrap; }
  .donut {
    width: 138px; height: 138px; border-radius: 50%; flex: 0 0 auto;
    background: conic-gradient(var(--line) 0 100%);
    display: grid; place-items: center; position: relative;
  }
  .donut-hole {
    width: 98px; height: 98px; border-radius: 50%; background: var(--panel);
    display: grid; place-items: center; align-content: center;
  }
  .donut-hole span { font-size: 26px; font-weight: 700; line-height: 1; }
  .donut-hole small { color: var(--muted); font-size: 11px; }
  .stats { display: grid; grid-template-columns: repeat(4, minmax(72px, 1fr)); gap: 10px; flex: 1; }
  .stat { border: 1px solid var(--line); border-radius: 10px; padding: 12px; background: var(--panel-2); }
  .stat b { display: block; font-size: 24px; line-height: 1.1; font-variant-numeric: tabular-nums; }
  .stat span { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: .6px; }
  .stat.s-high b { color: var(--high); } .stat.s-medium b { color: var(--medium); }
  .stat.s-low b { color: var(--low); } .stat.s-info b { color: var(--info); }
  .actions { display: flex; gap: 10px; margin-top: 18px; flex-wrap: wrap; }
  .results-head { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; }
  .results-head h2 { margin: 0; }
  #search { width: 260px; padding: 8px 12px; font-size: 13px; }
  .chips { display: flex; gap: 8px; margin: 14px 0; flex-wrap: wrap; }
  .chip {
    font-size: 12px; padding: 6px 12px; border-radius: 999px; cursor: pointer;
    border: 1px solid var(--line); background: var(--panel-2); color: var(--muted);
  }
  .chip.active { border-color: var(--accent); color: var(--accent); }
  .finding { border: 1px solid var(--line); border-radius: 10px; margin-bottom: 10px;
    background: var(--panel-2); overflow: hidden; }
  .f-head { display: grid; grid-template-columns: 72px minmax(0, 1fr) auto; gap: 12px;
    align-items: center; padding: 12px 14px; cursor: pointer; }
  .f-head:hover { background: #132138; }
  .badge { font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: .6px;
    padding: 4px 8px; border-radius: 6px; text-align: center; }
  .badge.High { background: rgba(255,92,108,.15); color: var(--high); }
  .badge.Medium { background: rgba(255,176,32,.15); color: var(--medium); }
  .badge.Low { background: rgba(88,166,255,.15); color: var(--low); }
  .badge.Info { background: rgba(139,152,173,.15); color: var(--info); }
  .f-title { font-weight: 600; font-size: 14px; }
  .f-owasp { font-size: 11px; color: var(--muted); border: 1px solid var(--line);
    padding: 3px 8px; border-radius: 999px; white-space: nowrap; }
  .f-url { color: var(--muted); font-size: 12px; margin-top: 3px; word-break: break-all; }
  .f-body { border-top: 1px solid var(--line); padding: 12px 14px; font-size: 13px; }
  .f-body p { margin: 0 0 8px; color: #c3d1e5; }
  .f-body p:last-child { margin-bottom: 0; }
  .f-body .fix { color: var(--accent); }
  .cats { display: flex; flex-direction: column; gap: 9px; }
  .cat { display: flex; justify-content: space-between; gap: 10px; font-size: 12.5px; }
  .cat .name { color: #c3d1e5; }
  .cat .count { font-variant-numeric: tabular-nums; color: var(--muted); }
  .cat .count.hot { color: var(--high); font-weight: 700; }
  .history { display: flex; flex-direction: column; gap: 8px; max-height: 340px; overflow: auto; }
  .hist {
    border: 1px solid var(--line); border-radius: 9px; padding: 10px; cursor: pointer;
    background: var(--panel-2); font-size: 12.5px;
  }
  .hist:hover { border-color: var(--accent); }
  .hist .h-target { word-break: break-all; }
  .hist .h-meta { color: var(--muted); margin-top: 4px; font-size: 11px; }
  .muted { color: var(--muted); font-size: 13px; margin: 0; }
  footer { max-width: 1240px; margin: 8px auto 40px; padding: 0 24px;
    color: var(--muted); font-size: 12px; }
</style>
</head>
<body>
<header class="topbar">
  <div class="brand">
    <div class="logo">&#9672;</div>
    <div>
      <h1>OWASP Top 10 Scanner</h1>
      <p>Crawl a target, check the Top 10, report every finding by severity</p>
    </div>
  </div>
  <span class="badge-local">127.0.0.1 &middot; local only</span>
</header>

<main class="layout">
  <section>
    <form id="scan-form" class="card">
      <label class="field" for="target">Target URL</label>
      <div class="row">
        <input id="target" type="text" value="http://127.0.0.1:8000"
               placeholder="http://127.0.0.1:8000" autocomplete="off" spellcheck="false">
        <button id="scan-btn" class="btn" type="submit">Scan target</button>
      </div>
      <div class="row opts">
        <label>Max pages <input id="max-pages" type="number" value="10" min="1" max="50"></label>
        <label>Timeout (s) <input id="timeout" type="number" value="8" min="1" max="30"></label>
        <label class="check">
          <input id="authorized" type="checkbox">
          I own this site or have written permission to test it
        </label>
      </div>
      <p id="form-error" class="error hidden"></p>
    </form>

    <div id="progress-card" class="card hidden">
      <div class="progress-head">
        <span id="progress-label">Starting scan&hellip;</span>
        <span id="progress-pct">0%</span>
      </div>
      <div class="bar"><div id="progress-fill"></div></div>
    </div>

    <div id="summary-card" class="card hidden">
      <div class="summary-grid">
        <div id="donut" class="donut"><div class="donut-hole">
          <span id="donut-total">0</span><small>findings</small>
        </div></div>
        <div class="stats" id="stats"></div>
      </div>
      <div class="actions">
        <a id="download-link" class="btn ghost" href="#">Download JSON</a>
        <a id="report-link" class="btn ghost" href="#" target="_blank" rel="noopener">Printable report</a>
      </div>
    </div>

    <div id="results-card" class="card hidden">
      <div class="results-head">
        <h2>Findings</h2>
        <input id="search" type="text" placeholder="Filter by title, URL or OWASP&hellip;">
      </div>
      <div id="filters" class="chips"></div>
      <div id="findings"></div>
    </div>
  </section>

  <aside>
    <div class="card">
      <h2>OWASP coverage</h2>
      <div id="categories" class="cats"><p class="muted">Run a scan to see it.</p></div>
    </div>
    <div class="card">
      <h2>History</h2>
      <div id="history" class="history"><p class="muted">No scans in this session yet.</p></div>
    </div>
  </aside>
</main>

<footer>
  Heuristic checks only - treat every finding as a lead to verify manually.
  Scan targets you own or are authorised to test.
</footer>

<script>
(function () {
  "use strict";
  var SEVERITIES = ["High", "Medium", "Low", "Info"];
  var COLORS = { High: "#ff5c6c", Medium: "#ffb020", Low: "#58a6ff", Info: "#8b98ad" };
  var state = { id: null, findings: [], counts: null, filter: "All", query: "", timer: null };
  var $ = function (id) { return document.getElementById(id); };

  function node(tag, cls, text) {
    var el = document.createElement(tag);
    if (cls) el.className = cls;
    if (text !== undefined && text !== null) el.textContent = text;
    return el;
  }

  function showError(message) {
    $("form-error").textContent = message;
    $("form-error").classList.remove("hidden");
  }

  function clearError() {
    $("form-error").classList.add("hidden");
  }

  function setBusy(busy) {
    $("scan-btn").disabled = busy;
    $("scan-btn").textContent = busy ? "Scanning…" : "Scan target";
  }

  function setProgress(percent, message) {
    $("progress-card").classList.remove("hidden");
    $("progress-fill").style.width = Math.max(0, Math.min(100, percent)) + "%";
    $("progress-pct").textContent = Math.round(percent) + "%";
    $("progress-label").textContent = message || "Working…";
  }

  async function startScan(event) {
    event.preventDefault();
    clearError();
    var url = $("target").value.trim();
    if (!url) { showError("Enter a target URL first."); return; }

    setBusy(true);
    $("summary-card").classList.add("hidden");
    $("results-card").classList.add("hidden");
    setProgress(1, "Submitting scan…");

    try {
      var response = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          url: url,
          max_pages: Number($("max-pages").value) || 10,
          timeout: Number($("timeout").value) || 8,
          authorized: $("authorized").checked
        })
      });
      var data = await response.json();
      if (!response.ok) {
        setBusy(false);
        $("progress-card").classList.add("hidden");
        showError(data.error || "The scan could not be started.");
        return;
      }
      state.id = data.id;
      poll();
    } catch (error) {
      setBusy(false);
      $("progress-card").classList.add("hidden");
      showError("Could not reach the scanner server: " + error.message);
    }
  }

  async function poll() {
    clearTimeout(state.timer);
    try {
      var response = await fetch("/api/scan/" + state.id);
      var data = await response.json();
      if (!response.ok) {
        setBusy(false);
        $("progress-card").classList.add("hidden");
        showError(data.error || "This scan is not available any more.");
        return;
      }
      setProgress(data.progress, data.message);
      if (data.status === "done") { finish(data); return; }
      if (data.status === "error") {
        setBusy(false);
        $("progress-card").classList.add("hidden");
        showError(data.error || "The scan failed.");
        loadHistory();
        return;
      }
      state.timer = setTimeout(poll, 700);
    } catch (error) {
      setBusy(false);
      showError("Lost contact with the scanner server.");
    }
  }

  function finish(job) {
    setBusy(false);
    var report = job.report;
    state.id = job.id;
    state.findings = report.findings;
    state.counts = report.counts;
    state.filter = "All";
    state.query = "";

    $("progress-card").classList.add("hidden");
    $("summary-card").classList.remove("hidden");
    $("results-card").classList.remove("hidden");
    $("search").value = "";
    $("download-link").href = "/download/" + job.id + ".json";
    $("report-link").href = "/report/" + job.id;

    renderSummary(report);
    renderFilters();
    renderFindings();
    renderCategories();
    loadHistory();
  }

  function renderSummary(report) {
    var counts = report.counts || {};
    var total = report.findings.length;
    $("donut-total").textContent = total;

    var cursor = 0;
    var stops = [];
    SEVERITIES.forEach(function (severity) {
      var value = counts[severity] || 0;
      if (!value || !total) return;
      var start = (cursor / total) * 100;
      cursor += value;
      var end = (cursor / total) * 100;
      stops.push(COLORS[severity] + " " + start + "% " + end + "%");
    });
    $("donut").style.background = stops.length
      ? "conic-gradient(" + stops.join(", ") + ")"
      : "conic-gradient(#1f2d45 0 100%)";

    var stats = $("stats");
    stats.replaceChildren();
    SEVERITIES.forEach(function (severity) {
      var box = node("div", "stat s-" + severity.toLowerCase());
      box.appendChild(node("b", null, String(counts[severity] || 0)));
      box.appendChild(node("span", null, severity));
      stats.appendChild(box);
    });
  }

  function renderFilters() {
    var counts = { All: state.findings.length };
    state.findings.forEach(function (finding) {
      counts[finding.severity] = (counts[finding.severity] || 0) + 1;
    });

    var wrap = $("filters");
    wrap.replaceChildren();
    ["All"].concat(SEVERITIES).forEach(function (name) {
      var chip = node("button", "chip" + (state.filter === name ? " active" : ""),
        name + " (" + (counts[name] || 0) + ")");
      chip.type = "button";
      chip.addEventListener("click", function () {
        state.filter = name;
        renderFilters();
        renderFindings();
      });
      wrap.appendChild(chip);
    });
  }

  function matches(finding) {
    if (state.filter !== "All" && finding.severity !== state.filter) return false;
    if (!state.query) return true;
    var haystack = (finding.title + " " + finding.url + " " + finding.category +
      " " + finding.detail).toLowerCase();
    return haystack.indexOf(state.query) !== -1;
  }

  function renderFindings() {
    var wrap = $("findings");
    wrap.replaceChildren();
    var shown = state.findings.filter(matches);

    if (!state.findings.length) {
      wrap.appendChild(node("p", "muted", "No issues found by the checks in this tool."));
      return;
    }
    if (!shown.length) {
      wrap.appendChild(node("p", "muted", "No findings match this filter."));
      return;
    }

    shown.forEach(function (finding) {
      var card = node("div", "finding");
      var head = node("div", "f-head");

      var left = node("div");
      left.appendChild(node("span", "badge " + finding.severity, finding.severity));

      var middle = node("div");
      middle.appendChild(node("div", "f-title", finding.title));
      middle.appendChild(node("div", "f-url", finding.url));

      head.appendChild(left);
      head.appendChild(middle);
      head.appendChild(node("span", "f-owasp", finding.owasp + " " +
        finding.category.replace(/^A\\d+\\s*/, "")));

      var body = node("div", "f-body hidden");
      body.appendChild(node("p", null, finding.detail));
      body.appendChild(node("p", "fix", "Fix: " + finding.fix));

      head.addEventListener("click", function () {
        body.classList.toggle("hidden");
      });

      card.appendChild(head);
      card.appendChild(body);
      wrap.appendChild(card);
    });
  }

  function renderCategories() {
    var totals = {};
    state.findings.forEach(function (finding) {
      totals[finding.owasp] = (totals[finding.owasp] || 0) + 1;
    });

    var wrap = $("categories");
    wrap.replaceChildren();
    var keys = Object.keys(totals).sort();
    if (!keys.length) {
      wrap.appendChild(node("p", "muted", "No OWASP categories triggered."));
      return;
    }
    keys.forEach(function (key) {
      var row = node("div", "cat");
      row.appendChild(node("span", "name", OWASP[key] || key));
      var count = node("span", "count" + (totals[key] > 0 ? " hot" : ""), String(totals[key]));
      row.appendChild(count);
      wrap.appendChild(row);
    });
  }

  var OWASP = {
    A01: "A01 Broken Access Control",
    A02: "A02 Cryptographic Failures",
    A03: "A03 Injection",
    A05: "A05 Security Misconfiguration",
    A07: "A07 Identification and Authentication Failures",
    A10: "A10 Server-Side Request Forgery (SSRF)"
  };

  async function loadHistory() {
    try {
      var response = await fetch("/api/history");
      var jobs = await response.json();
      var wrap = $("history");
      wrap.replaceChildren();
      if (!jobs.length) {
        wrap.appendChild(node("p", "muted", "No scans in this session yet."));
        return;
      }
      jobs.forEach(function (job) {
        var item = node("div", "hist");
        item.appendChild(node("div", "h-target", job.target));
        var meta = job.status === "done"
          ? job.total + " findings · " + SEVERITIES.map(function (s) {
              return (job.counts && job.counts[s]) ? s[0] + ":" + job.counts[s] : "";
            }).filter(Boolean).join(" ")
          : job.status;
        item.appendChild(node("div", "h-meta", meta + " · " + job.started.replace("T", " ")));
        item.addEventListener("click", function () { openJob(job.id); });
        wrap.appendChild(item);
      });
    } catch (error) { /* history is optional */ }
  }

  async function openJob(id) {
    clearTimeout(state.timer);
    state.id = id;
    try {
      var response = await fetch("/api/scan/" + id);
      var data = await response.json();
      if (!response.ok) { showError("That scan is not available any more."); return; }
      if (data.status === "done") { finish(data); return; }
      if (data.status === "running") { setBusy(true); poll(); return; }
      showError(data.error || "That scan failed.");
    } catch (error) {
      showError("Could not load that scan.");
    }
  }

  $("scan-form").addEventListener("submit", startScan);
  $("search").addEventListener("input", function (event) {
    state.query = event.target.value.trim().toLowerCase();
    renderFindings();
  });

  loadHistory();

  // Reload the history list while a scan is running is handled by finish().
  window.addEventListener("beforeunload", function () { clearTimeout(state.timer); });
})();
</script>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# Printable report page
# ---------------------------------------------------------------------------


def render_report_page(report):
    """A standalone, print-friendly HTML report for one finished scan."""
    rows = []
    for index, finding in enumerate(report["findings"], start=1):
        rows.append(
            "<tr>"
            f"<td>{index}</td>"
            f'<td><span class="sev {html.escape(finding["severity"])}">'
            f'{html.escape(finding["severity"])}</span></td>'
            f"<td><b>{html.escape(finding['title'])}</b>"
            f"<div class=\"url\">{html.escape(finding['url'])}</div>"
            f"<div class=\"detail\">{html.escape(finding['detail'])}</div>"
            f"<div class=\"fix\">Fix: {html.escape(finding['fix'])}</div></td>"
            f"<td>{html.escape(finding['category'])}</td>"
            "</tr>"
        )

    counts = report["counts"]
    summary = " &middot; ".join(
        f'<span class="sev {name}">{name} {counts[name]}</span>'
        for name in ("High", "Medium", "Low", "Info")
    )
    if not rows:
        rows.append('<tr><td colspan="4">No issues found by the checks in this tool.</td></tr>')

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>Scan report - {html.escape(report['target'])}</title>
<style>
  body {{ font: 14px/1.55 -apple-system, "Segoe UI", Roboto, Arial, sans-serif;
         color: #16202e; max-width: 960px; margin: 32px auto; padding: 0 24px; }}
  h1 {{ font-size: 21px; margin: 0 0 4px; }}
  .meta {{ color: #5b6b82; font-size: 13px; margin-bottom: 18px; }}
  .summary {{ display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 24px; }}
  .sev {{ display: inline-block; font-size: 11px; font-weight: 700; text-transform: uppercase;
         padding: 2px 7px; border-radius: 5px; background: #eef1f6; }}
  .sev.High {{ background: #ffe1e4; color: #a3131f; }}
  .sev.Medium {{ background: #fff0d2; color: #8a5a00; }}
  .sev.Low {{ background: #e2efff; color: #14508f; }}
  .sev.Info {{ background: #eceff3; color: #4b5a6d; }}
  table {{ width: 100%; border-collapse: collapse; }}
  th {{ text-align: left; font-size: 11px; text-transform: uppercase; letter-spacing: .6px;
        color: #5b6b82; border-bottom: 1px solid #d7dee8; padding: 8px; }}
  td {{ vertical-align: top; border-bottom: 1px solid #e6ebf2; padding: 10px 8px; }}
  td:first-child {{ color: #8494a9; width: 28px; }}
  .url {{ font-size: 12px; color: #5b6b82; word-break: break-all; margin: 3px 0; }}
  .detail {{ font-size: 13px; margin: 3px 0; }}
  .fix {{ font-size: 13px; color: #116b4f; }}
  .bar {{ display: flex; gap: 10px; margin-bottom: 18px; }}
  .bar a, .bar button {{ font: inherit; border: 1px solid #ccd5e1; background: #fff;
    border-radius: 8px; padding: 8px 14px; cursor: pointer; text-decoration: none; color: #16202e; }}
  @media print {{ .bar {{ display: none; }} body {{ margin: 0; }} }}
</style></head>
<body>
<h1>OWASP Top 10 scan report</h1>
<div class="meta">
  Target: <b>{html.escape(report['target'])}</b><br>
  Scanned at {html.escape(report['scanned_at'])} &middot;
  {report['pages_crawled']} page(s) crawled &middot;
  {len(report['findings'])} finding(s)
</div>
<div class="bar">
  <button onclick="window.print()">Print / save as PDF</button>
  <a href="/download/__JOB__.json">Download JSON</a>
  <a href="/">&larr; Back to dashboard</a>
</div>
<div class="summary">{summary}</div>
<table>
  <tr><th>#</th><th>Severity</th><th>Finding</th><th>OWASP</th></tr>
  {''.join(rows)}
</table>
<p class="meta">Heuristic checks only - verify each finding manually before reporting it.</p>
</body></html>"""


# ---------------------------------------------------------------------------
# HTTP layer
# ---------------------------------------------------------------------------


class Handler(BaseHTTPRequestHandler):
    server_version = "OWASPScannerUI/1.0"
    protocol_version = "HTTP/1.1"

    def _send(self, status, body, content_type="text/html; charset=utf-8", extra=None):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            try:
                self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _json(self, status, payload, extra=None):
        self._send(status, json.dumps(payload), "application/json; charset=utf-8", extra)

    def _not_found(self):
        self._json(404, {"error": "Not found"})

    def do_GET(self):
        path = urlparse(self.path).path

        if path in ("/", "/index.html"):
            self._send(200, DASHBOARD)
            return

        if path == "/api/history":
            with JOBS_LOCK:
                jobs = [public_job(job) for job in JOBS.values()]
            jobs.sort(key=lambda job: job["started"], reverse=True)
            self._json(200, jobs)
            return

        if path.startswith("/api/scan/"):
            job_id = path.rsplit("/", 1)[-1]
            with JOBS_LOCK:
                job = JOBS.get(job_id)
                if job is None:
                    self._not_found()
                    return
                payload = public_job(job, include_report=True)
            status = 400 if job["status"] == "error" else 200
            self._json(status, payload)
            return

        if path.startswith("/report/"):
            job_id = path.rsplit("/", 1)[-1]
            with JOBS_LOCK:
                job = JOBS.get(job_id)
                report = job["report"] if job else None
            if not report:
                self._send(404, "<p>This report is not available.</p>")
                return
            page = render_report_page(report).replace("__JOB__", html.escape(job_id))
            self._send(200, page)
            return

        if path.startswith("/download/") and path.endswith(".json"):
            job_id = path[len("/download/"):-len(".json")]
            with JOBS_LOCK:
                job = JOBS.get(job_id)
                report = job["report"] if job else None
            if not report:
                self._not_found()
                return
            filename = f"owasp-report-{job_id}.json"
            self._send(
                200,
                json.dumps(report, indent=2),
                "application/json; charset=utf-8",
                {"Content-Disposition": f'attachment; filename="{filename}"'},
            )
            return

        self._not_found()

    def do_POST(self):
        path = urlparse(self.path).path
        if path != "/api/scan":
            self._not_found()
            return

        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0 or length > MAX_BODY:
            self._json(400, {"error": "Invalid request body."})
            return

        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            self._json(400, {"error": "Request body must be JSON."})
            return

        url = str(payload.get("url", "")).strip()
        if not url:
            self._json(400, {"error": "A target URL is required."})
            return

        parsed = urlparse(url if "://" in url else "http://" + url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            self._json(400, {"error": "Use a full http:// or https:// URL."})
            return

        try:
            max_pages = max(1, min(50, int(payload.get("max_pages", 10))))
            timeout = max(1.0, min(30.0, float(payload.get("timeout", 8))))
        except (TypeError, ValueError):
            self._json(400, {"error": "Max pages and timeout must be numbers."})
            return

        if not is_local(parsed.geturl()) and not payload.get("authorized"):
            self._json(
                403,
                {"error": "Confirm you own this site or have written permission before scanning it."},
            )
            return

        job_id = start_scan(url, max_pages, timeout)
        self._json(202, {"id": job_id})

    def log_message(self, *args):
        pass  # keep the console quiet


def main():
    parser = argparse.ArgumentParser(description="Web dashboard for the OWASP Top 10 scanner.")
    parser.add_argument("--port", type=int, default=5000, help="Port to listen on (default 5000)")
    parser.add_argument("--no-browser", action="store_true", help="Do not open a browser window")
    args = parser.parse_args()

    address = ("127.0.0.1", args.port)
    server = ThreadingHTTPServer(address, Handler)
    server.daemon_threads = True

    url = f"http://127.0.0.1:{args.port}/"
    print("OWASP Top 10 scanner dashboard")
    print(f"  open: {url}")
    print("  press Ctrl+C to stop")
    if not args.no_browser:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
