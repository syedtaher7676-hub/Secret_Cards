#!/usr/bin/env python3
"""Localhost dashboard server for the Rakshak offline healthcare privacy firewall."""
from __future__ import annotations

import base64
import binascii
import html as html_mod
import io
import json
import os
import re
import secrets
import shutil
import stat
import threading
import time
import zipfile
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from rakshak.pipeline import run_pipeline

HERE = Path(__file__).resolve().parent
DEFAULT_OUTPUT = HERE / "output"
DEFAULT_POLICY = HERE / "config" / "policy.yaml"
RUNS_DIR = HERE / "runs"
LATEST_OUTPUT_DIR = DEFAULT_OUTPUT
_SERVER_SECRET = os.environ.get("RAKSHA_SECRET") or secrets.token_hex(32)
_STATE_LOCK = threading.Lock()
_MAX_UPLOAD_BYTES = 50 * 1024 * 1024  # 50 MB request cap
_MAX_ZIP_EXTRACT_BYTES = 100 * 1024 * 1024  # 100 MB decompressed ZIP cap

HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Rakshak · Privacy Firewall Dashboard</title>
  <style>
    :root {
      --bg: #050608;
      --glass: rgba(15, 18, 24, 0.78);
      --glass-inner: rgba(22, 26, 34, 0.68);
      --glass-hover: rgba(28, 33, 43, 0.84);
      --text: #f3f5f8;
      --muted: #8b95a5;
      --rim: rgba(255, 255, 255, 0.09);
      --rim-strong: rgba(255, 255, 255, 0.18);
      --rim-top: rgba(255, 255, 255, 0.14);
      --emerald: #34d399;
      --emerald-bg: rgba(16, 185, 129, 0.18);
      --emerald-rim: rgba(52, 211, 153, 0.36);
      --emerald-glow: 0 8px 28px rgba(16, 185, 129, 0.22);
      --ok: #34d399;
      --warn: #fbbf24;
      --err: #f87171;
      --liquid: cubic-bezier(0.22, 1, 0.36, 1);
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background:
        radial-gradient(900px 520px at 15% -10%, rgba(255, 255, 255, 0.045), transparent 60%),
        radial-gradient(700px 460px at 88% 8%, rgba(16, 185, 129, 0.035), transparent 62%),
        var(--bg);
      color: var(--text);
      padding: 2rem 1.25rem;
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
    }
    .wrap { max-width: 1120px; margin: 0 auto; }
    .header {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 1rem;
      margin-bottom: 1.5rem;
      padding: 0.25rem 0.5rem;
    }
    .header h1 {
      margin: 0;
      font-size: 1.45rem;
      font-weight: 600;
      letter-spacing: -0.02em;
    }
    .header p { margin: 0.2rem 0 0; color: var(--muted); font-size: 0.88rem; }
    .card {
      background: var(--glass);
      backdrop-filter: blur(22px) saturate(135%);
      -webkit-backdrop-filter: blur(22px) saturate(135%);
      border: 1px solid var(--rim);
      border-radius: 24px;
      padding: 1.35rem 1.5rem;
      margin-bottom: 1.15rem;
      box-shadow: 0 20px 50px rgba(0, 0, 0, 0.65), inset 0 1px 0 var(--rim-top);
      transition: transform 0.35s var(--liquid), border-color 0.3s ease, box-shadow 0.35s var(--liquid);
    }
    .card:hover {
      border-color: var(--rim-strong);
      box-shadow: 0 24px 56px rgba(0, 0, 0, 0.72), inset 0 1px 0 rgba(255, 255, 255, 0.2);
    }
    .card h2 {
      margin: 0 0 0.95rem;
      font-size: 0.98rem;
      font-weight: 600;
      letter-spacing: -0.01em;
      color: #e5e9f0;
    }
    input[type="text"], select {
      width: 100%;
      padding: 0.58rem 0.95rem;
      border-radius: 999px;
      border: 1px solid var(--rim);
      background: var(--glass-inner);
      color: var(--text);
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 0.83rem;
      outline: none;
      transition: border-color 0.25s ease, background 0.25s ease;
    }
    input[type="text"]:focus, select:focus {
      border-color: var(--rim-strong);
      background: var(--glass-hover);
    }
    .drop-zone {
      border: 1px dashed rgba(255, 255, 255, 0.16);
      border-radius: 20px;
      padding: 1.35rem 1rem;
      text-align: center;
      background: var(--glass-inner);
      margin-bottom: 1rem;
      box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.06);
      transition: transform 0.3s var(--liquid), border-color 0.25s ease, background 0.25s ease;
    }
    .drop-zone.dragover {
      transform: scale(1.008);
      border-color: var(--emerald-rim);
      background: rgba(16, 185, 129, 0.06);
    }
    .actions { display: flex; flex-wrap: wrap; gap: 0.65rem; margin-top: 0.9rem; align-items: center; }
    button, .btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 0.4rem;
      background: var(--glass-inner);
      color: var(--text);
      font-weight: 500;
      border: 1px solid var(--rim);
      border-radius: 999px;
      padding: 0.55rem 1.15rem;
      font-size: 0.86rem;
      cursor: pointer;
      text-decoration: none;
      backdrop-filter: blur(14px);
      box-shadow: inset 0 1px 0 var(--rim-top), 0 4px 14px rgba(0, 0, 0, 0.35);
      transition: transform 0.28s var(--liquid), background 0.25s ease, border-color 0.25s ease, box-shadow 0.28s var(--liquid);
    }
    button:hover, .btn:hover {
      transform: translateY(-2px);
      background: var(--glass-hover);
      border-color: var(--rim-strong);
    }
    button:active, .btn:active {
      transform: scale(0.975);
    }
    .btn-primary {
      background: var(--emerald-bg);
      color: #ecfdf5;
      border-color: var(--emerald-rim);
      font-weight: 600;
      box-shadow: var(--emerald-glow), inset 0 1px 0 rgba(167, 243, 208, 0.25);
    }
    .btn-primary:hover {
      background: rgba(16, 185, 129, 0.28);
      border-color: rgba(52, 211, 153, 0.55);
      box-shadow: 0 10px 32px rgba(16, 185, 129, 0.3), inset 0 1px 0 rgba(167, 243, 208, 0.35);
    }
    button.secondary, .btn.secondary {
      background: rgba(18, 21, 28, 0.65);
      color: #d8dee9;
    }
    button:disabled { opacity: 0.5; cursor: wait; transform: none; }
    .stats {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(145px, 1fr));
      gap: 0.7rem;
    }
    .stat {
      background: var(--glass-inner);
      border: 1px solid var(--rim);
      border-radius: 18px;
      padding: 0.8rem 1rem;
      box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.08);
      transition: transform 0.28s var(--liquid), border-color 0.25s ease;
    }
    .stat:hover {
      transform: translateY(-2px);
      border-color: var(--rim-strong);
    }
    .stat .k { font-size: 0.72rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }
    .stat .v { font-size: 1.4rem; font-weight: 600; margin-top: 0.18rem; font-variant-numeric: tabular-nums; }
    .ok { color: var(--ok); }
    .warn { color: var(--warn); }
    .err { color: var(--err); }
    .two-col {
      display: grid;
      grid-template-columns: 360px 1fr;
      gap: 1.15rem;
    }
    @media (max-width: 900px) { .two-col { grid-template-columns: 1fr; } }
    .entity-row {
      display: grid;
      grid-template-columns: 140px 1fr 48px;
      align-items: center;
      gap: 0.55rem;
      margin-bottom: 0.5rem;
      font-size: 0.81rem;
    }
    .bar-bg {
      background: rgba(255, 255, 255, 0.05);
      border: 1px solid rgba(255, 255, 255, 0.05);
      border-radius: 999px;
      height: 7px;
      overflow: hidden;
    }
    .bar-fill {
      background: linear-gradient(90deg, rgba(255, 255, 255, 0.55), rgba(255, 255, 255, 0.88));
      height: 100%;
      border-radius: 999px;
    }
    .toolbar {
      display: flex;
      flex-wrap: wrap;
      gap: 0.55rem;
      margin-bottom: 0.8rem;
    }
    .toolbar input { flex: 1; min-width: 180px; }
    .toolbar select { width: auto; }
    .file-list {
      max-height: 360px;
      overflow-y: auto;
      border: 1px solid var(--rim);
      border-radius: 18px;
      background: var(--glass-inner);
    }
    .file-item {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 0.65rem;
      padding: 0.6rem 0.85rem;
      border-bottom: 1px solid rgba(255, 255, 255, 0.06);
      font-size: 0.82rem;
      transition: background 0.2s ease;
    }
    .file-item:hover { background: rgba(255, 255, 255, 0.03); }
    .file-item:last-child { border-bottom: none; }
    .file-path {
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      word-break: break-all;
    }
    .badge {
      display: inline-block;
      font-size: 0.7rem;
      padding: 0.14rem 0.55rem;
      border-radius: 999px;
      font-weight: 600;
      margin-right: 0.35rem;
      border: 1px solid transparent;
    }
    .badge.sanitized { background: rgba(52, 211, 153, 0.12); color: var(--ok); border-color: rgba(52, 211, 153, 0.25); }
    .badge.quarantined { background: rgba(251, 191, 36, 0.12); color: var(--warn); border-color: rgba(251, 191, 36, 0.25); }
    .item-actions { display: flex; gap: 0.4rem; flex-shrink: 0; }
    .mini-btn {
      padding: 0.28rem 0.7rem;
      font-size: 0.75rem;
      border-radius: 999px;
    }
    pre {
      background: var(--glass-inner);
      border: 1px solid var(--rim);
      border-radius: 18px;
      padding: 1rem;
      overflow: auto;
      max-height: 340px;
      font-size: 0.8rem;
      margin: 0;
      white-space: pre-wrap;
      word-break: break-word;
      color: #e6ebf2;
    }
    .muted { color: var(--muted); font-size: 0.84rem; }
    code {
      background: rgba(255, 255, 255, 0.06);
      padding: 0.1rem 0.4rem;
      border-radius: 999px;
      font-size: 0.8rem;
    }
    .modal-backdrop {
      position: fixed;
      inset: 0;
      background: rgba(2, 4, 8, 0.78);
      backdrop-filter: blur(8px);
      display: none;
      align-items: center;
      justify-content: center;
      padding: 1rem;
      z-index: 50;
    }
    .modal {
      background: rgba(16, 19, 26, 0.92);
      border: 1px solid var(--rim-strong);
      border-radius: 24px;
      max-width: 500px;
      width: 100%;
      padding: 1.4rem;
      box-shadow: 0 28px 70px rgba(0, 0, 0, 0.8), inset 0 1px 0 var(--rim-top);
    }
    .modal h3 { margin: 0 0 0.5rem; font-size: 1.05rem; }
    .modal p { margin: 0 0 1.1rem; color: #d8dee9; font-size: 0.9rem; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="header">
      <div>
        <h1>Rakshak</h1>
        <p>Offline clinical record sanitization</p>
      </div>
      <div class="actions" style="margin-top:0;">
        <a id="zipBtn" class="btn" href="#">Download Sanitized Output</a>
        <a id="reportBtn" class="btn secondary" href="#">Download Report</a>
      </div>
    </div>

    <div class="card">
      <h2>Input Files</h2>
      <div class="drop-zone" id="dropZone">
        <div style="font-weight:600; margin-bottom:0.35rem;">Drop files, a folder, or a .zip archive</div>
        <div class="muted" style="margin-bottom:0.75rem;">
          Supported formats: <code>.csv</code>, <code>.tsv</code>, <code>.json</code>, <code>.txt</code>, <code>.xml</code>, <code>.zip</code>
        </div>
        <div class="actions" style="justify-content:center; margin-top:0;">
          <label class="btn secondary" style="margin:0;">
            Choose Files
            <input id="filePicker" type="file" multiple style="display:none;" />
          </label>
          <label class="btn secondary" style="margin:0;">
            Choose Folder
            <input id="folderPicker" type="file" webkitdirectory directory multiple style="display:none;" />
          </label>
        </div>
        <div id="selectedFilesText" class="muted" style="margin-top:0.65rem;">No files selected</div>
      </div>
      <div class="actions" style="margin-top:0;">
        <button id="uploadRunBtn" type="button" class="btn-primary">Run Sanitization</button>
        <button id="refreshBtn" type="button" class="secondary">Refresh</button>
        <span id="uploadStatus" class="muted">Loading report...</span>
      </div>
    </div>

    <div class="card">
      <h2>Run Summary</h2>
      <div class="stats" id="statsGrid"></div>
    </div>

    <div class="two-col">
      <div class="card">
        <h2>Detected Entities</h2>
        <div id="entitiesBox" class="muted">No data</div>
      </div>

      <div class="card">
        <h2>Processed Files</h2>
        <div class="toolbar">
          <input id="searchBox" type="text" placeholder="Filter files..." />
          <select id="statusFilter">
            <option value="all">All</option>
            <option value="sanitized">Sanitized</option>
            <option value="quarantined">Quarantined</option>
          </select>
        </div>
        <div class="file-list" id="fileList"></div>
      </div>
    </div>

    <div class="card" id="previewCard">
      <div style="display:flex; justify-content:space-between; align-items:center; gap:0.5rem; margin-bottom:0.65rem;">
        <h2 style="margin:0;" id="previewTitle">File Preview</h2>
        <span class="muted" id="previewMeta">Select a sanitized file</span>
      </div>
      <pre id="previewContent">No file selected.</pre>
    </div>
  </div>

  <div class="modal-backdrop" id="modalBackdrop">
    <div class="modal">
      <h3 id="modalTitle">Notice</h3>
      <p id="modalBody"></p>
      <div class="actions" style="justify-content:flex-end; margin-top:0;">
        <button type="button" id="modalCloseBtn">OK</button>
      </div>
    </div>
  </div>

  <script>
    const dropZone = document.getElementById("dropZone");
    const filePicker = document.getElementById("filePicker");
    const folderPicker = document.getElementById("folderPicker");
    const selectedFilesText = document.getElementById("selectedFilesText");
    const uploadRunBtn = document.getElementById("uploadRunBtn");
    const refreshBtn = document.getElementById("refreshBtn");
    const uploadStatus = document.getElementById("uploadStatus");

    const statsGrid = document.getElementById("statsGrid");
    const entitiesBox = document.getElementById("entitiesBox");
    const fileListEl = document.getElementById("fileList");
    const searchBox = document.getElementById("searchBox");
    const statusFilter = document.getElementById("statusFilter");
    const previewTitle = document.getElementById("previewTitle");
    const previewMeta = document.getElementById("previewMeta");
    const previewContent = document.getElementById("previewContent");
    const zipBtn = document.getElementById("zipBtn");
    const reportBtn = document.getElementById("reportBtn");

    const modalBackdrop = document.getElementById("modalBackdrop");
    const modalTitle = document.getElementById("modalTitle");
    const modalBody = document.getElementById("modalBody");
    const modalCloseBtn = document.getElementById("modalCloseBtn");

    let currentOutputDir = "__DEFAULT_OUTPUT__";
    let currentFiles = [];
    let pendingFiles = [];

    function escHtml(str) {
      return String(str)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
    }

    function showPopup(title, message, kind) {
      modalTitle.textContent = title;
      modalTitle.className = kind || "";
      modalBody.textContent = message;
      modalBackdrop.style.display = "flex";
    }
    modalCloseBtn.addEventListener("click", () => { modalBackdrop.style.display = "none"; });

    function clearDashboard(msg) {
      statsGrid.innerHTML = "";
      entitiesBox.innerHTML = `<div class="muted">${escHtml(msg || "No data")}</div>`;
      currentFiles = [];
      renderFiles();
      previewTitle.textContent = "File Preview";
      previewMeta.textContent = "Select a sanitized file";
      previewContent.textContent = "No file selected.";
    }

    function setPendingFiles(fileList) {
      pendingFiles = Array.from(fileList || []);
      if (!pendingFiles.length) {
        selectedFilesText.textContent = "No files selected";
        return;
      }
      const totalBytes = pendingFiles.reduce((acc, f) => acc + f.size, 0);
      selectedFilesText.textContent = `${pendingFiles.length} file(s) (${Math.round(totalBytes / 1024)} KB)`;
    }

    filePicker.addEventListener("change", (e) => setPendingFiles(e.target.files));
    folderPicker.addEventListener("change", (e) => setPendingFiles(e.target.files));
    dropZone.addEventListener("dragover", (e) => { e.preventDefault(); dropZone.classList.add("dragover"); });
    dropZone.addEventListener("dragleave", () => dropZone.classList.remove("dragover"));
    dropZone.addEventListener("drop", (e) => {
      e.preventDefault();
      dropZone.classList.remove("dragover");
      setPendingFiles(e.dataTransfer.files);
    });

    function fileToBase64(file) {
      return new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => {
          const bytes = new Uint8Array(reader.result);
          let bin = "";
          const chunk = 0x8000;
          for (let i = 0; i < bytes.length; i += chunk) {
            bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
          }
          resolve(btoa(bin));
        };
        reader.onerror = () => reject(reader.error);
        reader.readAsArrayBuffer(file);
      });
    }

    function updateDownloadLinks() {
      const out = encodeURIComponent(currentOutputDir);
      zipBtn.href = `/api/download-zip?output_dir=${out}`;
      reportBtn.href = `/api/download-file?output_dir=${out}&rel=report.json`;
    }

    function evaluateOutcomePopup(data) {
      const rep = data.report || {};
      const c = rep.counts || {};
      const total = c.files_total || 0;
      const san = c.files_sanitized || 0;
      const quar = c.files_quarantined || 0;

      if (!data.ok) {
        showPopup(
          "Processing Failed",
          data.error || "Provide valid input files (.csv, .tsv, .json, .txt, .xml).",
          "err"
        );
        return;
      }
      if (total === 0) {
        showPopup(
          "Empty Input",
          "No files found. Provide valid .csv, .tsv, .json, .txt, .xml, or .zip files.",
          "err"
        );
        return;
      }
      if (san === 0) {
        showPopup(
          "All Files Quarantined",
          `${total} of ${total} file(s) could not be parsed or were unsupported. Provide valid .csv, .tsv, .json, .txt, or .xml files.`,
          "err"
        );
        return;
      }
      if (quar > 0) {
        showPopup(
          "Completed with Quarantined Files",
          `Sanitized ${san} of ${total} file(s). ${quar} file(s) quarantined (see file list for reasons).`,
          "warn"
        );
      }
    }

    function renderOverview(report) {
      const c = report.counts || {};
      const t = report.timing || {};
      const r = report.resources || {};
      const cards = [
        ["Files", c.files_total ?? 0, ""],
        ["Sanitized", c.files_sanitized ?? 0, "ok"],
        ["Quarantined", c.files_quarantined ?? 0, "warn"],
        ["Records", c.records_processed ?? 0, ""],
        ["Identifiers", c.identifiers_detected ?? 0, ""],
        ["Linked", c.records_linked ?? 0, ""],
        ["Generalized", c.records_generalized ?? 0, ""],
        ["Elapsed", (t.seconds ?? "-") + "s", ""],
        ["Peak Memory", (r.peak_rss_mb ?? "-") + " MB", ""],
      ];
      statsGrid.innerHTML = cards.map(([k, v, cls]) =>
        `<div class="stat"><div class="k">${escHtml(k)}</div><div class="v ${escHtml(cls)}">${escHtml(v)}</div></div>`
      ).join("");

      const entities = Object.entries(report.entities || {}).sort((a, b) => b[1] - a[1]);
      if (!entities.length) {
        entitiesBox.innerHTML = '<div class="muted">No entities recorded.</div>';
      } else {
        const maxVal = entities[0][1] || 1;
        entitiesBox.innerHTML = entities.map(([name, count]) => {
          const pct = Math.max(3, Math.round((count / maxVal) * 100));
          return `
            <div class="entity-row">
              <span title="${escHtml(name)}">${escHtml(name)}</span>
              <div class="bar-bg"><div class="bar-fill" style="width:${pct}%"></div></div>
              <span style="text-align:right; font-variant-numeric:tabular-nums;">${escHtml(count)}</span>
            </div>
          `;
        }).join("");
      }

      currentFiles = report.files || [];
      renderFiles();
    }

    function renderFiles() {
      const q = searchBox.value.trim().toLowerCase();
      const filter = statusFilter.value;
      const out = encodeURIComponent(currentOutputDir);

      const filtered = currentFiles.filter((f) => {
        const st = f.status || "";
        if (filter !== "all" && st !== filter) return false;
        const label = (f.output || f.quarantine || f.input_sha256 || "").toLowerCase();
        return !q || label.includes(q) || st.includes(q) || (f.reason || "").toLowerCase().includes(q);
      });

      if (!filtered.length) {
        fileListEl.innerHTML = '<div class="file-item muted">No matching files.</div>';
        return;
      }

      fileListEl.innerHTML = filtered.slice(0, 250).map((f) => {
        const st = f.status || "unknown";
        const rel = f.output || f.quarantine || "";
        const label = rel || `sha256:${(f.input_sha256 || "").slice(0, 16)}...`;
        const canPreview = st === "sanitized" && rel;
        const encRel = encodeURIComponent(rel);
        return `
          <div class="file-item">
            <div>
              <span class="badge ${escHtml(st)}">${escHtml(st)}</span>
              <span class="file-path">${escHtml(label)}</span>
              ${f.reason ? `<div class="muted" style="font-size:0.75rem;">Reason: ${escHtml(f.reason)}</div>` : ""}
            </div>
            <div class="item-actions">
              ${canPreview ? `<button type="button" class="secondary mini-btn js-preview" data-rel="${escHtml(encRel)}">Preview</button>` : ""}
              ${rel ? `<a class="btn secondary mini-btn" href="/api/download-file?output_dir=${out}&rel=${encRel}">Download</a>` : ""}
            </div>
          </div>
        `;
      }).join("");
    }

    fileListEl.addEventListener("click", (e) => {
      const btn = e.target.closest(".js-preview");
      if (btn && btn.dataset.rel) {
        previewFile(btn.dataset.rel);
      }
    });

    async function previewFile(encRel) {
      const rel = decodeURIComponent(encRel);
      const out = encodeURIComponent(currentOutputDir);
      previewTitle.textContent = rel;
      previewMeta.textContent = "Loading...";
      try {
        const res = await fetch(`/api/preview?output_dir=${out}&rel=${encRel}`);
        const data = await res.json();
        if (!res.ok) {
          previewMeta.textContent = "Error";
          previewContent.textContent = data.error || "Unable to preview";
          return;
        }
        previewMeta.textContent = `${data.size_bytes} bytes${data.truncated ? " (showing first 32 KB)" : ""}`;
        previewContent.textContent = data.content;
      } catch (err) {
        previewMeta.textContent = "Error";
        previewContent.textContent = err.message;
      }
    }

    async function loadSummary(isManualRefresh = false) {
      updateDownloadLinks();
      const out = encodeURIComponent(currentOutputDir);
      if (isManualRefresh) {
        refreshBtn.disabled = true;
        uploadStatus.className = "muted";
        uploadStatus.textContent = "Refreshing report...";
      }
      try {
        const res = await fetch(`/api/summary?output_dir=${out}&_t=${Date.now()}`, { cache: "no-store" });
        const data = await res.json();
        if (!res.ok || !data.ok) {
          uploadStatus.className = "muted";
          uploadStatus.textContent = "Upload hospital files above to begin.";
          clearDashboard("No output report found yet.");
          return;
        }
        uploadStatus.className = "ok";
        uploadStatus.textContent = isManualRefresh ? "Report refreshed." : "Report loaded.";
        renderOverview(data.report);
      } catch (err) {
        uploadStatus.className = "err";
        uploadStatus.textContent = "Failed to load summary: " + err.message;
      } finally {
        refreshBtn.disabled = false;
      }
    }

    uploadRunBtn.addEventListener("click", async () => {
      if (!pendingFiles.length) {
        showPopup("No Files Selected", "Select files, a folder, or a .zip archive first.", "err");
        return;
      }
      uploadRunBtn.disabled = true;
      uploadRunBtn.textContent = "Processing...";
      uploadStatus.className = "muted";
      uploadStatus.textContent = "Processing...";
      clearDashboard("Processing...");

      try {
        const encoded = [];
        for (const f of pendingFiles) {
          encoded.push({
            path: f.webkitRelativePath || f.name,
            b64: await fileToBase64(f),
          });
        }
        const res = await fetch("/api/upload-run", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            files: encoded,
          }),
        });
        const data = await res.json();
        if (data.output_dir) {
          currentOutputDir = data.output_dir;
          updateDownloadLinks();
        }
        if (res.ok && data.ok) {
          const c = (data.report && data.report.counts) || {};
          uploadStatus.className = (c.files_sanitized || 0) > 0 ? "ok" : "err";
          uploadStatus.textContent = `${data.elapsed_sec}s — ${c.files_sanitized || 0}/${c.files_total || 0} sanitized`;
          if (data.report) renderOverview(data.report);
        } else {
          uploadStatus.className = "err";
          uploadStatus.textContent = data.error || "Failed";
          clearDashboard(data.error || "Run failed");
        }
        evaluateOutcomePopup(data);
      } catch (err) {
        uploadStatus.className = "err";
        uploadStatus.textContent = err.message;
        clearDashboard("Upload failed");
        showPopup("Upload Error", err.message, "err");
      } finally {
        uploadRunBtn.disabled = false;
        uploadRunBtn.textContent = "Run Sanitization";
      }
    });

    refreshBtn.addEventListener("click", () => loadSummary(true));
    searchBox.addEventListener("input", renderFiles);
    statusFilter.addEventListener("change", renderFiles);

    loadSummary();
  </script>
</body>
</html>
"""


def _safe_child_path(base_dir: Path, rel_path: str) -> Path | None:
    base_resolved = base_dir.resolve()
    clean_rel = rel_path.replace("\\", "/").lstrip("/")
    if not clean_rel:
        return None
    target = (base_resolved / clean_rel).resolve()
    if base_resolved in target.parents:
        return target
    return None


def _reset_output_dir(output_dir: Path) -> None:
    for sub in ("sanitized", "quarantine"):
        p = output_dir / sub
        if p.is_dir():
            shutil.rmtree(p, ignore_errors=True)
    for f in ("report.json", "records.jsonl"):
        fp = output_dir / f
        if fp.is_file():
            fp.unlink(missing_ok=True)


def _resolve_allowed_output_dir(raw_out: str | None) -> Path | None:
    """Restrict output_dir strictly to DEFAULT_OUTPUT or RUNS_DIR/<run_id>/output."""
    if not raw_out:
        with _STATE_LOCK:
            return LATEST_OUTPUT_DIR if (LATEST_OUTPUT_DIR / "report.json").is_file() else DEFAULT_OUTPUT
    try:
        candidate = Path(raw_out).resolve()
    except OSError:
        return None
    if candidate == DEFAULT_OUTPUT.resolve():
        return candidate
    runs_resolved = RUNS_DIR.resolve()
    if runs_resolved in candidate.parents and candidate.name == "output" and candidate.parent.parent == runs_resolved:
        return candidate
    return None


def _safe_output_asset(out_dir: Path, rel_path: str) -> Path | None:
    """Allow reading/downloading only sanitized/ files or report.json (never raw input or quarantine)."""
    clean_rel = rel_path.replace("\\", "/").lstrip("/")
    if not clean_rel:
        return None
    if clean_rel != "report.json" and not clean_rel.startswith("sanitized/"):
        return None
    return _safe_child_path(out_dir, clean_rel)


def _execute_pipeline(input_dir: Path, output_dir: Path, secret: str) -> dict:
    global LATEST_OUTPUT_DIR
    if not input_dir.is_dir():
        return {"ok": False, "error": "Input directory not found."}

    has_any_file = any(p.is_file() or p.is_symlink() for p in input_dir.rglob("*"))
    if not has_any_file:
        return {
            "ok": False,
            "error": "Upload is empty. Provide .csv, .tsv, .json, .txt, or .xml files.",
        }

    with _STATE_LOCK:
        _reset_output_dir(output_dir)
        t0 = time.monotonic()
        rc = run_pipeline(input_dir, output_dir, DEFAULT_POLICY, secret_override=secret.encode("utf-8"))
        elapsed = round(time.monotonic() - t0, 3)

        report_path = output_dir / "report.json"
        report_summary = None
        if report_path.is_file():
            report_summary = json.loads(report_path.read_text(encoding="utf-8"))
            LATEST_OUTPUT_DIR = output_dir

    return {
        "ok": rc == 0,
        "exit_code": rc,
        "elapsed_sec": elapsed,
        "output_dir": str(output_dir),
        "report": report_summary,
    }


class RakshakHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:
        return

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(self, status: int, content_type: str, data: bytes, filename: str | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        if content_type.startswith("text/html"):
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'",
            )
        if filename:
            safe_name = re.sub(r'[^A-Za-z0-9._-]', "_", filename)
            self.send_header("Content-Disposition", f'attachment; filename="{safe_name}"')
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)

        if parsed.path == "/health":
            self._send_json(HTTPStatus.OK, {"status": "ok"})
            return

        if parsed.path in ("/", "/index.html"):
            with _STATE_LOCK:
                active_out = LATEST_OUTPUT_DIR if (LATEST_OUTPUT_DIR / "report.json").is_file() else DEFAULT_OUTPUT
            js_escaped_out = str(active_out).replace("\\", "\\\\").replace('"', '\\"')
            html = HTML_PAGE.replace("__DEFAULT_OUTPUT__", js_escaped_out).encode("utf-8")
            self._send_bytes(HTTPStatus.OK, "text/html; charset=utf-8", html)
            return

        if parsed.path == "/api/summary":
            out_dir = _resolve_allowed_output_dir(qs.get("output_dir", [None])[0])
            if out_dir is None:
                self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Invalid output directory"})
                return
            report_path = out_dir / "report.json"
            if not report_path.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": "No report found"})
                return
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self._send_json(HTTPStatus.OK, {"ok": True, "output_dir": str(out_dir), "report": report})
            return

        if parsed.path == "/api/preview":
            out_dir = _resolve_allowed_output_dir(qs.get("output_dir", [None])[0])
            if out_dir is None:
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid output directory"})
                return
            rel = qs.get("rel", [""])[0]
            target = _safe_output_asset(out_dir, rel)
            if not target or not target.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "File not found"})
                return
            raw = target.read_bytes()
            truncated = len(raw) > 32768
            text = raw[:32768].decode("utf-8", errors="replace")
            self._send_json(HTTPStatus.OK, {"size_bytes": len(raw), "truncated": truncated, "content": text})
            return

        if parsed.path == "/api/download-file":
            out_dir = _resolve_allowed_output_dir(qs.get("output_dir", [None])[0])
            if out_dir is None:
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid output directory"})
                return
            rel = qs.get("rel", [""])[0]
            target = _safe_output_asset(out_dir, rel)
            if not target or not target.is_file():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "File not found"})
                return
            self._send_bytes(HTTPStatus.OK, "application/octet-stream", target.read_bytes(), filename=target.name)
            return

        if parsed.path == "/api/download-zip":
            out_dir = _resolve_allowed_output_dir(qs.get("output_dir", [None])[0])
            if out_dir is None:
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid output directory"})
                return
            sanitized_dir = out_dir / "sanitized"
            if not sanitized_dir.is_dir():
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "No sanitized output found"})
                return
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for p in sorted(sanitized_dir.rglob("*")):
                    if p.is_file() and not p.is_symlink():
                        zf.write(p, arcname=p.relative_to(out_dir).as_posix())
                rp = out_dir / "report.json"
                if rp.is_file():
                    zf.write(rp, arcname="report.json")
            self._send_bytes(HTTPStatus.OK, "application/zip", buf.getvalue(), filename="rakshak-sanitized-output.zip")
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    def do_POST(self) -> None:
        if self.path != "/api/upload-run":
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return
        origin = self.headers.get("Origin")
        if origin and not re.fullmatch(r"https?://(?:localhost|127\.0\.0\.1)(?::\d+)?", origin):
            self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Cross-origin requests blocked."})
            return
        in_dir: Path | None = None
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > _MAX_UPLOAD_BYTES:
                self._send_json(
                    HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                    {"ok": False, "error": "Upload exceeds 50 MB limit or is empty."},
                )
                return
            raw = self.rfile.read(length)
            data = json.loads(raw.decode("utf-8"))
            secret = _SERVER_SECRET

            items = data.get("files") or []
            if not items:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"ok": False, "error": "No files uploaded."},
                )
                return

            run_id = f"{datetime.now().strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(4)}"
            run_root = RUNS_DIR / run_id
            in_dir = run_root / "input"
            out_dir = run_root / "output"
            in_dir.mkdir(parents=True, exist_ok=True)

            extracted_total = 0
            for item in items:
                rel_name = str(item.get("path") or "upload.txt")
                try:
                    file_bytes = base64.b64decode(item.get("b64") or "", validate=True)
                except (binascii.Error, ValueError):
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"ok": False, "error": "Invalid file encoding."},
                    )
                    return

                if rel_name.lower().endswith(".zip") and file_bytes.startswith(b"PK\x03\x04"):
                    try:
                        with zipfile.ZipFile(io.BytesIO(file_bytes)) as zf:
                            for member in zf.infolist():
                                if member.is_dir():
                                    continue
                                if stat.S_ISLNK(member.external_attr >> 16):
                                    continue
                                if extracted_total + member.file_size > _MAX_ZIP_EXTRACT_BYTES:
                                    self._send_json(
                                        HTTPStatus.BAD_REQUEST,
                                        {"ok": False, "error": "ZIP decompressed size exceeds 100 MB limit."},
                                    )
                                    return
                                dest = _safe_child_path(in_dir, member.filename)
                                if dest is None:
                                    continue
                                data_bytes = zf.read(member)
                                extracted_total += len(data_bytes)
                                if extracted_total > _MAX_ZIP_EXTRACT_BYTES:
                                    self._send_json(
                                        HTTPStatus.BAD_REQUEST,
                                        {"ok": False, "error": "ZIP decompressed size exceeds 100 MB limit."},
                                    )
                                    return
                                dest.parent.mkdir(parents=True, exist_ok=True)
                                dest.write_bytes(data_bytes)
                    except zipfile.BadZipFile:
                        dest = _safe_child_path(in_dir, Path(rel_name).name)
                        if dest:
                            dest.parent.mkdir(parents=True, exist_ok=True)
                            dest.write_bytes(file_bytes)
                else:
                    dest = _safe_child_path(in_dir, rel_name)
                    if dest is None:
                        dest = in_dir / Path(rel_name).name
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(file_bytes)

            result = _execute_pipeline(in_dir, out_dir, secret)
            status = HTTPStatus.OK if result["ok"] else HTTPStatus.BAD_REQUEST
            self._send_json(status, result)
        except Exception:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": "Processing error."})
        finally:
            if in_dir is not None and in_dir.exists():
                shutil.rmtree(in_dir, ignore_errors=True)


def main() -> int:
    host = "127.0.0.1"
    port = int(os.environ.get("PORT", "8080"))
    server = ThreadingHTTPServer((host, port), RakshakHandler)
    print(f"Rakshak dashboard listening on http://localhost:{port} (http://{host}:{port})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
