const $ = (id) => document.getElementById(id);

function getToken(name, fallback = "") {
  const val = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  return val || fallback;
}

let hasScannedApk = false;
let riskScore = 0;
let scanData = {
  apkName: "",
  packageName: "",
  verdict: "",
  family: "",
  reasons: [],
  allPermissions: []
};
let activePermFilter = "all";
let permSearchQuery = "";
let timerStart = null;
let timerInterval = null;
let network = null;
let riskChart = null;
let latestEmailScanData = null;

const SECTION_META = {
  overview: { eyebrow: "Workspace / 00", title: "Threat verification console" },
  stage1: { eyebrow: "Workspace / 01", title: "Pre-install warning" },
  stage2: { eyebrow: "Workspace / 02", title: "Permission monitor" },
  stage3: { eyebrow: "Workspace / 03", title: "OTP transfer simulator" },
  emailThreat: { eyebrow: "Workspace / 04", title: "Email threat triage" },
  stage6: { eyebrow: "Workspace / 05", title: "Risk & mule report" }
};

const HIGH_RISK_PERMS = new Set([
  "READ_SMS", "RECEIVE_SMS", "SEND_SMS", "WRITE_SMS",
  "SYSTEM_ALERT_WINDOW", "BIND_ACCESSIBILITY_SERVICE",
  "READ_CONTACTS", "WRITE_CONTACTS", "RECORD_AUDIO",
  "READ_PHONE_STATE", "READ_CALL_LOG", "PROCESS_OUTGOING_CALLS",
  "REQUEST_INSTALL_PACKAGES", "REQUEST_DELETE_PACKAGES",
  "UPDATE_PACKAGES_WITHOUT_USER_ACTION", "MANAGE_EXTERNAL_STORAGE",
  "BIND_DEVICE_ADMIN"
]);

const SENSITIVE_PERMS = new Set([
  "CAMERA", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION",
  "ACCESS_BACKGROUND_LOCATION", "READ_EXTERNAL_STORAGE",
  "WRITE_EXTERNAL_STORAGE", "QUERY_ALL_PACKAGES", "WRITE_SETTINGS",
  "GET_ACCOUNTS", "BLUETOOTH_CONNECT", "BLUETOOTH_SCAN",
  "BLUETOOTH_ADVERTISE", "POST_NOTIFICATIONS", "RECEIVE_BOOT_COMPLETED"
]);

const PERMISSION_INFO = {
  READ_SMS: ["✉", "Can read incoming and stored SMS messages (OTP exposure risk)"],
  RECEIVE_SMS: ["✉", "Can intercept incoming SMS messages in real time"],
  SEND_SMS: ["✉", "Can send SMS messages without user confirmation"],
  SYSTEM_ALERT_WINDOW: ["▣", "Can draw overlay windows above banking or sign-in screens"],
  BIND_ACCESSIBILITY_SERVICE: ["◎", "Can inspect screen content and automate device taps"],
  READ_CONTACTS: ["☷", "Can read saved contacts from the device"],
  RECORD_AUDIO: ["◉", "Can record audio via the device microphone"],
  READ_PHONE_STATE: ["☎", "Can read phone state, carrier, and device identifiers"],
  MANAGE_EXTERNAL_STORAGE: ["▤", "Broad access to read and modify files across shared storage"],
  REQUEST_INSTALL_PACKAGES: ["⇩", "Can prompt or initiate installation of secondary APKs"],
  REQUEST_DELETE_PACKAGES: ["✕", "Can request uninstallation of installed packages"],
  UPDATE_PACKAGES_WITHOUT_USER_ACTION: ["↻", "Can update packages silently without user prompt"],
  QUERY_ALL_PACKAGES: ["☰", "Can enumerate every application installed on the device"],
  CAMERA: ["◐", "Can capture photos and record video using the camera"],
  ACCESS_FINE_LOCATION: ["⌖", "Can access precise GPS coordinates"],
  ACCESS_COARSE_LOCATION: ["⌖", "Can access approximate network-based location"],
  READ_EXTERNAL_STORAGE: ["▤", "Can read files from shared device storage"],
  WRITE_EXTERNAL_STORAGE: ["▤", "Can write files to shared device storage"],
  WRITE_SETTINGS: ["⚙", "Can modify system settings"],
  INTERNET: ["⌁", "Full network access to send and receive remote data"],
  ACCESS_NETWORK_STATE: ["⌁", "Can inspect network connectivity status"],
  ACCESS_WIFI_STATE: ["⌁", "Can view Wi-Fi connection details"],
  CHANGE_WIFI_STATE: ["⌁", "Can connect to or disconnect from Wi-Fi networks"],
  CHANGE_NETWORK_STATE: ["⌁", "Can change network connectivity state"],
  CHANGE_WIFI_MULTICAST_STATE: ["⌁", "Can receive Wi-Fi multicast packets"],
  ACCESS_LOCAL_NETWORK: ["⌁", "Can discover and communicate with local-network devices"],
  BLUETOOTH: ["ᛒ", "Can pair with and transfer data over Bluetooth"],
  BLUETOOTH_ADMIN: ["ᛒ", "Can discover and configure local Bluetooth settings"],
  BLUETOOTH_CONNECT: ["ᛒ", "Can connect to paired Bluetooth devices"],
  BLUETOOTH_SCAN: ["ᛒ", "Can scan for nearby Bluetooth devices"],
  BLUETOOTH_ADVERTISE: ["ᛒ", "Can advertise to nearby Bluetooth devices"],
  POST_NOTIFICATIONS: ["⚑", "Can display push and local notifications"],
  RECEIVE_BOOT_COMPLETED: ["↻", "Can launch automatically when the device boots"],
  FOREGROUND_SERVICE: ["▶", "Can run persistent foreground background services"],
  FOREGROUND_SERVICE_DATA_SYNC: ["▶", "Can run foreground data-sync services"],
  FOREGROUND_SERVICE_CONNECTED_DEVICE: ["▶", "Can run foreground services for connected devices"],
  WAKE_LOCK: ["⚡", "Can prevent the processor or screen from sleeping"]
};

function showToast(message) {
  const stack = $("toastStack");
  if (!stack) return;
  const el = document.createElement("div");
  el.className = "toast";
  el.textContent = message;
  stack.appendChild(el);
  setTimeout(() => {
    el.style.opacity = "0";
    el.style.transform = "translateY(8px)";
    el.style.transition = "opacity 0.25s ease, transform 0.25s ease";
    setTimeout(() => el.remove(), 260);
  }, 3400);
}

function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return "";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatSentenceVerdict(rawVerdict) {
  const upper = String(rawVerdict || "").trim().toUpperCase();
  if (upper === "HIGH RISK" || upper === "MALICIOUS") return "High risk";
  if (upper === "MALICIOUS (DEMO)") return "High risk (demo)";
  if (upper === "SUSPICIOUS") return "Suspicious";
  if (upper === "LOW RISK" || upper === "SAFE" || upper === "BENIGN") return "Low risk";
  if (upper === "QUARANTINED") return "Quarantined";
  if (upper === "NONE" || upper === "NO_APK") return "None";
  if (!rawVerdict) return "Unclassified";
  const str = String(rawVerdict);
  return str.charAt(0).toUpperCase() + str.slice(1).toLowerCase();
}

function verdictTagClass(verdict) {
  const upper = String(verdict || "").trim().toUpperCase();
  if (upper.includes("HIGH") || upper.includes("MALICIOUS")) return "danger";
  if (upper.includes("SUSPICIOUS") || upper.includes("ELEVATED")) return "warning";
  return "success";
}

function gaugeFillColor(score) {
  if (score >= 70) return getToken("--color-danger-solid", "#EF4444");
  if (score >= 40) return getToken("--color-warning-solid", "#F59E0B");
  return getToken("--color-sky-bright", "#72B9F5");
}

function updateOverviewRiskBar(score) {
  const bar = $("overviewRiskBar");
  if (!bar) return;
  if (!hasScannedApk) {
    bar.style.width = "0%";
    return;
  }
  bar.style.width = `${Math.max(0, Math.min(100, score))}%`;
  bar.style.background = gaugeFillColor(score);
}

function updateStage1Gate(sortedPerms) {
  const emptyEl = $("stage1EmptyState");
  const gridEl = $("stage1ResultGrid");
  const badgeEl = $("stage1Badge");
  if (!emptyEl || !gridEl) return;

  if (!hasScannedApk) {
    emptyEl.classList.remove("hidden");
    gridEl.classList.add("hidden");
    if (badgeEl) {
      badgeEl.textContent = "Awaiting scan";
      badgeEl.className = "tag neutral";
    }
    return;
  }

  emptyEl.classList.add("hidden");
  gridEl.classList.remove("hidden");

  if ($("previewApkTitle")) $("previewApkTitle").textContent = scanData.apkName || "Uploaded APK";
  if ($("previewPkgId")) $("previewPkgId").textContent = scanData.packageName || "Package ID unavailable";
  if ($("previewRiskScore")) $("previewRiskScore").textContent = `${riskScore} / 100`;

  const pillsEl = $("previewTriggerPills");
  if (pillsEl) {
    const flagged = sortedPerms.filter(p => p.level === "high" || p.level === "sensitive").slice(0, 5);
    pillsEl.innerHTML = flagged.length
      ? flagged
          .map(p => `<span class="tag ${p.badgeClass}">${escapeHtml(p.shortName)}</span>`)
          .join("")
      : `<span class="tag success">No high-risk triggers</span>`;
  }

  const policyPill = $("previewPolicyPill");
  const stopCard = $("stopCard");
  const stopTitle = $("stopCardTitle");
  const stopDesc = $("stopCardDesc");

  if (riskScore >= 70) {
    if (badgeEl) { badgeEl.textContent = "High-risk alert"; badgeEl.className = "tag danger"; }
    if (policyPill) { policyPill.textContent = "Installation blocked by policy"; policyPill.className = "device-alert-pill danger"; }
    if (stopCard) stopCard.className = "stop-card";
    if (stopTitle) stopTitle.textContent = "Pause before installing this package.";
    if (stopDesc) stopDesc.textContent = "This application requests high-impact capabilities commonly abused to read verification codes, draw screen overlays, or automate device taps. Inspect the full risk report before proceeding.";
  } else if (riskScore >= 40) {
    if (badgeEl) { badgeEl.textContent = "Elevated risk"; badgeEl.className = "tag warning"; }
    if (policyPill) { policyPill.textContent = "Manual review advised"; policyPill.className = "device-alert-pill warning"; }
    if (stopCard) stopCard.className = "stop-card is-warning";
    if (stopTitle) stopTitle.textContent = "Review permissions before installing.";
    if (stopDesc) stopDesc.textContent = "This APK triggered elevated static or ML indicators. Verify the publisher and review its declared permissions before allowing installation.";
  } else {
    if (badgeEl) { badgeEl.textContent = "Low risk"; badgeEl.className = "tag success"; }
    if (policyPill) { policyPill.textContent = "Pre-install check cleared"; policyPill.className = "device-alert-pill success"; }
    if (stopCard) stopCard.className = "stop-card is-safe";
    if (stopTitle) stopTitle.textContent = "No critical pre-install threats detected.";
    if (stopDesc) stopDesc.textContent = "Static manifest and ML checks did not flag high-risk banking trojan indicators on this package. You can still inspect all declared capabilities in the full report.";
  }
}

let apiBase = window.location.protocol === "file:" ? "http://127.0.0.1:5000" : "";

function apiUrl(path) {
  return `${apiBase}${path}`;
}

async function parseJsonResponse(response) {
  const rawText = await response.text();
  if (!rawText) return {};
  try {
    return JSON.parse(rawText);
  } catch {
    const snippet = rawText.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim().slice(0, 180);
    return { message: snippet, error: snippet };
  }
}

async function checkApiHealth() {
  const pill = $("apiLivePill");
  const text = $("apiLiveText");
  const dot = $("sidebarStatusDot");
  const sideText = $("sidebarStatusText");
  const candidates =
    window.location.protocol === "file:"
      ? ["http://127.0.0.1:5000"]
      : window.location.port && window.location.port !== "5000"
        ? ["", "http://127.0.0.1:5000"]
        : [""];

  for (const base of candidates) {
    try {
      const res = await fetch(`${base}/api/health`);
      if (!res.ok) continue;
      apiBase = base;
      pill.classList.remove("offline");
      dot.classList.remove("offline");
      text.textContent = "API online";
      sideText.textContent = "Static engine active";
      return;
    } catch {
      // try next candidate
    }
  }

  pill.classList.add("offline");
  dot.classList.add("offline");
  text.textContent = "Demo offline mode";
  sideText.textContent = "Frontend preview mode";
}

function classifyPermission(fullPerm) {
  const shortName = String(fullPerm).split(".").pop() || String(fullPerm);
  const info = PERMISSION_INFO[shortName];
  if (HIGH_RISK_PERMS.has(shortName)) {
    return {
      fullName: fullPerm,
      shortName,
      level: "high",
      badgeText: "High risk",
      badgeClass: "danger",
      icon: info ? info[0] : "!",
      description: info ? info[1] : "High-risk capability requiring strict security review"
    };
  }
  if (SENSITIVE_PERMS.has(shortName)) {
    return {
      fullName: fullPerm,
      shortName,
      level: "sensitive",
      badgeText: "Sensitive",
      badgeClass: "warning",
      icon: info ? info[0] : "◈",
      description: info ? info[1] : "Accesses device sensors, storage, or system state"
    };
  }
  return {
    fullName: fullPerm,
    shortName,
    level: "standard",
    badgeText: "Standard",
    badgeClass: "neutral",
    icon: info ? info[0] : "•",
    description: info ? info[1] : "Declared Android manifest or app-scoped capability"
  };
}

function sortPermissions(permissions) {
  const rank = { high: 0, sensitive: 1, standard: 2 };
  return permissions
    .map(classifyPermission)
    .sort((a, b) => rank[a.level] - rank[b.level] || a.shortName.localeCompare(b.shortName));
}

function renderPermissions(allPerms, scanned) {
  const sorted = sortPermissions(allPerms);
  const highCount = sorted.filter(p => p.level === "high").length;
  const sensitiveCount = sorted.filter(p => p.level === "sensitive").length;
  const standardCount = sorted.filter(p => p.level === "standard").length;

  if ($("countAll")) $("countAll").textContent = sorted.length;
  if ($("countHigh")) $("countHigh").textContent = highCount;
  if ($("countSensitive")) $("countSensitive").textContent = sensitiveCount;
  if ($("countStandard")) $("countStandard").textContent = standardCount;

  $("flaggedCount").textContent = sorted.length;
  $("flaggedMeta").textContent = scanned
    ? `${highCount} high-risk · ${sensitiveCount} sensitive`
    : "No APK scanned yet";

  updateStage1Gate(sorted);

  if (scanned) {
    $("overviewPermissionsPanel").classList.remove("hidden");
    $("overviewPkgName").textContent = scanData.packageName
      ? `${scanData.apkName} · ${scanData.packageName}`
      : scanData.apkName;
    $("overviewPermCount").textContent = `${sorted.length} permissions`;
    $("overviewPermList").innerHTML = sorted.length
      ? sorted
          .map(
            p =>
              `<span class="perm-pill ${p.level}" title="${escapeHtml(p.fullName)} — ${escapeHtml(p.description)}">${escapeHtml(p.shortName)}</span>`
          )
          .join("")
      : `<span class="muted">No permissions declared in this APK manifest.</span>`;
  }

  $("permissionSubtitle").textContent = scanned
    ? `Showing all ${sorted.length} permissions declared by ${scanData.apkName}${scanData.packageName ? ` (${scanData.packageName})` : ""}.`
    : "No APK scanned yet — upload an APK on Overview to load its manifest permissions.";
  $("permissionCountTag").textContent = scanned
    ? `${sorted.length} declared`
    : "0 permissions";
  $("permissionCountTag").className = !scanned
    ? "tag neutral"
    : highCount > 0
      ? "tag danger"
      : "tag neutral";

  if ($("stage2Badge")) {
    if (!scanned) {
      $("stage2Badge").textContent = "Awaiting scan";
      $("stage2Badge").className = "tag neutral";
    } else if (highCount > 0) {
      $("stage2Badge").textContent = `${highCount} high-risk flagged`;
      $("stage2Badge").className = "tag danger";
    } else {
      $("stage2Badge").textContent = "Manifest audited";
      $("stage2Badge").className = "tag success";
    }
  }

  const q = permSearchQuery.trim().toLowerCase();
  const filtered = sorted.filter(p => {
    const matchesTier = activePermFilter === "all" || p.level === activePermFilter;
    const matchesSearch =
      !q ||
      p.shortName.toLowerCase().includes(q) ||
      p.fullName.toLowerCase().includes(q) ||
      p.description.toLowerCase().includes(q);
    return matchesTier && matchesSearch;
  });

  $("permissionList").innerHTML = !scanned
    ? `<p class="muted">No APK scanned yet. Upload and scan an <code>.apk</code> file on Overview to inspect its manifest permissions.</p>`
    : filtered.length
      ? filtered
          .map(
            p => `
      <div class="permission-row level-${p.level}" role="listitem">
        <div class="permission-icon" aria-hidden="true">${p.icon}</div>
        <div class="permission-info">
          <b>${escapeHtml(p.shortName)}</b>
          <small>${escapeHtml(p.description)}</small>
          <code>${escapeHtml(p.fullName)}</code>
        </div>
        <span class="tag ${p.badgeClass}">${p.badgeText}</span>
      </div>
    `
          )
          .join("")
      : `<p class="muted">No permissions match the current filter or search query.</p>`;
}

function showSection(id) {
  const target = $(id);
  if (!target) return;
  document.querySelectorAll(".page-section").forEach(s => s.classList.add("hidden"));
  target.classList.remove("hidden");

  document.querySelectorAll(".nav-item").forEach(b => {
    const isActive = b.dataset.target === id;
    b.classList.toggle("active", isActive);
    if (isActive) {
      b.setAttribute("aria-current", "page");
    } else {
      b.removeAttribute("aria-current");
    }
  });

  const meta = SECTION_META[id];
  if (meta) {
    $("activeSectionEyebrow").textContent = meta.eyebrow;
    $("activeSectionTitle").textContent = meta.title;
  }

  if (id === "stage6") {
    requestAnimationFrame(() => drawNetwork());
  } else if (id === "emailThreat" && !latestEmailScanData) {
    loadLatestEmailResults();
  }
}

const navButtons = Array.from(document.querySelectorAll(".nav-item"));
navButtons.forEach((btn, idx) => {
  btn.addEventListener("click", () => showSection(btn.dataset.target));
  btn.addEventListener("keydown", e => {
    if (e.key === "ArrowDown" || e.key === "ArrowRight") {
      e.preventDefault();
      navButtons[(idx + 1) % navButtons.length].focus();
    } else if (e.key === "ArrowUp" || e.key === "ArrowLeft") {
      e.preventDefault();
      navButtons[(idx - 1 + navButtons.length) % navButtons.length].focus();
    }
  });
});

document.querySelectorAll("[data-jump]").forEach(btn => {
  btn.addEventListener("click", () => showSection(btn.dataset.jump));
});

if ($("quickReportBtn")) {
  $("quickReportBtn").addEventListener("click", () => showSection("stage6"));
}

const filterButtons = Array.from(document.querySelectorAll(".perm-filter"));
filterButtons.forEach((btn, idx) => {
  btn.addEventListener("click", () => {
    activePermFilter = btn.dataset.filter;
    filterButtons.forEach(b => {
      const active = b === btn;
      b.classList.toggle("active", active);
      b.setAttribute("aria-pressed", String(active));
    });
    renderPermissions(scanData.allPermissions, $("scanStatus").textContent === "Completed");
  });
  btn.addEventListener("keydown", e => {
    if (e.key === "ArrowRight") {
      e.preventDefault();
      filterButtons[(idx + 1) % filterButtons.length].focus();
    } else if (e.key === "ArrowLeft") {
      e.preventDefault();
      filterButtons[(idx - 1 + filterButtons.length) % filterButtons.length].focus();
    }
  });
});

if ($("permSearch")) {
  $("permSearch").addEventListener("input", (e) => {
    permSearchQuery = e.target.value || "";
    renderPermissions(scanData.allPermissions, $("scanStatus").textContent === "Completed");
  });
}

$("showRisk").addEventListener("click", () => showSection("stage6"));
$("openPermMonitor").addEventListener("click", () => showSection("stage2"));

$("dismissWarning").addEventListener("click", () => {
  $("dismissWarning").textContent = "Alert dismissed";
  $("dismissWarning").disabled = true;
  showToast("Pre-install alert dismissed.");
});

function wireDropzone(zoneId, inputEl, onUpdate) {
  const zone = $(zoneId);
  if (!zone || !inputEl) return;

  ["dragenter", "dragover"].forEach(evt => {
    zone.addEventListener(evt, e => {
      e.preventDefault();
      zone.classList.add("is-dragover");
    });
  });

  ["dragleave", "drop"].forEach(evt => {
    zone.addEventListener(evt, e => {
      e.preventDefault();
      zone.classList.remove("is-dragover");
    });
  });

  zone.addEventListener("drop", e => {
    const dropped = e.dataTransfer?.files;
    if (!dropped || !dropped.length) return;
    const dt = new DataTransfer();
    Array.from(dropped).forEach(f => dt.items.add(f));
    inputEl.files = dt.files;
    onUpdate();
  });
}

function updateApkFileLabel() {
  const f = $("apkFile").files[0];
  $("fileName").textContent = f ? `${f.name} (${formatBytes(f.size)})` : "No file selected";
}

$("apkFile").addEventListener("change", updateApkFileLabel);
wireDropzone("apkDropzone", $("apkFile"), updateApkFileLabel);

$("scanButton").addEventListener("click", async () => {
  const file = $("apkFile").files[0];
  if (!file) {
    $("scanMessage").textContent = "Select an APK file first to begin static verification.";
    showToast("Choose an .apk file first.");
    return;
  }
  $("scanButton").disabled = true;
  $("scanButton").textContent = "Scanning package…";
  if ($("scanProgressWrap")) $("scanProgressWrap").classList.remove("hidden");
  $("scanMessage").textContent = `Uploading ${file.name} to /api/scan…`;
  try {
    const form = new FormData();
    form.append("file", file);
    const response = await fetch(apiUrl("/api/scan"), { method: "POST", body: form });
    const data = await parseJsonResponse(response);
    if (!response.ok) {
      if (response.status === 413) {
        throw new Error(data.message || "File exceeds the server upload size limit (HTTP 413)");
      }
      throw new Error(data.message || data.error || `Server returned ${response.status}`);
    }
    applyScanResult(data, file.name);
    $("scanMessage").textContent = `Scan complete · Family: ${scanData.family} · ${scanData.allPermissions.length} declared permissions.`;
    $("scanStatus").textContent = "Completed";
    $("scanStatusMeta").textContent = scanData.apkName;
    showToast(`Scan complete: ${scanData.apkName} scored ${riskScore}/100.`);
  } catch (err) {
    const hint = err instanceof TypeError
      ? " Confirm the Flask server is running on port 5000."
      : "";
    $("scanMessage").textContent = `Scan failed: ${err.message}.${hint}`;
    $("scanStatus").textContent = "Error";
    showToast(`APK scan failed: ${err.message}`);
  } finally {
    if ($("scanProgressWrap")) $("scanProgressWrap").classList.add("hidden");
    $("scanButton").disabled = false;
    $("scanButton").textContent = "Run security scan →";
  }
});

function applyScanResult(data, fallbackName) {
  hasScannedApk = true;
  const score = Number(data.risk_score ?? data.score);
  if (Number.isFinite(score)) riskScore = Math.max(0, Math.min(100, score));

  if ($("dismissWarning")) {
    $("dismissWarning").textContent = "Dismiss alert";
    $("dismissWarning").disabled = false;
  }

  scanData.apkName = data.apk_name || data.analysis?.apk_name || fallbackName || "Uploaded APK";
  scanData.packageName = data.package_name || data.analysis?.package_name || "";
  scanData.verdict = data.verdict || data.label || scanData.verdict;
  scanData.family = data.family || data.malware_family || scanData.family;

  const rawAll = Array.isArray(data.all_permissions)
    ? [...data.all_permissions]
    : Array.isArray(data.analysis?.all_permissions)
      ? [...data.analysis.all_permissions]
      : Array.isArray(data.suspicious_permissions)
        ? [...data.suspicious_permissions]
        : [];

  if (
    data.analysis?.accessibility_service_detected &&
    !rawAll.some(p => p.endsWith("BIND_ACCESSIBILITY_SERVICE"))
  ) {
    rawAll.unshift("android.permission.BIND_ACCESSIBILITY_SERVICE");
  }

  scanData.allPermissions = rawAll;
  scanData.reasons = Array.isArray(data.suspicious_permissions) ? data.suspicious_permissions : [];

  $("overviewRisk").innerHTML = `${riskScore}<small>/100</small>`;
  if ($("overviewRiskMeta")) $("overviewRiskMeta").textContent = "Static + ML composite score";
  updateOverviewRiskBar(riskScore);
  $("riskValue").textContent = riskScore;

  const mlConf = data.ml_classification?.confidence;
  $("familyValue").textContent =
    mlConf != null ? `${scanData.family} (${mlConf}% confidence)` : scanData.family;

  const apiFindingsCount = (data.risk_report?.findings || []).length;
  $("reportFlags").textContent = `${scanData.allPermissions.length} sought · ${apiFindingsCount} risk flags`;
  $("sourceValue").textContent = data.ml_classification?.method || "Static manifest + ML classifier";

  const shortAll = sortPermissions(scanData.allPermissions).map(p => p.shortName);
  $("reportReason").textContent = shortAll.length
    ? `Permissions declared (${shortAll.length}): ${shortAll.join(", ")}`
    : "No permissions declared in this APK manifest.";

  $("verdictTag").textContent = formatSentenceVerdict(scanData.verdict);
  $("verdictTag").className =
    riskScore >= 70 ? "tag danger" : riskScore >= 40 ? "tag warning" : "tag success";
  $("riskLabel").textContent =
    riskScore >= 70 ? "High risk" : riskScore >= 40 ? "Elevated risk" : "Low risk";

  if (riskChart) {
    riskChart.data.datasets[0].data = [riskScore, 100 - riskScore];
    riskChart.data.datasets[0].backgroundColor = [
      gaugeFillColor(riskScore),
      getToken("--color-bg-subtle", "#164B9A")
    ];
    riskChart.update();
  }

  renderPermissions(scanData.allPermissions, true);
}

/* ==========================================================================
   Stage 03 — OTP Timing Sandbox
   ========================================================================== */

function updateCadenceBar(elapsedMs) {
  const fill = $("cadenceFill");
  if (!fill) return;
  const pct = Math.max(2, Math.min(100, (elapsedMs / 2000) * 100));
  fill.style.width = `${pct}%`;
}

$("startTransfer").addEventListener("click", () => {
  clearInterval(timerInterval);
  timerStart = performance.now();
  $("demoOtp").value = "";
  $("demoOtp").disabled = false;
  $("autoFill").disabled = false;
  $("startTransfer").textContent = "Restart timing window";
  $("timerState").textContent = "Timing window open";
  $("simMessage").textContent = "Window active. Type six digits manually or trigger simulated trojan auto-fill.";
  $("entryTime").textContent = "Measuring…";
  $("eventType").textContent = "Awaiting code";
  if ($("interceptDecision")) $("interceptDecision").textContent = "Pending";
  $("elapsed").textContent = "0.000 sec";
  updateCadenceBar(0);
  $("demoOtp").focus();

  timerInterval = setInterval(() => {
    if (timerStart !== null) {
      const ms = performance.now() - timerStart;
      $("elapsed").textContent = `${(ms / 1000).toFixed(3)} sec`;
      updateCadenceBar(ms);
    }
  }, 45);
});

async function sendInterceptEvent(kind, elapsedMs) {
  const isAutoFill = kind === "Simulated auto-fill";
  const response = await fetch(apiUrl("/api/intercept"), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      sender: "Demo_User_001",
      receiver: "Demo_UPI_001",
      amount: 1000,
      behavior_events: isAutoFill ? ["AUTOMATED_OTP"] : [],
      event_type: isAutoFill ? "simulated_auto_fill" : "manual_demo_entry",
      elapsed_ms: Math.round(elapsedMs)
    })
  });
  const result = await parseJsonResponse(response);
  if (!response.ok) throw new Error(result.error || result.message || `Intercept API returned ${response.status}`);
  return result;
}

async function finishOtp(kind) {
  if (timerStart === null) {
    $("simMessage").textContent = "Start the timing window first.";
    return;
  }
  const elapsedMs = performance.now() - timerStart;
  clearInterval(timerInterval);
  updateCadenceBar(elapsedMs);
  const formatted = `${(elapsedMs / 1000).toFixed(3)} sec`;
  $("elapsed").textContent = formatted;
  $("entryTime").textContent = formatted;
  $("eventType").textContent = kind;
  $("timerState").textContent = "Sample recorded";
  $("simMessage").textContent =
    kind === "Simulated auto-fill"
      ? "Automated injection flagged (fictional value 123456)."
      : "Manual six-digit entry recorded.";
  try {
    const result = await sendInterceptEvent(kind, elapsedMs);
    if ($("interceptDecision")) {
      $("interceptDecision").textContent = `${result.decision} (${result.combined_risk_score}/100)`;
    }
    $("simMessage").textContent += ` Engine decision: ${result.decision} (${formatSentenceVerdict(result.verdict)}, score ${result.combined_risk_score}/100).`;
  } catch (err) {
    if ($("interceptDecision")) $("interceptDecision").textContent = "Offline";
    $("simMessage").textContent += ` Intercept check unavailable: ${err.message}.`;
  }
  $("demoOtp").disabled = true;
  $("autoFill").disabled = true;
  timerStart = null;
}

$("demoOtp").addEventListener("input", () => {
  $("demoOtp").value = $("demoOtp").value.replace(/\D/g, "").slice(0, 6);
  if ($("demoOtp").value.length === 6 && timerStart !== null) finishOtp("Manual entry");
});

$("autoFill").addEventListener("click", () => {
  if (timerStart === null) return;
  $("demoOtp").value = "123456";
  finishOtp("Simulated auto-fill");
});

/* ==========================================================================
   Stage 05 — Risk Gauge, Mule Topology & PDF Dossier
   ========================================================================== */

function drawGauge() {
  const ctx = $("riskChart").getContext("2d");
  const initialVal = hasScannedApk ? riskScore : 0;
  riskChart = new Chart(ctx, {
    type: "doughnut",
    data: {
      datasets: [
        {
          data: [initialVal, 100 - initialVal],
          backgroundColor: [
            gaugeFillColor(initialVal),
            getToken("--color-bg-subtle", "#164B9A")
          ],
          borderWidth: 0,
          circumference: 180,
          rotation: 270,
          cutout: "82%",
          borderRadius: 999
        }
      ]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { display: false }, tooltip: { enabled: false } }
    }
  });
}

function renderCanvasNetworkFallback(container, graphNodes, graphEdges, suspiciousIds) {
  container.innerHTML = "";
  const canvas = document.createElement("canvas");
  const width = container.clientWidth || 560;
  const height = container.clientHeight || 280;
  const dpr = window.devicePixelRatio || 1;
  canvas.width = width * dpr;
  canvas.height = height * dpr;
  canvas.style.width = "100%";
  canvas.style.height = "100%";
  container.appendChild(canvas);

  const ctx = canvas.getContext("2d");
  ctx.scale(dpr, dpr);

  const textPrimary = getToken("--color-text-primary", "#D9EEFF");
  const nodeFill = getToken("--color-azure-primary", "#2879D0");
  const nodeBorder = getToken("--color-sky-bright", "#72B9F5");
  const edgeCol = getToken("--color-azure-primary", "#2879D0");
  const mutedCol = getToken("--color-text-muted", "#72B9F5");
  const dangerSolid = getToken("--color-danger-solid", "#EF4444");
  const dangerBorder = getToken("--color-danger-text", "#FECACA");

  const presetPos = {
    A001: [width * 0.18, height * 0.25],
    A002: [width * 0.18, height * 0.68],
    MULE01: [width * 0.5, height * 0.46],
    B001: [width * 0.82, height * 0.25],
    B002: [width * 0.82, height * 0.68]
  };

  const positions = {};
  graphNodes.forEach((node, idx) => {
    if (presetPos[node.id]) {
      positions[node.id] = presetPos[node.id];
    } else {
      const angle = (idx / Math.max(1, graphNodes.length)) * Math.PI * 2;
      positions[node.id] = [
        width * 0.5 + Math.cos(angle) * (width * 0.3),
        height * 0.5 + Math.sin(angle) * (height * 0.32)
      ];
    }
  });

  graphEdges.forEach(edge => {
    const p1 = positions[edge.from];
    const p2 = positions[edge.to];
    if (!p1 || !p2) return;
    const dx = p2[0] - p1[0];
    const dy = p2[1] - p1[1];
    const len = Math.hypot(dx, dy) || 1;
    const ux = dx / len;
    const uy = dy / len;
    const r = 20;
    const sx = p1[0] + ux * r;
    const sy = p1[1] + uy * r;
    const ex = p2[0] - ux * (r + 5);
    const ey = p2[1] - uy * (r + 5);

    ctx.strokeStyle = edgeCol;
    ctx.lineWidth = 1.5;
    ctx.beginPath();
    ctx.moveTo(sx, sy);
    ctx.lineTo(ex, ey);
    ctx.stroke();

    const headLen = 7;
    const angle = Math.atan2(ey - sy, ex - sx);
    ctx.fillStyle = nodeBorder;
    ctx.beginPath();
    ctx.moveTo(ex, ey);
    ctx.lineTo(ex - headLen * Math.cos(angle - Math.PI / 6), ey - headLen * Math.sin(angle - Math.PI / 6));
    ctx.lineTo(ex - headLen * Math.cos(angle + Math.PI / 6), ey - headLen * Math.sin(angle + Math.PI / 6));
    ctx.closePath();
    ctx.fill();

    if (edge.amount != null) {
      const mx = (sx + ex) / 2;
      const my = (sy + ey) / 2 - 7;
      ctx.font = "600 11px 'IBM Plex Mono', monospace";
      ctx.fillStyle = mutedCol;
      ctx.textAlign = "center";
      ctx.fillText(`₹${edge.amount}`, mx, my);
    }
  });

  graphNodes.forEach(node => {
    const pos = positions[node.id];
    const isSuspicious = suspiciousIds.has(node.id);
    ctx.beginPath();
    ctx.arc(pos[0], pos[1], 18, 0, Math.PI * 2);
    ctx.fillStyle = isSuspicious ? dangerSolid : nodeFill;
    ctx.fill();
    ctx.lineWidth = 2.5;
    ctx.strokeStyle = isSuspicious ? dangerBorder : nodeBorder;
    ctx.stroke();

    ctx.font = "600 11px 'IBM Plex Mono', monospace";
    ctx.fillStyle = textPrimary;
    ctx.textAlign = "center";
    ctx.fillText(node.label || node.id, pos[0], pos[1] + 33);
  });
}

async function drawNetwork() {
  const container = $("network");
  if (!container) return;

  const sampleTransactions = [
    { sender: "A001", receiver: "MULE01", amount: 5000 },
    { sender: "A002", receiver: "MULE01", amount: 3000 },
    { sender: "MULE01", receiver: "B001", amount: 4000 },
    { sender: "MULE01", receiver: "B002", amount: 4000 }
  ];

  let graphNodes = [
    { id: "A001", label: "A001" },
    { id: "A002", label: "A002" },
    { id: "MULE01", label: "MULE01" },
    { id: "B001", label: "B001" },
    { id: "B002", label: "B002" }
  ];
  let graphEdges = [
    { from: "A001", to: "MULE01", amount: 5000 },
    { from: "A002", to: "MULE01", amount: 3000 },
    { from: "MULE01", to: "B001", amount: 4000 },
    { from: "MULE01", to: "B002", amount: 4000 }
  ];
  let suspiciousIds = new Set(["MULE01"]);

  try {
    const response = await fetch(apiUrl("/api/mule-analysis"), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ transactions: sampleTransactions })
    });
    if (response.ok) {
      const data = await response.json();
      if (data.graph?.nodes?.length) graphNodes = data.graph.nodes;
      if (data.graph?.edges?.length) graphEdges = data.graph.edges;
      suspiciousIds = new Set((data.suspicious_accounts || []).map(item => item.account));
      $("networkSubtitle").textContent = `${suspiciousIds.size} pass-through mule node(s) detected across ${graphEdges.length} transfers`;
      $("networkStatusTag").textContent = suspiciousIds.size ? "Mule flagged" : "Verified";
      $("networkStatusTag").className = suspiciousIds.size ? "tag danger" : "tag success";
    }
  } catch {
    $("networkSubtitle").textContent = "Showing local pass-through transfer topology";
    $("networkStatusTag").textContent = "Local graph";
  }

  if (network && typeof network.destroy === "function") {
    network.destroy();
    network = null;
  }

  const textPrimary = getToken("--color-text-primary", "#D9EEFF");
  const nodeFill = getToken("--color-azure-primary", "#2879D0");
  const nodeBorder = getToken("--color-sky-bright", "#72B9F5");
  const edgeCol = getToken("--color-azure-primary", "#2879D0");
  const mutedCol = getToken("--color-text-muted", "#72B9F5");
  const dangerSolid = getToken("--color-danger-solid", "#EF4444");
  const dangerBorder = getToken("--color-danger-text", "#FECACA");

  if (window.vis && typeof window.vis.Network === "function") {
    try {
      container.innerHTML = "";
      const nodes = new vis.DataSet(
        graphNodes.map(node => ({
          id: node.id,
          label: node.label || node.id,
          color: suspiciousIds.has(node.id)
            ? {
                background: dangerSolid,
                border: dangerBorder,
                highlight: { background: dangerSolid, border: textPrimary },
                hover: { background: dangerSolid, border: textPrimary }
              }
            : {
                background: nodeFill,
                border: nodeBorder,
                highlight: { background: nodeBorder, border: textPrimary },
                hover: { background: nodeBorder, border: textPrimary }
              },
          font: { color: textPrimary, face: "IBM Plex Mono", size: 12 }
        }))
      );
      const edges = new vis.DataSet(
        graphEdges.map(edge => ({
          from: edge.from,
          to: edge.to,
          label: edge.amount != null ? `₹${edge.amount}` : "",
          arrows: "to",
          font: { color: mutedCol, strokeWidth: 0, face: "IBM Plex Mono", size: 11 }
        }))
      );
      network = new vis.Network(
        container,
        { nodes, edges },
        {
          autoResize: true,
          physics: { stabilization: true },
          nodes: { shape: "dot", size: 16, borderWidth: 2 },
          edges: { color: { color: edgeCol, highlight: nodeBorder, hover: nodeBorder }, width: 1.5, smooth: { type: "dynamic" } },
          interaction: { hover: true }
        }
      );
      const fitWithPadding = () => {
        if (!network) return;
        network.fit({ animation: false });
        const currentScale = network.getScale();
        if (currentScale > 0) {
          network.moveTo({ scale: currentScale * 0.78, animation: false });
        }
      };
      network.once("stabilizationIterationsDone", fitWithPadding);
      setTimeout(() => {
        if (network) {
          network.redraw();
          fitWithPadding();
        }
      }, 150);
      return;
    } catch (visErr) {
      console.warn("vis.Network fallback activated:", visErr);
    }
  }

  renderCanvasNetworkFallback(container, graphNodes, graphEdges, suspiciousIds);
}

$("exportPdf").addEventListener("click", () => {
  if (!hasScannedApk) {
    showToast("Scan an APK first before exporting a verification dossier.");
    return;
  }
  if (!window.jspdf) {
    showToast("PDF library did not load. Check your internet connection.");
    return;
  }
  const { jsPDF } = window.jspdf;
  const doc = new jsPDF();

  doc.setFillColor(217, 238, 255);
  doc.rect(0, 0, 210, 297, "F");
  doc.setTextColor(8, 15, 36);
  doc.setFontSize(22);
  doc.text("APK Shield", 18, 24);
  doc.setTextColor(22, 75, 154);
  doc.setFontSize(11);
  doc.text("Static & Behavioral Threat Verification Dossier", 18, 33);
  doc.setDrawColor(40, 121, 208);
  doc.line(18, 40, 192, 40);

  doc.setTextColor(8, 15, 36);
  doc.setFontSize(11);
  doc.text(`Package: ${String(scanData.apkName)}`, 18, 52);
  doc.text(`Verdict: ${formatSentenceVerdict(scanData.verdict)}`, 18, 61);
  doc.text(`Composite risk score: ${riskScore}/100`, 18, 70);
  doc.text(`ML detection family: ${String(scanData.family)}`, 18, 79);

  const perms = sortPermissions(scanData.allPermissions);
  doc.text(`Declared permissions (${perms.length}):`, 18, 93);
  let y = 102;
  doc.setFontSize(10);
  perms.forEach(p => {
    if (y > 274) {
      doc.addPage();
      doc.setFillColor(217, 238, 255);
      doc.rect(0, 0, 210, 297, "F");
      doc.setTextColor(8, 15, 36);
      doc.setFontSize(10);
      y = 24;
    }
    doc.text(`- [${p.badgeText}] ${p.fullName}`, 22, y);
    y += 7;
  });
  doc.save("APK-Shield-Verification-Dossier.pdf");
  showToast("Exported APK-Shield-Verification-Dossier.pdf");
});

/* ==========================================================================
   Stage 04 — Bulk Email Threat Detection
   ========================================================================== */

function renderEmailDetail(emailItem) {
  if (!emailItem) {
    $("emailDetailPanel").classList.add("hidden");
    return;
  }

  $("emailDetailPanel").classList.remove("hidden");
  $("emailDetailSubject").textContent = emailItem.subject || "(No subject)";
  $("emailDetailMeta").textContent = `Priority #${emailItem.priority_rank || "-"} · From: ${emailItem.sender || "Unknown"} · File: ${emailItem.filename || ""}`;
  $("emailDetailVerdict").textContent = formatSentenceVerdict(emailItem.verdict);
  $("emailDetailVerdict").className = `tag ${verdictTagClass(emailItem.verdict)}`;

  const sb = emailItem.score_breakdown || {};
  $("emailDetailScoreLine").textContent =
    `Email risk (${sb.email_risk_score ?? emailItem.email_risk_score}) + APK risk (${sb.apk_risk_score ?? emailItem.apk_risk_score}) = Combined threat score ${sb.combined_threat_score ?? emailItem.combined_threat_score}/100`;

  const indicators = emailItem.email_indicators || [];
  $("emailDetailIndicators").innerHTML = indicators.length
    ? indicators
        .map(
          ind =>
            `<li><b>${escapeHtml(ind.label)} (+${ind.weight})</b>: ${escapeHtml(ind.detail)}</li>`
        )
        .join("")
    : `<li class="muted">No suspicious email indicators detected.</li>`;

  const urls = emailItem.urls || [];
  $("emailDetailUrls").innerHTML = urls.length
    ? urls
        .map(u => {
          const badge = u.is_suspicious
            ? `<span class="tag danger">Suspicious</span>`
            : `<span class="tag neutral">URL</span>`;
          const why = (u.reasons || []).length
            ? ` — ${escapeHtml(u.reasons.join("; "))}`
            : "";
          return `<li>${badge} <code>${escapeHtml(u.url)}</code>${why}</li>`;
        })
        .join("")
    : `<li class="muted">No URLs found in this message.</li>`;

  const apks = emailItem.apk_attachments || [];
  const oversized = emailItem.oversized_attachments || [];
  const apkCards = apks.map(apk => {
    const perms =
      apk.all_permissions && apk.all_permissions.length
        ? apk.all_permissions
        : apk.suspicious_permissions || [];
    const findings = (apk.findings || [])
      .map(f => `${f.category}: ${f.description} (+${f.weight})`)
      .join("; ");
    return `
      <div class="apk-card">
        <div class="panel-head" style="margin-bottom:12px">
          <b>${escapeHtml(apk.filename)}</b>
          <span class="tag ${verdictTagClass(apk.apk_verdict)}">${escapeHtml(formatSentenceVerdict(apk.quarantine_status))} · ${apk.apk_risk_score}/100</span>
        </div>
        <div>Family: <b>${escapeHtml(apk.family || "Unclassified")}</b> · Batch count: <b>${apk.occurrences_in_batch || 1}</b>${apk.is_duplicate ? ' <span class="tag warning">Duplicate SHA-256</span>' : ""}</div>
        <code>SHA-256: ${escapeHtml(apk.sha256)}</code>
        <div class="muted">${findings ? `Findings: ${escapeHtml(findings)}` : "No RiskEngine permissions or API flags triggered."}</div>
        <div class="muted">Permissions declared (${perms.length}): ${perms.length ? escapeHtml(perms.map(p => p.split(".").pop()).join(", ")) : "None"}</div>
      </div>
    `;
  });

  oversized.forEach(o => {
    apkCards.push(`
      <div class="apk-card">
        <b>${escapeHtml(o.filename)}</b> <span class="tag danger">${escapeHtml(formatSentenceVerdict(o.status))}</span>
        <div class="muted">Rejected safely before quarantine (${o.size_bytes} bytes).</div>
      </div>
    `);
  });

  $("emailDetailApks").innerHTML = apkCards.length
    ? apkCards.join("")
    : `<p class="muted">No APK attachments in this email.</p>`;
}

function renderEmailScanResults(data) {
  latestEmailScanData = data;
  const summary = data.summary || {};
  const emails = data.emails || [];

  $("emailTotalCount").textContent = summary.emails_processed ?? emails.length;
  $("emailApkCount").textContent = summary.apk_attachments_detected ?? 0;
  $("emailUniqueApkMeta").textContent = `${summary.unique_apk_count ?? 0} unique SHA-256`;
  $("emailUrlCount").textContent = summary.suspicious_urls_detected ?? 0;
  $("emailDupCount").textContent = summary.duplicate_attachments ?? 0;
  $("emailHighRiskCount").textContent = summary.high_risk_emails ?? 0;

  if ((summary.apk_attachments_detected ?? 0) > 0) {
    $("emailQuarantineTag").textContent = `${summary.unique_apk_count} APK(s) quarantined`;
    $("emailQuarantineTag").className = "tag warning";
    $("emailQuarantineMeta").textContent = "APKs isolated safely";
  } else {
    $("emailQuarantineTag").textContent = emails.length ? "No APKs attached" : "Quarantine idle";
    $("emailQuarantineTag").className = "tag neutral";
    $("emailQuarantineMeta").textContent = "Static inspection active";
  }

  if (!emails.length) {
    $("emailTableBody").innerHTML = `<tr><td colspan="10" class="muted center">No email batch scanned yet.</td></tr>`;
    renderEmailDetail(null);
    return;
  }

  $("emailTableBody").innerHTML = emails
    .map((item, idx) => {
      const apkNames = (item.apk_attachments || []).map(a => a.filename);
      const oversizedNames = (item.oversized_attachments || []).map(o => `${o.filename} (oversized)`);
      const attText = [...apkNames, ...oversizedNames].join(", ") || "None";
      const dupBadge = (item.apk_attachments || []).some(a => a.is_duplicate)
        ? ` <span class="tag warning">Dup</span>`
        : "";
      const qClass = item.quarantine_status === "QUARANTINED" ? "warning" : "neutral";
      const combined = Math.max(0, Math.min(100, Number(item.combined_threat_score) || 0));
      const barColor = gaugeFillColor(combined);
      return `
      <tr data-row-index="${idx}" class="${idx === 0 ? "is-selected" : ""}">
        <td><b>${item.priority_rank || idx + 1}</b></td>
        <td>${escapeHtml(item.sender || "Unknown")}</td>
        <td>${escapeHtml(item.subject || "(No subject)")}</td>
        <td>${escapeHtml(attText)}${dupBadge}</td>
        <td>${item.email_risk_score}</td>
        <td>${item.apk_risk_score}</td>
        <td>
          <div class="score-cell">
            <b>${combined}</b>
            <div class="score-mini-bar" aria-hidden="true"><span style="width:${combined}%;background:${barColor}"></span></div>
          </div>
        </td>
        <td><span class="tag ${qClass}">${escapeHtml(formatSentenceVerdict(item.quarantine_status))}</span></td>
        <td><span class="tag ${verdictTagClass(item.verdict)}">${escapeHtml(formatSentenceVerdict(item.verdict))}</span></td>
        <td><button class="ghost-button small-btn email-inspect-btn" data-index="${idx}" type="button">Inspect</button></td>
      </tr>
    `;
    })
    .join("");

  document.querySelectorAll(".email-inspect-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const idx = Number(btn.dataset.index);
      document.querySelectorAll("#emailTableBody tr").forEach(r => r.classList.remove("is-selected"));
      const row = document.querySelector(`#emailTableBody tr[data-row-index="${idx}"]`);
      if (row) row.classList.add("is-selected");
      renderEmailDetail(emails[idx]);
      $("emailDetailPanel").scrollIntoView({ behavior: "smooth", block: "nearest" });
    });
  });

  renderEmailDetail(emails[0]);
}

async function loadLatestEmailResults() {
  try {
    const res = await fetch(apiUrl("/api/email/results"));
    if (!res.ok) return;
    const data = await parseJsonResponse(res);
    if ((data.emails || []).length > 0) {
      renderEmailScanResults(data);
    }
  } catch {
    // Ignore when no email scan has run yet
  }
}

function updateEmlFilesLabel() {
  const files = $("emlFiles").files;
  const count = files ? files.length : 0;
  if (!count) {
    $("emlFileCount").textContent = "No files selected";
    return;
  }
  const totalBytes = Array.from(files).reduce((acc, f) => acc + (f.size || 0), 0);
  $("emlFileCount").textContent = `${count} .eml file${count === 1 ? "" : "s"} selected (${formatBytes(totalBytes)})`;
}

$("emlFiles").addEventListener("change", updateEmlFilesLabel);
wireDropzone("emlDropzone", $("emlFiles"), updateEmlFilesLabel);

$("scanEmailsButton").addEventListener("click", async () => {
  const files = $("emlFiles").files;
  if (!files || !files.length) {
    $("emailScanMessage").textContent = "Select one or more .eml files first.";
    showToast("Select .eml files before running a batch scan.");
    return;
  }
  $("scanEmailsButton").disabled = true;
  $("scanEmailsButton").textContent = "Scanning batch…";
  $("emailScanMessage").textContent = `Uploading ${files.length} email(s) to /api/email/scan…`;

  try {
    const form = new FormData();
    Array.from(files).forEach(file => form.append("files", file));
    const response = await fetch(apiUrl("/api/email/scan"), { method: "POST", body: form });
    const data = await parseJsonResponse(response);
    if (!response.ok) {
      if (response.status === 413) {
        throw new Error(data.error || data.message || "Email batch exceeds the server upload size limit (HTTP 413)");
      }
      throw new Error(data.error || data.message || `Server returned ${response.status}`);
    }
    renderEmailScanResults(data);
    $("emailScanMessage").textContent =
      `Processed ${data.summary.emails_processed} emails · ${data.summary.high_risk_emails} high risk · ${data.summary.apk_attachments_detected} APK attachment(s) quarantined.`;
    showToast(`Email triage complete: ${data.summary.emails_processed} messages ranked.`);
  } catch (err) {
    $("emailScanMessage").textContent = `Bulk email scan failed: ${err.message}`;
    showToast(`Email scan failed: ${err.message}`);
  } finally {
    $("scanEmailsButton").disabled = false;
    $("scanEmailsButton").textContent = "Run bulk email scan →";
  }
});

$("downloadEmailReport").addEventListener("click", () => {
  window.location.href = apiUrl("/api/email/report");
});

/* Initialize workspace */
drawGauge();
updateOverviewRiskBar(riskScore);
renderPermissions(scanData.allPermissions, false);
checkApiHealth();
