
"use strict";

const HISTORY_KEY = "scamshieldHistory";

function getHistory() {
  try {
    const data = JSON.parse(localStorage.getItem(HISTORY_KEY) || "[]");
    return Array.isArray(data) ? data : [];
  } catch {
    return [];
  }
}

function saveHistory(history) {
  localStorage.setItem(HISTORY_KEY, JSON.stringify(history));
}

function escapeHTML(value) {
  return String(value ?? "").replace(/[&<>"']/g, character => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#039;"
  })[character]);
}

function formatDate(value) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";

  return date.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit"
  });
}


function riskClass(level) {
  const normalized = String(level || "").toLowerCase();

  if (normalized === "high") return "high";
  if (normalized === "medium") return "medium";
  if (normalized === "low") return "low";

  return "unknown";
}

function riskBadge(level) {
  const cssClass = riskClass(level);

  if (cssClass === "unknown") {
    return `<span class="risk-badge">Unavailable</span>`;
  }

  const label =
    cssClass.charAt(0).toUpperCase() + cssClass.slice(1);

  return `<span class="risk-badge ${cssClass}">${label}</span>`;
}

function riskBadge(level) {
  const cssClass = riskClass(level);
  const label = cssClass.charAt(0).toUpperCase() + cssClass.slice(1);
  return `<span class="risk-badge ${cssClass}">${label}</span>`;
}

function emptyRow(columns, message) {
  return `<tr><td colspan="${columns}" class="empty-state">${escapeHTML(message)}</td></tr>`;
}


function renderDashboard() {
  const history = getHistory();

  const total = document.getElementById("totalScans");
  const threats = document.getElementById("threatScans");
  const high = document.getElementById("highScans");
  const low = document.getElementById("lowScans");

  if (total) total.textContent = history.length;

  if (threats) {
    threats.textContent = history.filter(item =>
      ["medium", "high"].includes(riskClass(item.level))
    ).length;
  }

  if (high) {
    high.textContent = history.filter(item =>
      riskClass(item.level) === "high"
    ).length;
  }

  if (low) {
    low.textContent = history.filter(item =>
      riskClass(item.level) === "low"
    ).length;
  }
  const mlSpam = document.getElementById("mlSpamScans");

if (mlSpam) {
  mlSpam.textContent = history.filter(item =>
    String(item.mlClassification || "").toLowerCase() === "spam"
  ).length;
}

  const recentRows = document.getElementById("recentScans");
  if (!recentRows) return;

  const recent = [...history]
    .sort((a, b) =>
      new Date(b.timestamp) - new Date(a.timestamp)
    )
    .slice(0, 5);

  if (!recent.length) {
    recentRows.innerHTML = emptyRow(
      6,
      "No scans yet. Analyze an email to get started."
    );
    return;
  }

  recentRows.innerHTML = recent.map(item => `
    <tr>
      <td class="subject-cell"
          title="${escapeHTML(item.subject)}">
        ${escapeHTML(item.subject || "(No subject)")}
      </td>

      <td>${escapeHTML(item.sender || "—")}</td>

      <td>${riskBadge(item.level)}</td>

      <td class="score-cell">
        ${Number(item.score) || 0}/100
      </td>

      <td>
        ${escapeHTML(item.mlClassification || "Unavailable")}
      </td>

      <td>${escapeHTML(formatDate(item.timestamp))}</td>
    </tr>
  `).join("");
}

function setStatus(element, message, type = "") {
  if (!element) return;
  element.textContent = message;
  element.className = "form-status" + (type ? ` ${type}` : "");
}

function showAnalysis(result) {
  const placeholder = document.getElementById("resultPlaceholder");
  const content = document.getElementById("resultContent");

  if (!placeholder || !content) return;

  placeholder.hidden = true;
  content.hidden = false;

  const score = Math.max(0, Math.min(100, Number(result.score) || 0));
  const level = riskClass(result.level);
  const badge = document.getElementById("riskBadge");
  const scoreNumber = document.getElementById("riskScore");
  const scoreBar = document.getElementById("scoreBar");

  badge.className = `risk-badge ${level}`;
  badge.textContent = `${level.charAt(0).toUpperCase() + level.slice(1)} risk`;

  scoreNumber.textContent = score;
  scoreBar.style.width = `${score}%`;
  scoreBar.className = `score-fill ${level}`;

  const summary = document.getElementById("riskSummary");
  summary.textContent = level === "high"
    ? "Multiple or significant suspicious indicators were detected. Treat this message with caution."
    : level === "medium"
      ? "Some suspicious indicators were detected. Verify the message before taking action."
      : "Fewer suspicious indicators were detected. This does not guarantee that the email is safe.";

  const warningList = document.getElementById("warningList");
  const adviceList = document.getElementById("adviceList");

  const warnings = Array.isArray(result.warnings) ? result.warnings : [];
  const advice = Array.isArray(result.advice) ? result.advice : [];

  warningList.replaceChildren();
  adviceList.replaceChildren();

  if (!warnings.length) {
    const li = document.createElement("li");
    li.textContent = "No configured warning patterns were detected.";
    warningList.appendChild(li);
  } else {
    warnings.forEach(warning => {
      const li = document.createElement("li");
      li.textContent = warning;
      warningList.appendChild(li);
    });
  }

  if (!advice.length) {
    advice.push("Verify the sender using a trusted, independent channel.");
  }

  advice.forEach(item => {
    const li = document.createElement("li");
    li.textContent = item;
    adviceList.appendChild(li);
  });

  document.getElementById("resultNotice").textContent =
    result.notice || "This is a pattern-based assessment, not a guarantee that the message is safe or fraudulent.";

  // Display Machine Learning analysis.
  let mlPanel = document.getElementById("mlAnalysisResult");

  if (!mlPanel) {
    mlPanel = document.createElement("div");
    mlPanel.id = "mlAnalysisResult";
    mlPanel.style.marginTop = "20px";
    mlPanel.style.padding = "16px";
    mlPanel.style.border = "1px solid #dbe3ef";
    mlPanel.style.borderRadius = "12px";
    mlPanel.style.background = "#f5f8fc";

    document.getElementById("resultNotice").insertAdjacentElement(
      "afterend",
      mlPanel
    );
  }

  const ml = result.mlAnalysis || {};
  const classification = ml.classification || "Unavailable";

const mlLabel = classification.toLowerCase();

if (mlLabel === "spam") {
  if (level === "high") {
    summary.textContent =
      "High risk: Both rule-based checks and the ML model flagged this email as suspicious. Avoid interacting with it.";
  } else if (level === "medium") {
    summary.textContent =
      "Medium risk: Rule-based checks detected warning signs, and the ML model also classified this email as Spam. Verify it independently.";
  } else {
    summary.textContent =
      "Review recommended: Rule-based checks found fewer warning signs, but the ML model classified this email as Spam. Treat it cautiously.";
  }
} else if (mlLabel === "legitimate") {
  summary.textContent =
    "The ML model classified this email as Legitimate. However, the rule-based risk assessment still applies. Verify suspicious indicators before trusting the email.";
}


  mlPanel.replaceChildren();

  const mlHeading = document.createElement("h3");
  mlHeading.textContent = "AI / Machine Learning Analysis";
  mlHeading.style.marginBottom = "10px";

  const mlResult = document.createElement("p");
  mlResult.textContent =
    "Classification: " + classification;

  mlResult.style.fontWeight = "bold";

  const mlNotice = document.createElement("p");
  mlNotice.textContent =
    ml.notice || "ML analysis information is unavailable.";

  mlNotice.style.marginTop = "8px";

  mlPanel.append(mlHeading, mlResult, mlNotice);
}

function initAnalyzer() {
  const form = document.getElementById("analyzeForm");
  if (!form) return;

  const button = document.getElementById("analyzeButton");
  const status = document.getElementById("formStatus");

  form.addEventListener("submit", async event => {
    event.preventDefault();

    const sender = document.getElementById("sender").value.trim();
    const subject = document.getElementById("subject").value.trim();
    const message = document.getElementById("message").value.trim();

    if (!sender || !subject || !message) {
      setStatus(status, "Please fill in all required fields.", "error");
      return;
    }

    button.disabled = true;
    button.textContent = "Analyzing...";
    setStatus(status, "Checking the email for suspicious patterns...");

    try {
      const response = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ sender, subject, message })
      });

      const result = await response.json().catch(() => ({}));

      if (!response.ok) {
        throw new Error(result.error || "The server could not analyze this email.");
      }

      showAnalysis(result);

      const record = {
        id: (window.crypto && crypto.randomUUID)
          ? crypto.randomUUID()
          : `${Date.now()}-${Math.random().toString(16).slice(2)}`,
        sender,
        subject,
        timestamp: new Date().toISOString(),
        score: Number(result.score) || 0,
        level: riskClass(result.level),
        mlClassification: result.mlAnalysis?.classification || "Unavailable",
        warnings: Array.isArray(result.warnings) ? result.warnings : [],
        advice: Array.isArray(result.advice) ? result.advice : [],
        notice: result.notice || ""
      };

      // Store only the result summary. Never store the full email body.
      const history = getHistory();
      history.push(record);

      try {
        saveHistory(history);
        setStatus(status, "Analysis complete. Result saved to this browser's history.", "success");
      } catch {
        setStatus(status, "Analysis complete, but browser storage is unavailable. The result is shown but may not be saved.", "error");
      }
    } catch (error) {
      setStatus(
        status,
        `${error.message} Check that the Node.js server is running.`,
        "error"
      );
    } finally {
      button.disabled = false;
      button.innerHTML = 'Analyze email <span>→</span>';
    }
  });

  document.getElementById("clearForm").addEventListener("click", () => {
    form.reset();
    setStatus(status, "");
    document.getElementById("resultContent").hidden = true;
    document.getElementById("resultPlaceholder").hidden = false;
  });

  document.getElementById("newScanButton").addEventListener("click", () => {
    form.reset();
    setStatus(status, "");
    document.getElementById("resultContent").hidden = true;
    document.getElementById("resultPlaceholder").hidden = false;
    document.getElementById("sender").focus();
  });
}

function initHistoryPage() {
  const rows = document.getElementById("historyRows");
  if (!rows) return;

  const dialog = document.getElementById("detailDialog");
  const detailContent = document.getElementById("detailContent");
  const status = document.getElementById("historyStatus");

  function renderHistory() {
    const history = getHistory()
      .sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));

    document.getElementById("historyTotal").textContent = history.length;
    document.getElementById("historyThreats").textContent =
      history.filter(item =>
        ["medium", "high"].includes(riskClass(item.level))
      ).length;
    document.getElementById("historyLast").textContent =
      history.length ? formatDate(history[0].timestamp) : "—";

    if (!history.length) {
      rows.innerHTML = emptyRow(6, "No saved scans yet. Start by analyzing an email.");
      return;
    }

    rows.innerHTML = history.map((item, index) => `
      <tr>
        <td class="subject-cell" title="${escapeHTML(item.subject)}">${escapeHTML(item.subject || "(No subject)")}</td>
        <td>${escapeHTML(item.sender)}</td>
        <td>${riskBadge(item.level)}</td>
        <td class="score-cell">${Number(item.score)}/100</td>
        <td>${escapeHTML(formatDate(item.timestamp))}</td>
        <td><button type="button" class="button button-outline view-detail" data-index="${index}">View</button></td>
      </tr>
    `).join("");
  }

  rows.addEventListener("click", event => {
    const button = event.target.closest(".view-detail");
    if (!button) return;

    const history = getHistory().sort(
      (a, b) => new Date(b.timestamp) - new Date(a.timestamp)
    );
    const item = history[Number(button.dataset.index)];
    if (!item) return;

    const warningItems = (item.warnings || []).map(
      warning => `<li>${escapeHTML(warning)}</li>`
    ).join("") || "<li>No configured warning patterns were detected.</li>";

    const adviceItems = (item.advice || []).map(
      advice => `<li>${escapeHTML(advice)}</li>`
    ).join("") || "<li>Verify the sender independently.</li>";

    detailContent.innerHTML = `
      <div class="detail-row"><strong>Subject</strong><p>${escapeHTML(item.subject)}</p></div>
      <div class="detail-row"><strong>Sender</strong><p>${escapeHTML(item.sender)}</p></div>
      <div class="detail-row"><strong>Risk assessment</strong><p>${riskBadge(item.level)} &nbsp; ${Number(item.score)}/100</p></div>
      <div class="detail-row"><strong>ML classification</strong><p>${escapeHTML(item.mlClassification || "Unavailable")}</p></div>
      <div class="detail-row"><strong>Date</strong><p>${escapeHTML(formatDate(item.timestamp))}</p></div>
      <div class="detail-row"><strong>Warnings</strong><ul>${warningItems}</ul></div>
      <div class="detail-row"><strong>Recommended next steps</strong><ul>${adviceItems}</ul></div>
      <div class="detail-row"><p>${escapeHTML(item.notice || "Pattern-based assessment only.")}</p></div>
    `;

    if (typeof dialog.showModal === "function") dialog.showModal();
    else alert(`Subject: ${item.subject}\nSender: ${item.sender}\nRisk: ${item.level} (${item.score}/100)`);
  });

  document.getElementById("closeDetails").addEventListener("click", () => {
    dialog.close();
  });

  dialog.addEventListener("click", event => {
    if (event.target === dialog) dialog.close();
  });

  document.getElementById("clearHistory").addEventListener("click", () => {
    if (!getHistory().length) {
      setStatus(status, "There are no saved scans to clear.");
      return;
    }

    if (!confirm("Delete all saved scan records from this browser? This cannot be undone.")) {
      return;
    }

    localStorage.removeItem(HISTORY_KEY);
    renderHistory();
    setStatus(status, "Scan history cleared.", "success");
  });

  document.getElementById("exportHistory").addEventListener("click", () => {
    const history = getHistory();

    if (!history.length) {
      setStatus(status, "There are no records to export.", "error");
      return;
    }

    const columns = ["Date", "Sender", "Subject", "Risk level", "Score", "Warnings"];
    const csvCell = value =>
      `"${String(value ?? "").replace(/"/g, '""')}"`;

    const lines = [
      columns.map(csvCell).join(","),
      ...history.map(item => [
        formatDate(item.timestamp),
        item.sender,
        item.subject,
        item.level,
        item.score,
        (item.warnings || []).join("; ")
      ].map(csvCell).join(","))
    ];

    const blob = new Blob(["\uFEFF" + lines.join("\r\n")], {
      type: "text/csv;charset=utf-8;"
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "scamshield-scan-history.csv";
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);

    setStatus(status, "CSV export created.", "success");
  });

  renderHistory();
}

document.addEventListener("DOMContentLoaded", () => {
  const page = document.body.dataset.page;

  if (page === "dashboard") renderDashboard();
  if (page === "analyzer") initAnalyzer();
  if (page === "history") initHistoryPage();
});


// Screenshot / image text extraction for ScamShield
document.addEventListener("DOMContentLoaded", () => {
  const imageInput = document.getElementById("screenshotInput");
  const preview = document.getElementById("screenshotPreview");
  const extractButton = document.getElementById("extractScreenshotButton");
  const status = document.getElementById("screenshotStatus");

  // These fields already exist in analyzer.html.
  const senderInput = document.getElementById("sender");
  const subjectInput = document.getElementById("subject");
  const messageInput = document.getElementById("message");

  if (
    !imageInput ||
    !preview ||
    !extractButton ||
    !status ||
    !messageInput
  ) {
    return;
  }

  let selectedImage = null;

  imageInput.addEventListener("change", () => {
    selectedImage = imageInput.files[0] || null;
    preview.hidden = true;
    preview.removeAttribute("src");
    status.textContent = "";

    if (!selectedImage) {
      return;
    }

    const allowedTypes = [
      "image/png",
      "image/jpeg",
      "image/webp"
    ];

    if (!allowedTypes.includes(selectedImage.type)) {
      status.textContent = "Please choose a PNG, JPG, or WEBP image.";
      selectedImage = null;
      imageInput.value = "";
      return;
    }

    if (selectedImage.size > 8 * 1024 * 1024) {
      status.textContent = "Image is too large. Choose an image under 8 MB.";
      selectedImage = null;
      imageInput.value = "";
      return;
    }

    preview.src = URL.createObjectURL(selectedImage);
    preview.hidden = false;
    status.textContent = "Image ready. Click Extract Text from Image.";
  });

  extractButton.addEventListener("click", async () => {
    if (!selectedImage) {
      status.textContent = "Please choose an image first.";
      return;
    }

    if (!window.Tesseract) {
      status.textContent =
        "OCR could not load. Check your internet connection and reload the page.";
      return;
    }

    extractButton.disabled = true;
    status.textContent = "Reading text from your screenshot...";

    try {
      const result = await window.Tesseract.recognize(
        selectedImage,
        "eng",
        {
          logger: (progress) => {
            if (progress.status === "recognizing text") {
              const percent = Math.round(
                (progress.progress || 0) * 100
              );
              status.textContent =
                `Extracting text: ${percent}%`;
            }
          }
        }
      );

      const extractedText = result.data.text.trim();

      if (!extractedText) {
        status.textContent =
          "No readable text found. Try a clearer screenshot.";
        return;
      }

      // Put the extracted text into the existing email analyzer.
      messageInput.value = extractedText;

      // Supply placeholders only if these fields are empty.
      if (senderInput && !senderInput.value.trim()) {
        senderInput.value = "unknown@example.com";
      }

      if (subjectInput && !subjectInput.value.trim()) {
        subjectInput.value = "Screenshot analysis";
      }

      status.textContent =
        "Text extracted. Review it below, then click Analyze Email.";

      messageInput.scrollIntoView({
        behavior: "smooth",
        block: "center"
      });

      messageInput.focus();
    } catch (error) {
      console.error("Screenshot OCR error:", error);
      status.textContent =
        "Could not read this image. Try another screenshot.";
    } finally {
      extractButton.disabled = false;
    }
  });
});
