let cachedHistory = [];
let activeCategoryFilter = "all";

function getModalByName(name) {
  if (name === "history") return document.getElementById("history-modal");
  if (name === "settings") return document.getElementById("settings-modal");
  if (name === "details") return document.getElementById("details-modal");
  return null;
}

function openModal(name) {
  const modal = getModalByName(name);
  if (modal) modal.style.display = "flex";
}

function closeModals(name = null) {
  if (name) {
    const target = getModalByName(name);
    if (target) target.style.display = "none";
    return;
  }
  ["history", "settings", "details"].forEach((m) => {
    const el = getModalByName(m);
    if (el) el.style.display = "none";
  });
}

function applyEventsFilterAndSearch() {
  const searchInput = document.getElementById("events-search");
  const query = (searchInput ? searchInput.value : "").trim().toLowerCase();
  const rows = document.querySelectorAll("#events-body tr");

  rows.forEach((row) => {
    const tag = row.querySelector("td:nth-child(3) .tag");
    const type = tag ? tag.textContent.trim() : "";
    const rowText = row.textContent.toLowerCase();

    const matchesCategory = activeCategoryFilter === "all" || type === activeCategoryFilter;
    const matchesSearch = !query || rowText.includes(query);

    row.style.display = matchesCategory && matchesSearch ? "" : "none";
  });
}

function showError(message, isSuccess = false) {
  const existingError = document.querySelector(".error-banner");
  if (existingError) existingError.remove();

  const uploadContainer = document.getElementById("upload-container");
  if (!uploadContainer) return;

  const icon = isSuccess ? "✅" : "❌";
  const bannerClass = isSuccess ? "error-banner success-banner" : "error-banner";

  const errorBanner = document.createElement("div");
  errorBanner.className = bannerClass;

  const contentDiv = document.createElement("div");
  contentDiv.className = "error-banner-content";

  const iconSpan = document.createElement("span");
  iconSpan.textContent = icon;

  const msgSpan = document.createElement("span");
  msgSpan.textContent = message;

  contentDiv.append(iconSpan, msgSpan);

  const closeBtn = document.createElement("button");
  closeBtn.type = "button";
  closeBtn.className = "error-close-btn";
  closeBtn.textContent = "×";
  closeBtn.addEventListener("click", () => errorBanner.remove());

  errorBanner.append(contentDiv, closeBtn);
  uploadContainer.appendChild(errorBanner);

  setTimeout(() => {
    errorBanner.classList.add("fade-out");
    setTimeout(() => {
      if (errorBanner.parentElement) {
        errorBanner.remove();
      }
    }, 300);
  }, 5000);
}

async function fetchHistoryList() {
  const response = await fetch("/api/history");
  if (!response.ok) {
    throw new Error(`Błąd HTTP: ${response.status}`);
  }
  const data = await response.json();
  cachedHistory = Array.isArray(data.history) ? data.history : [];
  return cachedHistory;
}

function renderHistoryTable(items) {
  const historyBody = document.getElementById("history-body");
  if (!historyBody) return;
  historyBody.replaceChildren();

  if (!items || items.length === 0) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 5;
    cell.style.textAlign = "center";
    cell.style.color = "var(--text-muted)";
    cell.textContent = "Brak zapisanych analiz w historii.";
    row.appendChild(cell);
    historyBody.appendChild(row);
    return;
  }

  items.forEach((item) => {
    const row = document.createElement("tr");

    const tdTime = document.createElement("td");
    tdTime.textContent = item.timestamp || "";

    const tdFile = document.createElement("td");
    const strong = document.createElement("strong");
    strong.textContent = item.filename || "";
    tdFile.appendChild(strong);

    const tdSize = document.createElement("td");
    tdSize.textContent = `${item.size_mb ?? ""} MB`;

    const tdRisk = document.createElement("td");
    tdRisk.style.textAlign = "center";
    const riskSpan = document.createElement("span");
    riskSpan.textContent = item.risk_level || "";
    if (item.risk_level === "Średnie") riskSpan.className = "risk-medium-text";
    else if (item.risk_level === "Wysokie") riskSpan.className = "risk-high-text";
    else riskSpan.className = "risk-low-text";
    tdRisk.appendChild(riskSpan);

    const tdAction = document.createElement("td");
    const actionsDiv = document.createElement("div");
    actionsDiv.className = "history-actions-cell";

    const previewBtn = document.createElement("button");
    previewBtn.type = "button";
    previewBtn.className = "btn-mini-action";
    previewBtn.textContent = "Podgląd";
    previewBtn.addEventListener("click", () => openAnalysisDetails(item.id));

    const downloadLink = document.createElement("a");
    downloadLink.href = `/api/report/${encodeURIComponent(item.id)}`;
    downloadLink.className = "btn-submit";
    downloadLink.style.cssText =
      "padding: 4px 10px; font-size: 0.78rem; text-decoration: none; display: inline-block; margin-top: 0;";
    downloadLink.download = "";
    downloadLink.textContent = "PDF";

    actionsDiv.append(previewBtn, downloadLink);
    tdAction.appendChild(actionsDiv);

    row.append(tdTime, tdFile, tdSize, tdRisk, tdAction);
    historyBody.appendChild(row);
  });
}

function filterHistoryRows() {
  const searchEl = document.getElementById("history-search");
  const query = (searchEl ? searchEl.value : "").trim().toLowerCase();
  if (!query) {
    renderHistoryTable(cachedHistory);
    return;
  }

  const filtered = cachedHistory.filter((item) => {
    const combined = `${item.filename || ""} ${item.risk_level || ""} ${item.timestamp || ""}`.toLowerCase();
    return combined.includes(query);
  });
  renderHistoryTable(filtered);
}

async function openAnalysisDetails(analysisId) {
  const titleEl = document.getElementById("details-title");
  const bodyEl = document.getElementById("details-body");
  const pdfLink = document.getElementById("details-download-pdf");

  if (pdfLink) {
    pdfLink.href = `/api/report/${encodeURIComponent(analysisId)}`;
  }
  if (titleEl) titleEl.textContent = "🔍 Szczegóły Analizy";
  if (bodyEl) {
    bodyEl.replaceChildren();
    const loadingP = document.createElement("p");
    loadingP.style.color = "var(--text-muted)";
    loadingP.textContent = "Ładowanie szczegółów analizy...";
    bodyEl.appendChild(loadingP);
  }

  openModal("details");

  try {
    const response = await fetch(`/api/history/${encodeURIComponent(analysisId)}`);
    if (!response.ok) {
      throw new Error(`Błąd HTTP: ${response.status}`);
    }
    const detail = await response.json();
    const staticInfo = detail.static_analysis || {};

    if (titleEl) {
      titleEl.textContent = `🔍 ${detail.filename || "Analiza"} (${detail.id || analysisId})`;
    }
    if (!bodyEl) return;
    bodyEl.replaceChildren();

    const grid = document.createElement("div");
    grid.className = "details-grid";

    const cards = [
      ["Poziom ryzyka", `${detail.risk_level || "-"} (${detail.risk_score ?? 0} pkt)`],
      ["Status VM", detail.dynamic_analysis_status || "-"],
      ["SHA-256", staticInfo.sha256 || "brak"],
      ["Authenticode", staticInfo.authenticode || "brak"],
    ];

    cards.forEach(([label, val]) => {
      const box = document.createElement("div");
      box.className = "detail-box";
      const span = document.createElement("span");
      span.textContent = label;
      const strong = document.createElement("strong");
      strong.textContent = String(val);
      box.append(span, strong);
      grid.appendChild(box);
    });

    bodyEl.appendChild(grid);

    const eventsHeading = document.createElement("h4");
    eventsHeading.textContent = `Zdarzenia (${(detail.events || []).length})`;
    bodyEl.appendChild(eventsHeading);

    const listDiv = document.createElement("div");
    listDiv.className = "details-events-list";

    (detail.events || []).forEach((ev) => {
      const itemDiv = document.createElement("div");
      itemDiv.className = "details-event-item";
      itemDiv.textContent = `[${ev.time || ""}] [${ev.type || ""}] ${ev.message || ""}`;
      listDiv.appendChild(itemDiv);
    });

    bodyEl.appendChild(listDiv);
  } catch (err) {
    console.error("Błąd pobierania szczegółów:", err);
    if (bodyEl) {
      bodyEl.replaceChildren();
      const errP = document.createElement("p");
      errP.className = "risk-high-text";
      errP.textContent = "Nie udało się pobrać szczegółów analizy.";
      bodyEl.appendChild(errP);
    }
  }
}

document.addEventListener("DOMContentLoaded", () => {
  let selectedFile = null;
  const fileInput = document.getElementById("file-input");
  const uploadContainer = document.getElementById("upload-container");
  const showBtn = document.getElementById("show-btn");
  const startButton = document.getElementById("start-analysis-btn");
  const eventsBody = document.getElementById("events-body");
  const analysisStatus = document.getElementById("analysis-status");
  const progressText = document.getElementById("analysis-progress-text");
  const progressBar = document.getElementById("analysis-progress-bar");
  const eventsSearch = document.getElementById("events-search");

  if (!fileInput || !uploadContainer) {
    console.error("Nie znaleziono elementów input lub upload-container!");
    return;
  }

  if (showBtn) {
    showBtn.addEventListener("click", () => {
      fileInput.value = "";
      fileInput.click();
    });
  }

  fileInput.addEventListener("change", (event) => {
    const file = event.target.files[0];
    if (file) displayFileCard(file);
  });

  uploadContainer.addEventListener("dragover", (e) => {
    e.preventDefault();
    uploadContainer.classList.add("dragover");
  });

  uploadContainer.addEventListener("dragleave", (e) => {
    e.preventDefault();
    uploadContainer.classList.remove("dragover");
  });

  uploadContainer.addEventListener("drop", (e) => {
    e.preventDefault();
    uploadContainer.classList.remove("dragover");
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      displayFileCard(e.dataTransfer.files[0]);
    }
  });

  if (eventsSearch) {
    eventsSearch.addEventListener("input", applyEventsFilterAndSearch);
  }

  function displayFileCard(file) {
    if (showBtn) showBtn.style.display = "inline-block";

    if (!file.name.toLowerCase().endsWith(".exe")) {
      selectedFile = null;
      if (startButton) startButton.hidden = true;
      const reportBtn = document.getElementById("download-report-btn");
      if (reportBtn) reportBtn.remove();
      showError("Dozwolone są wyłącznie pliki z rozszerzeniem .exe.");
      return;
    }

    const maxSizeBytes = 150 * 1024 * 1024;
    if (file.size === 0 || file.size > maxSizeBytes) {
      selectedFile = null;
      if (startButton) startButton.hidden = true;
      const reportBtn = document.getElementById("download-report-btn");
      if (reportBtn) reportBtn.remove();
      showError("Plik jest pusty lub przekracza dozwolony limit rozmiaru (maksymalnie 150 MB).");
      return;
    }

    selectedFile = file;

    if (analysisStatus) analysisStatus.textContent = "Status: ⚪ Oczekiwanie na analizę";
    if (progressText) progressText.textContent = "0%";
    if (progressBar) progressBar.style.width = "0%";
    if (eventsBody) eventsBody.replaceChildren();
    if (eventsSearch) eventsSearch.value = "";

    if (startButton) {
      startButton.hidden = false;
      startButton.textContent = "Rozpocznij analizę";
    }

    const reportBtn = document.getElementById("download-report-btn");
    if (reportBtn) reportBtn.remove();

    const uploadTitle = uploadContainer.querySelector("h3");
    const uploadSubtitle = uploadContainer.querySelector("p");
    if (uploadTitle) uploadTitle.style.display = "";
    if (uploadSubtitle) uploadSubtitle.style.display = "";

    const existingCard = uploadContainer.querySelector(".file-card");
    if (existingCard) existingCard.remove();

    const formattedSize =
      file.size < 1024 * 1024
        ? `${(file.size / 1024).toFixed(1)} KB`
        : `${(file.size / (1024 * 1024)).toFixed(1)} MB`;

    const fileCard = document.createElement("div");
    fileCard.className = "file-card";

    const fileIcon = document.createElement("div");
    fileIcon.className = "file-icon";
    fileIcon.textContent = "📄";

    const fileInfo = document.createElement("div");
    fileInfo.className = "file-info";

    const fileName = document.createElement("h4");
    fileName.textContent = file.name;

    const fileDetails = document.createElement("p");
    fileDetails.textContent = `Rozmiar: ${formattedSize} | Typ: ${file.type || "Aplikacja wykonywalna (.exe)"}`;

    fileInfo.append(fileName, fileDetails);
    fileCard.append(fileIcon, fileInfo);
    uploadContainer.appendChild(fileCard);
  }

  function updateProgress(percent, statusMessage) {
    if (progressText) progressText.textContent = `${percent}%`;
    if (progressBar) progressBar.style.width = `${percent}%`;
    if (analysisStatus && statusMessage) analysisStatus.textContent = statusMessage;
  }

  function updateTabCounts() {
    const rows = [...eventsBody.querySelectorAll("tr")];
    const counts = { all: rows.length, files: 0, processes: 0, network: 0, resources: 0 };

    rows.forEach((row) => {
      const category = row.querySelector("td:nth-child(3) .tag");
      if (!category) return;
      const type = category.textContent.trim();
      if (type === "Plik") counts.files++;
      else if (type === "Proces") counts.processes++;
      else if (type === "Sieć") counts.network++;
      else if (type === "Zasoby") counts.resources++;
    });

    const map = {
      "count-all": counts.all,
      "count-files": counts.files,
      "count-processes": counts.processes,
      "count-network": counts.network,
      "count-resources": counts.resources,
    };
    Object.entries(map).forEach(([id, val]) => {
      const el = document.getElementById(id);
      if (el) el.textContent = val;
    });
  }

  if (startButton && eventsBody) {
    startButton.addEventListener("click", async () => {
      eventsBody.replaceChildren();
      startButton.disabled = true;

      try {
        if (!selectedFile) {
          throw new Error("Najpierw wybierz plik EXE.");
        }

        const uploadTitle = uploadContainer.querySelector("h3");
        const uploadSubtitle = uploadContainer.querySelector("p");
        if (uploadTitle) uploadTitle.style.display = "none";
        if (uploadSubtitle) uploadSubtitle.style.display = "none";

        updateProgress(15, "Status: 🟡 Przygotowanie pliku do analizy...");
        await new Promise((r) => setTimeout(r, 200));

        const runDynamic = localStorage.getItem("analyzer_dynamic_vm") !== "false";
        const formData = new FormData();
        formData.append("file", selectedFile);
        formData.append("custom_apis", localStorage.getItem("analyzer_apis") || "");
        formData.append("timeout", localStorage.getItem("analyzer_timeout") || "5");
        formData.append("autodelete", localStorage.getItem("analyzer_autodelete") || "true");
        formData.append("run_dynamic", String(runDynamic));

        updateProgress(
          45,
          runDynamic
            ? `Status: 🟡 Analiza statyczna i uruchomienie próbki ${selectedFile.name} w piaskownicy VM...`
            : `Status: 🟡 Analiza statyczna próbki ${selectedFile.name}...`
        );

        const response = await fetch("/api/analyze", {
          method: "POST",
          body: formData,
        });

        const contentType = response.headers.get("content-type");
        if (!contentType || !contentType.includes("application/json")) {
          throw new Error(`Serwer zwrócił nieprawidłową odpowiedź (status: ${response.status})`);
        }

        const data = await response.json();
        if (!response.ok) {
          throw new Error(data.detail || `Błąd serwera (status: ${response.status})`);
        }

        updateProgress(90, "Status: 🟡 Przetwarzanie wyników i logów Sysmon...");

        if (data.status === "completed") {
          updateProgress(100, `Status: 🟢 ${data.message}`);
        } else if (data.status === "partial") {
          updateProgress(
            100,
            "Status: 🟠 Analiza częściowa - analiza statyczna zakończona, ale analiza dynamiczna nie powiodła się."
          );
        } else {
          updateProgress(100, `Status: ⚪ ${data.message || "Analiza zakończona."}`);
        }

        const riskBox = document.getElementById("risk-card-box");
        const riskLevelText = document.getElementById("risk-card-level");
        const riskDescText = document.getElementById("risk-card-desc");
        const riskIconBox = document.getElementById("risk-card-icon");

        if (riskBox && riskLevelText) {
          riskBox.style.display = "flex";
          riskBox.className = "risk-card-container";

          if (data.risk_level === "Niskie") {
            riskBox.classList.add("risk-card-low");
            riskLevelText.textContent = "Poziom ryzyka: Niskie";
            if (riskIconBox) riskIconBox.textContent = "✅";
            if (riskDescText) {
              riskDescText.textContent =
                "Plik nie wykazuje cech złośliwości. Standardowe struktury PE i bezpieczne importy.";
            }
          } else if (data.risk_level === "Średnie") {
            riskBox.classList.add("risk-card-medium");
            riskLevelText.textContent = "Poziom ryzyka: Średnie";
            if (riskIconBox) riskIconBox.textContent = "⚠️";
            if (riskDescText) {
              riskDescText.textContent =
                "Wykryto funkcje dynamicznego ładowania API lub podwyższoną entropię sekcji. Zalecana ostrożność.";
            }
          } else {
            riskBox.classList.add("risk-card-high");
            riskLevelText.textContent = "Poziom ryzyka: Wysokie!";
            if (riskIconBox) riskIconBox.textContent = "🚨";
            if (riskDescText) {
              riskDescText.textContent =
                "Wykryto potencjalnie niebezpieczne mechanizmy (np. iniekcje kodu, wysoka entropia packerów).";
            }
          }
        }

        (data.events || []).forEach((event) => {
          const row = document.createElement("tr");

          const timeCell = document.createElement("td");
          timeCell.textContent = event.time || "";

          const messageCell = document.createElement("td");
          messageCell.textContent = event.message || "";

          const typeCell = document.createElement("td");
          const tagSpan = document.createElement("span");
          tagSpan.className = "tag";

          if (event.type === "Plik") tagSpan.classList.add("tag-file");
          else if (event.type === "Sieć") tagSpan.classList.add("tag-network");
          else if (event.type === "Zasoby") tagSpan.classList.add("tag-resources");
          else tagSpan.classList.add("tag-process");

          tagSpan.textContent = event.type || "Proces";
          typeCell.appendChild(tagSpan);

          row.append(timeCell, messageCell, typeCell);
          eventsBody.appendChild(row);
        });

        updateTabCounts();
        applyEventsFilterAndSearch();

        if (localStorage.getItem("analyzer_sound") !== "false") {
          playNotificationSound();
        }

        if (localStorage.getItem("analyzer_autoreport") === "true" && data.id) {
          window.location.href = `/api/report/${encodeURIComponent(data.id)}`;
        }

        startButton.hidden = true;
        if (showBtn) {
          showBtn.style.display = "inline-block";
          showBtn.textContent = "Wybierz inny program";
        }

        let reportBtn = document.getElementById("download-report-btn");
        if (!reportBtn) {
          reportBtn = document.createElement("button");
          reportBtn.type = "button";
          reportBtn.id = "download-report-btn";
          reportBtn.className = "btn-submit";
          reportBtn.style.backgroundColor = "var(--success)";
          reportBtn.textContent = "Pobierz raport analizy";

          reportBtn.addEventListener("click", async () => {
            try {
              const hist = await fetchHistoryList();
              if (hist.length > 0) {
                window.location.href = `/api/report/${encodeURIComponent(hist[0].id)}`;
              } else {
                showError("Nie znaleziono żadnej historii analiz.");
              }
            } catch {
              showError("Nie udało się pobrać raportu.");
            }
          });

          startButton.parentElement.appendChild(reportBtn);
        }
      } catch (error) {
        console.error("Błąd podczas analizy:", error);
        if (analysisStatus) analysisStatus.textContent = "Status: 🔴 Wystąpił błąd podczas analizy.";
        if (progressText) progressText.textContent = "Błąd";
        if (progressBar) progressBar.style.width = "0%";

        showError(error.message || "Wystąpił błąd podczas komunikacji z serwerem.");

        if (startButton) {
          startButton.hidden = false;
          startButton.textContent = "Rozpocznij analizę";
        }
        if (showBtn) showBtn.style.display = "inline-block";
      } finally {
        startButton.disabled = false;
      }
    });
  }

  const tabBtns = document.querySelectorAll(".tab-btn");
  tabBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      tabBtns.forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      activeCategoryFilter = btn.dataset.filter || "all";
      applyEventsFilterAndSearch();
    });
  });

  const historyLink = document.getElementById("nav-history");
  const historyConfirmBar = document.getElementById("history-confirm-bar");
  const historyFeedbackEl = document.getElementById("history-feedback");
  const historySearchEl = document.getElementById("history-search");
  const clearHistoryBtn = document.getElementById("clear-history-btn");
  const confirmClearHistoryBtn = document.getElementById("confirm-clear-history-btn");
  const cancelClearHistoryBtn = document.getElementById("cancel-clear-history-btn");

  function hideHistoryNotices() {
    if (historyConfirmBar) historyConfirmBar.style.display = "none";
    if (historyFeedbackEl) {
      historyFeedbackEl.style.display = "none";
      historyFeedbackEl.textContent = "";
      historyFeedbackEl.classList.remove("is-success", "is-error");
    }
  }

  function showHistoryFeedback(message, isSuccess = true) {
    if (!historyFeedbackEl) return;
    historyFeedbackEl.style.display = "block";
    historyFeedbackEl.textContent = message;
    historyFeedbackEl.classList.remove("is-success", "is-error");
    historyFeedbackEl.classList.add(isSuccess ? "is-success" : "is-error");
  }

  if (historyLink) {
    historyLink.addEventListener("click", async (e) => {
      e.preventDefault();
      hideHistoryNotices();
      if (historySearchEl) historySearchEl.value = "";
      openModal("history");

      try {
        const items = await fetchHistoryList();
        renderHistoryTable(items);
      } catch (err) {
        console.error("Błąd pobierania historii:", err);
        showHistoryFeedback("Nie udało się pobrać historii analiz.", false);
      }
    });
  }

  if (historySearchEl) {
    historySearchEl.addEventListener("input", filterHistoryRows);
  }

  if (clearHistoryBtn && historyConfirmBar) {
    clearHistoryBtn.addEventListener("click", () => {
      if (historyFeedbackEl) historyFeedbackEl.style.display = "none";
      const isVisible = historyConfirmBar.style.display === "flex";
      historyConfirmBar.style.display = isVisible ? "none" : "flex";
    });
  }

  if (cancelClearHistoryBtn && historyConfirmBar) {
    cancelClearHistoryBtn.addEventListener("click", () => {
      historyConfirmBar.style.display = "none";
    });
  }

  if (confirmClearHistoryBtn) {
    confirmClearHistoryBtn.addEventListener("click", async () => {
      try {
        confirmClearHistoryBtn.disabled = true;
        if (cancelClearHistoryBtn) cancelClearHistoryBtn.disabled = true;
        if (clearHistoryBtn) clearHistoryBtn.disabled = true;
        confirmClearHistoryBtn.textContent = "Usuwanie...";

        const response = await fetch("/api/history", { method: "DELETE" });
        if (!response.ok) {
          throw new Error(`Błąd HTTP: ${response.status}`);
        }

        cachedHistory = [];
        if (historyConfirmBar) historyConfirmBar.style.display = "none";
        renderHistoryTable([]);
        showHistoryFeedback("Historia została wyczyszczona.", true);
      } catch (err) {
        console.error("Błąd usuwania historii:", err);
        if (historyConfirmBar) historyConfirmBar.style.display = "none";
        showHistoryFeedback("Nie udało się wyczyścić historii.", false);
      } finally {
        confirmClearHistoryBtn.disabled = false;
        if (cancelClearHistoryBtn) cancelClearHistoryBtn.disabled = false;
        if (clearHistoryBtn) clearHistoryBtn.disabled = false;
        confirmClearHistoryBtn.textContent = "Tak, usuń";
      }
    });
  }

  const settingsLink = document.getElementById("nav-settings");
  const saveSettingsBtn = document.getElementById("save-settings-btn");

  if (settingsLink) {
    settingsLink.addEventListener("click", (e) => {
      e.preventDefault();
      openModal("settings");
    });
  }

  if (saveSettingsBtn) {
    saveSettingsBtn.addEventListener("click", () => {
      const timeout = document.getElementById("setting-timeout").value;
      const suspiciousApis = document.getElementById("setting-suspicious-apis").value;
      const dynamicVm = document.getElementById("setting-dynamic-vm").checked;
      const autoDelete = document.getElementById("setting-autodelete").checked;
      const autoReport = document.getElementById("setting-autoreport").checked;
      const sound = document.getElementById("setting-sound").checked;

      localStorage.setItem("analyzer_timeout", timeout);
      localStorage.setItem("analyzer_apis", suspiciousApis);
      localStorage.setItem("analyzer_dynamic_vm", dynamicVm);
      localStorage.setItem("analyzer_autodelete", autoDelete);
      localStorage.setItem("analyzer_autoreport", autoReport);
      localStorage.setItem("analyzer_sound", sound);

      closeModals("settings");
      showError("Ustawienia zostały zapisane pomyślnie!", true);
    });
  }

  document.querySelectorAll("[data-close-modal]").forEach((btn) => {
    btn.addEventListener("click", () => {
      closeModals(btn.dataset.closeModal);
    });
  });

  window.addEventListener("load", () => {
    if (localStorage.getItem("analyzer_timeout")) {
      document.getElementById("setting-timeout").value = localStorage.getItem("analyzer_timeout");
    }
    if (localStorage.getItem("analyzer_apis") !== null) {
      document.getElementById("setting-suspicious-apis").value =
        localStorage.getItem("analyzer_apis");
    }
    if (localStorage.getItem("analyzer_dynamic_vm") !== null) {
      document.getElementById("setting-dynamic-vm").checked =
        localStorage.getItem("analyzer_dynamic_vm") === "true";
    }
    if (localStorage.getItem("analyzer_autodelete") !== null) {
      document.getElementById("setting-autodelete").checked =
        localStorage.getItem("analyzer_autodelete") === "true";
    }
    if (localStorage.getItem("analyzer_autoreport") !== null) {
      document.getElementById("setting-autoreport").checked =
        localStorage.getItem("analyzer_autoreport") === "true";
    }
    if (localStorage.getItem("analyzer_sound") !== null) {
      document.getElementById("setting-sound").checked =
        localStorage.getItem("analyzer_sound") === "true";
    }
  });
});

function playNotificationSound() {
  try {
    const ctx = new (window.AudioContext || window.webkitAudioContext)();
    const notes = [523.25, 659.25, 783.99];
    notes.forEach((freq, index) => {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = "triangle";
      const startTime = ctx.currentTime + index * 0.1;
      osc.frequency.setValueAtTime(freq, startTime);
      gain.gain.setValueAtTime(0.12, startTime);
      gain.gain.exponentialRampToValueAtTime(0.0001, startTime + 0.4);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(startTime);
      osc.stop(startTime + 0.4);
    });
  } catch (e) {
    console.warn("Przeglądarka zablokowała dźwięk:", e);
  }
}

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") closeModals();
});

window.addEventListener("click", (e) => {
  ["history", "settings", "details"].forEach((name) => {
    const modal = getModalByName(name);
    if (modal && e.target === modal) {
      closeModals(name);
    }
  });
});