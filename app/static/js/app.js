/* Digital Image Forensics — Client-side Interactions (CSP-clean, zero inline scripts) */

document.addEventListener("DOMContentLoaded", function () {
    initSidebarToggle();
    initConfirmForms();
    initCopyButtons();
    initUploadDropzone();
    initVerifyModeToggle();
    initCompareSlider();
    initCharts();
    initScoreBars();
});

function initSidebarToggle() {
    const toggleBtn = document.getElementById("sidebarToggle");
    const sidebar = document.getElementById("appSidebar");
    const backdrop = document.getElementById("sidebarBackdrop");
    if (!toggleBtn || !sidebar || !backdrop) return;

    function closeMenu() {
        sidebar.classList.remove("show");
        backdrop.classList.remove("show");
    }

    toggleBtn.addEventListener("click", function () {
        sidebar.classList.toggle("show");
        backdrop.classList.toggle("show");
    });

    backdrop.addEventListener("click", closeMenu);
}

function initConfirmForms() {
    document.querySelectorAll("form[data-confirm]").forEach(function (form) {
        form.addEventListener("submit", function (event) {
            const message = form.getAttribute("data-confirm") || "Are you sure?";
            if (!window.confirm(message)) {
                event.preventDefault();
            }
        });
    });
}

function initCopyButtons() {
    document.querySelectorAll("[data-copy-target]").forEach(function (btn) {
        btn.addEventListener("click", function () {
            const selector = btn.getAttribute("data-copy-target");
            const target = selector ? document.querySelector(selector) : null;
            if (!target) return;
            const text = (target.textContent || "").trim();
            if (!text) return;

            const originalHtml = btn.innerHTML;
            const markCopied = function () {
                btn.innerHTML = '<i class="bi bi-check2 me-1"></i>Copied';
                window.setTimeout(function () {
                    btn.innerHTML = originalHtml;
                }, 1600);
            };

            if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(text).then(markCopied).catch(function () {
                    fallbackCopy(text, markCopied);
                });
            } else {
                fallbackCopy(text, markCopied);
            }
        });
    });
}

function fallbackCopy(text, onDone) {
    const textarea = document.createElement("textarea");
    textarea.value = text;
    textarea.style.position = "fixed";
    textarea.style.opacity = "0";
    document.body.appendChild(textarea);
    textarea.select();
    try {
        document.execCommand("copy");
        onDone();
    } catch (_err) {
        /* ignore */
    }
    document.body.removeChild(textarea);
}

function formatFileSize(bytes) {
    if (bytes < 1024) return bytes + " B";
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KB";
    return (bytes / (1024 * 1024)).toFixed(2) + " MB";
}

function initUploadDropzone() {
    const dropzone = document.getElementById("uploadDropzone");
    const fileInput = document.getElementById("evidenceImageInput");
    const previewContainer = document.getElementById("imagePreviewContainer");
    const previewImg = document.getElementById("imagePreview");
    const metaFilename = document.getElementById("previewFilename");
    const metaSize = document.getElementById("previewSize");
    const metaType = document.getElementById("previewType");
    const metaDims = document.getElementById("previewDimensions");
    const clientError = document.getElementById("uploadClientError");
    const analyzeForm = document.getElementById("analyzeForm");
    const processingOverlay = document.getElementById("processingOverlay");
    const clearBtn = document.getElementById("clearPreviewBtn");

    if (!dropzone || !fileInput) return;

    const maxMb = Number(fileInput.getAttribute("data-max-mb") || 16);
    const maxBytes = maxMb * 1024 * 1024;
    const allowedExt = ["jpg", "jpeg", "png"];

    function showError(msg) {
        if (!clientError) return;
        clientError.textContent = msg;
        clientError.classList.remove("d-none");
    }

    function clearError() {
        if (!clientError) return;
        clientError.textContent = "";
        clientError.classList.add("d-none");
    }

    function resetPreview() {
        fileInput.value = "";
        if (previewContainer) previewContainer.classList.add("d-none");
        if (previewImg) previewImg.removeAttribute("src");
        clearError();
    }

    function handleFile(file) {
        clearError();
        if (!file) {
            resetPreview();
            return;
        }
        const ext = (file.name.split(".").pop() || "").toLowerCase();
        if (!allowedExt.includes(ext)) {
            resetPreview();
            showError("Unsupported file type. Only JPG, JPEG, and PNG images are allowed.");
            return;
        }
        if (file.size > maxBytes) {
            resetPreview();
            showError("File exceeds maximum allowed size of " + maxMb + " MB.");
            return;
        }

        if (metaFilename) metaFilename.textContent = file.name;
        if (metaSize) metaSize.textContent = formatFileSize(file.size);
        if (metaType) metaType.textContent = file.type || ext.toUpperCase();
        if (metaDims) metaDims.textContent = "Reading…";

        const reader = new FileReader();
        reader.onload = function (ev) {
            if (!previewImg || !previewContainer) return;
            previewImg.onload = function () {
                if (metaDims) {
                    metaDims.textContent = previewImg.naturalWidth + " × " + previewImg.naturalHeight + " px";
                }
            };
            previewImg.src = ev.target.result;
            previewContainer.classList.remove("d-none");
        };
        reader.readAsDataURL(file);
    }

    dropzone.addEventListener("click", function () {
        fileInput.click();
    });

    dropzone.addEventListener("keydown", function (event) {
        if (event.key === "Enter" || event.key === " ") {
            event.preventDefault();
            fileInput.click();
        }
    });

    ["dragenter", "dragover"].forEach(function (evtName) {
        dropzone.addEventListener(evtName, function (event) {
            event.preventDefault();
            event.stopPropagation();
            dropzone.classList.add("dragover");
        });
    });

    ["dragleave", "drop"].forEach(function (evtName) {
        dropzone.addEventListener(evtName, function (event) {
            event.preventDefault();
            event.stopPropagation();
            dropzone.classList.remove("dragover");
        });
    });

    dropzone.addEventListener("drop", function (event) {
        const files = event.dataTransfer ? event.dataTransfer.files : null;
        if (files && files.length > 0) {
            fileInput.files = files;
            handleFile(files[0]);
        }
    });

    fileInput.addEventListener("change", function () {
        handleFile(fileInput.files && fileInput.files[0]);
    });

    if (clearBtn) {
        clearBtn.addEventListener("click", function (event) {
            event.stopPropagation();
            resetPreview();
        });
    }

    if (analyzeForm && processingOverlay) {
        analyzeForm.addEventListener("submit", function () {
            if (fileInput.files && fileInput.files.length > 0) {
                processingOverlay.classList.add("show");
            }
        });
    }
}

function initVerifyModeToggle() {
    const modeFile = document.getElementById("modeFile");
    const modeHash = document.getElementById("modeHash");
    const filePanel = document.getElementById("verifyFilePanel");
    const hashPanel = document.getElementById("verifyHashPanel");
    if (!modeFile || !modeHash || !filePanel || !hashPanel) return;

    function sync() {
        const useHash = modeHash.checked;
        filePanel.classList.toggle("d-none", useHash);
        hashPanel.classList.toggle("d-none", !useHash);
    }
    modeFile.addEventListener("change", sync);
    modeHash.addEventListener("change", sync);
    sync();
}

function initCompareSlider() {
    const slider = document.getElementById("overlayOpacitySlider");
    const overlayImg = document.getElementById("compareOverlayImg");
    const label = document.getElementById("overlayOpacityLabel");
    const layerSelect = document.getElementById("compareLayerSelect");

    if (slider && overlayImg) {
        slider.addEventListener("input", function () {
            const pct = Number(slider.value);
            overlayImg.style.opacity = String(pct / 100);
            if (label) label.textContent = pct + "%";
        });
    }

    if (layerSelect && overlayImg) {
        layerSelect.addEventListener("change", function () {
            const src = layerSelect.value;
            if (src) overlayImg.src = src;
        });
    }
}

function initScoreBars() {
    document.querySelectorAll("[data-score-pct]").forEach(function (el) {
        const pct = Number(el.getAttribute("data-score-pct") || 0);
        el.style.width = Math.max(0, Math.min(100, pct)) + "%";
    });
}

function initCharts() {
    const dataEl = document.getElementById("chartDataPayload");
    if (!dataEl || typeof window.Chart === "undefined") return;

    let payload;
    try {
        payload = JSON.parse(dataEl.textContent || "{}");
    } catch (_err) {
        return;
    }

    const textColor = "#9fb0cc";
    const gridColor = "rgba(30, 45, 74, 0.7)";

    Chart.defaults.color = textColor;
    Chart.defaults.font.family = '"Inter", system-ui, sans-serif';

    const trendCanvas = document.getElementById("trendChart");
    if (trendCanvas && payload.trend) {
        new Chart(trendCanvas, {
            type: "line",
            data: {
                labels: payload.trend.labels,
                datasets: [
                    {
                        label: "Total Analyzed",
                        data: payload.trend.total,
                        borderColor: "#22d3ee",
                        backgroundColor: "rgba(34, 211, 238, 0.14)",
                        fill: true,
                        tension: 0.35,
                        borderWidth: 2,
                        pointRadius: 3,
                        pointBackgroundColor: "#22d3ee"
                    },
                    {
                        label: "Suspicious",
                        data: payload.trend.suspicious,
                        borderColor: "#f43f5e",
                        backgroundColor: "rgba(244, 63, 94, 0.12)",
                        fill: true,
                        tension: 0.35,
                        borderWidth: 2,
                        pointRadius: 3,
                        pointBackgroundColor: "#f43f5e"
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                interaction: { mode: "index", intersect: false },
                plugins: {
                    legend: {
                        position: "top",
                        labels: { boxWidth: 12, usePointStyle: true }
                    }
                },
                scales: {
                    x: { grid: { color: "transparent" }, ticks: { maxRotation: 0, autoSkipPadding: 14 } },
                    y: { beginAtZero: true, ticks: { precision: 0 }, grid: { color: gridColor } }
                }
            }
        });
    }

    const riskCanvas = document.getElementById("riskChart");
    if (riskCanvas && payload.risk) {
        const hasValues = payload.risk.values.some(function (v) { return v > 0; });
        new Chart(riskCanvas, {
            type: "doughnut",
            data: {
                labels: hasValues ? payload.risk.labels : ["No Records Yet"],
                datasets: [
                    {
                        data: hasValues ? payload.risk.values : [1],
                        backgroundColor: hasValues
                            ? ["#10b981", "#f59e0b", "#fb923c", "#f43f5e"]
                            : ["rgba(108, 128, 163, 0.25)"],
                        borderColor: "#111a2e",
                        borderWidth: 2
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: "66%",
                plugins: {
                    legend: {
                        position: "bottom",
                        labels: { boxWidth: 12, padding: 12, usePointStyle: true }
                    }
                }
            }
        });
    }

    const formatCanvas = document.getElementById("formatChart");
    if (formatCanvas && payload.formats) {
        new Chart(formatCanvas, {
            type: "bar",
            data: {
                labels: payload.formats.labels,
                datasets: [
                    {
                        label: "Images",
                        data: payload.formats.values,
                        backgroundColor: ["rgba(56, 189, 248, 0.72)", "rgba(129, 140, 248, 0.72)"],
                        borderColor: ["#38bdf8", "#818cf8"],
                        borderWidth: 1,
                        borderRadius: 6,
                        maxBarThickness: 64
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: {
                    x: { grid: { color: "transparent" } },
                    y: { beginAtZero: true, ticks: { precision: 0 }, grid: { color: gridColor } }
                }
            }
        });
    }

    const monthlyCanvas = document.getElementById("monthlyChart");
    if (monthlyCanvas && payload.monthly) {
        new Chart(monthlyCanvas, {
            type: "bar",
            data: {
                labels: payload.monthly.labels,
                datasets: [
                    {
                        label: "Analyzed",
                        data: payload.monthly.total,
                        backgroundColor: "rgba(34, 211, 238, 0.68)",
                        borderColor: "#22d3ee",
                        borderWidth: 1,
                        borderRadius: 5
                    },
                    {
                        label: "Suspicious",
                        data: payload.monthly.suspicious,
                        backgroundColor: "rgba(244, 63, 94, 0.68)",
                        borderColor: "#f43f5e",
                        borderWidth: 1,
                        borderRadius: 5
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { position: "top", labels: { boxWidth: 12, usePointStyle: true } } },
                scales: {
                    x: { grid: { color: "transparent" } },
                    y: { beginAtZero: true, ticks: { precision: 0 }, grid: { color: gridColor } }
                }
            }
        });
    }

    const caseStatusCanvas = document.getElementById("caseStatusChart");
    if (caseStatusCanvas && payload.case_status) {
        const hasCases = payload.case_status.values.some(function (v) { return v > 0; });
        new Chart(caseStatusCanvas, {
            type: "doughnut",
            data: {
                labels: hasCases ? payload.case_status.labels : ["No Cases Yet"],
                datasets: [
                    {
                        data: hasCases ? payload.case_status.values : [1],
                        backgroundColor: hasCases
                            ? ["#22d3ee", "#f59e0b", "#10b981", "#64748b"]
                            : ["rgba(108, 128, 163, 0.25)"],
                        borderColor: "#111a2e",
                        borderWidth: 2
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                cutout: "64%",
                plugins: { legend: { position: "bottom", labels: { boxWidth: 12, padding: 10, usePointStyle: true } } }
            }
        });
    }
}
