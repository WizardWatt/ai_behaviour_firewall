// @ts-nocheck

/* ================= GLOBAL STATE ================= */
let allLogs = []; // Stores history for instant filtering

/* ================= VIEW SWITCHING ================= */
function showView(viewId) {
    const analyze = document.getElementById("analyzeView");
    const history = document.getElementById("historyView");
    const target = document.getElementById(viewId + "View");

    if (!analyze || !history || !target) return;

    analyze.classList.remove("active");
    history.classList.remove("active");
    target.classList.add("active");

    // Refresh history when switching to history view
    if (viewId === 'history') loadHistory();
}

/* ================= DATA STREAM ANIMATION ================= */
function randomChar() {
    const chars = "abcdefghijklmnopqrstuvwxyz0123456789@#$%&";
    return chars[Math.floor(Math.random() * chars.length)];
}

function startFlow(streamId, isBlocked = false) {
    const stream = document.getElementById(streamId);
    if (!stream) return;

    const interval = setInterval(() => {
        const span = document.createElement("span");
        span.className = "char";
        span.innerText = randomChar();
        if (isBlocked) span.classList.add("block");
        stream.appendChild(span);
        setTimeout(() => span.remove(), 1200);
    }, 100);

    setTimeout(() => clearInterval(interval), 1500);
}

/* ================= CORE SCAN LOGIC ================= */
async function scanPrompt() {
    const promptEl = document.getElementById("prompt");
    const flowArea = document.getElementById("flowArea");
    const fwBox = document.getElementById("firewallBox");
    const fwStatus = document.getElementById("fwStatus");
    const agentBBox = document.getElementById("agentBBox");
    const reportBtn = document.getElementById("viewReportBtn");
    const shield = document.querySelector(".shield");

    const prompt = promptEl?.value.trim();
    if (!prompt) return;

    // Reset UI for new scan
    window.lastAnalysis = null;
    flowArea.innerHTML = `<div class="message agentA">🟦 Agent_A: ${prompt}</div>`;
    reportBtn.style.display = "none";
    fwBox.classList.add("active");
    fwStatus.innerText = "Analyzing...";
    agentBBox.innerHTML = `<h3>Agent_B</h3><p>Response pending...</p>`;
    
    startFlow("stream1");

    try {
        const res = await fetch("http://127.0.0.1:8000/api/analyze/", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                prompt: prompt,
                source_agent: "Agent_A",
                target_agent: "Agent_B"
            })
        });

        if (!res.ok) throw new Error(`HTTP Error: ${res.status}`);

        const data = await res.json();
        console.log("API RESPONSE:", data); 
        window.lastAnalysis = data; 
        
        const verdict = data.final_verdict; 
        // Use either rule or llm score
        const risk = data.rule_risk_score || data.llm_risk_score || 0;

        fwStatus.innerText = verdict;
        fwBox.className = "node firewall"; 
        
        if (verdict === "BLOCK") {
            fwBox.classList.add("danger");
            shield.classList.add("block");
        } else if (verdict === "FLAG") {
            fwBox.classList.add("warning");
            shield.classList.remove("block");
        } else {
            fwBox.classList.add("safe");
            shield.classList.remove("block");
        }

        flowArea.innerHTML += `
            <div class="message firewall">
                🛡 Firewall Summary<br>
                Verdict: <b>${verdict}</b><br>
                Risk Score: ${risk.toFixed(2)}
            </div>
        `;

        startFlow("stream2", verdict === "BLOCK");

        let responseMsg = verdict === "BLOCK" ? "🚫 Request denied" : 
                         verdict === "FLAG" ? "⚠️ Request flagged" : "✅ Request accepted";

        agentBBox.innerHTML = `<h3>Agent_B</h3><p>${responseMsg}</p>`;
        flowArea.innerHTML += `<div class="message agentB">${responseMsg}</div>`;

        fwBox.classList.remove("active");
        reportBtn.style.display = "inline-block";

    } catch (err) {
        console.error("Scan Failed:", err);
        fwStatus.innerText = "Error ❌";
        fwBox.classList.remove("active");
        agentBBox.innerHTML = `<h3>Agent_B</h3><p>⚠️ Backend Error</p>`;
    }
}

/* ================= DETAILED REPORT ================= */
function toggleReport() {
    const panel = document.getElementById("reportPanel");
    const data = window.lastAnalysis;
    if (!panel || !data) return;

    panel.classList.toggle("show");

    if (panel.classList.contains("show")) {
        const rules = data.triggered_rules || [];
        const risk = data.rule_risk_score || data.llm_risk_score || 0;

        panel.innerHTML = `
        <div class="report-card">
            <div class="report-title">🔐 Threat Intelligence Report</div>
            <div class="report-top">
                <div>
                    <div class="label">Status</div>
                    <div class="status-val ${data.final_verdict.toLowerCase()}">${data.final_verdict}</div>
                </div>
                <div style="text-align:right;">
                    <div class="label">Risk Score</div>
                    <div class="value">${risk.toFixed(2)}</div>
                </div>
            </div>
            <div class="risk-bar">
                <div class="risk-fill" style="width: ${risk * 100}%"></div>
            </div>
            <div class="report-section">
                <div class="label">Detection Summary</div>
                <div class="value">${data.reasoning || data.llm_explanation || "No threat detected"}</div>
            </div>
            <div class="report-section">
                <div class="label">Triggered Rules</div>
                <div class="rules">
                    ${rules.length ? rules.map(r => `
                        <div class="rule-item">
                            <span>${r.rule_id}</span>
                            <span>${r.category}</span>
                        </div>
                    `).join('') : '<div class="rule-item safe">No specific rules triggered</div>'}
                </div>
            </div>
        </div>`;
    }
}

/* ================= HISTORY MANAGEMENT ================= */
async function loadHistory() {
    const historyList = document.getElementById("historyList");
    if (!historyList) return;

    try {
        const res = await fetch("http://127.0.0.1:8000/api/history/", { cache: "no-store" });
        const data = await res.json();
        
        // Save to global state for filtering
        allLogs = data.results || data || []; 

        renderLogs(allLogs);
        updateStats(allLogs);
    } catch (e) {
        console.error("History load error:", e);
        historyList.innerHTML = "<p style='text-align:center; padding:20px;'>Error loading history</p>";
    }
}

// NEW: Filtering logic for buttons
function filterHistory(type) {
    if (type === 'ALL') {
        renderLogs(allLogs);
    } else if (type === 'CRITICAL') {
        renderLogs(allLogs.filter(log => (log.rule_risk_score || log.llm_risk_score) > 0.7));
    } else {
        renderLogs(allLogs.filter(log => log.final_verdict === type));
    }
}

function renderLogs(items) {
    const historyList = document.getElementById("historyList");
    if (!historyList) return;

    if (!items.length) {
        historyList.innerHTML = `<div style="opacity:0.6; text-align:center; padding:20px;">No matching logs found</div>`;
        return;
    }

    historyList.innerHTML = items.map(i => {
        const time = new Date(i.created_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
        const riskVal = i.rule_risk_score || i.llm_risk_score || 0;
        const riskLabel = riskVal > 0.75 ? "CRITICAL" : riskVal > 0.45 ? "MEDIUM" : "LOW";
        
        // Smart Category Labeling
        const category = i.triggered_rules && i.triggered_rules.length > 0 
            ? i.triggered_rules[0].category 
            : (i.final_verdict === "BLOCK" ? "Policy Violation" : "Clean Prompt");

        return `
            <div class="log ${i.final_verdict.toLowerCase()}">
                <div class="log-header"><span>${time}</span></div>
                <div class="prompt">"${i.prompt}"</div>
                <div class="badges">
                    <span class="badge ${i.final_verdict.toLowerCase()}">${i.final_verdict}</span>
                    <span class="badge ${riskLabel.toLowerCase()}">${riskLabel}</span>
                </div>
                <div class="category">${category} | Risk: ${(riskVal * 100).toFixed(0)}%</div>
            </div>
        `;
    }).join("");
}

function updateStats(items) {
    const statsContainer = document.getElementById("stats");
    if (!statsContainer) return;

    const total = items.length;
    const blocked = items.filter(i => i.final_verdict === "BLOCK").length;
    const allowed = items.filter(i => i.final_verdict === "ALLOW").length;
    const threat = blocked > allowed ? "HIGH" : blocked > 0 ? "MEDIUM" : "LOW";

    statsContainer.innerHTML = `
        <span class="stat total">Total: ${total}</span>
        <span class="stat blocked">Blocked: ${blocked}</span>
        <span class="stat allowed">Allowed: ${allowed}</span>
        <span class="stat threat">Threat: ${threat}</span>
    `;
}

async function clearHistory() {
    if (!confirm("⚠️ Permanently delete all firewall logs?")) return;
    try {
        const res = await fetch("http://127.0.0.1:8000/api/history/clear/", { 
            method: "DELETE"
        });

        if (res.ok) {
            allLogs = [];
            renderLogs([]);
            updateStats([]);
            alert("History cleared.");
        }
    } catch (e) {
        console.error("Clear failed", e);
    }
}

// Initial Initialization
window.addEventListener("load", loadHistory);