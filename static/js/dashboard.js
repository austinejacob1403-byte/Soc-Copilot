/* ==========================================================================
   SOC Copilot Dashboard Client Logic
   ========================================================================== */

(function () {
    "use strict";

    // Application State
    const state = {
        alerts: {
            copilot: [],
            non_copilot: []
        },
        expandedAlertId: null,
        searchQuery: "",
        priorityFilter: "ALL",
        isError: false,
        knownAlertIds: new Set(),
        justArrivedAlertIds: new Set()
    };

    // DOM Elements (Bound during init)
    let feedContainer = null;
    let searchInput = null;
    let filterRadios = [];
    let managerStatusBadge = null;
    let activeAgentsBadge = null;
    let errorBanner = null;

    // Helper: Generate unique identifier for an alert/incident (using incident_id if available)
    function getAlertId(alert) {
        if (alert.incident_id) {
            return alert.incident_id;
        }
        return `${alert.timestamp}_${alert.rule_id}_${alert.host}_${alert.severity}`;
    }

    // Initialize listeners
    function init() {
        feedContainer = document.getElementById("incidentFeed");
        searchInput = document.getElementById("searchInput");
        filterRadios = document.querySelectorAll('input[name="priorityFilter"]');
        managerStatusBadge = document.getElementById("managerStatus");
        activeAgentsBadge = document.getElementById("activeAgents");
        errorBanner = document.getElementById("errorBanner");

        console.log("SOC Copilot Client Initialized.");
        console.log("Found filter radios count:", filterRadios.length);

        if (searchInput) {
            searchInput.addEventListener("input", (e) => {
                state.searchQuery = e.target.value;
                render();
            });
        }

        filterRadios.forEach((radio) => {
            radio.addEventListener("change", (e) => {
                state.priorityFilter = e.target.value;
                console.log("Filter changed to:", state.priorityFilter);
                render();
            });
        });

        // First poll execution
        pollAlerts(true);

        // Set up recurring polling every 2 seconds
        setInterval(() => pollAlerts(false), 2000);
    }

    // Polling function
    async function pollAlerts(isFirstLoad = false) {
        try {
            const response = await fetch("/api/alerts");
            if (!response.ok) throw new Error("API response error");

            const data = await response.json();
            console.log("Fetched alerts payload:", data);

            // 1. Update Header Statuses
            updateSystemStatus(data.manager_status, data.active_agents);
            
            // 2. Hide error banner if showing
            if (state.isError) {
                state.isError = false;
                if (errorBanner) {
                    errorBanner.classList.add("hidden");
                }
            }

            // 3. Process new alerts
            const copilot = data.alerts.copilot || [];
            const non_copilot = data.alerts.non_copilot || [];
            const allIncoming = [...copilot, ...non_copilot];
            
            if (isFirstLoad) {
                // On initial load, register all fetched alert footprints without animating
                allIncoming.forEach(a => state.knownAlertIds.add(getAlertId(a)));
            } else {
                // On subsequent loads, flag any alerts not previously seen
                allIncoming.forEach(a => {
                    const aid = getAlertId(a);
                    if (!state.knownAlertIds.has(aid)) {
                        state.knownAlertIds.add(aid);
                        state.justArrivedAlertIds.add(aid);
                        
                        // Clear the "new" animation and badge status after 2 seconds
                        setTimeout(() => {
                            state.justArrivedAlertIds.delete(aid);
                            // Visual update to clean up "NEW" badges
                            render();
                        }, 2000);
                    }
                });
            }

            state.alerts = { copilot, non_copilot };
            render();

        } catch (error) {
            console.error("Failed to fetch alerts:", error);
            // Show connection lost alert banner
            if (!state.isError) {
                state.isError = true;
                if (errorBanner) {
                    errorBanner.classList.remove("hidden");
                }
            }
        }
    }

    // Update manager and agent badges
    function updateSystemStatus(managerStatus, activeAgents) {
        if (managerStatusBadge) {
            managerStatusBadge.textContent = managerStatus || "Unknown";
            managerStatusBadge.className = "status-badge";
            if (managerStatus === "Online") {
                managerStatusBadge.classList.add("online");
            } else if (managerStatus === "Offline") {
                managerStatusBadge.classList.add("offline");
            } else {
                managerStatusBadge.classList.add("status-checking");
            }
        }

        if (activeAgentsBadge) {
            activeAgentsBadge.textContent = activeAgents !== undefined ? activeAgents : "0";
            activeAgentsBadge.className = "status-badge agents";
        }
    }

    // Filter alerts based on Priority and Search Input
    function getFilteredAlerts() {
        let list = [];

        // 1. Separate target priority queue datasets
        if (state.priorityFilter === "ALL") {
            // Merge all independent lists
            list = [
                ...(state.alerts.copilot || []),
                ...(state.alerts.non_copilot || [])
            ];
            // Sort merged list descending by timestamp string (lexicographically)
            // This is immune to browser Date parsing bugs (e.g. +0000 offset failures)
            list.sort((a, b) => {
                const ta = a.timestamp || "";
                const tb = b.timestamp || "";
                return tb > ta ? 1 : (tb < ta ? -1 : 0);
            });
        } else if (state.priorityFilter === "COPILOT") {
            list = state.alerts.copilot || [];
        } else if (state.priorityFilter === "NON_COPILOT") {
            list = state.alerts.non_copilot || [];
        }

        // 2. Perform live search filtering on whichever dataset is currently displayed
        return list.filter((alert) => {
            if (state.searchQuery.trim() !== "") {
                const q = state.searchQuery.toLowerCase();
                
                const titleMatch = (alert.title || "").toLowerCase().includes(q);
                const descMatch = (alert.description || "").toLowerCase().includes(q);
                const summaryMatch = (alert.summary || "").toLowerCase().includes(q);
                const hostMatch = (alert.host || "").toLowerCase().includes(q);
                const userMatch = (alert.user || "").toLowerCase().includes(q);
                const ruleMatch = (alert.rule_id || "").toLowerCase().includes(q);

                // Command, process, full log match in raw event
                const cmdMatch = alert.raw_event && (alert.raw_event.Command || "").toLowerCase().includes(q);
                const procMatch = alert.raw_event && (alert.raw_event.Process || "").toLowerCase().includes(q);
                const logMatch = alert.raw_event && (alert.raw_event["Full Log"] || "").toLowerCase().includes(q);

                // MITRE technique match
                const mitreMatch = alert.mitre && alert.mitre.some(m => 
                    (m.id || "").toLowerCase().includes(q) ||
                    (m.name || "").toLowerCase().includes(q) ||
                    (m.reason || "").toLowerCase().includes(q)
                );

                if (!titleMatch && !descMatch && !summaryMatch && !hostMatch && 
                    !userMatch && !ruleMatch && !cmdMatch && !procMatch && 
                    !logMatch && !mitreMatch) {
                    return false;
                }
            }

            return true;
        });
    }

    function getTrustScoreClass(score) {
        if (score >= 90) return "green";
        if (score >= 70) return "yellow";
        if (score >= 50) return "orange";
        return "red";
    }

    // Visual block generator for progress bars
    function createBlocks(scoreValue, scoreClass) {
        const blocksCount = 10;
        // Clamp score between 0 and 100 and map to 0-10 blocks
        const activeBlocks = Math.min(blocksCount, Math.max(0, Math.round(scoreValue / 10)));
        
        let html = '<div class="score-bar-blocks">';
        for (let i = 1; i <= blocksCount; i++) {
            const fillClass = i <= activeBlocks ? "filled" : "";
            html += `<div class="score-block ${scoreClass}-block ${fillClass}"></div>`;
        }
        html += "</div>";
        return html;
    }

    // Main render function
    function render() {
        if (!feedContainer) return;

        const filtered = getFilteredAlerts();
        console.log("Rendering alerts. Filter:", state.priorityFilter, "Filtered count:", filtered.length, "All alerts state:", state.alerts);

        if (filtered.length === 0) {
            feedContainer.innerHTML = `
                <div class="no-alerts-placeholder">
                    <div class="radar"></div>
                    <p>No alerts match your filter criteria.</p>
                </div>
            `;
            return;
        }

        // Build HTML for feed
        feedContainer.innerHTML = filtered.map((alert) => {
            const aid = getAlertId(alert);
            const isExpanded = state.expandedAlertId === aid;
            const priority = (alert.priority || "NON_COPILOT").toUpperCase();
            const cls = priority.toLowerCase();
            const isNew = state.justArrivedAlertIds.has(aid);

            // Badges emojis
            const badgeEmoji = {
                COPILOT: "🟥",
                NON_COPILOT: "🟩"
            }[priority] || "🟩";

            // Define card class string
            let cardClasses = `incident-card ${cls}`;
            if (isExpanded) cardClasses += " expanded";
            if (isNew) cardClasses += " new-card glow-card";

            return `
                <article class="${cardClasses}" data-alert-id="${aid}">
                    
                    <!-- Collapsed/Summary Area -->
                    <div class="card-summary">
                        <div class="priority-badge badge-${cls}">
                            ${badgeEmoji} ${priority}
                        </div>
                        <div class="summary-content">
                            <div class="alert-header-row">
                                <h2 class="alert-title">
                                    ${alert.title || alert.description || "Untitled Alert"}
                                    <span class="badge-occurrences">x${alert.occurrence_count || 1}</span>
                                    ${priority === "COPILOT" ? `<span class="badge-version">v${alert.analysis_version || 0}</span>` : ''}
                                    <span class="status-tag status-${(alert.incident_status || 'NEW').toLowerCase()}">${alert.incident_status || 'NEW'}</span>
                                    ${isNew ? '<span class="badge-new">NEW</span>' : ''}
                                </h2>
                            </div>
                            <p class="alert-description">${alert.description || "No description provided."}</p>
                            <div class="summary-meta">
                                <span>Severity: <strong>${alert.severity !== null ? alert.severity : "-"}</strong></span>
                                <span>Host: <strong>${alert.host || "-"}</strong></span>
                                <span>First Seen: <strong>${alert.first_seen || alert.timestamp || "-"}</strong></span>
                                <span>Last Seen: <strong>${alert.last_seen || alert.timestamp || "-"}</strong></span>
                            </div>
                        </div>
                    </div>

                    <!-- Expanded Card Details Area -->
                    <div class="card-details">
                        ${(() => {
                            if (priority === "NON_COPILOT") {
                                return `
                                    <!-- Section 1: Incident Details (Fixed Order) -->
                                    <section class="detail-section">
                                        <h3>Incident Details</h3>
                                        <table class="details-table">
                                            <tr><td>Priority</td><td>${priority}</td></tr>
                                            <tr><td>Incident ID</td><td>${alert.incident_id || "-"}</td></tr>
                                            <tr><td>Status</td><td><span class="status-tag status-${(alert.incident_status || 'NEW').toLowerCase()}">${alert.incident_status || 'NEW'}</span></td></tr>
                                            <tr><td>Occurrences</td><td><strong>${alert.occurrence_count || 1}</strong></td></tr>
                                            <tr><td>Severity</td><td>${alert.severity !== null ? alert.severity : "-"}</td></tr>
                                            <tr><td>Rule ID</td><td>${alert.rule_id || "-"}</td></tr>
                                            <tr><td>First Seen</td><td>${alert.first_seen || alert.timestamp || "-"}</td></tr>
                                            <tr><td>Last Seen</td><td>${alert.last_seen || alert.timestamp || "-"}</td></tr>
                                            <tr><td>Host</td><td>${alert.host || "-"}</td></tr>
                                            <tr><td>Agent ID</td><td>${alert.agent_id || "-"}</td></tr>
                                            <tr><td>Agent IP</td><td>${alert.agent_ip || "-"}</td></tr>
                                            <tr><td>Manager</td><td>${alert.manager || "-"}</td></tr>
                                            <tr><td>User</td><td>${alert.user || "-"}</td></tr>
                                            <tr><td>Target User</td><td>${alert.target_user || "-"}</td></tr>
                                        </table>
                                    </section>

                                    <!-- Section 2: Incident Timeline -->
                                    <section class="detail-section full-span">
                                        <h3>Incident Timeline</h3>
                                        <div class="timeline-container">
                                            ${(alert.timeline || []).map(t => {
                                                const evCls = t.event ? t.event.toLowerCase().replace('_', '-') : 'created';
                                                return `
                                                    <div class="timeline-item ${evCls}">
                                                        <span class="timeline-time">${t.timestamp}</span>
                                                        <strong class="timeline-msg">[${t.event || "EVENT"}]</strong>
                                                        <span class="timeline-msg">${t.message || ""}</span>
                                                    </div>
                                                `;
                                            }).join("") || '<p class="description-text">No timeline history recorded.</p>'}
                                        </div>
                                    </section>

                                    <!-- Section 11: Raw Event (Monospace logs) -->
                                    <section class="detail-section full-span">
                                        <h3>Raw Event</h3>
                                        <div class="raw-event-log">${
                                            Object.entries(alert.raw_event || {}).map(([key, val]) => {
                                                const valStr = typeof val === "object" ? JSON.stringify(val, null, 2) : val;
                                                return `<strong>[${key.toUpperCase()}]</strong>\n${valStr}`;
                                            }).join("\n\n") || "No raw payload details."
                                        }</div>
                                    </section>
                                `;
                            } else {
                                return `
                                    <!-- Section 1: Trust Analysis -->
                                    <section class="detail-section full-span trust-analysis-section">
                                        <h3>Trust Assessment</h3>
                                        <div class="trust-assessment-grid">
                                            <div class="trust-metric-card">
                                                <div class="trust-metric-title">Trust Score</div>
                                                <div class="trust-metric-value text-${getTrustScoreClass(alert.trust?.trust_score ?? alert.trust_score ?? 0)}">
                                                    <span class="trust-score-large">${alert.trust?.trust_score ?? alert.trust_score ?? 0}</span>
                                                    <span class="trust-score-denominator">/ 100</span>
                                                </div>
                                            </div>
                                            
                                            <div class="trust-metric-card">
                                                 <div class="trust-metric-title">Confidence</div>
                                                 <div class="trust-metric-value">
                                                     <span class="badge-lbl badge-${(alert.trust?.confidence ?? alert.confidence ?? 'LOW').toLowerCase()}">
                                                         ${(alert.trust?.confidence ?? alert.confidence ?? 'LOW').toUpperCase()}
                                                     </span>
                                                 </div>
                                             </div>

                                             <div class="trust-metric-card">
                                                 <div class="trust-metric-title">Grounding</div>
                                                 <div class="trust-metric-value">
                                                     <span class="trust-score-large">${alert.trust?.grounding !== undefined ? Math.round(alert.trust.grounding) : 0}%</span>
                                                 </div>
                                             </div>

                                             <div class="trust-metric-card">
                                                 <div class="trust-metric-title">Hallucination</div>
                                                 <div class="trust-metric-value">
                                                     <span class="trust-score-large">${alert.trust?.hallucination !== undefined ? Math.round(alert.trust.hallucination) : 0}%</span>
                                                 </div>
                                             </div>

                                             <div class="trust-metric-card">
                                                 <div class="trust-metric-title">Coverage</div>
                                                 <div class="trust-metric-value">
                                                     <span class="trust-score-large">${alert.trust?.coverage !== undefined ? Math.round(alert.trust.coverage) : 0}%</span>
                                                 </div>
                                             </div>

                                             <div class="trust-metric-card">
                                                 <div class="trust-metric-title">Consistency</div>
                                                 <div class="trust-metric-value">
                                                     <span class="trust-score-large">${alert.trust?.consistency !== undefined ? Math.round(alert.trust.consistency) : 0}%</span>
                                                 </div>
                                             </div>

                                             <div class="trust-metric-card">
                                                 <div class="trust-metric-title">Specificity</div>
                                                 <div class="trust-metric-value">
                                                     <span class="trust-score-large">${alert.trust?.specificity !== undefined ? Math.round(alert.trust.specificity) : 0}%</span>
                                                 </div>
                                             </div>

                                             <div class="trust-metric-card">
                                                 <div class="trust-metric-title">Info Density</div>
                                                 <div class="trust-metric-value">
                                                     <span class="trust-score-large">${alert.trust?.information_density !== undefined ? Math.round(alert.trust.information_density) : 0}%</span>
                                                 </div>
                                             </div>

                                            <div class="trust-metric-card recommendation-card">
                                                 <div class="trust-metric-title">Recommendation</div>
                                                 <div class="trust-recommendation-value">
                                                     ${alert.trust?.analyst_recommendation ?? "No recommendation available."}
                                                 </div>
                                            </div>
                                        </div>

                                        <!-- Trust & Uncertainty Factors Side-by-Side -->
                                        <div class="trust-reasons-container">
                                            <div class="trust-reasons-block">
                                                <h4>Trust Factors</h4>
                                                <ul class="trust-factors-list">
                                                    ${(alert.trust?.trust_reasons ?? alert.reasons ?? []).map(r => `<li><span class="tick-icon">✓</span> ${r}</li>`).join("") || '<li>No positive trust factors identified.</li>'}
                                                </ul>
                                            </div>
                                            <div class="trust-reasons-block">
                                                <h4>Uncertainty Factors</h4>
                                                <ul class="uncertainty-factors-list">
                                                    ${(alert.trust?.trust_gap_analysis ?? alert.missing_evidence ?? []).map(g => `<li><span class="bullet-icon">•</span> ${g}</li>`).join("") || '<li>No uncertainty factors identified.</li>'}
                                                </ul>
                                            </div>
                                        </div>

                                        <!-- Explainability Details -->
                                        <div class="explainability-container" style="margin-top: 20px; border-top: 1px dashed var(--bg-border); padding-top: 15px;">
                                            <h4>Explainability Details</h4>
                                            <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 15px; margin-top: 10px;">
                                                ${Object.entries(alert.trust?.explainability || {}).map(([key, value]) => {
                                                    const formattedKey = key.replace(/_/g, ' ').toUpperCase();
                                                    return `
                                                        <div class="explainability-card" style="background: var(--bg-card-hover); border: 1px solid var(--bg-border); border-radius: 8px; padding: 12px; font-size: 12px; line-height: 1.4;">
                                                            <div style="font-weight: 700; color: var(--text-muted); margin-bottom: 4px; display: flex; justify-content: space-between;">
                                                                <span>${formattedKey}</span>
                                                                <span style="color: var(--text-primary); font-weight: 800;">${value.score}%</span>
                                                            </div>
                                                            <p style="margin: 0 0 6px 0; color: var(--text-muted); font-size: 11px;">${value.calculation_explanation || ''}</p>
                                                            ${value.positives && value.positives.length > 0 ? `
                                                                <div style="color: var(--priority-non-copilot); font-weight: 600; margin-bottom: 2px;">Positives:</div>
                                                                <ul style="margin: 0 0 6px 0; padding-left: 15px; list-style-type: circle;">
                                                                    ${value.positives.slice(0, 3).map(p => `<li>${p}</li>`).join("")}
                                                                </ul>
                                                            ` : ''}
                                                            ${value.negatives && value.negatives.length > 0 ? `
                                                                <div style="color: var(--priority-copilot); font-weight: 600; margin-bottom: 2px;">Negatives / Gaps:</div>
                                                                <ul style="margin: 0; padding-left: 15px; list-style-type: circle;">
                                                                    ${value.negatives.slice(0, 3).map(n => `<li>${n}</li>`).join("")}
                                                                </ul>
                                                            ` : ''}
                                                        </div>
                                                    `;
                                                }).join("")}
                                        </div>
                                    </section>

                                    <!-- Section 2: Incident Details (Fixed Order) -->
                                    <section class="detail-section">
                                        <h3>Incident Details</h3>
                                        <table class="details-table">
                                            <tr><td>Priority</td><td>${priority}</td></tr>
                                            <tr><td>Incident ID</td><td>${alert.incident_id || "-"}</td></tr>
                                            <tr><td>Status</td><td><span class="status-tag status-${(alert.incident_status || 'NEW').toLowerCase()}">${alert.incident_status || 'NEW'}</span></td></tr>
                                            <tr><td>Occurrences</td><td><strong>${alert.occurrence_count || 1}</strong></td></tr>
                                            <tr><td>Analysis Version</td><td><span class="badge-version">v${alert.analysis_version || 0}</span></td></tr>
                                            <tr><td>Severity</td><td>${alert.severity !== null ? alert.severity : "-"}</td></tr>
                                            <tr><td>Rule ID</td><td>${alert.rule_id || "-"}</td></tr>
                                            <tr><td>First Seen</td><td>${alert.first_seen || alert.timestamp || "-"}</td></tr>
                                            <tr><td>Last Seen</td><td>${alert.last_seen || alert.timestamp || "-"}</td></tr>
                                            <tr><td>Host</td><td>${alert.host || "-"}</td></tr>
                                            <tr><td>Agent ID</td><td>${alert.agent_id || "-"}</td></tr>
                                            <tr><td>Agent IP</td><td>${alert.agent_ip || "-"}</td></tr>
                                            <tr><td>Manager</td><td>${alert.manager || "-"}</td></tr>
                                            <tr><td>User</td><td>${alert.user || "-"}</td></tr>
                                            <tr><td>Target User</td><td>${alert.target_user || "-"}</td></tr>
                                        </table>
                                    </section>

                                    <!-- Section 3: Incident Summary -->
                                    <section class="detail-section">
                                        <h3>Incident Summary</h3>
                                        <p class="description-text">${alert.summary || "No summary available."}</p>
                                    </section>

                                    <!-- Section 4: Response Plan -->
                                    <section class="detail-section">
                                        <h3>Response Plan</h3>
                                        <ul>
                                            ${(alert.response_plan || []).map(action => `<li>${action}</li>`).join("") || '<li>No response actions defined.</li>'}
                                        </ul>
                                    </section>

                                    <!-- Section 5: Investigation Plan -->
                                    <section class="detail-section">
                                        <h3>Investigation Plan</h3>
                                        <ul>
                                            ${(alert.investigation_plan || []).map(step => `<li>${step}</li>`).join("") || '<li>No investigation steps defined.</li>'}
                                        </ul>
                                    </section>

                                    <!-- Section 6: Evidence (Dynamic List) -->
                                    <section class="detail-section">
                                        <h3>Evidence</h3>
                                        <ul>
                                            ${(alert.evidence || []).map(item => `<li>${item}</li>`).join("") || '<li>No evidence itemized.</li>'}
                                        </ul>
                                    </section>

                                    <!-- Section 7: Missing Evidence (Dynamic List) -->
                                    <section class="detail-section missing-evidence-sec">
                                        <h3>Missing Evidence</h3>
                                        <ul>
                                            ${(alert.missing_evidence || []).map(item => `<li>${item}</li>`).join("") || '<li>No missing evidence identified.</li>'}
                                        </ul>
                                    </section>

                                    <!-- Section 8: MITRE Mapping (Dynamic Cards) -->
                                    <section class="detail-section full-span">
                                        <h3>MITRE Mapping</h3>
                                        <div class="mitre-grid">
                                            ${(alert.mitre || []).map(m => `
                                                <div class="mitre-badge-card">
                                                    <div class="mitre-header">
                                                        <span class="mitre-name">${m.name || "Unknown"}</span>
                                                        <span class="mitre-id">${m.id || "-"}</span>
                                                    </div>
                                                    <span class="mitre-desc">${m.reason || "No detail provided."}</span>
                                                </div>
                                            `).join("") || '<p class="description-text">No MITRE techniques mapped.</p>'}
                                        </div>
                                    </section>

                                    <!-- Section 9: Incident Timeline -->
                                    <section class="detail-section full-span">
                                        <h3>Incident Timeline</h3>
                                        <div class="timeline-container">
                                            ${(alert.timeline || []).map(t => {
                                                const evCls = t.event ? t.event.toLowerCase().replace('_', '-') : 'created';
                                                return `
                                                    <div class="timeline-item ${evCls}">
                                                        <span class="timeline-time">${t.timestamp}</span>
                                                        <strong class="timeline-msg">[${t.event || "EVENT"}]</strong>
                                                        <span class="timeline-msg">${t.message || ""}</span>
                                                    </div>
                                                `;
                                            }).join("") || '<p class="description-text">No timeline history recorded.</p>'}
                                        </div>
                                    </section>

                                    <!-- Section 10: Raw Event (Monospace logs) -->
                                    <section class="detail-section full-span">
                                        <h3>Raw Event</h3>
                                        <div class="raw-event-log">${
                                            Object.entries(alert.raw_event || {}).map(([key, val]) => {
                                                const valStr = typeof val === "object" ? JSON.stringify(val, null, 2) : val;
                                                return `<strong>[${key.toUpperCase()}]</strong>\n${valStr}`;
                                            }).join("\n\n") || "No raw payload details."
                                        }</div>
                                    </section>
                                `;
                            }
                        })()}
                    </div>
                </article>
            `;
        }).join("");

        // Attach click listeners to cards for the accordion toggle logic
        document.querySelectorAll(".incident-card").forEach((card) => {
            const summaryArea = card.querySelector(".card-summary");
            if (!summaryArea) return;

            summaryArea.addEventListener("click", (e) => {
                e.stopPropagation();
                const aid = card.getAttribute("data-alert-id");
                
                if (state.expandedAlertId === aid) {
                    // Clicking on the currently expanded card collapses it
                    state.expandedAlertId = null;
                } else {
                    // Clicking on another card collapses any currently expanded card and expands the clicked card
                    state.expandedAlertId = aid;
                }
                render();
            });
        });
    }

    // Run dashboard script on DOM ready
    window.addEventListener("DOMContentLoaded", init);

})();
