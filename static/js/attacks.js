/**
 * TrustMesh Attack Simulation Laboratory Controller
 * Renders grouped experiment cards and executes real POST /api/simulate/attack calls.
 */
window.TrustMeshAttacks = (() => {
    const LAB_CATEGORIES = [
        {
            name: "Authentication",
            badgeClass: "badge-red",
            scenarios: [
                {
                    id: "invalid_auth",
                    title: "Invalid authentication proof",
                    attempt: "Forges a cryptographic challenge response while impersonating a legitimate sensor.",
                    mechanism: "Layer 1 — Challenge-Response Authentication",
                },
                {
                    id: "unregistered",
                    title: "Unregistered device",
                    attempt: "An unprovisioned rogue node (ROGUE_999) attempts to request a challenge and inject telemetry.",
                    mechanism: "Layer 1 — Device Registry & Provisioning Gate",
                },
                {
                    id: "expired_challenge",
                    title: "Expired challenge",
                    attempt: "Submits a telemetry packet after its single-use challenge TTL window has elapsed.",
                    mechanism: "Layer 1 — Challenge Expiration Enforcement",
                },
                {
                    id: "replay",
                    title: "Replay attack",
                    attempt: "Resends a previously accepted sequence number or consumed challenge to duplicate telemetry.",
                    mechanism: "Layer 2 — Monotonic Sequence & Single-Use Challenge Check",
                },
            ],
        },
        {
            name: "Encryption",
            badgeClass: "badge-red",
            scenarios: [
                {
                    id: "encryption_failure",
                    title: "Authenticated decryption failure",
                    attempt: "Delivers a corrupted encrypted payload whose authenticated decryption tag check fails.",
                    mechanism: "Layer 4 — Standardized Authenticated Decryption",
                },
            ],
        },
        {
            name: "Integrity",
            badgeClass: "badge-red",
            scenarios: [
                {
                    id: "tampered",
                    title: "Modified sensor reading",
                    attempt: "Modifies encrypted telemetry bytes in transit without recalculating the bound integrity tag.",
                    mechanism: "Layer 3 — Canonical Bound-Message Integrity",
                },
                {
                    id: "tampered_integrity",
                    title: "Tampered integrity tag",
                    attempt: "Alters the packet's bound-message integrity MAC or bound envelope fields in transit.",
                    mechanism: "Layer 3 — Canonical Bound-Message Integrity",
                },
            ],
        },
        {
            name: "Data Validation",
            badgeClass: "badge-amber",
            scenarios: [
                {
                    id: "malformed",
                    title: "Malformed / out-of-bounds reading",
                    attempt: "Transmits valid cryptography carrying a physically impossible value outside sensor limits.",
                    mechanism: "Layer 5 — Schema & Physical Bounds Validation",
                },
            ],
        },
        {
            name: "Normal",
            badgeClass: "badge-green",
            scenarios: [
                {
                    id: "normal",
                    title: "Valid sensor transmission",
                    attempt: "Legitimate registered sensor completes challenge authentication, bound integrity, authenticated encryption, and bounds checks.",
                    mechanism: "All 6 Verification Gates Pass",
                },
            ],
        },
    ];

    let lastResultsByScenario = {};
    let callbacks = {
        onResult: null,
        onComplete: null,
        onInspect: null,
        onToast: null,
    };

    function escapeHtml(text) {
        const div = document.createElement("div");
        div.textContent = text == null ? "" : String(text);
        return div.innerHTML;
    }

    function getCsrfToken() {
        return document.querySelector('meta[name="csrf-token"]')?.getAttribute("content") || "";
    }

    function renderLabCards() {
        const host = document.getElementById("attackLabCategories");
        if (!host) return;

        host.innerHTML = LAB_CATEGORIES.map(
            (cat) => `
            <section class="lab-category-block">
                <div class="lab-category-header">
                    <h3>${escapeHtml(cat.name)}</h3>
                    <span class="badge badge-muted">${cat.scenarios.length} scenario${cat.scenarios.length > 1 ? "s" : ""}</span>
                </div>
                <div class="attack-cards-grid">
                    ${cat.scenarios
                        .map(
                            (sc) => `
                        <article class="attack-card" data-scenario-card="${escapeHtml(sc.id)}">
                            <div class="attack-card-top">
                                <h4>${escapeHtml(sc.title)}</h4>
                                <span class="badge ${cat.badgeClass}">${escapeHtml(cat.name)}</span>
                            </div>
                            <p class="attack-card-desc">${escapeHtml(sc.attempt)}</p>
                            <div class="attack-expect-box">
                                <span>Expected Detection Mechanism</span>
                                <strong>${escapeHtml(sc.mechanism)}</strong>
                            </div>
                            <div class="attack-result-box hidden" data-card-result="${escapeHtml(sc.id)}"></div>
                            <div class="attack-card-actions">
                                <button class="btn btn-secondary btn-sm" type="button" data-scenario="${escapeHtml(sc.id)}">Run Experiment</button>
                                <button class="btn btn-secondary btn-sm hidden" type="button" data-inspect-scenario="${escapeHtml(sc.id)}">Inspect in Pipeline</button>
                            </div>
                        </article>
                    `
                        )
                        .join("")}
                </div>
            </section>
        `
        ).join("");

        host.querySelectorAll("[data-scenario]").forEach((btn) => {
            btn.addEventListener("click", () => {
                triggerScenario(btn.dataset.scenario, btn);
            });
        });

        host.querySelectorAll("[data-inspect-scenario]").forEach((btn) => {
            btn.addEventListener("click", () => {
                const item = lastResultsByScenario[btn.dataset.inspectScenario];
                if (item && typeof callbacks.onInspect === "function") {
                    callbacks.onInspect(item);
                }
            });
        });
    }

    function renderCardOutcome(item) {
        const box = document.querySelector(`[data-card-result="${item.scenario}"]`);
        const inspectBtn = document.querySelector(`[data-inspect-scenario="${item.scenario}"]`);
        if (!box) return;

        const gw = item.gateway_response || {};
        const decision = gw.gateway_decision || (gw.accepted ? "ACCEPTED" : "REJECTED");
        const accepted = decision === "ACCEPTED";
        const stored = gw.stored_in_trusted_db === true;
        const msg =
            gw.rejection_reason ||
            gw.message ||
            (gw.reading ? `Verified seq=${gw.reading.seq_num}: ${gw.reading.value} ${gw.reading.unit}` : "Processed");
        const baseline = item.baseline_note ? ` (${item.baseline_note})` : "";

        box.classList.remove("hidden");
        box.innerHTML = `
            <div class="attack-result-row">
                <span class="badge ${accepted ? "badge-green" : "badge-red"}">HTTP ${escapeHtml(item.http_status)} · ${escapeHtml(decision)}</span>
                <span class="mono">${escapeHtml(item.device_id)}</span>
            </div>
            <div><strong>Failure Layer:</strong> ${escapeHtml(gw.failure_layer || "none (all checks passed)")}</div>
            <div><strong>Trusted DB:</strong> <strong class="${stored ? "text-green" : "text-red"}">${stored ? "YES — Stored in sensor_readings" : "NO — Blocked before trusted DB"}</strong></div>
            <div class="field-hint">${escapeHtml(msg)}${escapeHtml(baseline)}</div>
        `;
        if (inspectBtn) inspectBtn.classList.remove("hidden");
    }

    function renderSuiteSummary(results) {
        const box = document.getElementById("attackSuiteSummary");
        if (!box) return;
        if (!results || results.length <= 1) {
            box.classList.add("hidden");
            box.innerHTML = "";
            return;
        }

        const acceptedCount = results.filter((r) => (r.gateway_response || {}).accepted === true).length;
        const blockedCount = results.length - acceptedCount;

        box.classList.remove("hidden");
        box.innerHTML = `
            <div class="suite-summary-head">
                <div>
                    <span class="eyebrow">Batch Suite Summary</span>
                    <strong>${results.length} Real Gateway Experiments Completed</strong>
                </div>
                <div style="display:flex; gap:8px; flex-wrap:wrap;">
                    <span class="badge badge-red">${blockedCount} Blocked Before DB</span>
                    <span class="badge badge-green">${acceptedCount} Verified &amp; Stored</span>
                </div>
            </div>
            <div class="suite-summary-grid">
                ${results
                    .map((item) => {
                        const gw = item.gateway_response || {};
                        const accepted = gw.accepted === true;
                        return `
                            <button class="suite-mini-card" type="button" data-jump-card="${escapeHtml(item.scenario)}">
                                <div>
                                    <div style="font-size:12.5px; font-weight:600;">${escapeHtml(item.title)}</div>
                                    <div style="font-size:11px; color:var(--text-muted);">Layer: ${escapeHtml(gw.failure_layer || "none")} · DB: ${gw.stored_in_trusted_db ? "Stored" : "Blocked"}</div>
                                </div>
                                <span class="badge ${accepted ? "badge-green" : "badge-red"}">${escapeHtml(item.http_status)}</span>
                            </button>
                        `;
                    })
                    .join("")}
            </div>
        `;

        box.querySelectorAll("[data-jump-card]").forEach((btn) => {
            btn.addEventListener("click", () => {
                const card = document.querySelector(`[data-scenario-card="${btn.dataset.jumpCard}"]`);
                if (card) card.scrollIntoView({ behavior: "smooth", block: "center" });
            });
        });
    }

    async function triggerScenario(scenario, clickedBtn) {
        const allBtns = document.querySelectorAll("#view-attacks [data-scenario]");
        const targetSelect = document.getElementById("attackTargetDevice");
        const deviceId = targetSelect ? targetSelect.value : "WATER_001";
        const originalText = clickedBtn ? clickedBtn.textContent : "";

        allBtns.forEach((b) => (b.disabled = true));
        if (clickedBtn) {
            clickedBtn.textContent = scenario === "all" ? "Running 9 Experiments..." : "Running...";
        }

        try {
            const resp = await fetch("/api/simulate/attack", {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    "X-CSRF-Token": getCsrfToken(),
                },
                body: JSON.stringify({ scenario, device_id: deviceId }),
            });
            const data = await resp.json();
            if (!resp.ok) {
                throw new Error(data.message || `Request failed (${resp.status})`);
            }
            const results = data.results || [];
            results.forEach((item) => {
                lastResultsByScenario[item.scenario] = item;
                renderCardOutcome(item);
            });
            renderSuiteSummary(results);

            if (results.length > 0 && typeof callbacks.onResult === "function") {
                const primary = results[0];
                const gw = primary.gateway_response || {};
                callbacks.onResult({ ...gw, http_status: primary.http_status, device_id: primary.device_id, scenario: primary.scenario });
            }
            if (typeof callbacks.onToast === "function") {
                if (results.length === 1) {
                    const r = results[0];
                    const gw = r.gateway_response || {};
                    callbacks.onToast(
                        `${r.title}: ${gw.gateway_decision || (gw.accepted ? "ACCEPTED" : "REJECTED")} (HTTP ${r.http_status})`,
                        gw.accepted ? "success" : "warning"
                    );
                } else {
                    callbacks.onToast(`Completed ${results.length} real gateway attack experiments.`, "success");
                }
            }
            if (typeof callbacks.onComplete === "function") {
                await callbacks.onComplete();
            }
        } catch (err) {
            if (typeof callbacks.onToast === "function") {
                callbacks.onToast(`Simulation error: ${err.message}`, "error");
            }
        } finally {
            allBtns.forEach((b) => (b.disabled = false));
            if (clickedBtn) clickedBtn.textContent = originalText;
        }
    }

    async function triggerCombinedFault(clickedBtn) {
        const targetSelect = document.getElementById("attackTargetDevice");
        const deviceId = targetSelect ? targetSelect.value : "WATER_001";
        const originalText = clickedBtn ? clickedBtn.textContent : "";
        if (clickedBtn) {
            clickedBtn.disabled = true;
            clickedBtn.textContent = "Running Combined Fault...";
        }

        try {
            const resp = await fetch("/api/sensor/test-transmission", {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    "X-CSRF-Token": getCsrfToken(),
                },
                body: JSON.stringify({
                    protocol_version: "v2",
                    device_id: deviceId,
                    scenario: "combined",
                }),
            });
            const body = await resp.json();
            body.http_status = resp.status;
            body.device_id = body.device_id || deviceId;

            if (typeof callbacks.onResult === "function") {
                await callbacks.onResult(body);
            }
            if (typeof callbacks.onInspect === "function") {
                await callbacks.onInspect({
                    scenario: "combined",
                    title: "Combined Multi-Layer Fault",
                    device_id: deviceId,
                    http_status: resp.status,
                    gateway_response: body,
                });
            }
            if (typeof callbacks.onToast === "function") {
                callbacks.onToast(
                    `Combined Multi-Layer Fault: REJECTED at ${body.failure_layer || "gateway"} (HTTP ${resp.status})`,
                    "warning"
                );
            }
            if (typeof callbacks.onComplete === "function") {
                await callbacks.onComplete();
            }
        } catch (err) {
            if (typeof callbacks.onToast === "function") {
                callbacks.onToast(`Combined fault error: ${err.message}`, "error");
            }
        } finally {
            if (clickedBtn) {
                clickedBtn.disabled = false;
                clickedBtn.textContent = originalText;
            }
        }
    }

    function init(opts = {}) {
        callbacks = { ...callbacks, ...opts };
        renderLabCards();
        const runAllBtn = document.getElementById("runAllAttacksBtn");
        if (runAllBtn) {
            runAllBtn.addEventListener("click", () => triggerScenario("all", runAllBtn));
        }
        const combinedBtn = document.getElementById("runCombinedFaultBtn");
        if (combinedBtn) {
            combinedBtn.addEventListener("click", () => triggerCombinedFault(combinedBtn));
        }
    }

    return { init };
})();
