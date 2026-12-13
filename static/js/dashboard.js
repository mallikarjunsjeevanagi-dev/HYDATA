/**
 * TrustMesh Enterprise Security Operations Controller
 * Coordinates 5-view navigation, live backend telemetry, animated 6-stage verification,
 * Security Inspection forensics, filterable Trusted Data tables, and Feistel Research Lab.
 */
(() => {
    let pollTimer = null;
    let cachedDevices = [];
    let cachedReadings = [];
    let cachedRejectedLogs = [];
    let latestGatewayBody = null;
    let activeDataTab = "both";
    let pipelineAnimSeq = 0;
    let scenarioAutoSelectedFromInput = false;
    let autoCaseCycleIdx = 0;
    let hasRunLiveImpactCompare = false;

    const VIEW_META = {
        gateway: {
            title: "Live Gateway",
            subtitle: "Real-time 6-stage telemetry ingress and verification verdict",
        },
        inspection: {
            title: "Security Inspection",
            subtitle: "Stage-by-stage verification breakdown of the latest gateway packet",
        },
        attacks: {
            title: "Attack Simulation Lab",
            subtitle: "Controlled adversarial tests executed directly against Flask security layers",
        },
        data: {
            title: "Trusted Sensor Data",
            subtitle: "Verified sensor store vs. blocked security audit attempts",
        },
        research: {
            title: "Research Laboratory",
            subtitle: "Isolated experimental cipher sandbox & live before/after simulator impact comparison",
        },
    };

    const SENSOR_SPECS = {
        water_level: { unit: "cm", min: 0, max: 1000, normalMin: 20, normalMax: 350, label: "water_level" },
        temperature: { unit: "C", min: -50, max: 150, normalMin: -5, normalMax: 55, label: "temperature" },
        power: { unit: "kW", min: 0, max: 5000, normalMin: 0.5, normalMax: 500, label: "power" },
    };

    const STAGE_DEFS = [
        {
            key: "authentication",
            num: "01",
            name: "Device Authentication",
            concept: "Who sent the data? Confirms the packet came from an authorized city sensor.",
            crypto: "Verifies a fresh one-time challenge proof signed with the device's unique identity credential.",
        },
        {
            key: "replay_protection",
            num: "02",
            name: "Replay Protection",
            concept: "Is this a fresh message? Blocks replayed or delayed packets.",
            crypto: "Checks timestamp freshness and ensures the message sequence counter strictly advances.",
        },
        {
            key: "integrity",
            num: "03",
            name: "Message Integrity",
            concept: "Has the message been modified? Catches any tampering in transit.",
            crypto: "Validates a bound integrity signature covering device identity, metadata, nonce, and encrypted payload.",
        },
        {
            key: "encryption",
            num: "04",
            name: "Payload Encryption & Decryption",
            concept: "Can the encrypted payload be securely decrypted?",
            crypto: "Authenticates and decrypts the confidential sensor message using a unique per-message nonce.",
        },
        {
            key: "data_validation",
            num: "05",
            name: "Data Validation",
            concept: "Is the sensor reading valid? Filters malformed or impossible readings.",
            crypto: "Verifies numeric format, matching unit, and physical sensor limits; unusual valid values get an advisory flag.",
        },
        {
            key: "database_commit",
            num: "06",
            name: "Trusted Database Commit",
            concept: "Can the verified reading be stored? Protects the city data store.",
            crypto: "Atomically stores verified readings in the trusted database while logging blocked attempts separately.",
        },
    ];

    const STAGE_LABELS = {
        authentication: "01. Device Authentication",
        replay_protection: "02. Replay Protection",
        integrity: "03. Message Integrity",
        encryption: "04. Payload Encryption & Decryption",
        data_validation: "05. Data Validation",
        database_commit: "06. Trusted Database Commit",
        envelope_validation: "Envelope Format Validation",
        gateway_connection: "Gateway Network Transport",
    };

    const deviceInfoById = {
        WATER_001: { device_name: "Stormwater Canal Sensor 01", device_type: "water_level", location: "Sector 4 - East Canal" },
        TEMP_001: { device_name: "Urban Heat Station 01", device_type: "temperature", location: "Central Transit Plaza" },
        POWER_001: { device_name: "Smart Grid Feeder 01", device_type: "power", location: "Substation North-B" },
    };

    function escapeHtml(text) {
        const div = document.createElement("div");
        div.textContent = text == null ? "" : String(text);
        return div.innerHTML;
    }

    function getCsrfToken() {
        return document.querySelector('meta[name="csrf-token"]')?.getAttribute("content") || "";
    }

    function setCsrfToken(token) {
        const meta = document.querySelector('meta[name="csrf-token"]');
        if (meta && token) meta.setAttribute("content", token);
    }

    function fmtTime(isoString) {
        if (!isoString) return "—";
        const parts = String(isoString).split("T");
        return parts.length > 1 ? parts[1].replace("Z", "") : isoString;
    }

    function showToast(message, variant = "info") {
        const host = document.getElementById("toastContainer");
        if (!host) return;
        const toast = document.createElement("div");
        toast.className = `toast toast-${variant}`;
        toast.textContent = message;
        host.appendChild(toast);
        setTimeout(() => {
            toast.style.opacity = "0";
            toast.style.transition = "opacity 0.2s ease";
            setTimeout(() => toast.remove(), 220);
        }, 3800);
    }

    let lockoutCountdownTimer = null;

    function stopLockoutCountdown() {
        if (lockoutCountdownTimer) {
            clearInterval(lockoutCountdownTimer);
            lockoutCountdownTimer = null;
        }
    }

    function renderLockTelemetry(status) {
        const failedEl = document.getElementById("authFailedCount");
        const stateEl = document.getElementById("authLockStateText");
        const badgeEl = document.getElementById("authGateStatusBadge");
        const msgEl = document.getElementById("operatorAuthMessage");
        const loginBtn = document.getElementById("operatorLoginBtn");

        const failed = Number(status.failed_attempts || 0);
        const maxAttempts = Number(status.max_attempts || 3);
        const locked = status.locked === true;
        const retry = Number(status.retry_after_seconds || 0);

        if (failedEl) failedEl.textContent = `${failed} / ${maxAttempts}`;
        if (stateEl) {
            stateEl.className = locked ? "text-red" : "text-amber";
            stateEl.textContent = locked ? `BLOCKED (${retry}s)` : "Locked";
        }
        if (badgeEl) {
            badgeEl.className = `badge ${locked ? "badge-red" : "badge-amber"}`;
            badgeEl.textContent = locked ? `LOCKOUT ACTIVE · ${retry}s` : "Authentication Required";
        }
        if (loginBtn) {
            loginBtn.disabled = locked;
            loginBtn.textContent = locked ? `Blocked (${retry}s)` : "Unlock Gateway Session";
        }
        if (msgEl && locked) {
            msgEl.classList.remove("hidden");
            msgEl.classList.add("feedback-locked");
            msgEl.textContent = `HTTP 429 OPERATOR_LOCKED — Repeated wrong/empty credentials blocked for ${retry}s.`;
        }
    }

    function startLockoutCountdown(initialSeconds, failedAttempts, maxAttempts) {
        stopLockoutCountdown();
        let remaining = Math.max(1, Number(initialSeconds || 60));
        renderLockTelemetry({
            locked: true,
            retry_after_seconds: remaining,
            failed_attempts: failedAttempts,
            max_attempts: maxAttempts,
        });
        lockoutCountdownTimer = setInterval(async () => {
            remaining -= 1;
            if (remaining <= 0) {
                stopLockoutCountdown();
                await syncOperatorStatus();
                const msgEl = document.getElementById("operatorAuthMessage");
                if (msgEl) {
                    msgEl.classList.remove("feedback-locked");
                    msgEl.textContent = "Lockout window expired. Valid operator credentials are required to unlock.";
                }
                return;
            }
            renderLockTelemetry({
                locked: true,
                retry_after_seconds: remaining,
                failed_attempts: failedAttempts,
                max_attempts: maxAttempts,
            });
        }, 1000);
    }

    function updateOperatorStatusUI(isAuthenticated, requiresLogin, lockStatus = null) {
        const pill = document.getElementById("operatorStatusPill");
        const text = document.getElementById("operatorStatusText");
        const banner = document.getElementById("operatorAuthBanner");
        const lockBtn = document.getElementById("operatorLockBtn");
        const sideLogoutBtn = document.getElementById("sidebarLogoutBtn");
        const openLoginBtn = document.getElementById("operatorOpenLoginBtn");

        const isLockedOut = Boolean(lockStatus && lockStatus.locked);

        if (pill && text) {
            if (isAuthenticated) {
                pill.className = "op-pill op-ok";
                const uname = lockStatus && lockStatus.username && lockStatus.username !== "env_operator" ? lockStatus.username : "";
                text.textContent = uname ? `Signed in: ${uname}` : requiresLogin ? "Operator Authenticated" : "Local Demo Authorized";
            } else {
                pill.className = "op-pill op-locked";
                text.textContent = isLockedOut
                    ? `Blocked (${lockStatus.retry_after_seconds}s)`
                    : "Locked · Login Required";
            }
        }
        if (lockBtn) lockBtn.classList.toggle("hidden", !isAuthenticated);
        if (sideLogoutBtn) sideLogoutBtn.classList.toggle("hidden", !isAuthenticated);
        if (openLoginBtn) openLoginBtn.classList.toggle("hidden", isAuthenticated);

        const signupTabBtn = document.getElementById("authTabSignUp");
        const signupNote = document.getElementById("signupNoteText");
        if (signupTabBtn && lockStatus && typeof lockStatus.signup_open === "boolean") {
            signupTabBtn.textContent = lockStatus.signup_open ? "Create Account (Setup)" : "Create Account";
        }
        if (signupNote && lockStatus && lockStatus.has_operator_accounts) {
            signupNote.textContent = "An operator account is already registered. Sign in on the Sign In tab (or unlock / pass X-Provision-Key to add another).";
        }

        if (banner) {
            if (!isAuthenticated) {
                banner.classList.remove("hidden");
                if (lockStatus) {
                    renderLockTelemetry(lockStatus);
                }
            } else {
                banner.classList.add("hidden");
                stopLockoutCountdown();
            }
        }
    }

    function switchAuthTab(tabName) {
        const isSignup = tabName === "signup";
        document.getElementById("authTabSignIn")?.classList.toggle("active", !isSignup);
        document.getElementById("authTabSignUp")?.classList.toggle("active", isSignup);
        document.getElementById("operatorLoginForm")?.classList.toggle("hidden", isSignup);
        document.getElementById("operatorSignupForm")?.classList.toggle("hidden", !isSignup);
    }

    async function syncOperatorStatus() {
        try {
            const resp = await fetch("/api/operator/status");
            if (!resp.ok) return null;
            const st = await resp.json();
            updateOperatorStatusUI(st.authenticated === true, st.requires_login === true, st);
            if (st.locked && st.retry_after_seconds > 0 && !lockoutCountdownTimer) {
                startLockoutCountdown(st.retry_after_seconds, st.failed_attempts, st.max_attempts);
            }
            return st;
        } catch (_err) {
            return null;
        }
    }

    function switchView(viewId) {
        const meta = VIEW_META[viewId] || VIEW_META.gateway;
        document.querySelectorAll(".nav-item[data-view]").forEach((btn) => {
            btn.classList.toggle("active", btn.dataset.view === viewId);
        });
        document.querySelectorAll(".view-panel[data-view-panel]").forEach((panel) => {
            panel.classList.toggle("active", panel.dataset.viewPanel === viewId);
        });
        const titleEl = document.getElementById("pageTitle");
        const subEl = document.getElementById("pageSubtitle");
        if (titleEl) titleEl.textContent = meta.title;
        if (subEl) subEl.textContent = meta.subtitle;

        closeMobileSidebar();
    }

    function openMobileSidebar() {
        document.getElementById("appSidebar")?.classList.add("open");
        document.getElementById("sidebarBackdrop")?.classList.add("open");
    }

    function closeMobileSidebar() {
        document.getElementById("appSidebar")?.classList.remove("open");
        document.getElementById("sidebarBackdrop")?.classList.remove("open");
    }

    async function fetchJson(url) {
        const resp = await fetch(url);
        if (resp.status === 401) {
            updateOperatorStatusUI(false, true);
        }
        if (!resp.ok) {
            throw new Error(`${url} returned HTTP ${resp.status}`);
        }
        return resp.json();
    }

    function setStageVisual(stageKey, state) {
        const el = document.querySelector(`#pipelineStages [data-stage="${stageKey}"]`);
        if (!el) return;
        const badge = el.querySelector(".stage-status");
        el.classList.remove("stage-pending", "stage-processing", "stage-passed", "stage-failed", "stage-not-reached");

        if (state === "PASS") {
            el.classList.add("stage-passed");
            if (badge) badge.textContent = "Passed";
        } else if (state === "FAIL") {
            el.classList.add("stage-failed");
            if (badge) badge.textContent = "Failed";
        } else if (state === "PROCESSING") {
            el.classList.add("stage-processing");
            if (badge) badge.textContent = "Processing";
        } else if (state === "NOT_REACHED") {
            el.classList.add("stage-not-reached");
            if (badge) badge.textContent = "Not reached";
        } else {
            el.classList.add("stage-pending");
            if (badge) badge.textContent = "Pending";
        }
    }

    function setPipelineProcessing() {
        pipelineAnimSeq += 1;
        const badge = document.getElementById("pipelineOverallBadge");
        if (badge) {
            badge.className = "badge badge-cyan";
            badge.textContent = "Verifying...";
        }
        STAGE_DEFS.forEach((s) => setStageVisual(s.key, "PROCESSING"));
    }

    function buildStageTupleList(body) {
        const stored = body.stored_in_trusted_db === true;
        const dbState = stored ? "PASS" : body.data_validation === "PASS" ? "FAIL" : "NOT_REACHED";
        return [
            ["authentication", body.authentication || "NOT_REACHED"],
            ["replay_protection", body.replay_protection || "NOT_REACHED"],
            ["integrity", body.integrity || "NOT_REACHED"],
            ["encryption", body.encryption || "NOT_REACHED"],
            ["data_validation", body.data_validation || "NOT_REACHED"],
            ["database_commit", dbState],
        ];
    }

    async function renderGatewayDecisionAndPipeline(body, { animate = true } = {}) {
        latestGatewayBody = body;
        const token = ++pipelineAnimSeq;
        const stages = buildStageTupleList(body);

        if (animate) {
            for (const [key, val] of stages) {
                if (token !== pipelineAnimSeq) return;
                setStageVisual(key, val);
                if (val === "PASS" || val === "FAIL") {
                    await new Promise((r) => setTimeout(r, 45));
                }
            }
        } else {
            stages.forEach(([key, val]) => setStageVisual(key, val));
        }

        if (token !== pipelineAnimSeq) return;

        const accepted = body.accepted === true;
        const stored = body.stored_in_trusted_db === true;
        const pipelineBadge = document.getElementById("pipelineOverallBadge");
        if (pipelineBadge) {
            pipelineBadge.className = `badge ${accepted ? "badge-green" : "badge-red"}`;
            pipelineBadge.textContent = accepted ? "All 6 Gates Passed" : "Halted on Security Gate";
        }

        const passedList = stages.filter(([, val]) => val === "PASS").map(([key]) => STAGE_LABELS[key]);
        const notReachedList = stages.filter(([, val]) => val === "NOT_REACHED").map(([key]) => STAGE_LABELS[key]);

        const banner = document.getElementById("decisionBanner");
        const wordEl = banner?.querySelector(".decision-word");
        const summaryEl = document.getElementById("decisionSummary");
        const httpBadge = document.getElementById("decisionHttpBadge");
        const verdictDbPill = document.getElementById("verdictDbPill");
        const storedShort = document.getElementById("decisionStoredShort");

        if (banner && wordEl && summaryEl) {
            banner.classList.remove("verdict-idle", "verdict-accepted", "verdict-rejected");
            banner.classList.add(accepted ? "verdict-accepted" : "verdict-rejected");
            wordEl.textContent = accepted ? "ACCEPTED" : "REJECTED";
            summaryEl.textContent = accepted
                ? `Telemetry verified across all six gateway gates and committed safely (${body.reading?.value ?? ""} ${body.reading?.unit ?? ""}).`
                : `Telemetry rejected before entering the trusted database.`;
        }

        if (verdictDbPill && storedShort) {
            storedShort.textContent = stored ? "YES — COMMITTED" : "NO — BLOCKED";
        }

        if (httpBadge) {
            httpBadge.className = `badge ${accepted ? "badge-green" : "badge-red"}`;
            httpBadge.textContent = `HTTP ${body.http_status || (accepted ? 201 : 400)}`;
        }

        const failureLabel = body.failure_layer ? STAGE_LABELS[body.failure_layer] || body.failure_layer : "None (all checks passed)";
        const reasonText =
            body.rejection_reason ||
            body.message ||
            (body.reading ? `Verified v2 telemetry (seq=${body.reading.seq_num}) committed to sensor_readings.` : "Verified.");

        document.getElementById("decisionFailureLayer").textContent = failureLabel;
        document.getElementById("decisionReason").textContent = reasonText;
        document.getElementById("decisionStored").innerHTML = stored
            ? `<span class="text-green"><strong>YES</strong> — Stored in trusted database (sensor_readings)</span>`
            : `<span class="text-red"><strong>NO</strong> — Blocked before trusted database commit</span>`;
        document.getElementById("decisionPassedChecks").textContent = passedList.length > 0 ? passedList.join(" · ") : "None";
        document.getElementById("decisionLaterChecks").textContent =
            notReachedList.length > 0 ? notReachedList.join(" · ") : "All stages evaluated";
        document.getElementById("decisionLatency").textContent = `${Number(body.processing_time_ms || 0).toFixed(3)} ms`;

        renderInspectionPage(body);
    }

    function renderInspectionPage(body) {
        const container = document.getElementById("inspectionStageList");
        const verdictBadge = document.getElementById("inspectVerdictBadge");
        if (!container) return;

        const stageMap = body ? Object.fromEntries(buildStageTupleList(body)) : {};

        if (body && verdictBadge) {
            const accepted = body.accepted === true;
            verdictBadge.className = `badge ${accepted ? "badge-green" : "badge-red"}`;
            verdictBadge.textContent = `HTTP ${body.http_status || (accepted ? 201 : 400)} · ${accepted ? "ACCEPTED" : "REJECTED"}`;

            document.getElementById("inspectDevice").textContent = body.device_id || body.reading?.device_id || "—";
            document.getElementById("inspectProtocol").textContent = body.protocol_version ? `${body.protocol_version} (3-Layer)` : "v2 (3-Layer)";
            document.getElementById("inspectReading").textContent = body.reading
                ? `${body.reading.value} ${body.reading.unit}${body.reading.anomaly_flag ? " (Out of typical band)" : ""}`
                : body.accepted === false
                ? "Blocked (Not committed)"
                : "—";
            document.getElementById("inspectFailureLayer").textContent = body.failure_layer ? STAGE_LABELS[body.failure_layer] || body.failure_layer : "None";
            document.getElementById("inspectLatency").textContent = `${Number(body.processing_time_ms || 0).toFixed(3)} ms`;
            document.getElementById("inspectDbCommit").textContent = body.stored_in_trusted_db ? "YES (Stored)" : "NO (Blocked)";
        }

        container.innerHTML = STAGE_DEFS.map((stage) => {
            const rawState = body ? stageMap[stage.key] || "NOT_REACHED" : "PENDING";
            let badgeClass = "badge-muted";
            let statusText = "Pending";
            let cardClass = "";

            if (rawState === "PASS") {
                badgeClass = "badge-green";
                statusText = "Passed";
                cardClass = "state-pass";
            } else if (rawState === "FAIL") {
                badgeClass = "badge-red";
                statusText = "Failed";
                cardClass = "state-fail";
            } else if (rawState === "NOT_REACHED") {
                badgeClass = "badge-muted";
                statusText = "Not Reached";
            }

            const stageNote =
                rawState === "FAIL" && body?.rejection_reason
                    ? body.rejection_reason
                    : rawState === "PASS"
                    ? "Verified cleanly by Flask gateway."
                    : rawState === "NOT_REACHED"
                    ? "Skipped because an earlier security gate rejected the packet."
                    : "Transmit a packet on Live Gateway or run an experiment to populate.";

            return `
                <article class="inspect-stage-card ${cardClass}">
                    <div class="inspect-stage-head">
                        <div class="inspect-stage-title">
                            <span class="stage-num">${stage.num}</span>
                            <h3 style="margin:0; font-size:15px;">${escapeHtml(stage.name)}</h3>
                        </div>
                        <span class="badge ${badgeClass}">${escapeHtml(statusText)}</span>
                    </div>
                    <p style="margin:0; font-size:13px; color:var(--text-secondary);">${escapeHtml(stage.concept)}</p>
                    <div class="inspect-meta-box">
                        <strong>Verification Mechanism</strong>
                        <p>${escapeHtml(stage.crypto)}</p>
                    </div>
                    <div class="inspect-meta-box">
                        <strong>Latest Transmission Outcome</strong>
                        <p>${escapeHtml(stageNote)}</p>
                    </div>
                </article>
            `;
        }).join("");
    }

    function syncSensorControls(devices) {
        const list =
            devices && devices.length > 0
                ? devices
                : [
                      { device_id: "WATER_001", device_name: "Stormwater Canal Sensor 01", device_type: "water_level", location: "Sector 4 - East Canal" },
                      { device_id: "TEMP_001", device_name: "Urban Heat Station 01", device_type: "temperature", location: "Central Transit Plaza" },
                      { device_id: "POWER_001", device_name: "Smart Grid Feeder 01", device_type: "power", location: "Substation North-B" },
                  ];

        cachedDevices = list;
        list.forEach((d) => {
            if (d.device_id) {
                deviceInfoById[d.device_id] = {
                    device_type: d.device_type || "water_level",
                    location: d.location || "",
                    device_name: d.device_name || d.device_id,
                };
            }
        });

        const sensorSelect = document.getElementById("sensorSelect");
        if (sensorSelect) {
            const prev = sensorSelect.value;
            sensorSelect.innerHTML = list
                .map((d) => `<option value="${escapeHtml(d.device_id)}">${escapeHtml(d.device_id)} — ${escapeHtml(d.device_name || d.device_type)}</option>`)
                .join("");
            if (list.some((d) => d.device_id === prev)) sensorSelect.value = prev;
        }

        const attackSelect = document.getElementById("attackTargetDevice");
        if (attackSelect) {
            const prev = attackSelect.value;
            attackSelect.innerHTML = list
                .map((d) => `<option value="${escapeHtml(d.device_id)}">${escapeHtml(d.device_id)} (${escapeHtml(d.device_type)})</option>`)
                .join("");
            if (list.some((d) => d.device_id === prev)) attackSelect.value = prev;
        }

        const filterSelect = document.getElementById("dataSensorFilter");
        if (filterSelect) {
            const prev = filterSelect.value || "ALL";
            filterSelect.innerHTML =
                `<option value="ALL">All Sensors</option>` +
                list.map((d) => `<option value="${escapeHtml(d.device_id)}">${escapeHtml(d.device_id)}</option>`).join("");
            filterSelect.value = list.some((d) => d.device_id === prev) || prev === "ALL" ? prev : "ALL";
        }

        const simASelect = document.getElementById("compareSimASelect");
        if (simASelect) {
            const prevA = simASelect.value;
            simASelect.innerHTML = list
                .map((d) => `<option value="${escapeHtml(d.device_id)}">${escapeHtml(d.device_id)} (${escapeHtml(d.device_type)})</option>`)
                .join("");
            if (list.some((d) => d.device_id === prevA)) simASelect.value = prevA;
        }

        const simBSelect = document.getElementById("compareSimBSelect");
        if (simBSelect) {
            const prevB = simBSelect.value;
            simBSelect.innerHTML = list
                .map((d) => `<option value="${escapeHtml(d.device_id)}">${escapeHtml(d.device_id)} (${escapeHtml(d.device_type)})</option>`)
                .join("");
            if (list.some((d) => d.device_id === prevB)) {
                simBSelect.value = prevB;
            } else if (list.length > 1) {
                simBSelect.value = list[1].device_id;
            }
        }
    }

    function renderInitialImpactSnapshot(devices, readings, rejectedLogs) {
        if (hasRunLiveImpactCompare) return;
        const tbody = document.getElementById("impactCompareBody");
        const effectsBox = document.getElementById("impactEffectsBox");
        if (!tbody || !devices || devices.length === 0) return;

        const simAId = document.getElementById("compareSimASelect")?.value || devices[0].device_id;
        const simBId = document.getElementById("compareSimBSelect")?.value || (devices[1] ? devices[1].device_id : devices[0].device_id);
        const devA = devices.find((d) => d.device_id === simAId) || devices[0];
        const devB = devices.find((d) => d.device_id === simBId) || devices[0];

        const latestReadA = (readings || []).find((r) => r.device_id === devA.device_id);
        const latestReadB = (readings || []).find((r) => r.device_id === devB.device_id);
        const latestRejB = (rejectedLogs || []).find((l) => l.device_id === devB.device_id);

        const colA = document.getElementById("compareColAHead");
        const colB = document.getElementById("compareColBHead");
        if (colA) colA.textContent = `${devA.device_id} · Before Attack (Baseline)`;
        if (colB) colB.textContent = `${devB.device_id} · Latest Target State`;

        const readAStr = latestReadA ? `${latestReadA.value} ${latestReadA.unit}` : "No reading yet";
        const readBStr = latestReadB ? `${latestReadB.value} ${latestReadB.unit}` : "No reading yet";
        const rejSummary = latestRejB ? sanitizeUiCopy(summarizeReason(latestRejB.reason).short) : "Click Run Comparison to trigger live attack";

        tbody.innerHTML = `
            <tr>
                <td><strong>Latest Sensor Reading</strong></td>
                <td><span class="text-green mono">${escapeHtml(readAStr)}</span></td>
                <td><span class="mono">${escapeHtml(readBStr)}</span></td>
            </tr>
            <tr>
                <td><strong>Sequence Counter</strong></td>
                <td class="mono">${escapeHtml(devA.last_seq_num ?? 0)}</td>
                <td class="mono">${escapeHtml(devB.last_seq_num ?? 0)}</td>
            </tr>
            <tr>
                <td><strong>Trusted Stored Count</strong></td>
                <td class="mono text-green">${escapeHtml(devA.reading_count ?? devA.readings_count ?? 0)} verified</td>
                <td class="mono">${escapeHtml(devB.reading_count ?? devB.readings_count ?? 0)} verified</td>
            </tr>
            <tr>
                <td><strong>Recent Security Event</strong></td>
                <td><span class="text-green">Verified telemetry intact</span></td>
                <td>${escapeHtml(rejSummary)}</td>
            </tr>
        `;

        if (effectsBox) {
            effectsBox.innerHTML = `
                <strong>Live Simulator Baseline Loaded</strong>
                <p>Click <strong>Run Live Before / After Comparison</strong> above to send a normal packet on <strong>${escapeHtml(devA.device_id)}</strong> (Before Attack) and an adversarial packet on <strong>${escapeHtml(devB.device_id)}</strong> (After Attack), then inspect exact changes and downstream effects.</p>
            `;
        }
    }

    function parseStrictNumericInput(raw) {
        const trimmed = String(raw || "").trim();
        if (!trimmed) return { isEmpty: true, isNumeric: true, value: null };
        if (/^[+-]?(\d+\.?\d*|\.\d+)$/.test(trimmed)) {
            const num = Number(trimmed);
            if (Number.isFinite(num)) {
                return { isEmpty: false, isNumeric: true, value: num, raw: trimmed };
            }
        }
        return { isEmpty: false, isNumeric: false, value: trimmed, raw: trimmed };
    }

    function highlightPreTransmissionTarget(stageKey) {
        document.querySelectorAll("#pipelineStages .stage-node").forEach((el) => {
            el.classList.toggle("stage-targeted", Boolean(stageKey && el.dataset.stage === stageKey));
        });
    }

    const SCENARIO_EXPLANATIONS = {
        normal: { tag: "Auto-Detected · Normal", cls: "issue-ok", badge: "badge-green", stage: null, text: "Valid operating telemetry—all 6 verification gates expected to pass." },
        combined: { tag: "Main Issue · Stage 01 (All Faults)", cls: "issue-fail", badge: "badge-red", stage: "authentication", text: "Combined multi-layer corruption (forged auth + forged MAC + corrupted ciphertext); halts at Stage 01." },
        authentication: { tag: "Main Issue · Stage 01 Auth", cls: "issue-fail", badge: "badge-red", stage: "authentication", text: "Forged challenge proof will be rejected at Stage 01 Device Authentication." },
        expired_challenge: { tag: "Main Issue · Stage 01 Expired", cls: "issue-fail", badge: "badge-red", stage: "authentication", text: "Expired challenge TTL will be rejected at Stage 01 Device Authentication." },
        replay: { tag: "Main Issue · Stage 02 Replay", cls: "issue-fail", badge: "badge-red", stage: "replay_protection", text: "Reused sequence number will be rejected at Stage 02 Replay Protection." },
        integrity: { tag: "Main Issue · Stage 03 Integrity", cls: "issue-fail", badge: "badge-red", stage: "integrity", text: "Tampered bound integrity tag will be rejected at Stage 03 Message Integrity." },
        encryption: { tag: "Main Issue · Stage 04 Encryption", cls: "issue-fail", badge: "badge-red", stage: "encryption", text: "Corrupted encrypted payload or verification tag will fail decryption at Stage 04." },
        malformed: { tag: "Main Issue · Stage 05 Validation", cls: "issue-fail", badge: "badge-red", stage: "data_validation", text: "Out-of-bounds or invalid sensor value will fail Stage 05 Data Validation." },
    };

    function renderAutoIssueIndicator({ tag, cls, badge, stage, text }) {
        const banner = document.getElementById("autoIssueBanner");
        const tagEl = document.getElementById("autoIssueTag");
        const textEl = document.getElementById("autoIssueText");
        if (banner) banner.className = `auto-issue-banner ${cls}`;
        if (tagEl) {
            tagEl.className = `badge ${badge}`;
            tagEl.textContent = tag;
        }
        if (textEl) textEl.textContent = text;
        highlightPreTransmissionTarget(stage);
    }

    function updateSensorMetadataAndPreview({ fromInput = false } = {}) {
        const sensorSelect = document.getElementById("sensorSelect");
        const readingInput = document.getElementById("sensorReadingInput");
        const scenarioSelect = document.getElementById("transmissionScenarioSelect");
        if (!sensorSelect) return;

        const deviceId = sensorSelect.value || "WATER_001";
        const info = deviceInfoById[deviceId] || { device_type: "water_level", location: "", device_name: deviceId };
        const spec = SENSOR_SPECS[info.device_type] || SENSOR_SPECS.water_level;

        document.getElementById("metaSensorNameId").textContent = `${info.device_name || deviceId} (${deviceId})`;
        document.getElementById("metaSensorCategory").textContent = info.device_type;
        document.getElementById("metaSensorUnit").textContent = spec.unit;
        document.getElementById("metaPhysicalRange").textContent = `${spec.min} – ${spec.max} ${spec.unit}`;
        document.getElementById("metaNormalRange").textContent = `${spec.normalMin} – ${spec.normalMax} ${spec.unit}`;

        const parsed = parseStrictNumericInput(readingInput?.value);

        // Auto-select mode based on typed value without needing manual dropdown change
        if (fromInput && scenarioSelect) {
            if (!parsed.isEmpty && (!parsed.isNumeric || parsed.value < spec.min || parsed.value > spec.max)) {
                scenarioSelect.value = "malformed";
                scenarioAutoSelectedFromInput = true;
            } else if (scenarioAutoSelectedFromInput) {
                scenarioSelect.value = "normal";
                scenarioAutoSelectedFromInput = false;
            }
        }

        const sc = scenarioSelect ? scenarioSelect.value : "normal";
        document.getElementById("previewDevice").textContent = info.location ? `${deviceId} · ${info.location}` : deviceId;
        document.getElementById("previewTypeUnit").textContent =
            sc === "normal" ? `${info.device_type} · ${spec.unit}` : `${info.device_type} · Mode: ${sc}`;

        if (parsed.isEmpty) {
            document.getElementById("previewReading").textContent = `Auto-generated (${spec.unit})`;
            renderAutoIssueIndicator(SCENARIO_EXPLANATIONS[sc] || SCENARIO_EXPLANATIONS.normal);
        } else if (!parsed.isNumeric) {
            document.getElementById("previewReading").textContent = `${parsed.raw} (Invalid format — rejected at Stage 05)`;
            renderAutoIssueIndicator({
                tag: "Auto-Detected · Stage 05 Format Error",
                cls: "issue-fail",
                badge: "badge-red",
                stage: "data_validation",
                text: `Non-numeric input ('${parsed.raw}') automatically flagged for Stage 05 Data Validation rejection.`,
            });
        } else if (parsed.value < spec.min || parsed.value > spec.max) {
            document.getElementById("previewReading").textContent = `${parsed.raw} ${spec.unit} (Out of physical bounds)`;
            renderAutoIssueIndicator({
                tag: "Auto-Detected · Stage 05 Out of Bounds",
                cls: "issue-fail",
                badge: "badge-red",
                stage: "data_validation",
                text: `Value ${parsed.raw} ${spec.unit} is outside physical range (${spec.min} to ${spec.max} ${spec.unit}); Stage 05 will reject.`,
            });
        } else if (sc !== "normal") {
            document.getElementById("previewReading").textContent = `${parsed.raw} ${spec.unit}`;
            renderAutoIssueIndicator(SCENARIO_EXPLANATIONS[sc] || SCENARIO_EXPLANATIONS.normal);
        } else if (parsed.value < spec.normalMin || parsed.value > spec.normalMax) {
            document.getElementById("previewReading").textContent = `${parsed.raw} ${spec.unit} (Out of typical band)`;
            renderAutoIssueIndicator({
                tag: "Auto-Detected · Operating Band Anomaly",
                cls: "issue-warn",
                badge: "badge-amber",
                stage: "data_validation",
                text: `Value ${parsed.raw} ${spec.unit} is physically valid (ACCEPTED) but outside normal band (${spec.normalMin}–${spec.normalMax} ${spec.unit}).`,
            });
        } else {
            document.getElementById("previewReading").textContent = `${parsed.raw} ${spec.unit}`;
            renderAutoIssueIndicator(SCENARIO_EXPLANATIONS.normal);
        }
    }

    function generateNormalReading() {
        const sensorSelect = document.getElementById("sensorSelect");
        const readingInput = document.getElementById("sensorReadingInput");
        const scenarioSelect = document.getElementById("transmissionScenarioSelect");
        if (!sensorSelect || !readingInput) return;

        const info = deviceInfoById[sensorSelect.value] || { device_type: "water_level" };
        const spec = SENSOR_SPECS[info.device_type] || SENSOR_SPECS.water_level;
        const val = spec.normalMin + Math.random() * (spec.normalMax - spec.normalMin);
        readingInput.value = val.toFixed(2);
        if (scenarioSelect) scenarioSelect.value = "normal";
        scenarioAutoSelectedFromInput = false;
        updateSensorMetadataAndPreview({ fromInput: true });
    }

    function generateAutoIssueCase() {
        const sensorSelect = document.getElementById("sensorSelect");
        const readingInput = document.getElementById("sensorReadingInput");
        const scenarioSelect = document.getElementById("transmissionScenarioSelect");
        if (!sensorSelect || !readingInput || !scenarioSelect) return;

        const info = deviceInfoById[sensorSelect.value] || { device_type: "water_level" };
        const spec = SENSOR_SPECS[info.device_type] || SENSOR_SPECS.water_level;
        const cases = [
            { kind: "bounds_negative", scenario: "malformed", value: (spec.min - 25).toFixed(2), customInput: true },
            { kind: "anomaly_band", scenario: "normal", value: Math.min(spec.max - 5, spec.normalMax + (spec.max - spec.normalMax) * 0.25).toFixed(2), customInput: false },
            { kind: "auth", scenario: "authentication", value: (spec.normalMin + 15).toFixed(2), customInput: false },
            { kind: "replay", scenario: "replay", value: (spec.normalMin + 18).toFixed(2), customInput: false },
            { kind: "integrity", scenario: "integrity", value: (spec.normalMin + 22).toFixed(2), customInput: false },
            { kind: "encryption", scenario: "encryption", value: (spec.normalMin + 27).toFixed(2), customInput: false },
            { kind: "combined", scenario: "combined", value: (spec.normalMin + 31).toFixed(2), customInput: false },
            { kind: "valid", scenario: "normal", value: (spec.normalMin + (spec.normalMax - spec.normalMin) * 0.45).toFixed(2), customInput: false },
        ];

        const chosen = cases[autoCaseCycleIdx % cases.length];
        autoCaseCycleIdx += 1;
        readingInput.value = chosen.value;
        scenarioSelect.value = chosen.scenario;
        scenarioAutoSelectedFromInput = chosen.customInput;
        updateSensorMetadataAndPreview({ fromInput: chosen.customInput });
    }

    function renderHealth(health) {
        const pill = document.getElementById("gatewayHealthPill");
        const text = document.getElementById("gatewayHealthText");
        const gwStatus = document.getElementById("sidebarGatewayStatus");
        const dbStatus = document.getElementById("sidebarDbStatus");
        const verEl = document.getElementById("sidebarAppVersion");

        const isHealthy = health && health.status === "healthy";
        const dbConnected = health && health.database === "connected";

        if (pill && text) {
            pill.className = `health-pill ${isHealthy ? "health-healthy" : "health-degraded"}`;
            text.textContent = isHealthy ? `Gateway Online (${health.uptime_seconds}s)` : "Gateway Degraded";
        }
        if (gwStatus) {
            gwStatus.className = isHealthy ? "status-text-ok" : "status-text-bad";
            gwStatus.textContent = isHealthy ? "Online" : "Offline / Degraded";
        }
        if (dbStatus) {
            dbStatus.className = dbConnected ? "status-text-ok" : "status-text-bad";
            dbStatus.textContent = dbConnected ? "Connected" : "Unavailable";
        }
        if (verEl && health?.version) {
            verEl.textContent = `v${health.version}`;
        }
    }

    function renderHeaderMetrics(stats) {
        const ov = stats.overview || {};
        document.getElementById("kpiTotalDevices").textContent = ov.total_devices ?? 0;
        document.getElementById("kpiReadings").textContent = ov.total_readings ?? 0;
        document.getElementById("kpiRejected").textContent = ov.rejected_messages ?? 0;
    }

    function sanitizeUiCopy(text) {
        return String(text || "")
            .replace(/AES-256-GCM/gi, "Authenticated Encryption")
            .replace(/AES-GCM/gi, "Authenticated Encryption")
            .replace(/Bound-message HMAC-SHA256/gi, "Bound-message integrity")
            .replace(/HMAC-SHA256/gi, "Cryptographic integrity tag")
            .replace(/\bbound HMAC\b/gi, "bound integrity")
            .replace(/\bGCM authentication tag\b/gi, "authenticated decryption tag")
            .replace(/\bGCM nonce\b/gi, "encryption nonce");
    }

    function summarizeReason(reason) {
        const raw = sanitizeUiCopy(reason || "Rejected by gateway security layer.");
        if (raw.length <= 68) return { short: raw, isTruncated: false };
        return { short: `${raw.slice(0, 68)}…`, isTruncated: true };
    }

    function renderFilteredTables() {
        const searchTerm = (document.getElementById("dataSearchInput")?.value || "").trim().toLowerCase();
        const sensorFilter = document.getElementById("dataSensorFilter")?.value || "ALL";

        const filteredReadings = cachedReadings.filter((r) => {
            if (sensorFilter !== "ALL" && r.device_id !== sensorFilter) return false;
            if (!searchTerm) return true;
            const hay = `${r.device_id} ${r.value} ${r.unit} ${r.status} ${r.anomaly_flag ? "out of typical band anomaly" : "normal band"}`.toLowerCase();
            return hay.includes(searchTerm);
        });

        const filteredRejected = cachedRejectedLogs.filter((l) => {
            if (sensorFilter !== "ALL" && (l.device_id || "UNKNOWN") !== sensorFilter) return false;
            if (!searchTerm) return true;
            const hay = `${l.device_id || "UNKNOWN"} ${l.event_type} ${l.reason}`.toLowerCase();
            return hay.includes(searchTerm);
        });

        const displayedReadings = filteredReadings.slice(0, 40);
        const displayedRejected = filteredRejected.slice(0, 40);

        const accBadge = document.getElementById("acceptedCountBadge");
        if (accBadge) {
            accBadge.textContent =
                filteredReadings.length > displayedReadings.length
                    ? `${displayedReadings.length} of ${filteredReadings.length}`
                    : `${displayedReadings.length} shown`;
        }

        const rejBadge = document.getElementById("rejectedCountBadge");
        if (rejBadge) {
            rejBadge.textContent =
                filteredRejected.length > displayedRejected.length
                    ? `${displayedRejected.length} of ${filteredRejected.length}`
                    : `${displayedRejected.length} shown`;
        }

        const trustedBody = document.getElementById("trustedReadingsBody");
        if (trustedBody) {
            if (filteredReadings.length === 0) {
                trustedBody.innerHTML = `<tr><td colspan="5" class="empty-cell">No matching trusted readings found.</td></tr>`;
            } else {
                trustedBody.innerHTML = filteredReadings
                    .slice(0, 40)
                    .map(
                        (r) => `
                        <tr>
                            <td class="mono"><strong>${escapeHtml(r.device_id)}</strong></td>
                            <td class="mono"><strong>${escapeHtml(r.value)}</strong> ${escapeHtml(r.unit)}</td>
                            <td class="mono">${escapeHtml(fmtTime(r.received_at))}</td>
                            <td><span class="badge badge-green">${escapeHtml(r.status || "VERIFIED")}</span></td>
                            <td>
                                ${
                                    r.anomaly_flag
                                        ? `<span class="badge badge-amber" title="Cryptographically valid and physically in range, but outside typical city operating band">Out of typical band</span>`
                                        : `<span class="badge badge-muted">Normal band</span>`
                                }
                            </td>
                        </tr>`
                    )
                    .join("");
            }
        }

        const rejectedBody = document.getElementById("rejectedAttemptsBody");
        if (rejectedBody) {
            if (filteredRejected.length === 0) {
                rejectedBody.innerHTML = `<tr><td colspan="5" class="empty-cell">No matching rejected attempts recorded.</td></tr>`;
            } else {
                rejectedBody.innerHTML = filteredRejected
                    .slice(0, 40)
                    .map((l) => {
                        const { short, isTruncated } = summarizeReason(l.reason);
                        return `
                        <tr>
                            <td class="mono">${escapeHtml(l.device_id || "UNKNOWN")}</td>
                            <td><span class="badge badge-red">${escapeHtml(l.event_type)}</span></td>
                            <td>
                                ${
                                    isTruncated
                                        ? `<details class="reason-details">
                                                <summary class="reason-summary-line">
                                                    <span>${escapeHtml(short)}</span>
                                                    <span class="reason-toggle-tag">Details</span>
                                                </summary>
                                                <p class="reason-full-text">${escapeHtml(sanitizeUiCopy(l.reason))}</p>
                                           </details>`
                                        : `<span>${escapeHtml(short)}</span>`
                                }
                            </td>
                            <td class="mono">${escapeHtml(fmtTime(l.created_at))}</td>
                            <td><span class="badge badge-muted">NOT STORED</span></td>
                        </tr>`;
                    })
                    .join("");
            }
        }

        const acceptedPanel = document.getElementById("acceptedPanel");
        const rejectedPanel = document.getElementById("rejectedPanel");
        if (acceptedPanel && rejectedPanel) {
            acceptedPanel.classList.toggle("hidden", activeDataTab === "rejected");
            rejectedPanel.classList.toggle("hidden", activeDataTab === "accepted");
        }
    }

    async function refreshAll() {
        try {
            const health = await fetchJson("/api/health");
            renderHealth(health);

            const opStatus = await syncOperatorStatus();
            if (opStatus && opStatus.authenticated === false) {
                return;
            }

            const [stats, devicesData, readingsData, rejectedData] = await Promise.all([
                fetchJson("/api/statistics"),
                fetchJson("/api/devices"),
                fetchJson("/api/readings?limit=60"),
                fetchJson("/api/alerts?status=REJECTED&limit=60"),
            ]);

            renderHeaderMetrics(stats);
            syncSensorControls(devicesData.devices);
            updateSensorMetadataAndPreview();

            cachedReadings = readingsData.readings || [];
            cachedRejectedLogs = rejectedData.alerts || [];
            renderFilteredTables();
            renderInitialImpactSnapshot(cachedDevices, cachedReadings, cachedRejectedLogs);

            const label = document.getElementById("lastUpdatedLabel");
            if (label) {
                label.textContent = `Last synced: ${new Date().toLocaleTimeString()}`;
            }
        } catch (err) {
            console.error("Dashboard sync failed:", err);
        }
    }

    function startPolling() {
        stopPolling();
        pollTimer = setInterval(refreshAll, 3000);
    }

    function stopPolling() {
        if (pollTimer) {
            clearInterval(pollTimer);
            pollTimer = null;
        }
    }

    document.addEventListener("DOMContentLoaded", () => {
        const sensorSelect = document.getElementById("sensorSelect");
        const readingInput = document.getElementById("sensorReadingInput");
        const generateBtn = document.getElementById("generateReadingBtn");
        const sendBtn = document.getElementById("sendReadingBtn");
        const manualBtn = document.getElementById("manualRefreshBtn");
        const autoToggle = document.getElementById("autoRefreshToggle");
        const feistelInput = document.getElementById("feistelSampleInput");
        const feistelBtn = document.getElementById("runFeistelDemoBtn");
        const feistelBox = document.getElementById("feistelResultBox");
        const operatorLoginForm = document.getElementById("operatorLoginForm");
        const operatorSignupForm = document.getElementById("operatorSignupForm");
        const operatorUsernameInput = document.getElementById("operatorUsernameInput");
        const operatorKeyInput = document.getElementById("operatorKeyInput");
        const signupUsernameInput = document.getElementById("signupUsernameInput");
        const signupPasswordInput = document.getElementById("signupPasswordInput");
        const operatorAuthMsg = document.getElementById("operatorAuthMessage");
        const operatorLockBtn = document.getElementById("operatorLockBtn");
        const sidebarLogoutBtn = document.getElementById("sidebarLogoutBtn");
        const operatorOpenLoginBtn = document.getElementById("operatorOpenLoginBtn");
        const testNoCredsBtn = document.getElementById("testNoCredsBtn");
        const scenarioSelect = document.getElementById("transmissionScenarioSelect");

        document.querySelectorAll("[data-auth-tab]").forEach((btn) => {
            btn.addEventListener("click", () => switchAuthTab(btn.dataset.authTab));
        });

        const requiresLogin =
            document.querySelector('meta[name="requires-operator-login"]')?.getAttribute("content") === "true";
        const isOpAuth =
            document.querySelector('meta[name="operator-authenticated"]')?.getAttribute("content") === "true";
        updateOperatorStatusUI(isOpAuth, requiresLogin);

        // Navigation wiring
        document.querySelectorAll(".nav-item[data-view]").forEach((btn) => {
            btn.addEventListener("click", () => switchView(btn.dataset.view));
        });
        document.querySelectorAll("[data-jump-view]").forEach((btn) => {
            btn.addEventListener("click", () => switchView(btn.dataset.jumpView));
        });
        document.getElementById("sidebarOpenBtn")?.addEventListener("click", openMobileSidebar);
        document.getElementById("sidebarCloseBtn")?.addEventListener("click", closeMobileSidebar);
        document.getElementById("sidebarBackdrop")?.addEventListener("click", closeMobileSidebar);
        document.addEventListener("keydown", (e) => {
            if (e.key === "Escape") closeMobileSidebar();
        });

        // Operator signup (first-time local setup or admin)
        if (operatorSignupForm) {
            operatorSignupForm.addEventListener("submit", async (e) => {
                e.preventDefault();
                try {
                    const username = signupUsernameInput ? signupUsernameInput.value.trim() : "";
                    const password = signupPasswordInput ? signupPasswordInput.value : "";
                    const resp = await fetch("/api/operator/register", {
                        method: "POST",
                        headers: {
                            "Content-Type": "application/json",
                            "X-CSRF-Token": getCsrfToken(),
                        },
                        body: JSON.stringify({ username, password }),
                    });
                    const body = await resp.json();
                    if (!resp.ok) {
                        if (operatorAuthMsg) {
                            operatorAuthMsg.classList.remove("hidden", "feedback-ok", "feedback-locked");
                            operatorAuthMsg.textContent = `HTTP ${resp.status} — ${body.message || "Could not create account."}`;
                        }
                        showToast(body.message || "Account creation blocked.", "error");
                        return;
                    }
                    if (signupPasswordInput) signupPasswordInput.value = "";
                    if (operatorUsernameInput) operatorUsernameInput.value = body.username;
                    if (operatorKeyInput) operatorKeyInput.value = "";
                    switchAuthTab("signin");
                    if (operatorAuthMsg) {
                        operatorAuthMsg.classList.remove("hidden", "feedback-locked");
                        operatorAuthMsg.classList.add("feedback-ok");
                        operatorAuthMsg.textContent = body.message || `Account '${body.username}' created. Sign in now.`;
                    }
                    showToast(`Operator account '${body.username}' created.`, "success");
                    await syncOperatorStatus();
                } catch (err) {
                    if (operatorAuthMsg) {
                        operatorAuthMsg.classList.remove("hidden", "feedback-ok");
                        operatorAuthMsg.textContent = err.message;
                    }
                }
            });
        }

        // Operator login with lockout protection (Username+Password or .env Operator Key)
        if (operatorLoginForm) {
            operatorLoginForm.addEventListener("submit", async (e) => {
                e.preventDefault();
                try {
                    const username = operatorUsernameInput ? operatorUsernameInput.value.trim() : "";
                    const secret = operatorKeyInput ? operatorKeyInput.value : "";
                    const payload = username
                        ? { username, password: secret }
                        : { operator_key: secret };

                    const resp = await fetch("/api/operator/login", {
                        method: "POST",
                        headers: {
                            "Content-Type": "application/json",
                            "X-CSRF-Token": getCsrfToken(),
                        },
                        body: JSON.stringify(payload),
                    });
                    const body = await resp.json();
                    if (!resp.ok) {
                        if (operatorAuthMsg) {
                            operatorAuthMsg.classList.remove("hidden", "feedback-ok");
                            operatorAuthMsg.classList.toggle("feedback-locked", resp.status === 429 || body.locked === true);
                            operatorAuthMsg.textContent = `HTTP ${resp.status} — ${body.message || "Authentication failed."}`;
                        }
                        if (resp.status === 429 || body.locked) {
                            startLockoutCountdown(body.retry_after_seconds, body.failed_attempts, body.max_attempts);
                        } else if (!body.admin_blocked) {
                            renderLockTelemetry(body);
                        }
                        showToast(body.message || "Operator authentication failed.", "error");
                        return;
                    }
                    stopLockoutCountdown();
                    setCsrfToken(body.csrf_token);
                    if (operatorKeyInput) operatorKeyInput.value = "";
                    if (operatorAuthMsg) {
                        operatorAuthMsg.classList.add("hidden");
                        operatorAuthMsg.classList.remove("feedback-locked", "feedback-ok");
                        operatorAuthMsg.textContent = "";
                    }
                    updateOperatorStatusUI(true, true, body);
                    showToast("Operator session unlocked.", "success");
                    await refreshAll();
                } catch (err) {
                    if (operatorAuthMsg) {
                        operatorAuthMsg.classList.remove("hidden", "feedback-ok");
                        operatorAuthMsg.textContent = err.message;
                    }
                }
            });
        }

        async function performOperatorLogout() {
            try {
                const resp = await fetch("/api/operator/logout", {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json",
                        "X-CSRF-Token": getCsrfToken(),
                    },
                });
                const body = await resp.json();
                if (body.csrf_token) setCsrfToken(body.csrf_token);
                if (operatorUsernameInput) operatorUsernameInput.value = "";
                if (operatorKeyInput) operatorKeyInput.value = "";
                if (operatorAuthMsg) {
                    operatorAuthMsg.classList.add("hidden");
                    operatorAuthMsg.classList.remove("feedback-locked", "feedback-ok");
                    operatorAuthMsg.textContent = "";
                }
                closeMobileSidebar();
                await syncOperatorStatus();
                operatorUsernameInput?.focus();
                showToast("Logged out. Sign in with any registered user account.", "info");
            } catch (err) {
                showToast(`Logout failed: ${err.message}`, "error");
            }
        }

        if (operatorLockBtn) {
            operatorLockBtn.addEventListener("click", performOperatorLogout);
        }
        if (sidebarLogoutBtn) {
            sidebarLogoutBtn.addEventListener("click", performOperatorLogout);
        }

        if (operatorOpenLoginBtn) {
            operatorOpenLoginBtn.addEventListener("click", () => {
                document.getElementById("operatorAuthBanner")?.classList.remove("hidden");
            });
        }

        if (testNoCredsBtn) {
            testNoCredsBtn.addEventListener("click", async () => {
                try {
                    const resp = await fetch("/api/sensor/test-transmission", {
                        method: "POST",
                        headers: {
                            "Content-Type": "application/json",
                            "X-CSRF-Token": getCsrfToken(),
                        },
                        body: JSON.stringify({ protocol_version: "v2", device_id: "WATER_001", scenario: "normal" }),
                    });
                    const body = await resp.json();
                    if (operatorAuthMsg) {
                        operatorAuthMsg.classList.remove("hidden");
                        operatorAuthMsg.textContent = `Unauthenticated Test -> HTTP ${resp.status} (${body.error || "UNAUTHORIZED"}): ${body.message || "Blocked without credentials."}`;
                    }
                    showToast(`Unauthenticated request blocked (HTTP ${resp.status})`, "warning");
                } catch (err) {
                    if (operatorAuthMsg) {
                        operatorAuthMsg.classList.remove("hidden");
                        operatorAuthMsg.textContent = err.message;
                    }
                }
            });
        }

        // Sensor Control bindings
        const generateIssueBtn = document.getElementById("generateIssueBtn");
        if (sensorSelect) {
            sensorSelect.addEventListener("change", () => {
                if (readingInput) readingInput.value = "";
                scenarioAutoSelectedFromInput = false;
                if (scenarioSelect) scenarioSelect.value = "normal";
                updateSensorMetadataAndPreview();
            });
        }
        if (scenarioSelect) {
            scenarioSelect.addEventListener("change", () => {
                scenarioAutoSelectedFromInput = false;
                updateSensorMetadataAndPreview();
            });
        }
        if (readingInput) {
            readingInput.addEventListener("input", () => updateSensorMetadataAndPreview({ fromInput: true }));
        }
        if (generateBtn) {
            generateBtn.addEventListener("click", generateNormalReading);
        }
        if (generateIssueBtn) {
            generateIssueBtn.addEventListener("click", generateAutoIssueCase);
        }

        // Transmit to Gateway
        if (sendBtn) {
            sendBtn.addEventListener("click", async () => {
                highlightPreTransmissionTarget(null);
                sendBtn.disabled = true;
                setPipelineProcessing();
                try {
                    const deviceId = sensorSelect ? sensorSelect.value : "WATER_001";
                    const selectedScenario = scenarioSelect ? scenarioSelect.value : "normal";
                    const parsed = parseStrictNumericInput(readingInput?.value);
                    const effectiveScenario =
                        scenarioAutoSelectedFromInput && !parsed.isEmpty ? "normal" : selectedScenario;

                    const payload = {
                        protocol_version: "v2",
                        device_id: deviceId,
                        scenario: effectiveScenario,
                    };
                    if (!parsed.isEmpty) {
                        payload.value = parsed.value;
                    }

                    const resp = await fetch("/api/sensor/test-transmission", {
                        method: "POST",
                        headers: {
                            "Content-Type": "application/json",
                            "X-CSRF-Token": getCsrfToken(),
                        },
                        body: JSON.stringify(payload),
                    });
                    const body = await resp.json();
                    body.http_status = resp.status;
                    body.device_id = body.device_id || deviceId;

                    await renderGatewayDecisionAndPipeline(body, { animate: true });
                    showToast(
                        `Gateway Verdict: ${body.accepted ? "ACCEPTED" : "REJECTED"} (HTTP ${resp.status})`,
                        body.accepted ? "success" : "error"
                    );
                    await refreshAll();
                } catch (err) {
                    await renderGatewayDecisionAndPipeline(
                        {
                            accepted: false,
                            http_status: 500,
                            failure_layer: "gateway_connection",
                            rejection_reason: err.message,
                            stored_in_trusted_db: false,
                        },
                        { animate: false }
                    );
                    showToast(`Transmission error: ${err.message}`, "error");
                } finally {
                    sendBtn.disabled = false;
                }
            });
        }

        // Filterable Data View bindings
        document.getElementById("dataSearchInput")?.addEventListener("input", renderFilteredTables);
        document.getElementById("dataSensorFilter")?.addEventListener("change", renderFilteredTables);
        document.querySelectorAll("[data-data-tab]").forEach((btn) => {
            btn.addEventListener("click", () => {
                activeDataTab = btn.dataset.dataTab || "both";
                document.querySelectorAll("[data-data-tab]").forEach((b) => b.classList.toggle("active", b === btn));
                renderFilteredTables();
            });
        });

        // Research Lab (16-round Feistel demo)
        if (feistelBtn) {
            feistelBtn.addEventListener("click", async () => {
                feistelBtn.disabled = true;
                if (feistelBox) {
                    feistelBox.innerHTML = `<div class="empty-state">Running isolated 16-round Feistel demonstration...</div>`;
                }
                try {
                    const sampleInput = feistelInput ? feistelInput.value : "WATER_001:145.2cm";
                    const resp = await fetch("/api/research/feistel", {
                        method: "POST",
                        headers: {
                            "Content-Type": "application/json",
                            "X-CSRF-Token": getCsrfToken(),
                        },
                        body: JSON.stringify({ sample_text: sampleInput }),
                    });
                    const data = await resp.json();
                    if (!resp.ok) {
                        throw new Error(data.message || `HTTP ${resp.status}`);
                    }
                    const byteLen = new TextEncoder().encode(sampleInput).length;
                    const ctLen = (data.ciphertext_b64 || "").length;
                    feistelBox.innerHTML = `
                        <div style="display:flex; align-items:center; justify-content:space-between; gap:8px; flex-wrap:wrap;">
                            <span class="badge badge-amber">EXPERIMENTAL · production_safe: ${escapeHtml(data.production_safe)}</span>
                            <span class="badge ${data.roundtrip_verified ? "badge-green" : "badge-red"}">Round-trip Verified: ${escapeHtml(data.roundtrip_verified)} · ${escapeHtml(data.rounds)} Rounds</span>
                        </div>
                        <div>
                            <span class="field-label">Ciphertext Output (Base64)</span>
                            <code class="mono-block">${escapeHtml(data.ciphertext_b64)}</code>
                        </div>
                        <div>
                            <span class="field-label">Recovered Plaintext</span>
                            <code class="mono-block">${escapeHtml(data.decrypted_text)}</code>
                        </div>
                        <div class="inspect-meta-box">
                            <strong>What Just Happened (Step-by-Step Explanation)</strong>
                            <p><strong>1. Block Padding &amp; Split:</strong> Your ${byteLen}-byte input was padded into 128-bit blocks and split into symmetric 64-bit halves (<code>L₀</code>, <code>R₀</code>).</p>
                            <p><strong>2. ${escapeHtml(data.rounds)}-Round Mixing:</strong> Running ${escapeHtml(data.rounds)} Feistel rounds scrambled the data into a ${ctLen}-char Base64 ciphertext with avalanche diffusion.</p>
                            <p><strong>3. Reversible Verification:</strong> Applying the round keys in reverse recovered <code>${escapeHtml(data.decrypted_text)}</code> cleanly (<code>roundtrip_verified: ${escapeHtml(data.roundtrip_verified)}</code>) without storing anything in trusted telemetry.</p>
                            <p><strong>4. Security Isolation:</strong> ${escapeHtml(data.notice)}</p>
                        </div>
                        <div class="link-actions-row">
                            <button class="btn btn-secondary btn-sm" type="button" data-feistel-jump="gateway">Test Real Production Telemetry &rarr;</button>
                            <button class="btn btn-secondary btn-sm" type="button" data-feistel-jump="attacks">Run Attack Simulation Lab &rarr;</button>
                            <a class="btn btn-secondary btn-sm" href="https://csrc.nist.gov/publications/detail/sp/800-38d/final" target="_blank" rel="noopener noreferrer" style="text-decoration:none;">NIST SP 800-38D Standard &#8599;</a>
                        </div>
                        <div class="link-guide-box">
                            <strong>About These Links</strong>
                            <ul>
                                <li><strong>Test Real Production Telemetry:</strong> Opens the Live Gateway to send a real city sensor packet through standardized production encryption and all 6 verification stages.</li>
                                <li><strong>Run Attack Simulation Lab:</strong> Runs real adversarial tests against the backend to show forged, replayed, and tampered packets getting blocked.</li>
                                <li><strong>NIST SP 800-38D Standard:</strong> Official NIST reference describing the standardized authenticated encryption model used by the production gateway.</li>
                            </ul>
                        </div>
                    `;
                    feistelBox.querySelectorAll("[data-feistel-jump]").forEach((btn) => {
                        btn.addEventListener("click", () => switchView(btn.dataset.feistelJump));
                    });
                    showToast("16-round Feistel demonstration completed.", "success");
                } catch (err) {
                    if (feistelBox) {
                        feistelBox.innerHTML = `<div class="empty-state text-red">Research demo error: ${escapeHtml(err.message)}</div>`;
                    }
                    showToast(`Research demo error: ${err.message}`, "error");
                } finally {
                    feistelBtn.disabled = false;
                }
            });
        }

        // Simulator Impact Comparison (Before Attack vs. After Attack)
        const compareBtn = document.getElementById("runImpactCompareBtn");
        const simASelectEl = document.getElementById("compareSimASelect");
        const simBSelectEl = document.getElementById("compareSimBSelect");
        [simASelectEl, simBSelectEl].forEach((sel) => {
            sel?.addEventListener("change", () => {
                hasRunLiveImpactCompare = false;
                renderInitialImpactSnapshot(cachedDevices, cachedReadings, cachedRejectedLogs);
            });
        });

        if (compareBtn) {
            compareBtn.addEventListener("click", async () => {
                const tbody = document.getElementById("impactCompareBody");
                const effectsBox = document.getElementById("impactEffectsBox");
                const badge = document.getElementById("impactCompareBadge");
                const simAId = simASelectEl?.value || "WATER_001";
                const simBId = simBSelectEl?.value || "TEMP_001";
                const attackScenario = document.getElementById("compareAttackSelect")?.value || "integrity";

                compareBtn.disabled = true;
                if (badge) {
                    badge.className = "badge badge-amber";
                    badge.textContent = "Running Comparison...";
                }

                try {
                    const [preDevData, preReadingsData] = await Promise.all([
                        fetchJson("/api/devices"),
                        fetchJson("/api/readings?limit=40"),
                    ]);
                    const preDevices = preDevData.devices || [];
                    const preReadings = preReadingsData.readings || [];
                    const devABefore = preDevices.find((d) => d.device_id === simAId) || { device_id: simAId, device_type: "water_level", last_seq_num: 0, readings_count: 0 };
                    const devBBefore = preDevices.find((d) => d.device_id === simBId) || { device_id: simBId, device_type: "temperature", last_seq_num: 0, readings_count: 0 };

                    const specA = SENSOR_SPECS[devABefore.device_type] || SENSOR_SPECS.water_level;
                    const specB = SENSOR_SPECS[devBBefore.device_type] || SENSOR_SPECS.temperature;
                    const lastTrustedB = preReadings.find((r) => r.device_id === simBId);
                    const lastTrustedBText = lastTrustedB ? `${lastTrustedB.value} ${lastTrustedB.unit}` : "None";

                    // Simulator 1: Before Attack (normal verified telemetry)
                    const valA = Number((specA.normalMin + Math.random() * (specA.normalMax - specA.normalMin)).toFixed(2));
                    const respA = await fetch("/api/sensor/test-transmission", {
                        method: "POST",
                        headers: { "Content-Type": "application/json", "X-CSRF-Token": getCsrfToken() },
                        body: JSON.stringify({ protocol_version: "v2", device_id: simAId, scenario: "normal", value: valA }),
                    });
                    const bodyA = await respA.json();
                    bodyA.http_status = respA.status;

                    // Simulator 2: After Attack (tampered / attacked telemetry)
                    const valB =
                        attackScenario === "malformed"
                            ? Number((specB.min - 1).toFixed(1))
                            : Number((specB.normalMin + (specB.normalMax - specB.normalMin) * 0.65).toFixed(2));
                    const respB = await fetch("/api/sensor/test-transmission", {
                        method: "POST",
                        headers: { "Content-Type": "application/json", "X-CSRF-Token": getCsrfToken() },
                        body: JSON.stringify({ protocol_version: "v2", device_id: simBId, scenario: attackScenario, value: valB }),
                    });
                    const bodyB = await respB.json();
                    bodyB.http_status = respB.status;

                    // Snapshot after Simulator 2 attack run
                    const postDevData = await fetchJson("/api/devices");
                    const postDevices = postDevData.devices || [];
                    const devAAfter = postDevices.find((d) => d.device_id === simAId) || devABefore;
                    const devBAfter = postDevices.find((d) => d.device_id === simBId) || devBBefore;

                    hasRunLiveImpactCompare = true;
                    const colAHead = document.getElementById("compareColAHead");
                    const colBHead = document.getElementById("compareColBHead");
                    if (colAHead) colAHead.textContent = `${simAId} · Before Attack (Normal)`;
                    if (colBHead) colBHead.textContent = `${simBId} · After Attack (${attackScenario})`;

                    const seqABefore = Number(devABefore.last_seq_num || 0);
                    const seqAAfter = Number(bodyA.reading?.seq_num ?? devAAfter.last_seq_num ?? seqABefore);
                    const seqBAttempted = bodyB.seq_num != null ? `seq=${bodyB.seq_num}` : `next seq`;

                    const failGateLabel = STAGE_LABELS[bodyB.failure_layer] || bodyB.failure_layer || "Security Gate";
                    const rejReasonClean = sanitizeUiCopy(bodyB.rejection_reason || bodyB.message || "Blocked by gateway security.");
                    const attemptedLabel =
                        attackScenario === "integrity" || attackScenario === "encryption"
                            ? `${valB} ${specB.unit} (tampered in transit)`
                            : `${valB} ${specB.unit} (${attackScenario})`;

                    if (tbody) {
                        tbody.innerHTML = `
                            <tr>
                                <td><strong>Sensor Reading Value</strong></td>
                                <td><span class="text-green mono">${escapeHtml(valA)} ${escapeHtml(specA.unit)}</span><br><small class="text-muted">Accepted into city telemetry</small></td>
                                <td><span class="text-red mono">Attempted: ${escapeHtml(attemptedLabel)}</span><br><small class="text-muted">Trusted DB value stayed ${escapeHtml(lastTrustedBText)}</small></td>
                            </tr>
                            <tr>
                                <td><strong>Sequence State (<code>last_seq_num</code>)</strong></td>
                                <td><span class="text-green mono">${seqABefore} &rarr; ${seqAAfter}</span><br><small class="text-muted">Advanced (+${Math.max(1, seqAAfter - seqABefore)}) after passing all checks</small></td>
                                <td><span class="text-amber mono">Attempted ${escapeHtml(seqBAttempted)} &rarr; +0 committed</span><br><small class="text-muted">Baseline ${Number(devBBefore.last_seq_num || 0)} unchanged by attack</small></td>
                            </tr>
                            <tr>
                                <td><strong>Trusted Database (<code>sensor_readings</code>)</strong></td>
                                <td><span class="text-green">Stored (+1 verified row)</span></td>
                                <td><span class="text-red">Blocked (+0 — NOT stored)</span></td>
                            </tr>
                            <tr>
                                <td><strong>Blocked Threats (<code>security_logs</code>)</strong></td>
                                <td><span class="text-green">+0 alerts</span> <small class="text-muted">(Logged VERIFIED)</small></td>
                                <td><span class="text-red">+1 threat alert</span> <small class="text-muted">(Logged REJECTED)</small></td>
                            </tr>
                            <tr>
                                <td><strong>Gateway Decision &amp; Gate</strong></td>
                                <td><span class="text-green">HTTP ${escapeHtml(bodyA.http_status)} ACCEPTED</span><br><small class="text-muted">All 6 stages passed (${Number(bodyA.processing_time_ms || 0).toFixed(2)} ms)</small></td>
                                <td><span class="text-red">HTTP ${escapeHtml(bodyB.http_status)} REJECTED</span><br><small class="text-muted">Halted at ${escapeHtml(failGateLabel)} (${Number(bodyB.processing_time_ms || 0).toFixed(2)} ms)</small></td>
                            </tr>
                        `;
                    }

                    if (effectsBox) {
                        effectsBox.innerHTML = `
                            <strong>How Values Changed &amp; What Was Affected</strong>
                            <p><strong>1. Reading &amp; Telemetry Protection:</strong> <strong>${escapeHtml(simAId)}</strong> transmitted <code>${escapeHtml(valA)} ${escapeHtml(specA.unit)}</code> normally and updated trusted readings, whereas <strong>${escapeHtml(simBId)}</strong>'s attacked value (<code>${escapeHtml(attemptedLabel)}</code>) was blocked before storage so trusted readings remained unchanged at <code>${escapeHtml(lastTrustedBText)}</code>.</p>
                            <p><strong>2. Sequence &amp; State Impact:</strong> <strong>${escapeHtml(simAId)}</strong>'s sequence counter safely incremented to <code>${seqAAfter}</code>; <strong>${escapeHtml(simBId)}</strong>'s attack failed at <strong>${escapeHtml(failGateLabel)}</strong> before sequence commit, protecting future legitimate transmissions from replay or state corruption.</p>
                            <p><strong>3. Security Audit Outcome:</strong> Zero corrupted data entered <code>sensor_readings</code>, while <code>security_logs</code> recorded the blocked event: <em>${escapeHtml(rejReasonClean)}</em></p>
                        `;
                    }

                    if (badge) {
                        badge.className = "badge badge-green";
                        badge.textContent = "Comparison Complete";
                    }
                    showToast(`Before/After comparison complete: ${simAId} ACCEPTED, ${simBId} REJECTED at ${failGateLabel}.`, "info");
                    await refreshAll();
                } catch (err) {
                    if (badge) {
                        badge.className = "badge badge-red";
                        badge.textContent = "Comparison Error";
                    }
                    showToast(`Comparison error: ${err.message}`, "error");
                } finally {
                    compareBtn.disabled = false;
                }
            });
        }

        // Refresh Controls
        if (manualBtn) {
            manualBtn.addEventListener("click", async () => {
                await refreshAll();
                showToast("Gateway state synchronized.", "info");
            });
        }
        if (autoToggle) {
            autoToggle.addEventListener("change", (e) => {
                if (e.target.checked) {
                    refreshAll();
                    startPolling();
                } else {
                    stopPolling();
                }
            });
        }

        // Initialize Security Inspection default state + Attack Simulation Lab
        renderInspectionPage(null);
        window.TrustMeshAttacks.init({
            onResult: (gwBody) => renderGatewayDecisionAndPipeline(gwBody, { animate: false }),
            onComplete: refreshAll,
            onInspect: async (item) => {
                const gw = { ...(item.gateway_response || {}), http_status: item.http_status, device_id: item.device_id };
                await renderGatewayDecisionAndPipeline(gw, { animate: false });
                switchView("inspection");
            },
            onToast: showToast,
        });

        updateSensorMetadataAndPreview();
        refreshAll();
        startPolling();
    });
})();
