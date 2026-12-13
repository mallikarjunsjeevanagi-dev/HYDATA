/**
 * TrustMesh Security Administrator Portal Controller
 * Real backend integration for Sections A-F (RBAC, Account Inspection, Blocking/Unblocking,
 * Security Activity Logs, and Tamper-Verified Administrative Audit Logs).
 */
(() => {
    const ADMIN_VIEW_META = {
        overview: {
            title: "Security Overview",
            subtitle: "Real-time account health, temporary lockouts, blocks, and suspicious activity",
        },
        users: {
            title: "User Management",
            subtitle: "Search registered users, inspect activity, and view account restriction states",
        },
        suspicious: {
            title: "Suspicious Account Monitoring",
            subtitle: "Accounts flagged for repeated invalid logins, lockouts, or restricted attempts",
        },
        blocking: {
            title: "Account & Device Quarantine",
            subtitle: "Independent administrative restriction controls for user accounts and IoT sensor nodes",
        },
        "security-logs": {
            title: "Security Activity Logs",
            subtitle: "Authentication failures, lockouts, blocks, unblocks, and unauthorized access logs",
        },
        "audit-logs": {
            title: "Administrative Audit Logs",
            subtitle: "Tamper-verified record of every administrative action and justification",
        },
    };

    let cachedUsers = [];
    let selectedUserDetail = null;
    let pendingModalAction = null;
    let adminLockTimer = null;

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
        return String(isoString).replace("T", " ").replace("Z", " UTC");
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

    function switchAdminView(viewId) {
        const meta = ADMIN_VIEW_META[viewId] || ADMIN_VIEW_META.overview;
        document.querySelectorAll(".nav-item[data-admin-view]").forEach((btn) => {
            btn.classList.toggle("active", btn.dataset.adminView === viewId);
        });
        document.querySelectorAll(".view-panel[data-admin-panel]").forEach((panel) => {
            panel.classList.toggle("active", panel.dataset.adminPanel === viewId);
        });
        const tEl = document.getElementById("adminPageTitle");
        const sEl = document.getElementById("adminPageSubtitle");
        if (tEl) tEl.textContent = meta.title;
        if (sEl) sEl.textContent = meta.subtitle;
        closeMobileSidebar();
    }

    function openMobileSidebar() {
        document.getElementById("adminSidebar")?.classList.add("open");
        document.getElementById("adminSidebarBackdrop")?.classList.add("open");
    }

    function closeMobileSidebar() {
        document.getElementById("adminSidebar")?.classList.remove("open");
        document.getElementById("adminSidebarBackdrop")?.classList.remove("open");
    }

    function statusBadgeHtml(status, retrySec = 0) {
        if (status === "ADMIN_BLOCKED") {
            return `<span class="badge badge-red">ADMIN BLOCKED</span>`;
        }
        if (status === "TEMP_LOCKED") {
            return `<span class="badge badge-amber">TEMP LOCKED (${escapeHtml(retrySec)}s)</span>`;
        }
        return `<span class="badge badge-green">ACTIVE</span>`;
    }

    function integrityBadgeHtml(verified) {
        return verified
            ? `<span class="badge badge-green">Verified</span>`
            : `<span class="badge badge-red">TAMPERED</span>`;
    }

    function stopAdminLockTimer() {
        if (adminLockTimer) {
            clearInterval(adminLockTimer);
            adminLockTimer = null;
        }
    }

    function renderAdminLockTelemetry(status) {
        const failedEl = document.getElementById("adminFailedCount");
        const stateEl = document.getElementById("adminLockStateText");
        const badgeEl = document.getElementById("adminGateBadge");
        const submitBtn = document.getElementById("adminLoginSubmitBtn");
        const feedbackEl = document.getElementById("adminAuthFeedback");

        const failed = Number(status.failed_attempts ?? 0);
        const maxAttempts = Number(status.max_attempts ?? 3);
        const locked = status.locked === true;
        const retry = Number(status.retry_after_seconds ?? 0);

        if (failedEl) failedEl.textContent = `${failed} / ${maxAttempts}`;
        if (stateEl) {
            stateEl.className = locked ? "text-red" : "text-amber";
            stateEl.textContent = locked ? `LOCKED (${retry}s)` : "Locked";
        }
        if (badgeEl) {
            badgeEl.className = `badge ${locked ? "badge-red" : "badge-amber"}`;
            badgeEl.textContent = locked ? `LOCKOUT ACTIVE · ${retry}s` : "Administrator Auth Required";
        }
        if (submitBtn) {
            submitBtn.disabled = locked;
            submitBtn.textContent = locked ? `Blocked (${retry}s)` : "Sign In as Security Administrator";
        }
        if (feedbackEl && locked) {
            feedbackEl.classList.remove("hidden");
            feedbackEl.classList.add("feedback-locked");
            feedbackEl.textContent = `HTTP 429 — Too many failed administrator login attempts (${retry}s remaining).`;
        }
    }

    function startAdminLockCountdown(seconds, failed, maxAttempts) {
        stopAdminLockTimer();
        let remaining = Math.max(1, Number(seconds || 60));
        renderAdminLockTelemetry({
            locked: true,
            retry_after_seconds: remaining,
            failed_attempts: failed,
            max_attempts: maxAttempts,
        });
        adminLockTimer = setInterval(async () => {
            remaining -= 1;
            if (remaining <= 0) {
                stopAdminLockTimer();
                await syncAdminStatus();
                return;
            }
            renderAdminLockTelemetry({
                locked: true,
                retry_after_seconds: remaining,
                failed_attempts: failed,
                max_attempts: maxAttempts,
            });
        }, 1000);
    }

    function updateAdminSessionUI(st) {
        const authGate = document.getElementById("adminAuthGate");
        const pill = document.getElementById("adminSessionPill");
        const text = document.getElementById("adminSessionText");
        const logoutBtn = document.getElementById("adminLogoutBtn");
        const sideRole = document.getElementById("adminSidebarRole");
        const unconfNotice = document.getElementById("adminUnconfiguredNotice");

        const authed = Boolean(st && st.authenticated === true && st.role === "admin");
        if (unconfNotice && st) {
            unconfNotice.classList.toggle("hidden", st.has_admin_accounts !== false);
        }

        if (pill && text) {
            if (authed) {
                pill.className = "op-pill op-ok";
                text.textContent = `Admin: ${st.username || "security_admin"}`;
            } else {
                pill.className = "op-pill op-locked";
                text.textContent = st?.locked ? `Locked (${st.retry_after_seconds}s)` : "Admin Login Required";
            }
        }
        if (sideRole) {
            sideRole.className = authed ? "status-text-ok" : "status-text-bad";
            sideRole.textContent = authed ? "admin" : "Locked";
        }
        if (logoutBtn) logoutBtn.classList.toggle("hidden", !authed);

        if (authGate) {
            authGate.classList.toggle("hidden", authed);
            if (!authed && st) {
                renderAdminLockTelemetry(st);
            } else if (authed) {
                stopAdminLockTimer();
            }
        }
    }

    async function fetchAdminJson(url) {
        const resp = await fetch(url);
        if (resp.status === 401 || resp.status === 403) {
            await syncAdminStatus();
            throw new Error(`HTTP ${resp.status} — Administrator session required.`);
        }
        if (!resp.ok) {
            throw new Error(`${url} returned HTTP ${resp.status}`);
        }
        return resp.json();
    }

    async function syncAdminStatus() {
        try {
            const resp = await fetch("/api/admin/status");
            if (!resp.ok) return null;
            const st = await resp.json();
            updateAdminSessionUI(st);
            if (st.locked && st.retry_after_seconds > 0 && !adminLockTimer) {
                startAdminLockCountdown(st.retry_after_seconds, st.failed_attempts, st.max_attempts);
            }
            return st;
        } catch (_err) {
            return null;
        }
    }

    function renderOverview(data) {
        document.getElementById("ovTotalUsers").textContent = data.total_registered_users ?? 0;
        document.getElementById("ovActiveUsers").textContent = data.active_accounts ?? 0;
        document.getElementById("ovTempLockedUsers").textContent = data.temp_locked_accounts ?? 0;
        document.getElementById("ovAdminBlockedUsers").textContent = data.admin_blocked_accounts ?? 0;
        document.getElementById("ovSuspiciousEvents").textContent = data.suspicious_events_total ?? 0;
        document.getElementById("ovSuspiciousUsersNote").textContent = `${data.suspicious_accounts ?? 0} flagged account(s)`;

        document.getElementById("adminSideTotalUsers").textContent = data.total_registered_users ?? 0;
        document.getElementById("adminSideSuspicious").textContent = data.suspicious_accounts ?? 0;
        document.getElementById("adminSideBlocked").textContent = data.admin_blocked_accounts ?? 0;

        const tbody = document.getElementById("ovRecentSuspiciousBody");
        const events = data.recent_suspicious_activities || [];
        if (tbody) {
            if (events.length === 0) {
                tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">No suspicious login activity recorded yet.</td></tr>`;
            } else {
                tbody.innerHTML = events
                    .map(
                        (ev) => `
                        <tr>
                            <td><span class="badge badge-red">${escapeHtml(ev.event_type)}</span></td>
                            <td>${escapeHtml(ev.severity)}</td>
                            <td class="mono">${escapeHtml(ev.target || "—")}</td>
                            <td>${escapeHtml(ev.reason)}</td>
                            <td class="mono">${escapeHtml(ev.source_ip || "—")}</td>
                            <td class="mono">${escapeHtml(fmtTime(ev.created_at))}</td>
                            <td>${integrityBadgeHtml(ev.integrity_verified)}</td>
                        </tr>`
                    )
                    .join("");
            }
        }
    }

    function renderUsersAndBlocking(users) {
        cachedUsers = users || [];
        const searchTerm = (document.getElementById("adminUserSearchInput")?.value || "").trim().toLowerCase();
        const statusFilter = document.getElementById("adminUserStatusFilter")?.value || "ALL";

        const filtered = cachedUsers.filter((u) => {
            if (statusFilter !== "ALL" && u.status !== statusFilter) return false;
            if (!searchTerm) return true;
            const hay = `${u.username} ${u.account_id} ${u.status} ${u.admin_block_reason || ""}`.toLowerCase();
            return hay.includes(searchTerm);
        });

        const countBadge = document.getElementById("adminUsersCountBadge");
        if (countBadge) countBadge.textContent = `${filtered.length} of ${cachedUsers.length} user(s)`;

        const usersBody = document.getElementById("adminUsersBody");
        if (usersBody) {
            if (filtered.length === 0) {
                usersBody.innerHTML = `<tr><td colspan="4" class="empty-cell">No matching user accounts found.</td></tr>`;
            } else {
                const selectedName = selectedUserDetail?.account?.username || "";
                usersBody.innerHTML = filtered
                    .map(
                        (u) => `
                        <tr class="clickable-row ${u.username === selectedName ? "row-selected" : ""}" data-inspect-row="${escapeHtml(u.username)}">
                            <td>
                                <strong>${escapeHtml(u.username)}</strong>
                                ${u.suspicious ? `<span class="badge badge-amber" style="margin-left:4px;">Flagged</span>` : ""}
                                <br><small class="mono text-muted">${escapeHtml(u.account_id)}</small>
                            </td>
                            <td>${statusBadgeHtml(u.status, u.temp_lock_retry_seconds)}</td>
                            <td class="mono" style="font-size:12px;">
                                Fails: <strong>${escapeHtml(u.failed_attempts_total)}</strong> · Locks: <strong>${escapeHtml(u.lockout_count)}</strong><br>
                                Sus Actions: <strong class="${(u.suspicious_actions_count || 0) > 0 ? "text-amber" : ""}">${escapeHtml(u.suspicious_actions_count || 0)}</strong>
                            </td>
                            <td>
                                <button class="btn btn-secondary btn-sm" type="button" data-inspect-user="${escapeHtml(u.username)}">Inspect</button>
                            </td>
                        </tr>`
                    )
                    .join("");
                usersBody.querySelectorAll("[data-inspect-row]").forEach((row) => {
                    row.addEventListener("click", (e) => {
                        if (e.target.closest("button")) return;
                        inspectUser(row.dataset.inspectRow);
                    });
                });
                usersBody.querySelectorAll("[data-inspect-user]").forEach((btn) => {
                    btn.addEventListener("click", () => inspectUser(btn.dataset.inspectUser));
                });
            }
        }

        // Section C: Suspicious Monitoring
        const suspicious = cachedUsers.filter((u) => u.suspicious);
        const susBadge = document.getElementById("suspiciousCountBadge");
        if (susBadge) susBadge.textContent = `${suspicious.length} flagged`;
        const susBody = document.getElementById("adminSuspiciousBody");
        if (susBody) {
            if (suspicious.length === 0) {
                susBody.innerHTML = `<tr><td colspan="8" class="empty-cell">No suspicious accounts detected.</td></tr>`;
            } else {
                susBody.innerHTML = suspicious
                    .map(
                        (u) => `
                        <tr>
                            <td class="mono">${escapeHtml(u.account_id)}</td>
                            <td><strong>${escapeHtml(u.username)}</strong></td>
                            <td>${statusBadgeHtml(u.status, u.temp_lock_retry_seconds)}</td>
                            <td class="mono">${escapeHtml(u.failed_attempts_total)}</td>
                            <td class="mono">${escapeHtml(u.lockout_count)}</td>
                            <td class="mono text-amber">${escapeHtml(u.suspicious_actions_count || 0)}</td>
                            <td>${(u.suspicious_reasons || []).map((r) => `<span class="badge badge-amber" style="margin:2px;">${escapeHtml(r)}</span>`).join("")}</td>
                            <td style="white-space:nowrap;">
                                <button class="btn btn-secondary btn-sm" type="button" data-sus-inspect="${escapeHtml(u.username)}">Inspect</button>
                                <button class="btn btn-secondary btn-sm" type="button" data-sus-manage="${escapeHtml(u.username)}">Block / Manage</button>
                            </td>
                        </tr>`
                    )
                    .join("");
                susBody.querySelectorAll("[data-sus-inspect]").forEach((btn) => {
                    btn.addEventListener("click", async () => {
                        switchAdminView("users");
                        await inspectUser(btn.dataset.susInspect);
                    });
                });
                susBody.querySelectorAll("[data-sus-manage]").forEach((btn) => {
                    btn.addEventListener("click", () => {
                        selectTargetForBlocking(btn.dataset.susManage);
                        switchAdminView("blocking");
                    });
                });
            }
        }

        // Section D: Target selector & blocked list
        const targetSelect = document.getElementById("blockTargetUserSelect");
        if (targetSelect) {
            const prev = targetSelect.value;
            targetSelect.innerHTML =
                `<option value="">Select a registered user...</option>` +
                cachedUsers
                    .map((u) => `<option value="${escapeHtml(u.username)}">${escapeHtml(u.username)} (${escapeHtml(u.account_id)}) — ${escapeHtml(u.status)}</option>`)
                    .join("");
            if (cachedUsers.some((u) => u.username === prev)) {
                targetSelect.value = prev;
            }
            updateBlockStatusBox();
        }

        const blockedUsers = cachedUsers.filter((u) => u.is_admin_blocked);
        const blockedBadge = document.getElementById("blockedAccountsBadge");
        if (blockedBadge) blockedBadge.textContent = `${blockedUsers.length} blocked`;
        const blockedBody = document.getElementById("adminBlockedListBody");
        if (blockedBody) {
            if (blockedUsers.length === 0) {
                blockedBody.innerHTML = `<tr><td colspan="5" class="empty-cell">No accounts currently administratively blocked.</td></tr>`;
            } else {
                blockedBody.innerHTML = blockedUsers
                    .map(
                        (u) => `
                        <tr>
                            <td><strong>${escapeHtml(u.username)}</strong></td>
                            <td class="mono">${escapeHtml(u.admin_blocked_by || "admin")}</td>
                            <td>${escapeHtml(u.admin_block_reason || "—")}</td>
                            <td class="mono">${escapeHtml(fmtTime(u.admin_blocked_at))}</td>
                            <td>
                                <button class="btn btn-secondary btn-sm" type="button" data-quick-unblock="${escapeHtml(u.username)}">Unblock</button>
                            </td>
                        </tr>`
                    )
                    .join("");
                blockedBody.querySelectorAll("[data-quick-unblock]").forEach((btn) => {
                    btn.addEventListener("click", () => {
                        selectTargetForBlocking(btn.dataset.quickUnblock);
                        document.getElementById("adminActionReasonInput")?.focus();
                    });
                });
            }
        }
    }

    function updateBlockStatusBox() {
        const username = document.getElementById("blockTargetUserSelect")?.value || "";
        const box = document.getElementById("blockTargetStatusBox");
        if (!box) return;
        const user = cachedUsers.find((u) => u.username === username);
        if (!user) {
            box.innerHTML = `<strong>Current Restriction Status</strong><p>Select a user account to view live status, lockout history, and restriction reason.</p>`;
            return;
        }
        box.innerHTML = `
            <strong>Current Restriction Status: ${escapeHtml(user.status)}</strong>
            <p>Account ID: <code>${escapeHtml(user.account_id)}</code> · Failed logins: <strong>${escapeHtml(user.failed_attempts_total)}</strong> · Lockouts: <strong>${escapeHtml(user.lockout_count)}</strong> · Suspicious actions: <strong>${escapeHtml(user.suspicious_actions_count || 0)}</strong></p>
            ${
                user.is_admin_blocked
                    ? `<p class="text-red">Blocked by <strong>${escapeHtml(user.admin_blocked_by)}</strong> at ${escapeHtml(fmtTime(user.admin_blocked_at))}: ${escapeHtml(user.admin_block_reason)}</p>`
                    : `<p class="text-green">No permanent administrative block active on this account.</p>`
            }
        `;
    }

    function selectTargetForBlocking(username) {
        const sel = document.getElementById("blockTargetUserSelect");
        if (sel) {
            sel.value = username;
            updateBlockStatusBox();
        }
    }

    async function inspectUser(username) {
        const box = document.getElementById("adminUserDetailBox");
        const heading = document.getElementById("inspectUserHeading");
        const badge = document.getElementById("inspectUserStatusBadge");
        if (!box) return;
        try {
            const detail = await fetchAdminJson(`/api/admin/users/${encodeURIComponent(username)}`);
            selectedUserDetail = detail;
            const acc = detail.account;
            document.querySelectorAll("#adminUsersBody [data-inspect-row]").forEach((row) => {
                row.classList.toggle("row-selected", row.dataset.inspectRow === acc.username);
            });
            if (heading) heading.textContent = `${acc.username} (${acc.account_id})`;
            if (badge) {
                badge.className = `badge ${acc.status === "ADMIN_BLOCKED" ? "badge-red" : acc.status === "TEMP_LOCKED" ? "badge-amber" : "badge-green"}`;
                badge.textContent = acc.status;
            }
            const recentEvs = (detail.security_events || []).slice(0, 12);
            const auditEvs = (detail.audit_events || []).slice(0, 5);
            box.innerHTML = `
                <div class="spec-grid">
                    <div class="spec-cell"><span class="spec-label">Account ID</span><strong class="spec-value mono">${escapeHtml(acc.account_id)}</strong></div>
                    <div class="spec-cell"><span class="spec-label">Role</span><strong class="spec-value">${escapeHtml(acc.role)}</strong></div>
                    <div class="spec-cell"><span class="spec-label">Failed Logins</span><strong class="spec-value mono">${escapeHtml(acc.failed_attempts_total)}</strong></div>
                    <div class="spec-cell"><span class="spec-label">Lockouts Triggered</span><strong class="spec-value mono">${escapeHtml(acc.lockout_count)}</strong></div>
                    <div class="spec-cell"><span class="spec-label">Suspicious Actions</span><strong class="spec-value mono ${(acc.suspicious_actions_count || 0) > 0 ? "text-amber" : ""}">${escapeHtml(acc.suspicious_actions_count || 0)}</strong></div>
                    <div class="spec-cell"><span class="spec-label">Last Source IP</span><strong class="spec-value mono">${escapeHtml(acc.last_ip || "—")}</strong></div>
                    <div class="spec-cell spec-cell-wide"><span class="spec-label">Last Successful Login</span><strong class="spec-value mono">${escapeHtml(fmtTime(acc.last_login_at))}</strong></div>
                </div>
                ${
                    acc.suspicious && (acc.suspicious_reasons || []).length > 0
                        ? `<div class="auto-issue-banner issue-warn"><span class="badge badge-amber">Suspicious Flags</span><p>${escapeHtml(acc.suspicious_reasons.join(" · "))}</p></div>`
                        : ""
                }
                ${
                    acc.is_admin_blocked
                        ? `<div class="auto-issue-banner issue-fail"><span class="badge badge-red">Admin Blocked</span><p>Blocked by <strong>${escapeHtml(acc.admin_blocked_by)}</strong>: ${escapeHtml(acc.admin_block_reason)}</p></div>`
                        : ""
                }
                <div class="inspect-meta-box">
                    <strong>Quick Administrative Enforcement</strong>
                    <div class="form-stack" style="margin-top:6px;">
                        <input id="inspectQuickReasonInput" class="text-input" type="text" maxlength="300" placeholder="Enter reason to block/unblock ${escapeHtml(acc.username)}...">
                        <div class="link-actions-row">
                            ${
                                acc.is_admin_blocked
                                    ? `<button class="btn btn-cta btn-sm" type="button" id="inspectQuickUnblockBtn">Unblock ${escapeHtml(acc.username)}</button>`
                                    : `<button class="btn btn-cta btn-sm" style="background:linear-gradient(135deg,#ef4444,#b91c1c);color:#fff;" type="button" id="inspectQuickBlockBtn">Block ${escapeHtml(acc.username)}</button>`
                            }
                            <button class="btn btn-secondary btn-sm" type="button" id="inspectGoBlockBtn">Open Full Block / Unblock View &rarr;</button>
                        </div>
                    </div>
                </div>
                <div class="inspect-meta-box">
                    <strong>Recent Account Security Events (${recentEvs.length})</strong>
                    ${
                        recentEvs.length === 0
                            ? `<p>No suspicious or authentication events recorded for this account yet.</p>`
                            : recentEvs
                                  .map((ev) => `<p><code>${escapeHtml(fmtTime(ev.created_at))}</code> — <strong class="${ev.status === "REJECTED" ? "text-red" : ""}">${escapeHtml(ev.event_type)}</strong>: ${escapeHtml(ev.reason)}</p>`)
                                  .join("")
                    }
                </div>
                ${
                    auditEvs.length > 0
                        ? `<div class="inspect-meta-box"><strong>Administrative Audit History (${auditEvs.length})</strong>${auditEvs
                              .map((a) => `<p><code>${escapeHtml(fmtTime(a.created_at))}</code> — <strong>${escapeHtml(a.action)}</strong> by ${escapeHtml(a.admin_username)}: ${escapeHtml(a.reason)}</p>`)
                              .join("")}</div>`
                        : ""
                }
            `;
            document.getElementById("inspectQuickBlockBtn")?.addEventListener("click", () => {
                const reason = (document.getElementById("inspectQuickReasonInput")?.value || "").trim();
                openConfirmModal("block", acc.username, reason);
            });
            document.getElementById("inspectQuickUnblockBtn")?.addEventListener("click", () => {
                const reason = (document.getElementById("inspectQuickReasonInput")?.value || "").trim();
                openConfirmModal("unblock", acc.username, reason);
            });
            document.getElementById("inspectGoBlockBtn")?.addEventListener("click", () => {
                selectTargetForBlocking(acc.username);
                switchAdminView("blocking");
            });
        } catch (err) {
            showToast(err.message, "error");
        }
    }

    function renderSecurityLogs(data) {
        const tbody = document.getElementById("adminSecurityLogsBody");
        const countBadge = document.getElementById("secLogCountBadge");
        const intBadge = document.getElementById("secLogIntegrityBadge");
        const logs = data.logs || [];

        if (countBadge) countBadge.textContent = `${logs.length} records`;
        if (intBadge) {
            intBadge.className = `badge ${data.all_verified ? "badge-green" : "badge-red"}`;
            intBadge.textContent = data.all_verified
                ? "Security Logs Verified"
                : `${data.tampered_count} Tampered Record(s)`;
        }
        if (!tbody) return;
        if (logs.length === 0) {
            tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">No matching security activity logs found.</td></tr>`;
            return;
        }
        tbody.innerHTML = logs
            .map(
                (l) => `
                <tr>
                    <td><span class="badge ${l.status === "REJECTED" ? "badge-red" : "badge-cyan"}">${escapeHtml(l.event_type)}</span></td>
                    <td>${escapeHtml(l.severity)}</td>
                    <td class="mono">${escapeHtml(l.target || "—")}</td>
                    <td>${escapeHtml(l.reason)}</td>
                    <td class="mono">${escapeHtml(l.source_ip || "—")}</td>
                    <td class="mono">${escapeHtml(fmtTime(l.created_at))}</td>
                    <td>${integrityBadgeHtml(l.integrity_verified)}</td>
                </tr>`
            )
            .join("");
    }

    function renderAuditLogs(data) {
        const tbody = document.getElementById("adminAuditLogsBody");
        const countBadge = document.getElementById("auditLogCountBadge");
        const intBadge = document.getElementById("auditIntegritySummaryBadge");
        const sideAudit = document.getElementById("adminSidebarAuditStatus");
        const logs = data.logs || [];

        if (countBadge) countBadge.textContent = `${logs.length} records`;
        if (intBadge) {
            intBadge.className = `badge ${data.all_verified ? "badge-green" : "badge-red"}`;
            intBadge.textContent = data.all_verified
                ? "Audit Chain Verified"
                : `TAMPER ALERT · ${data.tampered_count} invalid`;
        }
        if (sideAudit) {
            sideAudit.className = data.all_verified ? "status-text-ok" : "status-text-bad";
            sideAudit.textContent = data.all_verified ? "Verified" : "Tamper Alert";
        }
        if (!tbody) return;
        if (logs.length === 0) {
            tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">No administrative audit entries recorded yet.</td></tr>`;
            return;
        }
        tbody.innerHTML = logs
            .map(
                (a) => `
                <tr>
                    <td><strong>${escapeHtml(a.admin_username)}</strong></td>
                    <td class="mono">${escapeHtml(a.target_username || "—")}</td>
                    <td><span class="badge ${a.action.includes("BLOCK") && !a.action.includes("UNBLOCK") ? "badge-red" : "badge-cyan"}">${escapeHtml(a.action)}</span></td>
                    <td>${escapeHtml(a.reason)}</td>
                    <td class="mono">${escapeHtml(a.source_ip || "—")}</td>
                    <td class="mono">${escapeHtml(fmtTime(a.created_at))}</td>
                    <td>${integrityBadgeHtml(a.integrity_verified)}</td>
                </tr>`
            )
            .join("");
    }

    function renderDevices(devices) {
        const list = devices || [];
        const badge = document.getElementById("adminDeviceQuarantineBadge");
        const tbody = document.getElementById("adminDeviceQuarantineBody");
        const quarantinedCount = list.filter((d) => !d.is_active).length;
        if (badge) {
            badge.className = `badge ${quarantinedCount > 0 ? "badge-amber" : "badge-cyan"}`;
            badge.textContent = quarantinedCount > 0 ? `${list.length} sensors · ${quarantinedCount} quarantined` : `${list.length} sensors active`;
        }
        if (!tbody) return;
        if (list.length === 0) {
            tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">No IoT devices registered yet.</td></tr>`;
            return;
        }
        tbody.innerHTML = list
            .map(
                (d) => `
                <tr>
                    <td>
                        <strong>${escapeHtml(d.device_id)}</strong>
                        <br><small class="text-muted">${escapeHtml(d.device_name)}</small>
                    </td>
                    <td>${escapeHtml(d.device_type)}</td>
                    <td class="mono">${escapeHtml(d.last_seq_num)}</td>
                    <td class="mono ${d.rejected_events > 0 ? "text-amber" : ""}">${escapeHtml(d.rejected_events)}</td>
                    <td>${d.is_active ? `<span class="badge badge-green">ACTIVE</span>` : `<span class="badge badge-red">QUARANTINED</span>`}</td>
                    <td>
                        ${
                            d.is_active
                                ? `<button class="btn btn-secondary btn-sm" type="button" data-dev-action="quarantine" data-dev-id="${escapeHtml(d.device_id)}">Quarantine</button>`
                                : `<button class="btn btn-cta btn-sm" type="button" data-dev-action="restore" data-dev-id="${escapeHtml(d.device_id)}">Restore</button>`
                        }
                    </td>
                </tr>`
            )
            .join("");

        tbody.querySelectorAll("[data-dev-action]").forEach((btn) => {
            btn.addEventListener("click", () => {
                const reason = (document.getElementById("deviceQuarantineReasonInput")?.value || "").trim();
                openDeviceConfirmModal(btn.dataset.devAction, btn.dataset.devId, reason);
            });
        });
    }

    async function refreshAdminData() {
        const st = await syncAdminStatus();
        if (!st || st.authenticated !== true) return;

        const secQ = encodeURIComponent(document.getElementById("secLogSearchInput")?.value || "");
        const secEv = encodeURIComponent(document.getElementById("secLogEventFilter")?.value || "");
        const auditQ = encodeURIComponent(document.getElementById("auditLogSearchInput")?.value || "");

        try {
            const [overview, usersRes, devRes, secRes, auditRes] = await Promise.all([
                fetchAdminJson("/api/admin/overview"),
                fetchAdminJson("/api/admin/users"),
                fetchAdminJson("/api/admin/devices"),
                fetchAdminJson(`/api/admin/security-logs?limit=100&event_type=${secEv}&q=${secQ}`),
                fetchAdminJson(`/api/admin/audit-logs?limit=100&q=${auditQ}`),
            ]);
            renderOverview(overview);
            renderUsersAndBlocking(usersRes.users || []);
            renderDevices(devRes.devices || []);
            renderSecurityLogs(secRes);
            renderAuditLogs(auditRes);
            if (selectedUserDetail?.account?.username) {
                await inspectUser(selectedUserDetail.account.username);
            } else if ((usersRes.users || []).length > 0) {
                const defaultTarget = (usersRes.users || []).find((u) => u.suspicious) || usersRes.users[0];
                await inspectUser(defaultTarget.username);
            }
        } catch (err) {
            console.error("Admin refresh failed:", err);
        }
    }

    function openConfirmModal(actionType, explicitUsername = null, explicitReason = null) {
        const username = explicitUsername ?? (document.getElementById("blockTargetUserSelect")?.value || "");
        const reason = (explicitReason ?? (document.getElementById("adminActionReasonInput")?.value || "")).trim();
        if (!username) {
            showToast("Please select a target user account first.", "warning");
            return;
        }
        if (reason.length < 3) {
            showToast("Please provide a clear reason (at least 3 characters).", "warning");
            return;
        }
        pendingModalAction = { kind: "user", actionType, target: username, reason };
        const isBlock = actionType === "block";

        document.getElementById("confirmModalBadge").className = `badge ${isBlock ? "badge-red" : "badge-green"}`;
        document.getElementById("confirmModalBadge").textContent = isBlock ? "Confirm Administrative Block" : "Confirm Account Unblock";
        document.getElementById("confirmModalTitle").textContent = isBlock ? `Block User '${username}'?` : `Unblock User '${username}'?`;
        document.getElementById("confirmModalMessage").textContent = isBlock
            ? "This user will be prevented from logging in until an administrator manually unblocks them."
            : "This user will regain permission to sign in with valid credentials.";
        document.getElementById("confirmModalSummary").textContent = `Target: ${username} | Action: ${isBlock ? "BLOCK_ACCOUNT" : "UNBLOCK_ACCOUNT"} | Reason: ${reason}`;
        document.getElementById("adminConfirmModal")?.classList.remove("hidden");
    }

    function openDeviceConfirmModal(actionType, deviceId, reason) {
        if (!deviceId) return;
        if (!reason || reason.length < 3) {
            showToast("Please enter a quarantine/restore reason (at least 3 characters) above first.", "warning");
            document.getElementById("deviceQuarantineReasonInput")?.focus();
            return;
        }
        pendingModalAction = { kind: "device", actionType, target: deviceId, reason };
        const isQuarantine = actionType === "quarantine";

        document.getElementById("confirmModalBadge").className = `badge ${isQuarantine ? "badge-red" : "badge-green"}`;
        document.getElementById("confirmModalBadge").textContent = isQuarantine ? "Confirm Sensor Quarantine" : "Confirm Sensor Restoration";
        document.getElementById("confirmModalTitle").textContent = isQuarantine ? `Quarantine Sensor '${deviceId}'?` : `Restore Sensor '${deviceId}'?`;
        document.getElementById("confirmModalMessage").textContent = isQuarantine
            ? "The IoT gateway will immediately reject all telemetry and challenge requests from this sensor until restored."
            : "This sensor will be permitted to authenticate and transmit telemetry again.";
        document.getElementById("confirmModalSummary").textContent = `Target: DEVICE:${deviceId} | Action: ${isQuarantine ? "QUARANTINE_DEVICE" : "RESTORE_DEVICE"} | Reason: ${reason}`;
        document.getElementById("adminConfirmModal")?.classList.remove("hidden");
    }

    function closeConfirmModal() {
        pendingModalAction = null;
        document.getElementById("adminConfirmModal")?.classList.add("hidden");
    }

    document.addEventListener("DOMContentLoaded", () => {
        document.querySelectorAll(".nav-item[data-admin-view]").forEach((btn) => {
            btn.addEventListener("click", () => switchAdminView(btn.dataset.adminView));
        });
        document.querySelectorAll("[data-admin-jump]").forEach((btn) => {
            btn.addEventListener("click", () => switchAdminView(btn.dataset.adminJump));
        });

        document.getElementById("adminSidebarOpenBtn")?.addEventListener("click", openMobileSidebar);
        document.getElementById("adminSidebarCloseBtn")?.addEventListener("click", closeMobileSidebar);
        document.getElementById("adminSidebarBackdrop")?.addEventListener("click", closeMobileSidebar);

        document.getElementById("adminRefreshBtn")?.addEventListener("click", refreshAdminData);
        document.getElementById("adminUserSearchInput")?.addEventListener("input", () => renderUsersAndBlocking(cachedUsers));
        document.getElementById("adminUserStatusFilter")?.addEventListener("change", () => renderUsersAndBlocking(cachedUsers));
        document.getElementById("blockTargetUserSelect")?.addEventListener("change", updateBlockStatusBox);
        document.getElementById("secLogSearchInput")?.addEventListener("input", refreshAdminData);
        document.getElementById("secLogEventFilter")?.addEventListener("change", refreshAdminData);
        document.getElementById("auditLogSearchInput")?.addEventListener("input", refreshAdminData);

        document.getElementById("openBlockConfirmBtn")?.addEventListener("click", () => openConfirmModal("block"));
        document.getElementById("openUnblockConfirmBtn")?.addEventListener("click", () => openConfirmModal("unblock"));
        document.getElementById("confirmModalCancelBtn")?.addEventListener("click", closeConfirmModal);

        document.getElementById("confirmModalApproveBtn")?.addEventListener("click", async () => {
            if (!pendingModalAction) return;
            const { kind, actionType, target, reason } = pendingModalAction;
            const approveBtn = document.getElementById("confirmModalApproveBtn");
            if (approveBtn) approveBtn.disabled = true;
            const url =
                kind === "device"
                    ? `/api/admin/devices/${encodeURIComponent(target)}/${actionType}`
                    : `/api/admin/users/${encodeURIComponent(target)}/${actionType}`;
            try {
                const resp = await fetch(url, {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json",
                        "X-CSRF-Token": getCsrfToken(),
                    },
                    body: JSON.stringify({ reason, confirmed: true }),
                });
                const body = await resp.json();
                if (!resp.ok) {
                    throw new Error(body.message || `HTTP ${resp.status}`);
                }
                closeConfirmModal();
                if (kind === "device") {
                    const devReasonEl = document.getElementById("deviceQuarantineReasonInput");
                    if (devReasonEl) devReasonEl.value = "";
                    showToast(
                        actionType === "quarantine"
                            ? `Sensor '${target}' quarantined at gateway.`
                            : `Sensor '${target}' restored to active telemetry.`,
                        "success"
                    );
                } else {
                    const userReasonEl = document.getElementById("adminActionReasonInput");
                    if (userReasonEl) userReasonEl.value = "";
                    showToast(
                        actionType === "block"
                            ? `User '${target}' has been administratively blocked.`
                            : `User '${target}' has been unblocked.`,
                        "success"
                    );
                }
                await refreshAdminData();
            } catch (err) {
                showToast(`Action failed: ${err.message}`, "error");
            } finally {
                if (approveBtn) approveBtn.disabled = false;
            }
        });

        // Separate Security Administrator Login handler
        document.getElementById("adminLoginForm")?.addEventListener("submit", async (e) => {
            e.preventDefault();
            const username = document.getElementById("adminUsernameInput")?.value.trim() || "";
            const password = document.getElementById("adminPasswordInput")?.value || "";
            const feedbackEl = document.getElementById("adminAuthFeedback");

            try {
                const resp = await fetch("/api/admin/login", {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json",
                        "X-CSRF-Token": getCsrfToken(),
                    },
                    body: JSON.stringify({ username, password }),
                });
                const body = await resp.json();
                if (!resp.ok) {
                    if (feedbackEl) {
                        feedbackEl.classList.remove("hidden", "feedback-ok");
                        feedbackEl.classList.toggle("feedback-locked", resp.status === 429 || body.locked === true);
                        feedbackEl.textContent = `HTTP ${resp.status} — ${body.message || "Administrator login failed."}`;
                    }
                    if (resp.status === 429 || body.locked) {
                        startAdminLockCountdown(body.retry_after_seconds, body.failed_attempts, body.max_attempts);
                    } else {
                        renderAdminLockTelemetry(body);
                    }
                    showToast(body.message || "Administrator login failed.", "error");
                    return;
                }
                stopAdminLockTimer();
                setCsrfToken(body.csrf_token);
                document.getElementById("adminPasswordInput").value = "";
                if (feedbackEl) {
                    feedbackEl.classList.add("hidden");
                    feedbackEl.textContent = "";
                }
                updateAdminSessionUI(body);
                showToast(`Signed in as Security Administrator '${body.username}'.`, "success");
                await refreshAdminData();
            } catch (err) {
                showToast(err.message, "error");
            }
        });

        document.getElementById("adminLogoutBtn")?.addEventListener("click", async () => {
            try {
                const resp = await fetch("/api/admin/logout", {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json",
                        "X-CSRF-Token": getCsrfToken(),
                    },
                });
                const body = await resp.json();
                if (body.csrf_token) setCsrfToken(body.csrf_token);
                showToast("Administrator session signed out.", "info");
                await syncAdminStatus();
            } catch (err) {
                showToast(err.message, "error");
            }
        });

        refreshAdminData();
    });
})();
