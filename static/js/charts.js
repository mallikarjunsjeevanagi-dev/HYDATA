/**
 * Chart.js initialization and update helpers for TrustMesh dashboard.
 */
window.TrustMeshCharts = (() => {
    let sensorChart = null;
    let securityChart = null;
    let performanceChart = null;

    const palette = {
        WATER_001: "#06b6d4",
        TEMP_001: "#f59e0b",
        POWER_001: "#3b82f6",
    };

    function chartAvailable() {
        return typeof window.Chart !== "undefined";
    }

    function commonOptions() {
        return {
            responsive: true,
            maintainAspectRatio: false,
            animation: { duration: 250 },
            plugins: {
                legend: {
                    labels: { color: "#cbd5e1", font: { size: 11 } },
                },
            },
            scales: {
                x: {
                    ticks: { color: "#94a3b8", maxRotation: 0, autoSkip: true, maxTicksLimit: 8 },
                    grid: { color: "rgba(148, 163, 184, 0.1)" },
                },
                y: {
                    ticks: { color: "#94a3b8" },
                    grid: { color: "rgba(148, 163, 184, 0.1)" },
                },
            },
        };
    }

    function updateSensorChart(readings) {
        if (!chartAvailable()) return;
        const canvas = document.getElementById("sensorReadingsChart");
        if (!canvas) return;

        const chronological = [...readings].slice(0, 30).reverse();
        const labels = chronological.map((r) => {
            const t = r.received_at ? r.received_at.split("T")[1]?.slice(0, 8) : "";
            return t || `#${r.seq_num}`;
        });

        const deviceIds = [...new Set(chronological.map((r) => r.device_id))];
        const datasets = deviceIds.map((devId, idx) => {
            const fallbackColors = ["#06b6d4", "#3b82f6", "#10b981", "#f59e0b", "#a855f7"];
            const color = palette[devId] || fallbackColors[idx % fallbackColors.length];
            return {
                label: devId,
                data: chronological.map((r) => (r.device_id === devId ? r.value : null)),
                borderColor: color,
                backgroundColor: color,
                spanGaps: true,
                tension: 0.28,
                pointRadius: 3,
            };
        });

        if (!sensorChart) {
            sensorChart = new Chart(canvas, {
                type: "line",
                data: { labels, datasets },
                options: commonOptions(),
            });
        } else {
            sensorChart.data.labels = labels;
            sensorChart.data.datasets = datasets;
            sensorChart.update();
        }
    }

    function updateSecurityChart(eventBreakdown) {
        if (!chartAvailable()) return;
        const canvas = document.getElementById("securityEventsChart");
        if (!canvas) return;

        const entries = Object.entries(eventBreakdown || {});
        const labels = entries.length ? entries.map(([k]) => k) : ["NO_EVENTS"];
        const counts = entries.length ? entries.map(([, v]) => v) : [0];

        const colorMap = {
            VERIFIED_MESSAGE: "#10b981",
            DEVICE_REGISTERED: "#06b6d4",
            CHALLENGE_ISSUED: "#38bdf8",
            KEY_ROTATED: "#818cf8",
            ANOMALY_WARNING: "#f59e0b",
            TAMPERED_MESSAGE: "#ef4444",
            INTEGRITY_FAILURE: "#ef4444",
            DECRYPTION_FAILED: "#e11d48",
            REPLAY_ATTACK: "#f97316",
            CHALLENGE_REUSED: "#f97316",
            CHALLENGE_EXPIRED: "#fb923c",
            UNREGISTERED_DEVICE: "#e11d48",
            INVALID_AUTHENTICATION: "#dc2626",
            INVALID_AUTH_PROOF: "#dc2626",
            MALFORMED_DATA: "#ec4899",
        };
        const colors = labels.map((l) => colorMap[l] || "#3b82f6");

        if (!securityChart) {
            securityChart = new Chart(canvas, {
                type: "bar",
                data: {
                    labels,
                    datasets: [
                        {
                            label: "Event Count",
                            data: counts,
                            backgroundColor: colors,
                            borderRadius: 6,
                        },
                    ],
                },
                options: {
                    ...commonOptions(),
                    plugins: { legend: { display: false } },
                },
            });
        } else {
            securityChart.data.labels = labels;
            securityChart.data.datasets[0].data = counts;
            securityChart.data.datasets[0].backgroundColor = colors;
            securityChart.update();
        }
    }

    function updatePerformanceChart(recentLatencies) {
        if (!chartAvailable()) return;
        const canvas = document.getElementById("performanceChart");
        if (!canvas) return;

        const items = recentLatencies || [];
        const labels = items.map((item) => `#${item.id} (${item.event_type.slice(0, 8)})`);
        const values = items.map((item) => item.processing_time_ms);
        const pointColors = items.map((item) =>
            item.status === "VERIFIED" ? "#10b981" : "#ef4444"
        );

        if (!performanceChart) {
            performanceChart = new Chart(canvas, {
                type: "line",
                data: {
                    labels,
                    datasets: [
                        {
                            label: "Processing Latency (ms)",
                            data: values,
                            borderColor: "#06b6d4",
                            backgroundColor: "rgba(6, 182, 212, 0.15)",
                            fill: true,
                            tension: 0.25,
                            pointBackgroundColor: pointColors,
                            pointRadius: 4,
                        },
                    ],
                },
                options: commonOptions(),
            });
        } else {
            performanceChart.data.labels = labels;
            performanceChart.data.datasets[0].data = values;
            performanceChart.data.datasets[0].pointBackgroundColor = pointColors;
            performanceChart.update();
        }
    }

    return {
        updateSensorChart,
        updateSecurityChart,
        updatePerformanceChart,
    };
})();
