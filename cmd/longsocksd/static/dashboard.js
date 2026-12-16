
"use strict";


function element(tag, className, text) {
    const node = document.createElement(tag);

    if (className) {
        node.className = className;
    }

    if (text !== undefined) {
        node.textContent = text;
    }

    return node;
}

function formatBytes(value) {
    if (!Number.isFinite(value) || value < 0) {
        return "N/A";
    }

    if (value === 0) {
        return "0 B";
    }

    const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    const index = Math.min(
        Math.floor(Math.log(value) / Math.log(1024)),
        units.length - 1
    );

    return `${(value / Math.pow(1024, index)).toFixed(1)} ${units[index]}`;
}

function percentage(used, total) {
    if (!Number.isFinite(total) || total <= 0) {
        return null;
    }

    return Math.max(0, Math.min(100, used / total * 100));
}

function formatAge(timestamp) {
    if (!timestamp) {
        return "unknown";
    }

    const seconds = Math.max(
        0,
        Math.floor((Date.now() - new Date(timestamp).getTime()) / 1000)
    );

    if (seconds < 60) return `${seconds}s ago`;

    const minutes = Math.floor(seconds / 60);
    if (minutes < 60) return `${minutes}m ago`;

    const hours = Math.floor(minutes / 60);
    if (hours < 24) return `${hours}h ago`;

    const days = Math.floor(hours / 24);
    return `${days}d ${hours % 24}h ago`;
}

function formatDuration(timestamp) {
    if (!timestamp) {
        return "Unknown";
    }

    const seconds = Math.max(
        0,
        Math.floor((Date.now() - new Date(timestamp).getTime()) / 1000)
    );

    const days = Math.floor(seconds / 86400);
    const hours = Math.floor((seconds % 86400) / 3600);

    if (days > 0) return `${days}d ${hours}h`;
    if (hours > 0) return `${hours}h`;
    return `${Math.floor(seconds / 60)}m`;
}

function resourceMetric(label, value, detail, percent) {
    const item = element("div", "resource-item");

    item.append(
        element("div", "resource-label", label),
        element("div", "resource-value", value),
        element("div", "resource-detail", detail)
    );

    if (percent !== null && percent !== undefined) {
        const bar = element("div", "resource-bar");
        const fill = element("div", "resource-bar-fill");

        fill.style.width = `${percent}%`;

        if (percent >= 90) {
            fill.classList.add("danger");
        } else if (percent >= 75) {
            fill.classList.add("warning");
        }

        bar.append(fill);
        item.append(bar);
    }

    return item;
}

function memoryMetric(mem) {
    const total = Number(mem?.total || 0);
    const available = Math.min(total, Number(mem?.available || 0));
    const used = Math.max(0, total - available);
    const pct = percentage(used, total);

    if (pct === null) {
        return resourceMetric("Memory", "N/A", "Unavailable", null);
    }

    return resourceMetric(
        "Memory",
        `${pct.toFixed(1)}%`,
        `${formatBytes(used)} used · ${formatBytes(available)} available`,
        pct
    );
}

function swapMetric(swap) {
    const total = Number(swap?.total || 0);
    const free = Math.min(total, Number(swap?.free || 0));

    if (total <= 0) {
        return resourceMetric("Swap", "None", "Not configured", null);
    }

    const used = total - free;
    const pct = percentage(used, total);

    return resourceMetric(
        "Swap",
        `${pct.toFixed(1)}%`,
        `${formatBytes(used)} used · ${formatBytes(free)} free`,
        pct
    );
}

function temperatureMetric(temperature) {
    if (!temperature ||
        !Number.isFinite(temperature.celsius)) {
        return resourceMetric(
            "CPU temperature",
            "N/A",
            "No sensor available",
            null
        );
    }

    return resourceMetric(
        "CPU temperature",
        `${temperature.celsius.toFixed(1)}°C`,
        temperature.sensor || "CPU sensor",
        null
    );
}

function hostPlatform(host) {
    const info = host.host_info || {};

    const distribution = info.distribution || info.os || "Unknown";
    const version = info.version || "";
    const arch = info.arch || host.agent_info?.goarch || "";

    return [distribution, version, arch]
        .filter(Boolean)
        .join(" · ");
}

function allowedPorts(host) {
    const ports = Object.entries(host.allowed_ports || {})
        .filter(([, allowed]) => allowed)
        .map(([port]) => Number(port))
        .sort((a, b) => a - b);

    return ports.length ? ports.join(", ") : "None";
}

function renderHost(host) {
    const card = element("article", "host-card");

    // Host identity and health.
    const header = element("div", "host-header");
    const identity = element("div", "host-identity");

    const names = host.names || [];
    const primaryName = names[0] || host.id || "Unknown host";

    identity.append(
        element("h3", "host-name", primaryName),
        element("p", "host-platform", hostPlatform(host)),
        element(
            "p",
            "host-kernel",
            `Kernel ${host.host_info?.kernel_version || "unknown"}`
        )
    );

    const healthy = Boolean(host.healthy);
    const badge = element(
        "span",
        `status-badge ${healthy ? "healthy" : "unhealthy"}`,
        healthy ? "Healthy" : "Unhealthy"
    );

    header.append(identity, badge);
    card.append(header);

    // Agent version.
    const agent = host.agent_info || {};
    const agentInfo = element("div", "host-agent");

    agentInfo.append(
        element("span", "", `diald ${agent.version || "unknown"}`),
        element("span", "", agent.go_version || "")
    );

    card.append(agentInfo);

    // Resource metrics.
    const resources = element("div", "resource-grid");

    resources.append(
        temperatureMetric(host.temperature),
        memoryMetric(host.mem_info),
        swapMetric(host.swap_info)
    );

    card.append(resources);

    // Connections, traffic and allowed ports.
    const footer = element("div", "host-footer");

    const details = [
        ["Connections", String(host.connections ?? 0)],
        ["Traffic in", formatBytes(host.bytes_in || 0)],
        ["Traffic out", formatBytes(host.bytes_out || 0)],
        ["Allowed ports", allowedPorts(host)]
    ];

    for (const [label, value] of details) {
        const item = element("div", "host-detail");

        item.append(
            element("div", "host-detail-label", label),
            element("div", "host-detail-value", value)
        );

        footer.append(item);
    }

    card.append(footer);

    const lastSeen = healthy
        ? `Connected ${formatDuration(host.connected_since)} · Last seen ${formatAge(host.last_seen)}`
        : `Last seen ${formatAge(host.last_seen)}`;

    card.append(element("div", "host-last-seen", lastSeen));

    return card;
}

function renderDashboard(hosts, generatedAt) {
    const summary = document.getElementById("overview-summary");
    const hostList = document.getElementById("host-list");

    summary.replaceChildren();
    hostList.replaceChildren();

    const healthy = hosts.filter(host => host.healthy).length;

    const connections = hosts.reduce(
        (sum, host) => sum + (Number(host.connections) || 0),
        0
    );

    const summaryItems = [
        ["Connected hosts", hosts.length, "Diald sessions on this relay"],
        ["Healthy hosts", healthy, `${hosts.length - healthy} need attention`],
        ["Active connections", connections, "Current SOCKS connections"]
    ];

    for (const [label, value, detail] of summaryItems) {
        const card = element("div", "summary-card");

        card.append(
            element("div", "summary-label", label),
            element("div", "summary-value", String(value)),
            element("div", "summary-detail", detail)
        );

        summary.append(card);
    }

    document.getElementById("host-count").textContent =
        `${hosts.length} ${hosts.length === 1 ? "host" : "hosts"}`;

    const indicator = document.getElementById("overview-status");
    const indicatorBox = indicator.closest(".overview-indicator");

    indicatorBox.classList.remove("warning");

    if (hosts.length === 0) {
        indicator.textContent = "No hosts connected";
        indicatorBox.classList.add("warning");
    } else if (healthy === hosts.length) {
        indicator.textContent = "All systems operational";
    } else {
        indicator.textContent = `${healthy} of ${hosts.length} hosts healthy`;
        indicatorBox.classList.add("warning");
    }

    hostList.replaceChildren();

    if (hosts.length === 0) {
        hostList.append(
            element("div", "empty-message", "No diald hosts currently connected.")
        );
    } else {
        for (const host of hosts) {
            hostList.append(renderHost(host));
        }
    }

    const updated = document.getElementById("last-updated");

    if (generatedAt) {
        updated.textContent =
            `Updated ${new Date(generatedAt).toLocaleTimeString()}`;
    }
}

async function refreshDashboard() {
    try {
        const response = await fetch("/api/stats", {
            method: "GET",
            credentials: "same-origin",
            headers: {
                "Accept": "application/json"
            },
            cache: "no-store"
        });

        if (response.status === 401 || response.status === 403) {
            window.location.assign("/login");
            return;
        }

        if (!response.ok) {
            throw new Error(`Statistics API returned HTTP ${response.status}`);
        }

        const stats = await response.json();

        if (!Array.isArray(stats.hosts)) {
            throw new Error("Invalid statistics response");
        }

        renderDashboard(stats.hosts, stats.generated_at);

    } catch (err) {
        console.error("Dashboard refresh failed:", err);

        const indicator = document.getElementById("overview-status");
        indicator.textContent = "Statistics unavailable";
        indicator.closest(".overview-indicator").classList.add("warning");

        const hostList = document.getElementById("host-list");

        if (!hostList.children.length ||
            hostList.querySelector(".loading-message")) {
            hostList.replaceChildren(
                element(
                    "div",
                    "empty-message",
                    "Unable to retrieve host statistics. Retrying..."
                )
            );
        }
    } finally {
        const delay = document.hidden ? 30000 : 15000;
        setTimeout(refreshDashboard, delay);
    }
}

document.addEventListener("DOMContentLoaded", refreshDashboard);
