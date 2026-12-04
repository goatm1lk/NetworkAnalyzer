
/* =========================================
   Network Analyzer Dashboard
   Frontend API: 127.0.0.1:5500
   Backend API:  127.0.0.1:8080
========================================= */

var API_BASE = "http://127.0.0.1:8080";

var $ = function (id) {
    return document.getElementById(id);
};

var iface = null;
var host = null;
var page = 0;
var sort = "captured_at";
var order = "desc";
var total = 0;

var refreshTimer = null;
var isLoadingInterfaces = false;

// =========================================
// Formatting helpers
// =========================================

function esc(value) {
    return String(value == null ? "" : value).replace(/[&<>"']/g, function (c) {
        return {
            "&": "&amp;",
            "<": "&lt;",
            ">": "&gt;",
            '"': "&quot;",
            "'": "&#39;"
        }[c];
    });
}

function rate(value) {
    value = Number(value) || 0;

    if (value >= 1e9) return (value / 1e9).toFixed(2) + " GB/s";
    if (value >= 1e6) return (value / 1e6).toFixed(2) + " MB/s";
    if (value >= 1000) return (value / 1000).toFixed(1) + " KB/s";

    return value.toFixed(0) + " B/s";
}

function bytes(value) {
    value = Number(value) || 0;

    if (value >= 1073741824) return (value / 1073741824).toFixed(2) + " GB";
    if (value >= 1048576) return (value / 1048576).toFixed(2) + " MB";
    if (value >= 1024) return (value / 1024).toFixed(1) + " KB";

    return value + " B";
}

// =========================================
// Error handling
// =========================================

function err(error) {
    var errorBox = $("error");

    if (!errorBox) {
        console.error(error);
        return;
    }

    errorBox.textContent = error.message || "An unexpected error occurred.";
    errorBox.classList.remove("hidden");
}

function clearError() {
    var errorBox = $("error");

    if (errorBox) {
        errorBox.textContent = "";
        errorBox.classList.add("hidden");
    }
}

// =========================================
// API requests
// =========================================

async function api(path) {
    return await fetch(path, {
        method: "GET",
        cache: "no-store",
        headers: {
            Accept: "application/json"
        }
    }).then(function(response) {
        return response.json().then(function(data) {
            if (!response.ok) {
                throw new Error(data.error || "API error: " + response.status);
            }
            return data;
        });
    });
}

// =========================================
// Network interfaces
// =========================================

function loadInterfaces() {
    if (isLoadingInterfaces) return;

    isLoadingInterfaces = true;

    api("/api/interfaces")
        .then(function (data) {
            clearError();

            var interfaces = data.interfaces || [];
            var download = 0;
            var upload = 0;

            interfaces.forEach(function (item) {
                download += Number(item.download_bps) || 0;
                upload += Number(item.upload_bps) || 0;
            });

            if ($("nif")) $("nif").textContent = interfaces.length;
            if ($("down")) $("down").textContent = rate(download);
            if ($("up")) $("up").textContent = rate(upload);

            if ($("ifcount")) {
                $("ifcount").textContent = interfaces.length + " devices";
            }

            if ($("updated")) {
                $("updated").textContent = "· Updated " +
                    new Date().toLocaleTimeString();
            }

            if ($("interfaces")) {
                $("interfaces").innerHTML = interfaces.map(function (item) {
                    var active = iface === item.name ? "active" : "";
                    var addresses = Array.isArray(item.addresses)
                        ? item.addresses.join(" · ")
                        : "";

                    return `
                        <button class="iface ${active}"
                            data-iface="${esc(item.name)}">

                            <strong>${esc(item.name)}</strong>

                            <div class="muted">
                                ${esc(addresses || "No address reported")}
                            </div>

                            <div class="rates">
                                <div>
                                    <small>↓ Download</small>
                                    <b class="down">${rate(item.download_bps)}</b>
                                </div>

                                <div>
                                    <small>↑ Upload</small>
                                    <b class="up">${rate(item.upload_bps)}</b>
                                </div>
                            </div>
                        </button>
                    `;
                }).join("") || '<div class="empty">No interfaces found</div>';

                document.querySelectorAll("[data-iface]").forEach(function (button) {
                    button.onclick = function () {
                        selectIface(button.getAttribute("data-iface"));
                    };
                });
            }
        })
        .catch(err)
        .finally(function () {
            isLoadingInterfaces = false;
        });
}

// =========================================
// Interface selection
// =========================================

function selectIface(name) {
    iface = name;
    host = null;
    page = 0;

    $("detail").classList.remove("hidden");
    $("hostpanel").classList.remove("hidden");
    $("packetpanel").classList.add("hidden");

    $("ifcrumb").textContent = name;
    $("ifname").textContent = name;

    loadInterfaces();
    loadHosts();
}

// =========================================
// Hosts
// =========================================

function loadHosts() {
    if (!iface) return;

    api("/api/hosts?iface=" + encodeURIComponent(iface))
        .then(function (data) {
            clearError();

            var hosts = data.hosts || [];

            $("hosts").innerHTML = hosts.map(function (item) {
                return `
                    <tr data-host="${esc(item.ip)}">
                        <td class="ip">${esc(item.ip)}</td>
                        <td>${esc(item.hostname || "Unknown")}</td>
                        <td>${Number(item.packet_count || 0).toLocaleString()}</td>
                        <td>${bytes(item.bytes_total)}</td>
                        <td>${esc(item.last_seen || "—")}</td>
                    </tr>
                `;
            }).join("") || `
                <tr>
                    <td colspan="5" class="empty">
                        No captured hosts yet
                    </td>
                </tr>
            `;

            document.querySelectorAll("[data-host]").forEach(function (row) {
                row.onclick = function () {
                    selectHost(row.getAttribute("data-host"));
                };
            });
        })
        .catch(err);
}

// =========================================
// Host selection
// =========================================

function selectHost(ip) {
    host = ip;
    page = 0;
    sort = "captured_at";
    order = "desc";

    $("hostpanel").classList.add("hidden");
    $("packetpanel").classList.remove("hidden");

    $("hostcrumb").textContent = "› " + ip;
    $("hostip").textContent = ip;

    loadPackets();
}

// =========================================
// Packet inspection
// =========================================

function loadPackets() {
    if (!iface || !host) return;

    var query = new URLSearchParams({
        iface: iface,
        ip: host,
        sort: sort,
        order: order,
        limit: "100",
        offset: String(page * 100)
    });

    api("/api/packets?" + query.toString())
        .then(function (data) {
            clearError();

            var packets = data.items || [];
            total = Number(data.total) || 0;

            $("packets").innerHTML = packets.map(function (packet) {
                var payload = packet.payload_hex || "";
                var location = [
                    packet.city,
                    packet.region,
                    packet.country
                ].filter(Boolean).join(", ");
                var network = packet.organization || "";
                if (packet.asn) network += (network ? " · " : "") + "AS" + packet.asn;
                var enrichment = [
                    network,
                    location,
                    packet.reverse_dns
                ].filter(Boolean).join(" · ") || (
                    packet.enrichment_status === "pending"
                        ? "Enrichment pending"
                        : "No enrichment data"
                );

                return `
                    <tr>
                        <td>${esc(packet.captured_at || "—")}</td>

                        <td class="ip">
                            ${esc(packet.dst || "—")}
                        </td>

                        <td>
                            ${esc(packet.dns_name || "—")}
                        </td>

                        <td class="enrichment">
                            ${esc(enrichment)}
                        </td>

                        <td>
                            <span class="tag">
                                ${esc(packet.transport || packet.proto || "Other")}
                            </span>
                        </td>

                        <td>
                            ${esc(
                                (packet.src_port == null ? "—" : packet.src_port) +
                                " → " +
                                (packet.dst_port == null ? "—" : packet.dst_port)
                            )}
                        </td>

                        <td>
                            ${Number(packet.length || 0).toLocaleString()} B
                        </td>

                        <td class="payload"
                            title="${esc(payload || "No payload captured")}">
                            ${esc(payload ? payload.slice(0, 90) : "—")}
                        </td>
                    </tr>
                `;
            }).join("") || `
                <tr>
                    <td colspan="8" class="empty">
                        No packets found
                    </td>
                </tr>
            `;

            var pages = Math.max(1, Math.ceil(total / 100));

            $("pageinfo").textContent =
                total.toLocaleString() +
                " packets · Page " +
                (page + 1) +
                " of " +
                pages;

            $("prev").disabled = page === 0;
            $("next").disabled = (page + 1) * 100 >= total;
        })
        .catch(err);
}

// =========================================
// Navigation
// =========================================

$("back").onclick = function () {
    iface = null;
    host = null;

    $("detail").classList.add("hidden");

    loadInterfaces();
};

// =========================================
// Packet sorting
// =========================================

document.querySelectorAll(".sort").forEach(function (button) {
    button.onclick = function () {
        var key = button.getAttribute("data-sort");

        if (sort === key) {
            order = order === "asc" ? "desc" : "asc";
        } else {
            sort = key;
            order = "asc";
        }

        page = 0;
        loadPackets();
    };
});

// =========================================
// Pagination
// =========================================

$("prev").onclick = function () {
    page = Math.max(0, page - 1);
    loadPackets();
};

$("next").onclick = function () {
    if ((page + 1) * 100 >= total) return;

    page++;
    loadPackets();
};

// =========================================
// Dashboard initialization
// =========================================

function startDashboard() {
    loadInterfaces();

    if (refreshTimer) {
        clearInterval(refreshTimer);
    }

    refreshTimer = setInterval(function () {
        loadInterfaces();
    }, 2000);
}

startDashboard();
