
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
var packetCursor = null;
var packetCursorStack = [];
var packetDirection = "next";
var packetHasMore = false;
var currentPacketPage = [];
var packetPageIndex = 0;
var destinationPage = 1;

var refreshTimer = null;
var isLoadingInterfaces = false;

// =========================================
// Formatting helpers
// =========================================
function formatPacketTime(timestamp) {
    if (!timestamp) return "—";

    // MySQL DATETIME values have no timezone marker.
    // Tell JavaScript to interpret them as UTC.
    const utcTimestamp = timestamp.endsWith("Z")
        ? timestamp
        : timestamp.replace(" ", "T") + "Z";

    return new Date(utcTimestamp).toLocaleString("en-US", {
        timeZone: "America/Los_Angeles",
        year: "numeric",
        month: "short",
        day: "numeric",
        hour: "numeric",
        minute: "2-digit",
        second: "2-digit",
        hour12: true
    });
}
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
    }).then(function (response) {
        return response.json().then(function (data) {
            if (!response.ok) {
                throw new Error(data.error || "API error: " + response.status);
            }
            return data;
        });
    });
}

// =========================================
// Bandwidth monitoring
// =========================================

function renderBandwidthChart(points) {
    var chart = $("bandwidthChart");
    if (!chart) return;

    if (!points.length) {
        chart.innerHTML = '<div class="empty">No bandwidth history yet. The analytics worker will populate this as packets are processed.</div>';
        return;
    }

    var width = 900;
    var height = 210;
    var left = 48;
    var right = 16;
    var top = 14;
    var bottom = 30;
    var plotWidth = width - left - right;
    var plotHeight = height - top - bottom;
    var maxValue = Math.max.apply(null, points.map(function (p) { return Number(p.mbps) || 0; }));
    maxValue = maxValue > 0 ? maxValue * 1.15 : 1;
    var coords = points.map(function (point, index) {
        var x = left + (points.length === 1 ? plotWidth : index * plotWidth / (points.length - 1));
        var y = top + plotHeight - ((Number(point.mbps) || 0) / maxValue) * plotHeight;
        return x.toFixed(1) + "," + y.toFixed(1);
    });
    var grid = [0, 0.5, 1].map(function (fraction) {
        var y = top + plotHeight - fraction * plotHeight;
        var label = (maxValue * fraction).toFixed(2);
        return '<line x1="' + left + '" y1="' + y + '" x2="' + (width - right) + '" y2="' + y + '" class="chart-grid"/>' +
            '<text x="' + (left - 8) + '" y="' + (y + 4) + '" text-anchor="end" class="chart-label">' + label + '</text>';
    }).join("");
    var first = points[0].bucket || "";
    var last = points[points.length - 1].bucket || "";
    chart.innerHTML = '<svg viewBox="0 0 ' + width + ' ' + height + '" role="img" aria-label="Captured network throughput over the last hour">' +
        grid + '<polyline points="' + coords.join(" ") + '" class="chart-line"/>' +
        '<text x="' + left + '" y="' + (height - 7) + '" class="chart-label">' + esc(String(first).slice(11, 16)) + '</text>' +
        '<text x="' + (width - right) + '" y="' + (height - 7) + '" text-anchor="end" class="chart-label">' + esc(String(last).slice(11, 16)) + '</text>' +
        '</svg>';
}

function loadBandwidth() {
    api("/api/bandwidth")
        .then(function (data) {
            clearError();
            if ($("bandwidthIface")) $("bandwidthIface").textContent = data.iface || "—";
            if ($("currentBandwidth")) $("currentBandwidth").textContent = Number(data.current_mbps || 0).toFixed(3) + " Mbps";
            if ($("dailyBandwidth")) $("dailyBandwidth").textContent = bytes(data.total_bytes_24h);
            if ($("dailyPackets")) $("dailyPackets").textContent = Number(data.total_packets_24h || 0).toLocaleString();
            renderBandwidthChart(data.timeline || []);

            var hosts = data.top_hosts || [];
            $("bandwidthHosts").innerHTML = hosts.map(function (item) {
                return '<tr><td class="ip">' + esc(item.ip) + '<div class="muted">' + esc(item.hostname || "Unknown") + '</div></td>' +
                    '<td class="up">' + Number(item.upload_mbps || 0).toFixed(3) + ' Mbps</td>' +
                    '<td class="down">' + Number(item.download_mbps || 0).toFixed(3) + ' Mbps</td>' +
                    '<td>' + bytes(item.total_bytes) + '</td></tr>';
            }).join("") || '<tr><td colspan="4" class="empty">No internal host traffic in the last 60 seconds</td></tr>';
        })
        .catch(err);
}

// =========================================
// Runtime capture and API performance metrics
// =========================================

function formatDuration(seconds) {
    seconds = Math.max(0, Math.floor(Number(seconds) || 0));
    var hours = Math.floor(seconds / 3600);
    var minutes = Math.floor((seconds % 3600) / 60);
    var remainder = seconds % 60;
    if (hours) return hours + "h " + minutes + "m";
    if (minutes) return minutes + "m " + remainder + "s";
    return remainder + "s";
}

function loadMetrics() {
    api("/api/metrics")
        .then(function (data) {
            var capture = data.capture || {};
            var totals = capture.totals || {};
            var apiMetrics = (data.api || {}).endpoints || {};

            $("metricCaptured").textContent =
                Number(totals.captured_packets || 0).toLocaleString();
            $("metricCapturePps").textContent =
                Number(totals.captured_pps_60s || 0).toLocaleString("en-US", { maximumFractionDigits: 1 }) + " pps";
            $("metricPersisted").textContent =
                Number(totals.persisted_packets || 0).toLocaleString();
            $("metricPersistedPps").textContent =
                Number(totals.persisted_pps_60s || 0).toLocaleString("en-US", { maximumFractionDigits: 1 }) + " pps";
            $("metricDropRate").textContent =
                Number(totals.queue_drop_rate_percent || 0).toFixed(3) + "%";
            $("metricUptime").textContent = formatDuration(capture.uptime_seconds);

            var rows = Object.keys(apiMetrics).map(function (endpoint) {
                var item = apiMetrics[endpoint];
                var statusCounts = item.status_counts || {};
                var serverErrors = Object.keys(statusCounts).reduce(function (sum, code) {
                    return Number(code) >= 500 ? sum + Number(statusCounts[code]) : sum;
                }, 0);
                return '<tr>' +
                    '<td class="ip">' + esc(endpoint) + '</td>' +
                    '<td>' + Number(item.request_count || 0).toLocaleString() + '</td>' +
                    '<td>' + Number(item.avg_ms_recent || 0).toFixed(2) + ' ms</td>' +
                    '<td>' + Number(item.p95_ms_recent || 0).toFixed(2) + ' ms</td>' +
                    '<td>' + Number(item.max_ms_recent || 0).toFixed(2) + ' ms</td>' +
                    '<td>' + serverErrors.toLocaleString() + '</td>' +
                    '</tr>';
            }).join("");

            $("apiMetrics").innerHTML = rows ||
                '<tr><td colspan="6" class="empty">No API requests measured yet</td></tr>';
        })
        .catch(err);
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
                    new Date().toLocaleTimeString("en-US", {
                        timeZone: "America/Los_Angeles",
                        hour: "numeric",
                        minute: "2-digit",
                        second: "2-digit",
                        hour12: true
                    });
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
    packetCursor = null;
    packetDirection = "next";
    packetPageIndex = 0;
    currentPacketPage = [];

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
                        <td>${esc(formatPacketTime(item.last_seen))}</td>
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
    destinationPage = 1;
    page = 0;
    sort = "captured_at";
    order = "desc";
    packetCursor = null;
    packetDirection = "next";
    packetPageIndex = 0;
    currentPacketPage = [];

    $("hostpanel").classList.add("hidden");
    $("packetpanel").classList.remove("hidden");

    $("hostcrumb").textContent = "› " + ip;
    $("hostip").textContent = ip;

    loadPackets();
    loadDestinations();
}

// =========================================
// Packet inspection
// =========================================

function loadDestinations() {
    if (!iface || !host) return;
    api("/api/host-destinations?iface=" + encodeURIComponent(iface) +
        "&ip=" + encodeURIComponent(host) + "&page=" + destinationPage)
        .then(function (data) {
            var items = data.items || [];
            var pages = Number(data.total_pages || 0);
            if ($("destinationTotalPackets")) {
                $("destinationTotalPackets").textContent =
                    Number(data.total_packets || 0).toLocaleString();
            }
            if ($("destinationCount")) {
                $("destinationCount").textContent =
                    Number(data.unique_destinations || 0).toLocaleString();
            }
            $("destinations").innerHTML = items.map(function (item) {
                return '<tr><td class="ip">' + esc(item.destination || "Unknown") +
                    '</td><td>' + Number(item.packet_count || 0).toLocaleString() +
                    '</td><td>' + esc(formatPacketTime(item.last_seen)) +
                    '</td></tr>';
            }).join("") || '<tr><td colspan="3" class="empty">No destination activity in the last 24 hours</td></tr>';

            if ($("destinationPageInfo")) {
                $("destinationPageInfo").textContent = pages
                    ? "Page " + destinationPage + " of " + pages + " · 10 per page"
                    : "No results";
            }
            if ($("destinationPrev")) $("destinationPrev").disabled = destinationPage <= 1;
            if ($("destinationNext")) $("destinationNext").disabled = !data.has_more;
        })
        .catch(err);
}

$("destinationPrev").onclick = function () {
    if (destinationPage <= 1) return;
    destinationPage--;
    loadDestinations();
};

$("destinationNext").onclick = function () {
    destinationPage++;
    loadDestinations();
};

function loadPackets() {
    if (!iface || !host) return;

    var cursorMode = sort === "captured_at";
    // Capture request state locally; handlers may change globals before fetch resolves.
    var requestCursor = packetCursor;
    var requestDirection = packetDirection;
    var query = new URLSearchParams({
        iface: iface,
        ip: host,
        sort: sort,
        order: order,
        limit: "100"
    });

    if (cursorMode) {
        if (requestCursor) {
            query.set("cursor_time", requestCursor.captured_at);
            query.set("cursor_id", String(requestCursor.id));
            query.set("direction", requestDirection);
        }
    } else {
        query.set("offset", String(page * 100));
    }

    api("/api/packets?" + query.toString())
        .then(function (data) {
            clearError();
            var packets = data.items || [];
            currentPacketPage = packets;
            total = Number(data.total) || 0;

            if (cursorMode) {
                if (requestDirection === "prev") {
                    packetPageIndex = Math.max(0, packetPageIndex - 1);
                } else if (requestCursor) {
                    packetPageIndex += 1;
                }
                packetHasMore = requestDirection === "prev"
                    ? true
                    : Boolean(data.has_more);
            } else {
                packetHasMore = Boolean(data.has_more);
            }

            $("packets").innerHTML = packets.map(function (packet) {
                var payload = packet.payload_hex || "";
                var location = [packet.city, packet.region, packet.country].filter(Boolean).join(", ");
                var network = packet.organization || "";
                if (packet.asn) network += (network ? " · " : "") + "AS" + packet.asn;
                var enrichment = [network, location, packet.reverse_dns].filter(Boolean).join(" · ") ||
                    (packet.remote_ip ? "Enrichment pending" : "No enrichment data");
                return `
                    <tr>
                        <td>${esc(formatPacketTime(packet.captured_at))}</td>
                        <td class="ip">${esc(packet.dst || "—")}</td>
                        <td>${esc(packet.dns_name || "—")}</td>
                        <td class="enrichment">${esc(enrichment)}</td>
                        <td><span class="tag">${esc(packet.transport || packet.proto || "Other")}</span></td>
                        <td>${esc((packet.src_port == null ? "—" : packet.src_port) + " → " + (packet.dst_port == null ? "—" : packet.dst_port))}</td>
                        <td>${Number(packet.length || 0).toLocaleString()} B</td>
                        <td class="payload" title="${esc(payload || "No payload captured")}">${esc(payload ? payload.slice(0, 90) : "—")}</td>
                    </tr>
                `;
            }).join("") || '<tr><td colspan="8" class="empty">No packets found</td></tr>';

            if (cursorMode) {
                $("pageinfo").textContent = "Page " + (packetPageIndex + 1) +
                    " · " + packets.length.toLocaleString() + " packets" +
                    (packetHasMore ? " · more available" : " · end of results");
                $("prev").disabled = packetPageIndex === 0 || packets.length === 0;
                $("next").disabled = !packetHasMore || packets.length === 0;
            } else {
                var pages = Math.max(1, Math.ceil(total / 100));
                $("pageinfo").textContent = total.toLocaleString() + " packets · Page " + (page + 1) + " of " + pages;
                $("prev").disabled = page === 0;
                $("next").disabled = (page + 1) * 100 >= total;
            }
        })
        .catch(err);
}
// =========================================
// Navigation
// =========================================

$("interfaces").addEventListener("click", function (event) {
    var button = event.target.closest("[data-iface]");

    if (!button) return;

    var name = button.getAttribute("data-iface");

    console.log("[Dashboard] Selected interface:", name);

    selectIface(name);
});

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
        packetCursor = null;
        packetDirection = "next";
        packetPageIndex = 0;
        loadPackets();
    };
});

// =========================================
// Pagination
// =========================================

$("prev").onclick = function () {
    if (sort === "captured_at") {
        if (packetPageIndex <= 0 || !currentPacketPage.length) return;
        packetCursor = {
            captured_at: currentPacketPage[0].captured_at,
            id: currentPacketPage[0].id
        };
        packetDirection = "prev";
        loadPackets();
        return;
    }
    page = Math.max(0, page - 1);
    loadPackets();
};

$("next").onclick = function () {
    if (sort === "captured_at") {
        if (!packetHasMore || !currentPacketPage.length) return;
        var lastPacket = currentPacketPage[currentPacketPage.length - 1];
        packetCursor = { captured_at: lastPacket.captured_at, id: lastPacket.id };
        packetDirection = "next";
        loadPackets();
        return;
    }
    if ((page + 1) * 100 >= total) return;
    page++;
    loadPackets();
};

// =========================================
// Dashboard initialization
// =========================================

function startDashboard() {
    loadInterfaces();
    loadBandwidth();
    loadMetrics();

    if (refreshTimer) {
        clearInterval(refreshTimer);
    }

    refreshTimer = setInterval(function () {
        loadInterfaces();
    }, 2000);

    setInterval(loadBandwidth, 5000);
    setInterval(loadMetrics, 5000);
}

startDashboard();
