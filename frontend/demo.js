"use strict";

(() => {
    const byId = id => document.getElementById(id);

    let apiKey = "";
    let poll = null;
    let busy = false;
    let epoch = 0;

    function message(id, value) {
        byId(id).textContent = value;
    }

    async function request(path, options = {}) {
        const response = await fetch(path, {
            ...options,
            cache: "no-store",
            credentials: "omit",
            headers: {
                "X-API-Key": apiKey,
                ...(options.headers || {})
            }
        });

        if (!response.ok) {
            throw new Error("HTTP " + response.status);
        }

        return response.json();
    }

    function render(data) {
        if (data.classification !== "SYNTHETIC_LABORATORY") {
            throw new Error("Invalid runtime classification");
        }

        message("component-count", data.component_count);
        message("formation-count", data.formation_count);
        message("layer-count", data.layer_count);
        message("scenario-status", data.status);

        byId("start").disabled = busy || data.status !== "READY";
        byId("refresh").disabled = false;
        byId("reset").disabled = busy || data.status === "RUNNING";
        byId("history").disabled = false;

        message("session-id", data.session_id || "");

        const timeline = byId("timeline");
        timeline.replaceChildren();

        for (const event of data.events || []) {
            const item = document.createElement("li");
            item.textContent =
                event.sequence + " | " +
                event.stage + " | " +
                event.observed_at + " | " +
                (event.elapsed_ns / 1000000).toFixed(3) + " ms";
            timeline.appendChild(item);
        }

        message(
            "execution-time",
            data.result && data.result.total_execution_ns !== undefined
                ? (data.result.total_execution_ns / 1000000)
                    .toFixed(3) + " ms total scenario execution"
                : "No completed scenario."
        );

        const table = byId("components");
        table.replaceChildren();

        for (const component of data.components) {
            const row = document.createElement("tr");

            const values = [
                component.component_id,
                component.formation,
                component.layer_id,
                component.role,
                component.status,
                component.config_verified ? "Yes" : "No"
            ];

            for (const value of values) {
                const cell = document.createElement("td");
                cell.textContent = String(value);

                if (value === "healthy") {
                    cell.className = "success";
                } else if (
                    ["compromised", "fenced", "unavailable"]
                    .includes(value)
                ) {
                    cell.className = "danger";
                }

                row.appendChild(cell);
            }

            table.appendChild(row);
        }

        const result = data.result;
        const summary = byId("result-summary");
        summary.replaceChildren();

        if (!result) {
            summary.textContent = "No completed scenario.";
            message("result-data", "");
            return;
        }

        function line(label, value, style) {
            const paragraph = document.createElement("p");
            paragraph.textContent = label + ": " + String(value);
            if (style) paragraph.className = style;
            summary.appendChild(paragraph);
        }

        line(
            "Outcome",
            result.laboratory_state || result.outcome,
            data.status === "COMPLETED" ? "success" : "warning"
        );

        if (result.total_categories !== undefined) {
            line(
                "Authenticated assessment",
                result.passed_categories + "/" +
                result.total_categories
            );
        }

        if (result.laboratory_resource_status !== undefined) {
            line(
                "Simulated resource",
                result.laboratory_resource_status + " / " +
                result.laboratory_resource_role,
                result.laboratory_reintegration_validated
                    ? "success" : "danger"
            );
        }

        if (result.active_strategy !== undefined) {
            line("Previous strategy", result.previous_strategy);
            line("Active strategy", result.active_strategy);
            line("Target strategy", result.target_strategy);
        } else {
            line(
                "Durable component state",
                result.durable_component_status ||
                result.affected_status,
                "warning"
            );
        }

        line("Operational trust restoration", "NOT AUTHORIZED");
        line("Operational execution", "NOT AUTHORIZED");

        message("result-data", JSON.stringify(result, null, 2));
    }

    async function refresh() {
        if (!apiKey) return;

        const generation = epoch;

        try {
            const data = await request("/api/v1/demo/state");

            if (generation !== epoch) return;

            render(data);
            message("connection-status", "Connected");
        } catch (error) {
            if (generation !== epoch) return;

            disconnect();
            message("connection-status", error.message);
        }
    }

    function disconnect() {
        epoch += 1;
        apiKey = "";

        if (poll !== null) clearInterval(poll);

        poll = null;
        byId("api-key").value = "";
        byId("start").disabled = true;
        byId("refresh").disabled = true;
        byId("reset").disabled = true;
        byId("history").disabled = true;
        byId("timeline").replaceChildren();
        message("history-data", "");
        message("session-id", "");
        message("execution-time", "Disconnected");
        byId("components").replaceChildren();
        byId("result-summary").textContent = "Disconnected";
        message("result-data", "");
        message("connection-status", "Disconnected");
        message("scenario-status", "Awaiting connection.");
        message("component-count", "--");
        message("formation-count", "--");
        message("layer-count", "--");
    }

    byId("connect").addEventListener("click", async () => {
        const supplied = byId("api-key").value.trim();

        disconnect();
        apiKey = supplied;

        if (!apiKey) return;

        await refresh();

        if (apiKey) {
            poll = setInterval(refresh, 1000);
        }
    });

    byId("disconnect").addEventListener("click", disconnect);
    byId("refresh").addEventListener("click", refresh);

    byId("start").addEventListener("click", async () => {
        if (!apiKey || busy) return;

        const generation = epoch;

        busy = true;
        byId("start").disabled = true;
        message("scenario-status", "Running laboratory scenario...");

        try {
            const data = await request("/api/v1/demo/start", {
                method: "POST",
                headers: {"Content-Type": "application/json"},
                body: JSON.stringify({
                    formation: byId("formation").value,
                    scenario: byId("scenario").value
                })
            });

            if (generation === epoch) render(data);

        } catch (error) {
            if (generation === epoch) {
                message("scenario-status", error.message);
            }

        } finally {
            busy = false;
            await refresh();
        }
    });

    byId("reset").addEventListener("click", async () => {
        if (!apiKey || busy) return;

        busy = true;
        byId("start").disabled = true;
        byId("reset").disabled = true;

        const generation = epoch;

        try {
            const data = await request("/api/v1/demo/reset", {
                method: "POST",
                headers: {"Content-Type": "application/json"},
                body: "{}"
            });

            if (generation === epoch) render(data);

        } catch (error) {
            if (generation === epoch) {
                message("scenario-status", error.message);
            }

        } finally {
            busy = false;
            await refresh();
        }
    });

    byId("history").addEventListener("click", async () => {
        if (!apiKey) return;

        const generation = epoch;

        try {
            const data = await request("/api/v1/demo/history");

            if (generation === epoch) {
                message("history-data", JSON.stringify(data, null, 2));
            }

        } catch (error) {
            if (generation === epoch) {
                message("history-data", error.message);
            }
        }
    });

    window.addEventListener("pagehide", disconnect);
})();
