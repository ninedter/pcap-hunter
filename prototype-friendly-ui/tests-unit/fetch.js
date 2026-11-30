import { vi } from "vitest";

export function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

/**
 * Mock fetch at the network boundary. Bootstrap and the idle job list are
 * answered from the fixture; `extra` handles the calls a test cares about.
 */
export function installWorkbenchFetch(bootstrap, extra) {
  const calls = [];
  const fetchMock = vi.fn(async (input, init = {}) => {
    const url = typeof input === "string" ? input : String(input?.url || input);
    const method = String(init.method || "GET").toUpperCase();
    const call = { url, method, init, body: init.body ?? null };
    calls.push(call);
    if (init.signal?.aborted) throw new DOMException("The operation was aborted.", "AbortError");
    if (extra) {
      const handled = await extra(call);
      if (handled) return handled;
    }
    const path = new URL(url, "http://127.0.0.1").pathname;
    if (method === "GET" && path === "/api/ui/bootstrap") return jsonResponse(bootstrap);
    if (method === "GET" && path === "/api/ui/jobs") return jsonResponse({ jobs: [] });
    return jsonResponse({ detail: "not_found" }, 404);
  });
  vi.stubGlobal("fetch", fetchMock);
  return { fetchMock, calls };
}
