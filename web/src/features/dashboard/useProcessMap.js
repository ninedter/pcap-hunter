// @ts-check
import { useEffect, useState } from "react";
import { responseJson } from "../../workbench.js";

/** @typedef {import("../../generated/ui-api").components["schemas"]["UiProcessDestinations"]} ProcessDestinations */
export function useProcessMap(scope, protocol) {
  const analysisId = scope?.analysisId;
  const instanceKey = scope?.instanceKey;
  const snapshotId = scope?.snapshotId;
  const requestKey = JSON.stringify([analysisId, snapshotId, instanceKey, protocol]);
  const [result, setResult] = useState(/** @type {{key: string, data?: ProcessDestinations, error?: boolean} | null} */ (null));
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    if (!analysisId || !instanceKey || !snapshotId) return;
    const controller = new AbortController();
    const params = new URLSearchParams({ instance_key: instanceKey, snapshot_id: snapshotId });
    if (protocol !== "All") params.set("protocol", protocol);
    setResult(null);
    fetch(`/api/ui/analyses/${encodeURIComponent(analysisId)}/process-destinations?${params}`, {
      cache: "no-store", signal: controller.signal,
    }).then(responseJson).then(data => {
      if (controller.signal.aborted) return;
      setResult({ key: requestKey, data });
    }).catch(() => { if (!controller.signal.aborted) setResult({ key: requestKey, error: true }); });
    return () => controller.abort();
  }, [analysisId, instanceKey, snapshotId, protocol, requestKey, attempt]);
  const current = result?.key === requestKey ? result : null;
  return { data: current?.data, error: current?.error, retry: () => setAttempt(n => n + 1) };
}
