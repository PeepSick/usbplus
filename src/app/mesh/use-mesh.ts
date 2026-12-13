"use client";

/**
 * Live state for the Command Center screens (ui.md §4).
 *
 * The server renders the first paint from `loadMeshInitial()`, so an offline
 * daemon is visible without JavaScript. This hook takes over on the client:
 * `EventSource('/api/mesh/stream')` is primary, the 5s polling fallback backs
 * off 5 → 10 → 30s, and a failed read clears the snapshot (no "last known
 * state"). A `reset`/daemon event or a timeout discards pending state; the
 * snapshot always wins.
 */
import { useCallback, useEffect, useRef, useState } from "react";
import { parseMeshState, type MeshProblem, type MeshSnapshot } from "./model";
import type { MeshInitial } from "./server-state";

export type FeedStatus =
  | "connecting"
  | "live"
  | "polling"
  | "offline"
  | "empty"
  | "authority"
  | "error";

export interface MeshFeed {
  snapshot: MeshSnapshot | null;
  problem: MeshProblem | null;
  status: FeedStatus;
  loading: boolean;
  lastEventAt: number | null;
  retry: () => void;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function problemFromBody(body: unknown): MeshProblem {
  const record = isRecord(body) ? body : {};
  const state = record.state;
  return {
    state:
      state === "offline"
        ? "offline"
        : state === "empty"
          ? "empty"
          : state === "authority_missing"
            ? "authority_missing"
            : "error",
    error: typeof record.error === "string" ? record.error : "unknown_error",
    message: typeof record.message === "string" ? record.message : "",
    request_id: typeof record.request_id === "string" ? record.request_id : "",
  };
}

function problemStatus(problem: MeshProblem): FeedStatus {
  switch (problem.state) {
    case "offline":
      return "offline";
    case "empty":
      return "empty";
    case "authority_missing":
      return "authority";
    default:
      return "error";
  }
}

type LoadResult =
  | { kind: "data"; snapshot: MeshSnapshot }
  | { kind: "problem"; problem: MeshProblem }
  | { kind: "aborted" };

async function loadState(signal?: AbortSignal): Promise<LoadResult> {
  try {
    const response = await fetch("/api/mesh/state", {
      cache: "no-store",
      headers: { accept: "application/json" },
      signal,
    });
    let body: unknown = null;
    try {
      body = await response.json();
    } catch {
      body = null;
    }
    if (!response.ok) return { kind: "problem", problem: problemFromBody(body) };
    const snapshot = parseMeshState(body);
    if (snapshot === null) {
      return {
        kind: "problem",
        problem: {
          state: "error",
          error: "daemon_contract_mismatch",
          message: "The state response is not the usb-mesh-state/v1 shape this screen reads.",
          request_id: "",
        },
      };
    }
    return { kind: "data", snapshot };
  } catch (error) {
    if ((error as { name?: string }).name === "AbortError") return { kind: "aborted" };
    return {
      kind: "problem",
      problem: {
        state: "error",
        error: "network_error",
        message: "The Command Center could not reach its own state route.",
        request_id: "",
      },
    };
  }
}

function initialSnapshot(initial: MeshInitial): MeshSnapshot | null {
  return initial.kind === "data" ? parseMeshState(initial.body) : null;
}

function initialProblem(initial: MeshInitial): MeshProblem | null {
  if (initial.kind === "problem") return initial.problem;
  const parsed = parseMeshState(initial.body);
  if (parsed !== null) return null;
  return {
    state: "error",
    error: "daemon_contract_mismatch",
    message: "The state response is not the usb-mesh-state/v1 shape this screen reads.",
    request_id: "",
  };
}

export function useMeshFeed(initial: MeshInitial): MeshFeed {
  const [snapshot, setSnapshot] = useState<MeshSnapshot | null>(() => initialSnapshot(initial));
  const [problem, setProblem] = useState<MeshProblem | null>(() => initialProblem(initial));
  const [status, setStatus] = useState<FeedStatus>(() => {
    const first = initialProblem(initial);
    return first !== null ? problemStatus(first) : "connecting";
  });
  const [loading, setLoading] = useState(initial.kind !== "data");
  const [lastEventAt, setLastEventAt] = useState<number | null>(null);
  const [streamToken, setStreamToken] = useState(0);
  const [polling, setPolling] = useState(false);
  const lastSseFailureRef = useRef(0);
  const snapshotRef = useRef<MeshSnapshot | null>(snapshot);

  const applySnapshot = useCallback((next: MeshSnapshot) => {
    snapshotRef.current = next;
    setSnapshot(next);
    setProblem(null);
    setLoading(false);
    setLastEventAt(Date.now());
  }, []);

  const applyProblem = useCallback((next: MeshProblem) => {
    snapshotRef.current = null;
    setSnapshot(null);
    setProblem(next);
    setStatus(problemStatus(next));
    setLoading(false);
  }, []);

  const retry = useCallback(() => {
    setStatus("connecting");
    setProblem(null);
    setLoading(true);
    void (async () => {
      const result = await loadState();
      if (result.kind === "data") {
        applySnapshot(result.snapshot);
        setStatus("connecting");
      } else if (result.kind === "problem") {
        applyProblem(result.problem);
        return;
      }
      setPolling(false);
      lastSseFailureRef.current = 0;
      setStreamToken((token) => token + 1);
    })();
  }, [applyProblem, applySnapshot]);

  // Primary transport: the server-side SSE bridge.
  useEffect(() => {
    if (typeof EventSource === "undefined") {
      const timer = setTimeout(() => setPolling(true), 0);
      return () => clearTimeout(timer);
    }
    const source = new EventSource("/api/mesh/stream");

    const onState = (event: Event) => {
      const data = (event as MessageEvent<unknown>).data;
      if (typeof data !== "string") return;
      let payload: unknown;
      try {
        payload = JSON.parse(data);
      } catch {
        return;
      }
      const next = parseMeshState(payload);
      if (next === null) return;
      applySnapshot(next);
      setStatus("live");
      setPolling(false);
    };

    const onDaemon = (event: Event) => {
      const data = (event as MessageEvent<unknown>).data;
      let payload: unknown = null;
      if (typeof data === "string") {
        try {
          payload = JSON.parse(data);
        } catch {
          payload = null;
        }
      }
      lastSseFailureRef.current = Date.now();
      applyProblem(problemFromBody(payload));
      setPolling(true);
      source.close();
    };

    source.addEventListener("state", onState);
    source.addEventListener("daemon", onDaemon);
    source.onopen = () => {
      setStatus((current) => (current === "live" ? current : "live"));
    };
    source.onerror = () => {
      source.close();
      lastSseFailureRef.current = Date.now();
      setStatus((current) =>
        current === "offline" || current === "empty" || current === "authority" || current === "error"
          ? current
          : "polling",
      );
      setPolling(true);
    };

    return () => {
      source.removeEventListener("state", onState);
      source.removeEventListener("daemon", onDaemon);
      source.close();
    };
  }, [applyProblem, applySnapshot, streamToken]);

  // Fallback: poll state, back off on repeated failures, then retry SSE once the
  // daemon answers again. Hidden tabs pause; visibility resumes work.
  useEffect(() => {
    if (!polling) return;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    let failures = 0;

    const run = async () => {
      if (cancelled) return;
      if (typeof document !== "undefined" && document.visibilityState === "hidden") {
        timer = setTimeout(run, 1000);
        return;
      }
      const result = await loadState();
      if (cancelled) return;
      if (result.kind === "data") {
        applySnapshot(result.snapshot);
        setStatus("polling");
        setPolling(false);
        if (Date.now() - lastSseFailureRef.current > 15_000) {
          setStreamToken((token) => token + 1);
        }
        return;
      }
      if (result.kind === "problem") {
        applyProblem(result.problem);
        failures += 1;
      }
      const delay = failures <= 1 ? 5000 : failures === 2 ? 10_000 : 30_000;
      timer = setTimeout(run, delay);
    };

    void run();
    return () => {
      cancelled = true;
      if (timer !== null) clearTimeout(timer);
    };
  }, [applyProblem, applySnapshot, polling]);

  return { snapshot, problem, status, loading, lastEventAt, retry };
}

/** Shared POST helper: every operator mutation goes through `/api/mesh/command`. */
export interface CommandOutcome {
  ok: boolean;
  status: number;
  body: unknown;
  error: string | null;
  message: string;
  requestId: string | null;
  auditHead: string | null;
}

export async function postMeshCommand(
  command: string,
  params: Record<string, unknown>,
): Promise<CommandOutcome> {
  try {
    const response = await fetch("/api/mesh/command", {
      method: "POST",
      cache: "no-store",
      headers: {
        "content-type": "application/json",
        "x-usb-mesh-command": "1",
      },
      body: JSON.stringify({ command, params }),
    });
    let body: unknown = null;
    try {
      body = await response.json();
    } catch {
      body = null;
    }
    const record = isRecord(body) ? body : {};
    const audit = isRecord(record.audit) ? record.audit : null;
    return {
      ok: response.ok && record.ok === true,
      status: response.status,
      body,
      error: typeof record.error === "string" ? record.error : null,
      message: typeof record.message === "string" ? record.message : "",
      requestId: typeof record.request_id === "string" ? record.request_id : null,
      auditHead:
        audit !== null && typeof audit.last_hash === "string"
          ? `sha256:${audit.last_hash.replace(/^sha256:/, "").slice(0, 12)}…`
          : null,
    };
  } catch {
    return {
      ok: false,
      status: 0,
      body: null,
      error: "network_error",
      message: "The Command Center could not reach its own command route.",
      requestId: null,
      auditHead: null,
    };
  }
}
