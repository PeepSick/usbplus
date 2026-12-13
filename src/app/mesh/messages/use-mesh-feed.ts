"use client";

/**
 * Live feed for the Messenger screen.
 *
 * Primary transport: `EventSource('/api/mesh/stream')` (the server-side bridge).
 * Fallback: poll `/api/mesh/state` every 5s, backing off 5 → 10 → 30s after a
 * failed read, and retry SSE once the daemon answers again. A failed read clears
 * the snapshot (ui.md §5: no "last known state" after a failed read), so the
 * screen shows the offline/error/authority state instead of stale rows.
 */
import { useCallback, useEffect, useRef, useState } from "react";
import { parseMeshState, type MeshStateSnapshot } from "./mesh-model";
import type { MeshInitial } from "../server-state";

function initialSnapshotOf(initial: MeshInitial | undefined): MeshStateSnapshot | null {
  if (initial === undefined || initial.kind !== "data") return null;
  return parseMeshState(initial.body);
}

function initialProblemOf(initial: MeshInitial | undefined): FeedProblem | null {
  if (initial === undefined) return null;
  if (initial.kind === "problem") {
    const state = initial.problem.state;
    return {
      status:
        state === "offline"
          ? "offline"
          : state === "empty"
            ? "empty"
            : state === "authority_missing"
              ? "authority"
              : "error",
      error: initial.problem.error,
      message: initial.problem.message,
      requestId: initial.problem.request_id || null,
    };
  }
  if (parseMeshState(initial.body) === null) {
    return {
      status: "error",
      error: "daemon_contract_mismatch",
      message: "The state response is not the usb-mesh-state/v1 shape this screen reads.",
      requestId: null,
    };
  }
  return null;
}

export type FeedStatus = "connecting" | "live" | "polling" | "offline" | "empty" | "authority" | "error";

export interface FeedProblem {
  status: "offline" | "empty" | "authority" | "error";
  error: string;
  message: string;
  requestId: string | null;
}

export interface MeshFeed {
  snapshot: MeshStateSnapshot | null;
  status: FeedStatus;
  loading: boolean;
  problem: FeedProblem | null;
  lastEventAt: number | null;
  retry: () => void;
}

interface StateSuccess {
  ok: true;
  snapshot: MeshStateSnapshot;
}

interface StateFailure {
  ok: false;
  problem: FeedProblem;
}

type StateResult = StateSuccess | StateFailure | { aborted: true };

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function toProblem(body: unknown): FeedProblem {
  const record = isRecord(body) ? body : {};
  const stateValue = record.state;
  const status: FeedProblem["status"] =
    stateValue === "offline"
      ? "offline"
      : stateValue === "empty"
        ? "empty"
        : stateValue === "authority_missing"
          ? "authority"
          : "error";
  return {
    status,
    error: typeof record.error === "string" ? record.error : "unknown_error",
    message: typeof record.message === "string" ? record.message : "",
    requestId: typeof record.request_id === "string" ? record.request_id : null,
  };
}

async function readState(signal?: AbortSignal): Promise<StateResult> {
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
    if (!response.ok) return { ok: false, problem: toProblem(body) };

    const snapshot = parseMeshState(body);
    if (snapshot === null) {
      return {
        ok: false,
        problem: {
          status: "error",
          error: "daemon_contract_mismatch",
          message: "The state response is not the usb-mesh-state/v1 shape this screen reads.",
          requestId: null,
        },
      };
    }
    return { ok: true, snapshot };
  } catch (error) {
    if ((error as { name?: string }).name === "AbortError") return { aborted: true };
    return {
      ok: false,
      problem: {
        status: "error",
        error: "network_error",
        message: "The Command Center could not reach its own state route.",
        requestId: null,
      },
    };
  }
}

function isStateMessage(event: Event): MessageEvent<string> | null {
  const candidate = event as MessageEvent<unknown>;
  return typeof candidate.data === "string" ? (candidate as MessageEvent<string>) : null;
}

export function useMeshFeed(initial?: MeshInitial): MeshFeed {
  const [snapshot, setSnapshot] = useState<MeshStateSnapshot | null>(() => initialSnapshotOf(initial));
  const [status, setStatus] = useState<FeedStatus>(() => {
    const first = initialProblemOf(initial);
    return first === null ? "connecting" : first.status;
  });
  const [loading, setLoading] = useState(
    () => initialSnapshotOf(initial) === null && initialProblemOf(initial) === null,
  );
  const [problem, setProblem] = useState<FeedProblem | null>(() => initialProblemOf(initial));
  const [lastEventAt, setLastEventAt] = useState<number | null>(null);
  const [streamToken, setStreamToken] = useState(0);

  const modeRef = useRef<"sse" | "polling">("sse");
  const lastSseFailureRef = useRef(0);
  const snapshotRef = useRef<MeshStateSnapshot | null>(null);

  const applySnapshot = useCallback((next: MeshStateSnapshot) => {
    snapshotRef.current = next;
    setSnapshot(next);
    setProblem(null);
    setLastEventAt(Date.now());
    setLoading(false);
  }, []);

  const applyProblem = useCallback((next: FeedProblem) => {
    snapshotRef.current = null;
    setSnapshot(null);
    setProblem(next);
    setStatus(next.status);
    setLoading(false);
  }, []);

  // Initial read: gives the screen a fast, honest answer even before SSE opens.
  useEffect(() => {
    const controller = new AbortController();
    void (async () => {
      const result = await readState(controller.signal);
      if ("aborted" in result) return;
      if (result.ok) applySnapshot(result.snapshot);
      else applyProblem(result.problem);
    })();
    return () => controller.abort();
  }, [applyProblem, applySnapshot]);

  // Primary transport: SSE bridge. On error (or a closed offline frame), fall
  // back to polling and let the polling loop retry SSE once the daemon is back.
  useEffect(() => {
    if (typeof EventSource === "undefined") {
      // No EventSource in this browser: the polling loop (next effect) starts
      // after this one on mount because it sees the ref already set.
      modeRef.current = "polling";
      return;
    }

    const source = new EventSource("/api/mesh/stream");

    const onState = (event: Event) => {
      const message = isStateMessage(event);
      if (message === null) return;
      let payload: unknown;
      try {
        payload = JSON.parse(message.data);
      } catch {
        return;
      }
      const next = parseMeshState(payload);
      if (next === null) return;
      modeRef.current = "sse";
      applySnapshot(next);
      setStatus("live");
    };

    const onDaemon = (event: Event) => {
      const message = isStateMessage(event);
      let payload: unknown = null;
      try {
        payload = message === null ? null : JSON.parse(message.data);
      } catch {
        payload = null;
      }
      modeRef.current = "polling";
      lastSseFailureRef.current = Date.now();
      applyProblem(toProblem(payload));
    };

    source.addEventListener("state", onState);
    source.addEventListener("daemon", onDaemon);
    source.onopen = () => {
      modeRef.current = "sse";
      setStatus((current) =>
        current === "offline" || current === "authority" || current === "error" ? current : "live",
      );
    };
    source.onerror = () => {
      source.close();
      modeRef.current = "polling";
      lastSseFailureRef.current = Date.now();
      setStatus((current) =>
        current === "offline" || current === "authority" || current === "error" ? current : "polling",
      );
    };

    return () => {
      source.removeEventListener("state", onState);
      source.removeEventListener("daemon", onDaemon);
      source.close();
    };
  }, [applyProblem, applySnapshot, streamToken]);

  // Fallback: poll state every 5s, back off on a failed read, and re-attempt SSE
  // after the daemon answers again. Hidden tabs pause; visibility resumes work.
  useEffect(() => {
    if (modeRef.current !== "polling") return;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    let failures = 0;

    const run = async () => {
      if (cancelled) return;
      if (typeof document !== "undefined" && document.visibilityState === "hidden") {
        timer = setTimeout(run, 1000);
        return;
      }
      const result = await readState();
      if (cancelled) return;

      if ("ok" in result && result.ok) {
        applySnapshot(result.snapshot);
        setStatus("polling");
        failures = 0;
        if (Date.now() - lastSseFailureRef.current > 15_000) {
          setStreamToken((token) => token + 1);
        }
      } else if ("problem" in result) {
        applyProblem(result.problem);
        failures = result.problem.status === "offline" ? 0 : failures + 1;
      }

      const delay = failures === 0 ? 5000 : failures === 1 ? 10_000 : 30_000;
      timer = setTimeout(run, delay);
    };

    void run();
    return () => {
      cancelled = true;
      if (timer !== null) clearTimeout(timer);
    };
  }, [applyProblem, applySnapshot, status]);

  const retry = useCallback(() => {
    setStatus("connecting");
    setProblem(null);
    if (snapshotRef.current === null) setLoading(true);
    void (async () => {
      const result = await readState();
      if ("ok" in result && result.ok) applySnapshot(result.snapshot);
      else if ("problem" in result) applyProblem(result.problem);
      modeRef.current = "sse";
      lastSseFailureRef.current = 0;
      setStreamToken((token) => token + 1);
    })();
  }, [applyProblem, applySnapshot]);

  return { snapshot, status, loading, problem, lastEventAt, retry };
}
