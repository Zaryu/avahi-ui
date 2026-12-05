import { useEffect, useRef, useState } from "react";
import type { StreamEvent } from "../api/types";

function getStreamEventKey(ev: StreamEvent): string {
  if (ev.kind === "rule_decision") {
    return [
      "rule_decision",
      ev.action || "",
      ev.rule_name || "",
      ev.src_interface || "",
      (ev.dst_interfaces || []).join(","),
      ev.service_type || "",
      ev.record_name || "",
      ev.record_type || "",
    ].join("|");
  }
  return [
    "mdns_event",
    ev.event_type || "",
    ev.interface || "",
    ev.service_type || "",
    ev.instance_name || "",
    ev.record_name || "",
  ].join("|");
}

export function mergeStreamEvent(
  prev: StreamEvent[],
  incoming: StreamEvent,
  windowMs = 5000
): StreamEvent[] {
  const key = getStreamEventKey(incoming);
  const incomingMs = Date.parse(incoming.timestamp);
  const matchIdx = prev.findIndex((existing) => {
    if (getStreamEventKey(existing) !== key) return false;
    const existingMs = Date.parse(existing.timestamp);
    if (Number.isNaN(incomingMs) || Number.isNaN(existingMs)) {
      return existing.timestamp === incoming.timestamp;
    }
    return Math.abs(incomingMs - existingMs) <= windowMs;
  });

  if (matchIdx >= 0) {
    const existing = prev[matchIdx];
    const merged: StreamEvent = {
      ...existing,
      ...incoming,
      repeat_count: (existing.repeat_count ?? 1) + (incoming.repeat_count ?? 1),
    };
    const next = [...prev];
    next.splice(matchIdx, 1);
    return [merged, ...next].slice(0, 60);
  }

  return [{ ...incoming, repeat_count: incoming.repeat_count ?? 1 }, ...prev].slice(0, 60);
}

export function useLiveStream(enabled = true) {
  const [events, setEvents] = useState<StreamEvent[]>([]);
  const [paused, setPaused] = useState(false);
  const [connected, setConnected] = useState(false);
  const pausedRef = useRef(false);

  useEffect(() => {
    pausedRef.current = paused;
  }, [paused]);

  useEffect(() => {
    if (!enabled || typeof EventSource === "undefined") {
      return;
    }
    const source = new EventSource("/api/v1/stream", { withCredentials: true });

    const pushEvent = (raw: string) => {
      if (pausedRef.current) return;
      try {
        const parsed = JSON.parse(raw) as StreamEvent;
        setEvents((prev) => mergeStreamEvent(prev, parsed));
      } catch {
        // ignore invalid json
      }
    };

    source.addEventListener("connected", () => setConnected(true));
    source.addEventListener("mdns_event", (ev) => pushEvent((ev as MessageEvent).data));
    source.addEventListener("rule_decision", (ev) => pushEvent((ev as MessageEvent).data));
    source.onerror = () => setConnected(false);

    return () => {
      source.close();
      setConnected(false);
    };
  }, [enabled]);

  return {
    events,
    paused,
    setPaused,
    connected,
    clear: () => setEvents([]),
  };
}
