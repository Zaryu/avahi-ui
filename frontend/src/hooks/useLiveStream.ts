import { useEffect, useState } from "react";
import type { StreamEvent } from "../api/types";

export function useLiveStream(enabled = true) {
  const [events, setEvents] = useState<StreamEvent[]>([]);
  const [paused, setPaused] = useState(false);
  const [connected, setConnected] = useState(false);

  useEffect(() => {
    if (!enabled || typeof EventSource === "undefined") {
      return;
    }
    const source = new EventSource("/api/v1/stream", { withCredentials: true });

    const pushEvent = (raw: string) => {
      if (paused) return;
      try {
        const parsed = JSON.parse(raw) as StreamEvent;
        setEvents((prev) => [parsed, ...prev].slice(0, 60));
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
  }, [enabled, paused]);

  return {
    events,
    paused,
    setPaused,
    connected,
    clear: () => setEvents([]),
  };
}
