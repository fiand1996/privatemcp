import { useEffect, useRef, useState } from "react";
import { SseEventType } from "@repo/contracts";

type SseHandlers = Partial<Record<SseEventType, (data: unknown) => void>>;

export function useSSE(handlers: SseHandlers, enabled = true): boolean {
  const handlersRef = useRef<SseHandlers>(handlers);
  handlersRef.current = handlers;
  const [connected, setConnected] = useState(false);

  useEffect(() => {
    if (!enabled) {
      setConnected(false);
      return;
    }

    const source = new EventSource("/api/v1/events/stream", {
      withCredentials: true,
    });

    source.onopen = () => setConnected(true);
    source.onerror = () => setConnected(false);

    const eventTypes: SseEventType[] = [
      SseEventType.CONNECTED,
      SseEventType.AUDIT_LOG_CREATED,
      SseEventType.SERVER_STATUS_UPDATED,
      SseEventType.TOKEN_REVOKED,
      SseEventType.API_KEY_UPDATED,
      SseEventType.PROVIDER_UPDATED,
      SseEventType.ENDPOINT_UPDATED,
      SseEventType.JOB_UPDATED,
    ];

    const listeners = eventTypes.map((type) => {
      const listener = (evt: MessageEvent) => {
        if (type === SseEventType.CONNECTED) {
          setConnected(true);
        }
        const handler = handlersRef.current[type];
        if (!handler) return;
        try {
          handler(JSON.parse(String(evt.data)));
        } catch {
          handler(evt.data);
        }
      };
      source.addEventListener(type, listener);
      return { type, listener };
    });

    return () => {
      for (const { type, listener } of listeners) {
        source.removeEventListener(type, listener);
      }
      source.close();
      setConnected(false);
    };
  }, [enabled]);

  return connected;
}
