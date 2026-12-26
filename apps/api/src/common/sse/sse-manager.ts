import type { Response } from "express";
import { SseEventType } from "@repo/contracts";
import { createScopedLogger } from "../logger/index.js";

const log = createScopedLogger("SSE");

interface SseClient {
  id: string;
  userId: string;
  res: Response;
  heartbeat: NodeJS.Timeout;
}

const MAX_SSE_CLIENTS_PER_USER = 10;

class SseManager {
  private clients = new Map<string, SseClient>();
  private counter = 0;

  addClient(userId: string, res: Response): string {
    // Evict oldest connections for this user if they exceed the cap
    const existingForUser = Array.from(this.clients.values()).filter(
      (c) => c.userId === userId,
    );
    while (existingForUser.length >= MAX_SSE_CLIENTS_PER_USER) {
      const oldest = existingForUser.shift();
      if (!oldest) break;
      try {
        oldest.res.end();
      } catch {
        // ignore close error
      }
      this.removeClient(oldest.id);
    }

    const id = `sse_${Date.now()}_${++this.counter}`;

    res.setHeader("Content-Type", "text/event-stream");
    res.setHeader("Cache-Control", "no-cache, no-transform");
    res.setHeader("Connection", "keep-alive");
    res.setHeader("X-Accel-Buffering", "no");
    res.flushHeaders?.();

    const heartbeat = setInterval(() => {
      try {
        res.write(`: ping ${Date.now()}\n\n`);
      } catch {
        this.removeClient(id);
      }
    }, 25000);

    this.clients.set(id, { id, userId, res, heartbeat });
    this.writeEvent(res, SseEventType.CONNECTED, { clientId: id, timestamp: Date.now() });

    res.on("close", () => {
      this.removeClient(id);
    });

    log.debug({ clientId: id, userId, active: this.clients.size }, "SSE client connected");
    return id;
  }

  removeClient(id: string): void {
    const client = this.clients.get(id);
    if (!client) return;
    clearInterval(client.heartbeat);
    this.clients.delete(id);
    log.debug({ clientId: id, active: this.clients.size }, "SSE client disconnected");
  }

  broadcast<T>(type: SseEventType, payload: T): void {
    for (const [id, client] of this.clients) {
      try {
        this.writeEvent(client.res, type, payload);
      } catch {
        this.removeClient(id);
      }
    }
  }

  sendToUser<T>(userId: string, type: SseEventType, payload: T): void {
    for (const [id, client] of this.clients) {
      if (client.userId !== userId) continue;
      try {
        this.writeEvent(client.res, type, payload);
      } catch {
        this.removeClient(id);
      }
    }
  }

  private writeEvent(res: Response, type: SseEventType, payload: unknown): void {
    res.write(`event: ${type}\n`);
    res.write(`data: ${JSON.stringify(payload)}\n\n`);
  }
}

export const sseManager = new SseManager();
