/**
 * Event bus: the only path that appends to the store. Live subscribers see the
 * event after it is durable (append → fsync → publish), so a client can never
 * observe state that is not in the log.
 */
import type { MeshEvent, MeshStore } from "../store/types.js";
import type { AppendEventInput } from "../store/types.js";

export type EventListener = (event: MeshEvent) => void;

export class EventBus {
  private readonly store: MeshStore;
  private readonly listeners = new Set<EventListener>();

  constructor(store: MeshStore) {
    this.store = store;
  }

  append(input: AppendEventInput): MeshEvent {
    const event = this.store.append(input);
    for (const listener of this.listeners) {
      try {
        listener(event);
      } catch {
        // A broken subscriber must never break persistence or another subscriber.
      }
    }
    return event;
  }

  subscribe(listener: EventListener): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  replay(cursor: string, limit?: number) {
    return this.store.replay(cursor, limit);
  }
}
