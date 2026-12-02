/**
 * A real `ws` server running tRPC's own WebSocket connection handler, and a
 * real `ws` client that speaks tRPC's JSON-RPC messages, for the WebSocket
 * tests. The client sets the upgrade's headers (`Origin`, `Cookie`,
 * `Sec-Fetch-Site`) as a browser would, and records the upgrade response.
 */
import { once } from 'node:events';
import type { IncomingMessage } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { AnyRouter } from '@trpc/server';
import { getWSConnectionHandler, type CreateWSSContextFnOptions } from '@trpc/server/adapters/ws';
import { WebSocket, WebSocketServer } from 'ws';

/** One message tRPC sent for a call (or `id: null` for a connection error). */
export interface WsMessage {
  readonly id: number | string | null;
  readonly result?: { readonly type: string; readonly data?: unknown };
  readonly error?: { readonly message: string; readonly data?: { readonly code?: string } };
}

export class WsClient {
  readonly messages: WsMessage[] = [];
  readonly closed: Promise<void>;
  private nextId = 1;
  private readonly waiters: (() => void)[] = [];

  /** The upgrade response, set once the server accepted the handshake. */
  upgrade: IncomingMessage | undefined;

  // Listens from the start: a refusal can arrive in the same chunk as the handshake.
  constructor(readonly socket: WebSocket) {
    socket.once('upgrade', (response: IncomingMessage) => {
      this.upgrade = response;
    });

    socket.on('message', (data: Buffer) => {
      this.messages.push(JSON.parse(data.toString()) as WsMessage);
      this.wake();
    });

    this.closed = new Promise((resolve) =>
      socket.once('close', () => {
        resolve();
        this.wake();
      }),
    );
  }

  private wake(): void {
    for (const wake of this.waiters.splice(0)) wake();
  }

  get isOpen(): boolean {
    return this.socket.readyState === WebSocket.OPEN;
  }

  /**
   * Resolves once a message matching `match` has arrived (or already had);
   * rejects when the socket closes first, with what it was sent.
   */
  async waitFor(match: (message: WsMessage) => boolean): Promise<WsMessage> {
    for (;;) {
      const found = this.messages.find(match);

      if (found) return found;

      if (this.socket.readyState === WebSocket.CLOSED) {
        throw new Error(`the socket closed, after: ${JSON.stringify(this.messages)}`);
      }

      await new Promise<void>((resolve) => this.waiters.push(resolve));
    }
  }

  private send(method: string, path: string, input?: unknown): number {
    const id = this.nextId++;

    this.socket.send(JSON.stringify({ id, method, params: { path, input } }));

    return id;
  }

  /** A query or a mutation on this connection, answered with its one message. */
  async call(method: 'query' | 'mutation', path: string, input?: unknown): Promise<WsMessage> {
    const id = this.send(method, path, input);

    return this.waitFor((message) => message.id === id);
  }

  /** Starts a subscription; its messages arrive under the returned id. */
  subscribe(path: string, input?: unknown): number {
    return this.send('subscription', path, input);
  }

  /** The messages that arrived for one call, in order. */
  of(id: number): WsMessage[] {
    return this.messages.filter((message) => message.id === id);
  }
}

/** Serves `router` on a real WebSocket server on 127.0.0.1, through `getWSConnectionHandler`. */
export async function serveWs<TRouter extends AnyRouter>(setup: {
  readonly router: TRouter;
  readonly createContext: (opts: CreateWSSContextFnOptions) => Promise<object>;
}) {
  const wss = new WebSocketServer({ port: 0, host: '127.0.0.1' });

  await once(wss, 'listening');

  const errors: unknown[] = [];

  wss.on(
    'connection',
    getWSConnectionHandler({
      wss,
      router: setup.router,
      createContext: setup.createContext,
      onError: ({ error }) => errors.push(error.cause ?? error),
    } as Parameters<typeof getWSConnectionHandler<TRouter>>[0]),
  );

  const url = `ws://127.0.0.1:${(wss.address() as AddressInfo).port}/trpc`;
  const clients: WsClient[] = [];

  /** Opens a connection with these upgrade headers; resolves once tRPC has it open. */
  const open = async (headers: Record<string, string> = {}): Promise<WsClient> => {
    const client = new WsClient(new WebSocket(url, { headers }));

    clients.push(client);
    await once(client.socket, 'open');

    return client;
  };

  const close = async (): Promise<void> => {
    for (const client of clients) client.socket.terminate();

    await new Promise<void>((resolve) => wss.close(() => resolve()));
  };

  return { url, errors, open, close };
}
