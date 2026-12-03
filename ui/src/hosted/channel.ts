import { ed25519 } from "@noble/curves/ed25519.js";
import { concatBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { Handshake, type Transport } from "@tinfoilsh/noise";
import { OwnerError, type Shell, type ShellHandlers } from "../owner";
import { fromBase64, toBase64 } from "./contract";

const PROTOCOL = "Noise_NK_25519_ChaChaPoly_BLAKE2s";
const SESSION_CONTEXT = "tinfoil owner session v1\0";
// A frame is a flag byte, then data filling the rest of one Noise message.
const FRAME_BYTES = 65518,
  FRAME_MORE = 0,
  FRAME_LAST = 1;
const SHELL_INPUT_BYTES = 16384;
const SHELL_TICK_MS = 20,
  SHELL_TICK_FUZZ = 0.1,
  SHELL_INTERACTIVE_BYTES = 256,
  CHAFF_MIN_MS = 1024,
  CHAFF_RANGE_MS = 2048;
// The size of one keystroke and of its echo: "chaff" is as long as "input", "ignore" as "output".
const CHAFF = JSON.stringify({ chaff: toBase64(new Uint8Array(1)) });
const uniform = (below: number) =>
  (crypto.getRandomValues(new Uint32Array(1))[0] / 2 ** 32) * below;
const decoder = new TextDecoder();

/** An authenticated owner socket that carries whole messages. */
export type OwnerChannel = {
  send(message: Uint8Array): void;
  receive(): Promise<Uint8Array>;
  close(): void;
};
export type OwnerRpc = (
  method: "GET" | "POST",
  path: string,
  body: unknown,
  generation: number,
  signal?: AbortSignal,
) => Promise<unknown>;

/** An NK handshake to an attested key, then a hello signed by the owner over its hash. */
export type Session = {
  serverKey: Uint8Array;
  prologue: string;
  seed: Uint8Array;
  hello: object;
};

// Runs each session's handshake in turn over one WebSocket. The last carries the
// channel, so a relay session can tunnel the next through the server it reaches.
export async function openChannel(
  url: string,
  sessions: Session[],
  signal?: AbortSignal,
  protocols?: string[],
): Promise<OwnerChannel> {
  signal?.throwIfAborted();
  const socket = new WebSocket(url, protocols);
  socket.binaryType = "arraybuffer";
  signal?.addEventListener("abort", () => socket.close(), { once: true });
  let reason = "The owner connection closed.",
    transport!: Transport;
  // Closing keeps queued messages readable, so a final message is not lost.
  const inbox = new ReadableStream<ArrayBuffer>({
    start(queue) {
      socket.onmessage = ({ data }) => queue.enqueue(data);
      socket.onclose = (event) => {
        reason = event.reason || reason;
        queue.close();
      };
    },
  }).getReader();
  const next = async () => {
    const { done, value } = await inbox.read();
    if (done) throw new Error(reason);
    return new Uint8Array(value);
  };
  const send = (message: Uint8Array) => {
    if (socket.readyState !== WebSocket.OPEN) throw new Error(reason);
    for (let at = 0; ; at += FRAME_BYTES) {
      const last = at + FRAME_BYTES >= message.length;
      const flag = Uint8Array.of(last ? FRAME_LAST : FRAME_MORE);
      const data = message.subarray(at, at + FRAME_BYTES);
      socket.send(transport.writeMessage(concatBytes(flag, data)));
      if (last) return;
    }
  };
  await new Promise((resolve, reject) => {
    socket.onopen = resolve;
    socket.onerror = () => reject(new Error(reason));
  });
  for (const { serverKey, prologue, seed, hello } of sessions) {
    const handshake = Handshake.initiator({
      protocol: PROTOCOL,
      prologue: utf8ToBytes(prologue),
      remoteStaticPublicKey: serverKey,
    });
    socket.send(handshake.writeMessage());
    handshake.readMessage(await next());
    transport = handshake.intoTransport();
    const signed = concatBytes(
      utf8ToBytes(SESSION_CONTEXT),
      transport.handshakeHash,
    );
    const signature = toBase64(ed25519.sign(signed, seed));
    send(utf8ToBytes(JSON.stringify({ signature, ...hello })));
  }
  return {
    send,
    async receive() {
      const parts: Uint8Array[] = [];
      for (;;) {
        const frame = transport.readMessage(await next());
        if (frame[0] !== FRAME_LAST && frame[0] !== FRAME_MORE)
          throw new Error("The owner connection sent a malformed message.");
        parts.push(frame.subarray(1));
        if (frame[0] === FRAME_LAST) return concatBytes(...parts);
      }
    },
    close: () => socket.close(),
  };
}

type Reply = { id: number; status: number; body: string; etag?: string };

// Owner RPC over a channel opened on first use. Replies arrive by id in any order. A
// dropped socket fails its calls as outcome unknown, and the next call reconnects. A
// failed open refreshes attestation and retries once, since a new boot has a new key.
export function rpcChannel(
  open: () => Promise<OwnerChannel>,
  refresh: () => Promise<unknown>,
  changed?: (kind: string) => void,
): OwnerRpc {
  let current: ReturnType<typeof connect> | undefined;
  // As over HTTP, an unchanged GET comes back empty as a 304, so the last reply of each is kept with its ETag until a write.
  const cache = new Map<string, { etag: string; value: unknown }>();
  async function connect() {
    const channel = await open().catch(async () => (await refresh(), open()));
    const pending = new Map<number, (reply: Reply | Error) => void>();
    let ids = 0;
    void (async () => {
      for (;;) {
        const reply: Reply | { changed: string } = JSON.parse(
          decoder.decode(await channel.receive()),
        );
        if ("changed" in reply) {
          changed?.(reply.changed);
          continue;
        }
        pending.get(reply.id)?.(reply);
        pending.delete(reply.id);
      }
    })().catch((cause) => {
      current = undefined;
      // A closed socket hears no more changes, so the next read reconnects it.
      changed?.("view");
      const unknown = new Error(
        `The owner connection closed, so the outcome is unknown: ${cause.message}`,
      );
      for (const settle of pending.values()) settle(unknown);
    });
    return (call: object, signal?: AbortSignal) =>
      new Promise<Reply>((resolve, reject) => {
        const id = ids++;
        pending.set(id, (reply) =>
          reply instanceof Error ? reject(reply) : resolve(reply),
        );
        signal?.addEventListener(
          "abort",
          () => (pending.delete(id), reject(signal.reason)),
          { once: true },
        );
        channel.send(utf8ToBytes(JSON.stringify({ id, ...call })));
      });
  }
  return async (method, path, body, generation, signal) => {
    signal?.throwIfAborted();
    const send = await (current ??= connect().catch((cause) => {
      current = undefined;
      throw cause;
    }));
    const encoded = method === "GET" ? "" : JSON.stringify(body);
    const known = method === "GET" && cache.get(path);
    if (method !== "GET") cache.clear();
    const reply = await send(
      {
        method,
        path,
        generation,
        body: toBase64(utf8ToBytes(encoded)),
        ...(known && { etag: known.etag }),
      },
      signal,
    );
    if (reply.status === 304 && known) return known.value;
    const text = decoder.decode(fromBase64(reply.body ?? ""));
    if (reply.status >= 400)
      throw new OwnerError(
        text.trim() || `Request failed (${reply.status})`,
        reply.status,
      );
    const value = text ? JSON.parse(text) : null;
    if (method === "GET" && reply.etag)
      cache.set(path, { etag: reply.etag, value });
    return value;
  };
}

// One sandbox shell for as long as its socket: input and resizes go out as OpenSSH's
// ObscureKeystrokeTiming sends them, output streams back until the exit code.
export function openShell(
  channel: OwnerChannel,
  { output, exit, error }: ShellHandlers,
  signal: AbortSignal,
): Shell {
  const pending: string[] = [];
  let timer: ReturnType<typeof setTimeout> | undefined,
    due = 0,
    queued = 0,
    chaffUntil = 0,
    rateFuzz = 0;
  const flush = () => {
    queued = 0;
    for (const message of pending.splice(0)) channel.send(utf8ToBytes(message));
  };
  const arm = (ticks: number) => {
    const fuzz = ticks * SHELL_TICK_MS * SHELL_TICK_FUZZ;
    const wait = ticks * SHELL_TICK_MS - fuzz + uniform(fuzz) + rateFuzz;
    due = performance.now() + wait;
    timer = setTimeout(tick, wait);
  };
  const tick = () => {
    const now = performance.now();
    timer = undefined;
    if (!pending.length && now >= chaffUntil) return;
    if (!pending.length) pending.push(CHAFF);
    // A closed channel ends the ticks; the receive loop reports it.
    try {
      flush();
      arm(Math.max(1, Math.floor((now - due) / SHELL_TICK_MS) + 1));
    } catch {}
  };
  const send = (message: object, bytes = 0) => {
    pending.push(JSON.stringify(message));
    const interactive = (queued += bytes) < SHELL_INTERACTIVE_BYTES;
    const keystroke = interactive && "input" in message;
    if (keystroke)
      chaffUntil = performance.now() + CHAFF_MIN_MS + uniform(CHAFF_RANGE_MS);
    if (interactive && timer !== undefined) return;
    clearTimeout(timer);
    timer = undefined;
    flush();
    if (!keystroke) return;
    rateFuzz = uniform(SHELL_TICK_MS * SHELL_TICK_FUZZ);
    arm(1);
  };
  signal.addEventListener("abort", () => channel.close(), { once: true });
  void (async () => {
    for (;;) {
      const message = JSON.parse(decoder.decode(await channel.receive()));
      if ("exit" in message) return exit(message.exit ?? undefined);
      if ("output" in message) output(fromBase64(message.output));
    }
  })().catch((cause) => signal.aborted || error(cause));
  return {
    input(bytes) {
      for (let at = 0; at < bytes.length; at += SHELL_INPUT_BYTES) {
        const chunk = bytes.subarray(at, at + SHELL_INPUT_BYTES);
        send({ input: toBase64(chunk) }, chunk.length);
      }
    },
    resize: (cols, rows) => send({ resize: { cols, rows } }),
  };
}
