import { Verifier } from "@tinfoilsh/verifier";
import { EnclaveHTTPClient } from "tinfoil";
import { ownerApi, type OwnerApi, type Request, type Snapshot } from "../owner";
import { openChannel, rpcChannel, type Session } from "./channel";
import {
  inviteKey,
  openJoin,
  sealJoin,
  sshPublicKey,
  toBase64,
  unb64u,
  type MKBinding,
} from "./contract";
import * as keys from "./keys";
import { MONITOR_REPO, ownerKey, type Container, type Scope } from "./session";
import { TEMPLATES } from "./templates";
import {
  monitorDigest,
  registryTarget,
  verifyImage,
  type RegistryTarget,
} from "./trust";

const SPKI = "https://tinfoil.sh/key/spki/v1";
const PROTOCOL = "monitor-owner-v1";
const ED25519_SPKI = /^302a300506032b6570032100([0-9a-f]{64})$/;
const X25519_SPKI = /^302a300506032b656e032100([0-9a-f]{64})$/;

const hex = (text: string) =>
  Uint8Array.from(text.match(/../g)!, (byte) => parseInt(byte, 16));

// An attested key's raw bytes, read from the SDK's current verification, which
// follows a newly verified boot.
export function attestedKey(
  client: EnclaveHTTPClient,
  id: string,
  spki = X25519_SPKI,
) {
  const key = client.current?.cryptoMaterialData(id, SPKI)?.match(spki)?.[1];
  if (!key) throw new Error(`The enclave did not attest its ${id} key.`);
  return hex(key);
}

// The SDK owns attestation and its refresh; owner sessions use the attested owner-session key.
export async function attestMonitor(
  { url, reference, registry }: RegistryTarget,
  signal: AbortSignal,
) {
  const relay =
    import.meta.env.DEV && location.origin === "https://local.tinfoil.sh"
      ? location.origin
      : undefined;
  const client = await EnclaveHTTPClient.create(new URL(url).host, reference, {
    verifier: await Verifier.create({ configRegistryIDs: [registry] }),
    attestationFetch: relay
      ? (input, init) => {
          const doc = new URL(String(input));
          doc.searchParams.set("enclave", doc.host);
          return fetch(relay + doc.pathname + doc.search, init);
        }
      : undefined,
    signal,
  });
  signal.throwIfAborted();
  const hostKey = () =>
    sshPublicKey(attestedKey(client, "host-ssh", ED25519_SPKI));
  const sessionKey = async (at = signal) => {
    await client.ensureVerified({ signal: AbortSignal.any([signal, at]) });
    return attestedKey(client, "owner-session");
  };
  hostKey();
  await sessionKey();
  return { hostKey, sessionKey, refresh: () => client.reverify({ signal }) };
}

// The saved key of a TMK Monitor, re-resolved from a fresh, successful read of
// the operation's own account; the existing binding must still match it.
async function resolve(scope: Scope, id: string) {
  const detail = (await scope.api(`/api/containers/${id}`).catch((cause) => {
    throw cause instanceof keys.ApiError && cause.status === 404
      ? new Error("This Perimeter is not in the selected account.")
      : cause;
  })) as Container;
  const owner = ownerKey(detail);
  if (detail.id !== id || detail.repo !== MONITOR_REPO || !owner)
    throw new Error("This Perimeter changed. Refresh and try again.");
  if (detail.owner_key_mode !== "tmk")
    throw new Error(
      "This Perimeter's keys stay with the CLI. Open it with `tinfoil perimeter open`.",
    );
  // The measured owner key opens it as its owner; a key that joined this owner opens it as a member.
  const resources = scope.unlocked()?.payload.resources ?? [];
  const owned = resources.find(
    (r) => r.kind === "monitor" && r.owner_public_key === owner,
  );
  const resource =
    owned ??
    resources.find(
      (r) =>
        r.kind === "monitor" &&
        r.binding?.container_id === id &&
        r.binding.owner === owner,
    );
  if (!resource)
    throw new Error(
      "Your saved keys have no key for this Perimeter. Open the invite link its owner sent you.",
    );
  const binding: MKBinding = {
    account: scope.account,
    container_id: id,
    instance_id: null,
    volume_id: null,
    bucket: null,
    ...(!owned && { owner }),
  };
  if (!resource.binding)
    await scope.update(keys.bindResource(resource.key_id, binding));
  else if (JSON.stringify(resource.binding) !== JSON.stringify(binding))
    throw new Error(
      "This Perimeter does not match the resource its key was made for.",
    );
  return { row: detail, resource };
}

// Saves a key that joins the owner an invite names, unless one already opens it.
export async function joinMonitor(scope: Scope, id: string, owner: string) {
  if (
    scope
      .unlocked()
      ?.payload.resources.some(
        (r) =>
          r.kind === "monitor" &&
          (r.owner_public_key === owner ||
            (r.binding?.container_id === id && r.binding.owner === owner)),
      )
  )
    return;
  const binding: MKBinding = {
    account: scope.account,
    container_id: id,
    instance_id: null,
    volume_id: null,
    bucket: null,
    owner,
  };
  await scope.update(
    keys.addResources([
      { ...keys.newResourceKey("monitor", keys.newAttempt()), binding },
    ]),
  );
}

// A join request is sealed under the invite link's key, so it needs no attested channel.
export async function requestJoin(
  row: Container,
  member: string,
  invite: Uint8Array,
) {
  const response = await fetch(`https://${row.domain}/join`, {
    method: "POST",
    body: await sealJoin(invite, row.id, member),
  });
  if (!response.ok)
    throw new Error(
      (await response.text()) || "Your request to join was not delivered.",
    );
}

export type OpenedMonitor = Awaited<ReturnType<typeof openMonitor>>;

// Verifies the complete Monitor configuration, owner and image
// provenance before its state key leaves this page, then opens saved state at
// the recovered generation and persists any advance.
export async function openMonitor({
  scope,
  id,
  signal,
  onCheckpoint,
}: {
  scope: Scope;
  id: string;
  signal: AbortSignal;
  onCheckpoint: (error?: string) => void;
}) {
  signal = AbortSignal.any([signal, scope.signal]);
  const { row, resource } = await resolve(scope, id);
  const owner = ownerKey(row)!;
  const seed = unb64u(resource.owner_seed);
  // The attestation binds these checked bytes through the pinned config digest.
  const config = new TextEncoder().encode(row.config ?? "");
  const digest = monitorDigest(TEMPLATES.monitor, config, { owner });
  await verifyImage("monitor", digest, { signal });
  const account = (await scope.api("/api/config-registry/v2/account")) as {
    scope: string;
  };
  signal.throwIfAborted();
  const target = registryTarget(row, config, account.scope);
  const { hostKey, sessionKey, refresh } = await attestMonitor(target, signal);
  const url = `wss://${row.domain}/owner/ws`;
  const session = async (hello: object, at = signal): Promise<Session> => ({
    serverKey: await sessionKey(at),
    prologue: PROTOCOL,
    seed,
    hello: { key: resource.owner_public_key, ...hello },
  });
  // A sandbox session runs inside a relay socket, so Monitor carries only its ciphertext.
  const relay = async (instance_id: string, inner: Session, at?: AbortSignal) =>
    openChannel(
      url,
      [await session({ open: "relay", instance_id }, at), inner],
      AbortSignal.any(at ? [signal, at] : [signal]),
    );
  let floor = resource.min_generation!;
  const call = rpcChannel(
    async () => openChannel(url, [await session({ open: "rpc" })], signal),
    refresh,
  );
  const storageKey = toBase64(unb64u(resource.storage_key, 32));
  // Each call carries the newest generation seen.
  const request: Request = (method, path, body = null, at) =>
    call(
      method,
      path,
      path.split("?")[0] === "/unlock"
        ? { ...(body as object), storage_key: storageKey }
        : body,
      floor,
      at,
    );
  let checkpoints: Promise<unknown> = Promise.resolve();
  const client: OwnerApi & { call: Request } = {
    ...ownerApi(request, floor, (generation) => {
      floor = generation;
      checkpoints = checkpoints
        .then(() => scope.update(keys.checkpoint(resource.key_id, generation)))
        .then(
          () => onCheckpoint(),
          (cause) =>
            onCheckpoint(
              `The Perimeter's newest state was not saved with your keys: ${cause instanceof Error ? cause.message : cause}`,
            ),
        );
    }),
    // Hosted callers also reach owner routes outside the shared management API.
    call: request,
  };
  // The Monitor refuses saved state that is missing or older than the recovered generation.
  const snapshot: Snapshot = await client.read(signal);
  signal.throwIfAborted();
  checkHostKey(snapshot.view.host_key, hostKey());
  return {
    row,
    resource,
    client,
    snapshot,
    hostKey,
    relay,
    refresh,
    scope,
    registry: target.registry,
  };
}

// Keys sealed under the invite link's key, each once; every other request, and any drop names, is removed.
export async function joinRequests(
  opened: OpenedMonitor,
  drop: (key: string) => boolean,
) {
  const { client, resource, row } = opened;
  const key = inviteKey(unb64u(resource.owner_seed), row.id);
  const kept = new Set<string>();
  for (const sealed of (await client.call("GET", "/joins")) as string[]) {
    const member = await openJoin(key, row.id, sealed).catch(() => undefined);
    if (member && !drop(member) && !kept.has(member)) kept.add(member);
    else await client.call("POST", "/joins/remove", sealed);
  }
  return [...kept];
}

// The Monitor's own view must name the host key its attestation verified.
export function checkHostKey(reported: string, verified: string) {
  if (reported?.trim() !== verified)
    throw new Error("The Perimeter restarted while opening. Open it again.");
}
