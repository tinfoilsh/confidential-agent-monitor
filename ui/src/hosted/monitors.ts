import { Verifier } from "@tinfoilsh/verifier";
import { EnclaveHTTPClient, type Fetch } from "tinfoil";
import { ownerApi, type OwnerApi, type Request, type Snapshot } from "../owner";
import { rpcChannel, type Session } from "./channel";
import { ownerSSHKey, sshPublicKey, unb64u, type MKBinding } from "./contract";
import * as keys from "./keys";
import { MONITOR_REPO, ownerKey, type Container, type Scope } from "./session";
import { TEMPLATES } from "./templates";
import {
  OWNER_SOCKET,
  monitorDigest,
  registryTarget,
  verifyImage,
  type RegistryTarget,
} from "./trust";

const SPKI = "https://tinfoil.sh/key/spki/v1";
const PROTOCOL = "monitor-owner-v1";
const ATTESTATION = "/.well-known/tinfoil-attestation";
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

// Controlplane relays a Perimeter's or bunker's nonced attestation and owner sockets unchanged.
export function ownerRelay(scope: Scope, id: string) {
  const container = `/api/containers/${id}`;
  const attestationFetch: Fetch = async (input, init) => {
    const url = new URL(String(input));
    const nonce = url.searchParams.get("nonce") ?? "";
    if (url.pathname !== ATTESTATION || !/^[0-9a-f]{64}$/.test(nonce))
      throw new Error("Refused attestation request.");
    return scope.fetch(
      `${container}/owner/attestation?nonce=${nonce}`,
      init?.signal ?? undefined,
    );
  };
  const open = (sessions: Session[], signal?: AbortSignal) =>
    scope.channel(`${container}${OWNER_SOCKET}`, sessions, signal);
  return { attestationFetch, open };
}

// The SDK owns attestation and its refresh; owner sessions use the attested owner-session key.
export async function attestMonitor(
  { url, reference, registry }: RegistryTarget,
  attestationFetch: Fetch,
  signal: AbortSignal,
) {
  const client = await EnclaveHTTPClient.create(new URL(url).host, reference, {
    verifier: await Verifier.create({ configRegistryIDs: [registry] }),
    attestationFetch,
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
      detail.owner_key_mode === "tmk"
        ? "Your saved keys have no key for this Perimeter. Open the invite link its owner sent you."
        : "This Perimeter's keys stay with the CLI. Open it with `tinfoil perimeter open`, or open the invite link its owner sent you.",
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

export type OpenedMonitor = Awaited<ReturnType<typeof openMonitor>>;

const pin = ({ connections }: Container) =>
  `${connections?.production?.url} ${connections?.production?.config_name} ${connections?.production?.config_digest}`;

async function attach(
  relay: ReturnType<typeof ownerRelay>,
  row: Container,
  owner: string,
  registry: string,
  signal: AbortSignal,
) {
  // The attestation binds these checked bytes through the pinned config digest.
  const config = new TextEncoder().encode(row.config ?? "");
  const digest = monitorDigest(TEMPLATES.monitor, config, { owner });
  await verifyImage("monitor", digest, { signal });
  signal.throwIfAborted();
  const target = registryTarget(row, config, registry);
  return {
    pin: pin(row),
    ...(await attestMonitor(target, relay.attestationFetch, signal)),
  };
}

// Verifies the complete Monitor configuration, owner and image
// provenance before its state key leaves this page, then opens saved state at
// the recovered generation and persists any advance. One that fails
// re-verification while its account names a new config was updated, and is
// reopened in place from that config with the same checks.
export async function openMonitor({
  scope,
  id,
  signal,
  onCheckpoint,
  onReopen,
}: {
  scope: Scope;
  id: string;
  signal: AbortSignal;
  onCheckpoint: (error?: string) => void;
  onReopen: (reopened: Promise<void>) => void;
}) {
  signal = AbortSignal.any([signal, scope.signal]);
  const { row, resource } = await resolve(scope, id);
  const owner = ownerKey(row)!;
  const seed = unb64u(resource.owner_seed);
  const { scope: registry } = (await scope.api(
    "/api/config-registry/v2/account",
  )) as { scope: string };
  signal.throwIfAborted();
  const relay = ownerRelay(scope, id);
  let link = await attach(relay, row, owner, registry, signal);
  let reopening: Promise<void> | undefined;
  const reopen = async (stale: typeof link, cause: unknown) => {
    const next = await resolve(scope, id).catch(() => undefined);
    if (!next || pin(next.row) === stale.pin) throw cause;
    const reopened = attach(relay, next.row, owner, registry, signal).then(
      (attached) => void (link = attached),
      () => {
        throw new Error("The Perimeter was updated. Reload to continue.");
      },
    );
    onReopen(reopened);
    await reopened;
  };
  const refresh = async () => {
    const stale = link;
    await stale.refresh().catch(async (cause) => {
      // A call that raced another's reopen just retries on the new link.
      if (link === stale)
        await (reopening ??= reopen(stale, cause).finally(
          () => (reopening = undefined),
        ));
    });
  };
  const hostKey = () => link.hostKey();
  const session = async (hello: object, at = signal): Promise<Session> => ({
    serverKey: await link.sessionKey(at),
    prologue: PROTOCOL,
    seed,
    hello: { key: resource.owner_public_key, ...hello },
  });
  let floor = resource.min_generation!;
  const call = rpcChannel(
    async () => relay.open([await session({ open: "rpc" })], signal),
    refresh,
  );
  const storageKey = unb64u(resource.storage_key, 32).toBase64();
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
  // An admin sends its unlock key only to enroll it, once it finds the owner's mark on its identity.
  const own = ownerSSHKey(seed);
  if (
    Object.values(snapshot.view.config.identities ?? {}).some(
      (identity) => identity.key === own && identity.unlock,
    )
  )
    await client
      .unlock(undefined, signal)
      .catch((cause) =>
        onCheckpoint(
          `This Perimeter did not take your unlock key: ${cause instanceof Error ? cause.message : cause}`,
        ),
      );
  signal.throwIfAborted();
  checkHostKey(snapshot.view.host_key, hostKey());
  return {
    row,
    resource,
    client,
    snapshot,
    hostKey,
    refresh,
    scope,
    registry,
  };
}

// The Monitor's own view must name the host key its attestation verified.
export function checkHostKey(reported: string, verified: string) {
  if (reported?.trim() !== verified)
    throw new Error("The Perimeter restarted while opening. Open it again.");
}
