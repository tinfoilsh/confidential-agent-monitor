import { ed25519 } from "@noble/curves/ed25519.js";
import { Verifier } from "@tinfoilsh/verifier";
import { EnclaveHTTPClient } from "tinfoil";
import { askText } from "../components";
import { bunkerMembers } from "../owner";
import type { Identity, ShellOpen, ShellOpener } from "../owner";
import {
  openShell,
  rpcChannel,
  type OwnerChannel,
  type Session,
} from "./channel";
import {
  UUID,
  ownerPublicKey,
  sshPublicKey,
  unb64u,
  type MKBinding,
  type MKResource,
} from "./contract";
import * as keys from "./keys";
import { attestedKey, checkHostKey, type OpenedMonitor } from "./monitors";
import {
  isSandbox,
  monitorOf,
  ownerKey,
  type Container,
  type Scope,
} from "./session";
import { TEMPLATES } from "./templates";
import {
  NO_MONITOR,
  OWNER_SOCKET,
  imagePattern,
  measuredEnv,
  sandboxImage,
  sandboxTarget,
  verifyImage,
  volumeSize,
  type SandboxMode,
} from "./trust";

const PROTOCOL = "sandbox-owner-v1";
const ATTESTATION = "/.well-known/tinfoil-attestation";
const OWNER_ATTESTATION = "/owner/attestation";
const REGISTRY_ACCOUNT = "/api/config-registry/v2/account";
const VOLUMES = "/api/volumes";
const HOST = /^[a-z0-9.-]+$/;

export type SandboxStatus = {
  protocol: typeof PROTOCOL;
  instance_id: string;
  volume: "unlocked" | "locked";
  monitor_identity: string | null;
  monitor_host_key: string | null;
};
type RelayReply = { status: number; body: string };
type Route = {
  mode: SandboxMode;
  registry: string;
  attest: (nonce: string, signal?: AbortSignal) => Promise<Response>;
  open: (session: Session, signal?: AbortSignal) => Promise<OwnerChannel>;
  refresh?: () => Promise<unknown>;
};

// Sandbox identity that is not on its Monitor; only an explicit restore re-adds it.
export class RestoreRequired extends Error {}

const APPROVED_IMAGE = "tinfoil.terminal.bunker-image.v1";
const approvedImage = (owner: string) =>
  `${APPROVED_IMAGE}|${keys.PROFILE}|${owner}`;

// An image Tinfoil did not build needs its owner's approval on this device.
export class ApprovalRequired extends Error {
  constructor(
    readonly owner: string,
    readonly image: string,
  ) {
    super(
      `This bunker runs ${image.split("@")[0]}, which Tinfoil did not build.`,
    );
  }
}

// Retries once the owner pastes the digest they built; the dialog never shows it.
export async function approving<T>(name: string, run: () => Promise<T>) {
  try {
    return await run();
  } catch (cause) {
    if (!(cause instanceof ApprovalRequired)) throw cause;
    const digest = cause.image.split("@sha256:")[1];
    const answer = await askText({
      title: `Approve ${name}'s image?`,
      description: `${cause.message} Paste the sha256 digest of your build to approve it.`,
      confirmLabel: "Approve image",
      value: "",
      validate: (text) =>
        text.trim().endsWith(digest)
          ? undefined
          : "This is not the digest this bunker runs.",
    });
    if (answer === undefined) throw cause;
    localStorage.setItem(approvedImage(cause.owner), cause.image);
    return run();
  }
}

const routed = (monitor: OpenedMonitor, row: Container) =>
  isSandbox(row) &&
  monitorOf(row) === monitor.row.id &&
  row.owner_key_mode !== "umk" &&
  row.clerk_user_id === monitor.scope.user;
const agentKey = (resource: MKResource) =>
  sshPublicKey(
    ed25519.getPublicKey(unb64u(resource.monitor_identity_seed, 32)),
  );
// Members check a bunker against the release its owner records on its Perimeter identity.
const recorded = (
  identity: Identity | undefined,
  boot: NonNullable<Identity["sandbox"]>,
) =>
  identity?.sandbox?.source === boot.source &&
  identity.sandbox.instance_id === boot.instance_id;

const viaPerimeter = (monitor: OpenedMonitor, instance_id: string): Route => ({
  mode: "perimeter",
  registry: monitor.registry,
  attest: async (nonce, signal) => {
    const reply = (await monitor.client.call(
      "POST",
      "/sandboxes/relay",
      { instance_id, nonce },
      signal,
    )) as RelayReply;
    return new Response(new Uint8Array(unb64u(reply.body)), {
      status: reply.status,
    });
  },
  open: (session, signal) => monitor.relay(instance_id, session, signal),
  refresh: monitor.refresh,
});

// One sandbox reached through its Monitor's relay or directly. Its sessions
// handshake with the attested owner-session key and are signed by the sandbox
// owner key, so Monitor carries only ciphertext.
export async function sandboxClient(
  route: Route,
  row: Container,
  resource: MKResource,
  binding: MKBinding,
  size: string,
  signal: AbortSignal,
) {
  const seed = unb64u(resource.owner_seed);
  const owner = ownerPublicKey(seed);
  const instance_id = binding.instance_id!;
  if (!HOST.test(row.domain)) throw new Error("This bunker has no address.");
  const config = new TextEncoder().encode(row.config ?? "");
  const image = sandboxImage(TEMPLATES.sandbox, config, {
    owner,
    instance_id,
    size,
    mode: route.mode,
  });
  const target = sandboxTarget(row, config, route.registry);
  const built = imagePattern("sandbox").exec(image)?.[1];
  if (built) await verifyImage("sandbox", built, { signal });
  else if (localStorage.getItem(approvedImage(owner)) !== image)
    throw new ApprovalRequired(owner, image);
  signal.throwIfAborted();
  const secure = await EnclaveHTTPClient.create(row.domain, target.reference, {
    verifier: await Verifier.create(target.verifier),
    attestationFetch: async (input, init) => {
      const url = new URL(String(input));
      const nonce = url.searchParams.get("nonce") ?? "";
      if (url.pathname !== ATTESTATION || !/^[0-9a-f]{64}$/.test(nonce))
        throw new Error("Refused bunker attestation request.");
      return route.attest(nonce, init?.signal ?? undefined);
    },
    signal,
  });
  const connect = async (hello: object, signal?: AbortSignal) => {
    await secure.ensureVerified({ signal });
    const serverKey = attestedKey(secure, "owner-session");
    return route.open({ serverKey, prologue: PROTOCOL, seed, hello }, signal);
  };
  const call = rpcChannel(
    () => connect({ open: "rpc" }),
    async () => (await route.refresh?.(), secure.reverify()),
  );

  return {
    source: target.reference,
    status: async (signal?: AbortSignal) => {
      const status = (await call(
        "GET",
        "/status",
        undefined,
        0,
        signal,
      )) as SandboxStatus;
      if (status?.protocol !== PROTOCOL || status.instance_id !== instance_id)
        throw new Error("The bunker answered for a different instance.");
      return status;
    },
    enroll: (
      monitor_host_key: string,
      allow_initialize: boolean,
      signal?: AbortSignal,
    ) =>
      call(
        "POST",
        "/enroll",
        {
          monitor_identity_seed: resource.monitor_identity_seed,
          monitor_host_key,
          disk_key: resource.storage_key,
          allow_initialize,
        },
        0,
        signal,
      ) as Promise<SandboxStatus>,
    unlock: (allow_initialize: boolean, signal?: AbortSignal) =>
      call(
        "POST",
        "/unlock",
        { disk_key: resource.storage_key, allow_initialize },
        0,
        signal,
      ) as Promise<SandboxStatus>,
    members: (keys: string[], signal?: AbortSignal) =>
      call("POST", "/members", { keys }, 0, signal),
    shell: (size: ShellOpen, signal: AbortSignal) =>
      connect({ open: "shell", ...size }, signal),
  };
}
export type SandboxClient = Awaited<ReturnType<typeof sandboxClient>>;

// A TMK sandbox routed through this Monitor, or without one a perimeterless
// sandbox, re-resolved from a fresh, successful read of the operation's
// account. Its saved binding must name the same instance and workspace volume
// before any sandbox secret is sent.
async function resolve(
  monitor: { scope: Scope; row?: Container },
  id: string,
  bind: boolean,
  readVolumes = () => monitor.scope.api(VOLUMES),
) {
  const { scope } = monitor;
  const detail = (await scope.api(`/api/containers/${id}`)) as Container;
  const env = measuredEnv(detail.config);
  if (
    detail.id !== id ||
    !isSandbox(detail) ||
    detail.clerk_user_id !== scope.user ||
    (monitor.row
      ? monitorOf(detail) !== monitor.row.id
      : detail.network_policy != null ||
        env.NO_MONITOR !== NO_MONITOR.perimeterless)
  )
    throw new Error(
      monitor.row
        ? "This bunker changed or is not routed through this Perimeter."
        : "This bunker changed or does not run without a Perimeter.",
    );
  if (detail.owner_key_mode === "umk")
    throw new Error(
      "This bunker's keys stay with the CLI. Connect with `tinfoil attest-ssh`.",
    );
  const owner = ownerKey(detail);
  const resource = scope
    .unlocked()
    ?.payload.resources.find(
      (r) => r.kind === "sandbox" && r.owner_public_key === owner,
    );
  if (!resource)
    throw new Error("Your saved keys do not include this bunker's owner key.");
  const instance_id = env.SANDBOX_INSTANCE_ID ?? "";
  const volume_id = detail.volumes?.workspace ?? "";
  const volumes = (await readVolumes()) as {
    volumes?: {
      id: string;
      container_id: string | null;
      slot: string | null;
      size_bytes: number;
    }[];
  };
  const volume = volumes.volumes?.find(
    (v) =>
      v.id === volume_id && v.container_id === id && v.slot === "workspace",
  );
  if (
    !UUID.test(instance_id) ||
    !volume ||
    !Number.isSafeInteger(volume.size_bytes) ||
    volume.size_bytes <= 0
  )
    throw new Error(
      "This bunker's instance or workspace could not be confirmed.",
    );
  const binding: MKBinding = {
    account: scope.account,
    container_id: id,
    instance_id,
    volume_id,
    bucket: null,
  };
  if (resource.binding) {
    if (JSON.stringify(resource.binding) !== JSON.stringify(binding))
      throw new Error(
        "This bunker's instance or workspace no longer matches its saved key.",
      );
  } else if (bind)
    await scope.update(keys.bindResource(resource.key_id, binding));
  else return;
  return {
    row: detail,
    resource,
    binding,
    size: volumeSize(volume.size_bytes),
  };
}

// What connecting needs. A never-enrolled sandbox is added, a removed one
// returns only by explicit restore, and a running agent pinned to an older
// Monitor boot is re-linked.
export function connectPlan(
  status: SandboxStatus,
  agent: string,
  hostKey: string,
  known: boolean,
  restore: boolean,
): { monitor: boolean; sandbox: boolean } {
  if (status.monitor_identity && status.monitor_identity !== agent)
    throw new Error("This bunker holds a different Perimeter identity.");
  if (!known && !restore && status.monitor_identity)
    throw new RestoreRequired(
      "This bunker's identity is not on its Perimeter. Restore it to reconnect.",
    );
  return {
    monitor: !known,
    sandbox:
      !status.monitor_identity ||
      status.volume !== "unlocked" ||
      status.monitor_host_key !== hostKey,
  };
}

export async function connectSandbox({
  monitor,
  id,
  restore = false,
  signal,
}: {
  monitor: OpenedMonitor;
  id: string;
  restore?: boolean;
  signal?: AbortSignal;
}): Promise<SandboxClient> {
  signal = signal
    ? AbortSignal.any([signal, monitor.scope.signal])
    : monitor.scope.signal;
  const { row, resource, binding, size } = (await resolve(monitor, id, true))!;
  const sandbox = await sandboxClient(
    viaPerimeter(monitor, binding.instance_id!),
    row,
    resource,
    binding,
    size,
    signal,
  );
  const status = await sandbox.status(signal);
  const agent = agentKey(resource);
  const hostKey = monitor.hostKey();
  const { view } = await monitor.client.read(signal);
  checkHostKey(view.host_key, hostKey);
  const identity = Object.values(view.config.identities ?? {}).find(
    (identity) => identity.key === agent,
  );
  const steps = connectPlan(status, agent, hostKey, !!identity, restore);
  const boot = { source: sandbox.source, instance_id: binding.instance_id! };
  if (steps.monitor || !recorded(identity, boot))
    await monitor.client.enroll(
      { [row.name]: { key: agent, routes: false, restore, sandbox: boot } },
      signal,
    );
  // The volume worker formats only a blank workspace and otherwise unlocks it.
  if (steps.sandbox) await sandbox.enroll(hostKey, true, signal);
  await sandbox.members(bunkerMembers(view), signal);
  return sandbox;
}

// A perimeterless sandbox, reached directly, with its workspace unlocked or,
// only when blank, formatted.
export async function openBunker(
  scope: Scope,
  id: string,
  signal: AbortSignal,
) {
  signal = AbortSignal.any([signal, scope.signal]);
  const { row, resource, binding, size } = (await resolve(
    { scope },
    id,
    true,
  ))!;
  const account = (await scope.api(REGISTRY_ACCOUNT)) as { scope: string };
  const container = `/api/containers/${row.id}`;
  const route: Route = {
    mode: "perimeterless",
    registry: account.scope,
    attest: (nonce, at) =>
      scope.fetch(`${container}${OWNER_ATTESTATION}?nonce=${nonce}`, at),
    open: (session, at) =>
      scope.channel(
        `${container}${OWNER_SOCKET}`,
        [session],
        at ? AbortSignal.any([signal, at]) : signal,
      ),
  };
  const sandbox = await sandboxClient(
    route,
    row,
    resource,
    binding,
    size,
    signal,
  );
  if ((await sandbox.status(signal)).volume !== "unlocked")
    await sandbox.unlock(true, signal);
  return sandbox;
}

// After a Monitor restart, re-links each still-authorized, bound sandbox to the
// newly verified host key and current member keys; removed identities and CLI-held sandboxes are left alone.
export async function relinkSandboxes(monitor: OpenedMonitor) {
  const failures: string[] = [];
  const hostKey = monitor.hostKey();
  const { view } = await monitor.client.read(monitor.scope.signal);
  checkHostKey(view.host_key, hostKey);
  const identities = Object.values(view.config.identities ?? {});
  const members = bunkerMembers(view);
  const rows = (await monitor.scope.fresh()).filter(
    (row) => routed(monitor, row) && row.status === "running",
  );
  let volumes: Promise<unknown> | undefined;
  const readVolumes = () => (volumes ??= monitor.scope.api(VOLUMES));
  await Promise.all(
    rows.map(async (row) => {
      try {
        const resolved = await resolve(monitor, row.id, false, readVolumes);
        if (!resolved) return;
        const { resource, binding } = resolved;
        const agent = agentKey(resource);
        const identity = identities.find((identity) => identity.key === agent);
        if (!identity) return;
        const sandbox = await sandboxClient(
          viaPerimeter(monitor, binding.instance_id!),
          resolved.row,
          resource,
          binding,
          resolved.size,
          monitor.scope.signal,
        );
        const status = await sandbox.status(monitor.scope.signal);
        if (
          status.monitor_identity === agent &&
          status.monitor_host_key !== hostKey
        )
          await sandbox.enroll(hostKey, false, monitor.scope.signal);
        const boot = {
          source: sandbox.source,
          instance_id: binding.instance_id!,
        };
        if (!recorded(identity, boot))
          await monitor.client.enroll(
            {
              [row.name]: {
                key: agent,
                routes: false,
                restore: false,
                sandbox: boot,
              },
            },
            monitor.scope.signal,
          );
        if (status.volume === "unlocked")
          await sandbox.members(members, monitor.scope.signal);
      } catch (cause) {
        failures.push(
          `${row.name}: ${cause instanceof Error ? cause.message : cause}`,
        );
      }
    }),
  );
  return failures;
}

export function sandboxCandidates(monitor: OpenedMonitor, rows: Container[]) {
  const resources = monitor.scope.unlocked()?.payload.resources ?? [];
  return rows.flatMap((row) => {
    const owner = ownerKey(row);
    const resource = resources.find(
      (r) => r.kind === "sandbox" && r.owner_public_key === owner,
    );
    return routed(monitor, row) &&
      row.status === "running" &&
      resource?.monitor_identity_seed
      ? [{ name: row.name, key: agentKey(resource) }]
      : [];
  });
}

// Accepting adds the sandbox to the Monitor, or with restore re-adds a removed
// one, then enrolls and unlocks it.
export async function acceptSandbox(
  monitor: OpenedMonitor,
  rows: Container[],
  name: string,
  restore: boolean,
) {
  const row = rows.find((r) => r.name === name && isSandbox(r));
  if (!row) throw new Error(`${name} is no longer in this account.`);
  await connectSandbox({ monitor, id: row.id, restore });
}

export function shellOpener(
  monitor: OpenedMonitor,
  rows: Container[],
  name: string,
  restore = false,
): ShellOpener | undefined {
  const row = rows.find((r) => r.name === name && isSandbox(r));
  if (!row || !routed(monitor, row)) return undefined;
  return async (size, handlers, signal) => {
    const sandbox = await connectSandbox({
      monitor,
      id: row.id,
      restore,
      signal,
    });
    return openShell(await sandbox.shell(size, signal), handlers, signal);
  };
}
