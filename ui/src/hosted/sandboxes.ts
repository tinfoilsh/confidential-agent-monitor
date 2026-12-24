import { ed25519 } from "@noble/curves/ed25519.js";
import { attestationRelay, EnclaveHTTPClient } from "tinfoil";
import { askText } from "../components";
import type { BunkerMembers } from "../monitor";
import type { ShellOpen, ShellOpener, View } from "../owner";
import { identityData } from "../owner";
import {
  openShell,
  rpcChannel,
  type OwnerChannel,
  type Session,
} from "./channel";
import {
  UUID,
  endorse,
  openGrant,
  ownerPublicKey,
  ownerSSHKey,
  sealGrant,
  sshPublicKey,
  unb64u,
  type MKBinding,
  type MKResource,
} from "./contract";
import * as keys from "./keys";
import { checkHostKey, type OpenedMonitor } from "./monitors";
import {
  isSandbox,
  monitorOf,
  ownerKey,
  safeMeasuredEnv,
  type Container,
  type Scope,
} from "./session";
import { TEMPLATES } from "./templates";
import {
  NO_MONITOR,
  OWNER_SOCKET,
  attestedSessionKey,
  verifySandbox,
  type SandboxMode,
} from "@tinfoilsh/bunker-verifier";

const PROTOCOL = "sandbox-owner-v1";
// The bunker closes a session whose key it does not admit with this reason.
const REFUSED_KEY = "invalid_signature";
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

// The Perimeter checks its owner's endorsements, whatever type of SSH key that owner has.
const endorsed = async (
  monitor: OpenedMonitor,
  endorsement: unknown,
  name: string,
  owner: string,
  signal?: AbortSignal,
) =>
  (await monitor.client.call(
    "POST",
    "/endorsed",
    { endorsement, name, owner },
    signal,
  )) === true;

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

// One sandbox measuring owner, reached through its Monitor's relay or directly.
// Its sessions handshake with the attested owner-session key and are signed by
// seed, the owner's or a member's, so Monitor carries only ciphertext.
async function bunkerChannel(
  route: Route,
  row: Container,
  owner: string,
  seed: Uint8Array,
  instance_id: string,
  signal: AbortSignal,
) {
  if (!HOST.test(row.domain)) throw new Error("This bunker has no address.");
  const target = await verifySandbox(
    row,
    TEMPLATES.sandbox,
    route.registry,
    { owner, instance_id, mode: route.mode },
    signal,
    (image) => {
      if (localStorage.getItem(approvedImage(owner)) !== image)
        throw new ApprovalRequired(owner, image);
      return true;
    },
  );
  const host = new URL(target.url).host;
  const secure = await EnclaveHTTPClient.create(host, target.trust, {
    fetchAttestation: attestationRelay(target.url, {
      fetch: async (input, init) => {
        const url = new URL(String(input));
        const nonce = url.searchParams.get("nonce") ?? "";
        if (
          url.origin !== target.url ||
          url.pathname !== ATTESTATION ||
          url.searchParams.get("enclave") !== host ||
          !/^[0-9a-f]{64}$/.test(nonce)
        )
          throw new Error("Refused bunker attestation request.");
        return route.attest(nonce, init?.signal ?? undefined);
      },
    }),
    signal,
  });
  const connect = async (hello: object, at = signal) => {
    const active = AbortSignal.any([signal, at]);
    const report = await secure.ensureVerified({ signal: active });
    const serverKey = attestedSessionKey(report.verifiedFacts);
    hello = { key: ownerSSHKey(seed), ...hello };
    return route.open({ serverKey, prologue: PROTOCOL, seed, hello }, active);
  };
  return { secure, connect };
}

export async function sandboxClient(
  route: Route,
  row: Container,
  resource: MKResource,
  binding: MKBinding,
  signal: AbortSignal,
  admin?: { owner: string; grant: string },
) {
  const seed = unb64u(resource.owner_seed);
  const instance_id = binding.instance_id!;
  const { secure, connect } = await bunkerChannel(
    route,
    row,
    admin?.owner ?? ownerPublicKey(seed),
    seed,
    instance_id,
    signal,
  );
  const call = rpcChannel(
    () => connect({ open: "rpc", grant: admin?.grant }),
    async () => (await route.refresh?.(), secure.reverify()),
  );

  return {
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
    addMember: (key: string, endorsement: string) =>
      call("POST", "/members/add", { key, endorsement }, 0),
    removeMember: (key: string) => call("POST", "/members/remove", { key }, 0),
    members: () => call("GET", "/members", undefined, 0) as Promise<string[]>,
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
  const env = safeMeasuredEnv(detail.config);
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
    }[];
  };
  const volume = volumes.volumes?.find(
    (v) =>
      v.id === volume_id && v.container_id === id && v.slot === "workspace",
  );
  if (!UUID.test(instance_id) || !volume)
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
  const { row, resource, binding } = (await resolve(monitor, id, true))!;
  const sandbox = await sandboxClient(
    viaPerimeter(monitor, binding.instance_id!),
    row,
    resource,
    binding,
    signal,
  );
  const status = await sandbox.status(signal);
  const agent = agentKey(resource);
  const { view } = await monitor.client.read(signal);
  const hostKey = monitor.hostKey();
  checkHostKey(view.host_key, hostKey);
  const known = Object.values(view.config.identities ?? {}).some(
    (identity) => identity.key === agent,
  );
  const steps = connectPlan(status, agent, hostKey, known, restore);
  if (steps.monitor)
    await monitor.client.enroll(
      { [row.name]: { key: agent, routes: false, restore } },
      signal,
    );
  // The volume worker formats only a blank workspace and otherwise unlocks it.
  if (steps.sandbox) await sandbox.enroll(hostKey, true, signal);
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
  const { row, resource, binding } = (await resolve({ scope }, id, true))!;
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
  const sandbox = await sandboxClient(route, row, resource, binding, signal);
  if ((await sandbox.status(signal)).volume !== "unlocked")
    await sandbox.unlock(true, signal);
  return sandbox;
}

// After a Monitor restart, re-links each still-authorized, bound sandbox to the
// newly verified host key; removed identities and CLI-held sandboxes are left alone.
export async function relinkSandboxes(
  monitor: OpenedMonitor,
  { view } = monitor.snapshot,
) {
  const failures: string[] = [];
  const hostKey = monitor.hostKey();
  checkHostKey(view.host_key, hostKey);
  const identities = Object.values(view.config.identities ?? {});
  const all = await monitor.scope.fresh();
  const rows = all.filter(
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
        if (!identities.some((identity) => identity.key === agent)) return;
        const sandbox = await sandboxClient(
          viaPerimeter(monitor, binding.instance_id!),
          resolved.row,
          resource,
          binding,
          monitor.scope.signal,
        );
        const status = await sandbox.status(monitor.scope.signal);
        if (
          status.monitor_identity === agent &&
          status.monitor_host_key !== hostKey
        )
          await sandbox.enroll(hostKey, false, monitor.scope.signal);
      } catch (cause) {
        failures.push(
          `${row.name}: ${cause instanceof Error ? cause.message : cause}`,
        );
      }
    }),
  );
  await Promise.all(
    Object.entries(memberBunkers(monitor, view)).map(async ([name, grant]) => {
      if (
        typeof grant !== "object" ||
        !all.some((row) => row.id === grant.id && row.status === "running")
      )
        return;
      await grantedSandbox(monitor, name, grant, false).catch((cause) =>
        failures.push(
          `${name}: ${cause instanceof Error ? cause.message : cause}`,
        ),
      );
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

// Adds a key that may log in to a bunker besides its owner's, and signs the bunker's name for members.
export function bunkerMembers(
  monitor: OpenedMonitor,
  rows: Container[],
  name: string,
  identity: string,
): BunkerMembers | undefined {
  const row = rows.find((r) => r.name === name && isSandbox(r));
  // Members check endorsements against the Perimeter owner's key, so only that owner can add them.
  const perimeterOwner =
    monitor.resource.owner_public_key === ownerKey(monitor.row);
  if (!row || !routed(monitor, row) || !perimeterOwner) return undefined;
  const endorsement = () =>
    endorse(identity, ownerKey(row)!, unb64u(monitor.resource.owner_seed));
  return {
    list: async () => {
      const found = (await resolve(monitor, row.id, true))!;
      const sandbox = await approving(name, () =>
        sandboxClient(
          viaPerimeter(monitor, found.binding.instance_id!),
          found.row,
          found.resource,
          found.binding,
          monitor.scope.signal,
        ),
      );
      return sandbox.members();
    },
    record: async (key, unlock) => {
      if (!unlock) return row.id;
      const resource = monitor.scope
        .unlocked()
        ?.payload.resources.find(
          (r) => r.kind === "sandbox" && r.owner_public_key === ownerKey(row),
        );
      const instance_id = resource?.binding?.instance_id;
      if (!resource?.monitor_identity_seed || !instance_id)
        throw new Error(
          "Your saved keys do not include this bunker's owner key.",
        );
      const keys = {
        monitor_identity_seed: resource.monitor_identity_seed,
        disk_key: resource.storage_key,
      };
      return {
        id: row.id,
        endorsement: endorsement(),
        ...(await sealGrant(
          keys,
          instance_id,
          key,
          unb64u(resource.owner_seed),
        )),
      };
    },
    add: async (key) => {
      const sandbox = await approving(name, () =>
        connectSandbox({ monitor, id: row.id }),
      );
      await sandbox.addMember(key, endorsement());
    },
    remove: async (key) => {
      const sandbox = await approving(name, () =>
        connectSandbox({ monitor, id: row.id }),
      );
      await sandbox.removeMember(key);
    },
  };
}

type Grant = { id: string; endorsement: string; unlock: string; keys: string };
const memberBunkers = (monitor: OpenedMonitor, view: View) => {
  const own = ownerSSHKey(unb64u(monitor.resource.owner_seed));
  const self = Object.entries(view.config.identities ?? {}).find(
    ([, identity]) => identity.key === own,
  )?.[0];
  return ((self && identityData(view, self)) || {}) as Record<
    string,
    string | Grant | undefined
  >;
};

// A bunker too old to know admins is left as it is.
async function grantedSandbox(
  monitor: OpenedMonitor,
  name: string,
  grant: Grant,
  unlock: boolean,
  signal = monitor.scope.signal,
) {
  const row = (await monitor.scope.api(
    `/api/containers/${grant.id}`,
  )) as Container;
  const owner = ownerKey(row);
  if (
    row.id !== grant.id ||
    !isSandbox(row) ||
    !owner ||
    !(await endorsed(monitor, grant.endorsement, name, owner, signal))
  )
    throw new Error(
      "This bunker was not shared with you by the Perimeter's owner.",
    );
  const instance_id = safeMeasuredEnv(row.config).SANDBOX_INSTANCE_ID ?? "";
  const { monitor_identity_seed, disk_key } = await openGrant(
    grant.keys,
    instance_id,
    unb64u(monitor.resource.owner_seed),
  );
  const resource = {
    ...monitor.resource,
    monitor_identity_seed,
    storage_key: disk_key,
  };
  const sandbox = await sandboxClient(
    viaPerimeter(monitor, instance_id),
    row,
    resource,
    { ...monitor.resource.binding!, instance_id },
    signal,
    { owner, grant: grant.unlock },
  );
  const status = await sandbox.status(signal).catch(() => undefined);
  const hostKey = monitor.hostKey();
  if (
    status &&
    (unlock || status.monitor_identity) &&
    connectPlan(status, agentKey(resource), hostKey, true, false).sandbox
  )
    await sandbox.enroll(hostKey, false, signal);
}

// The member's entry only locates the bunker; its endorsement, signed by the inviter, is what is trusted.
export function memberShell(
  monitor: OpenedMonitor,
  view: View,
  name: string,
): ShellOpener | undefined {
  const seed = unb64u(monitor.resource.owner_seed);
  const record = memberBunkers(monitor, view)[name];
  const grant = typeof record === "object" ? record : undefined;
  const id = grant?.id ?? record;
  const inviter = monitor.resource.binding?.owner;
  if (typeof id !== "string" || !UUID.test(id) || !inviter) return undefined;
  return async (size, handlers, signal) => {
    signal = AbortSignal.any([signal, monitor.scope.signal]);
    // A locked bunker knows no member, so an admin first unlocks it.
    if (grant) await grantedSandbox(monitor, name, grant, true, signal);
    const row = (await monitor.scope.api(`/api/containers/${id}`)) as Container;
    const owner = ownerKey(row);
    if (row.id !== id || !isSandbox(row) || !owner)
      throw new Error("This bunker changed since its owner added you.");
    const instance_id = safeMeasuredEnv(row.config).SANDBOX_INSTANCE_ID ?? "";
    const route = viaPerimeter(monitor, instance_id);
    const { secure, connect } = await bunkerChannel(
      route,
      row,
      owner,
      seed,
      instance_id,
      signal,
    );
    const admitted = (hello: object) =>
      connect(hello, signal).catch((cause) => {
        if (cause?.message !== REFUSED_KEY) throw cause;
        throw new Error(
          "This bunker did not accept your key. Ask its owner to add you again or to update it.",
        );
      });
    const endorsement = await rpcChannel(
      () => admitted({ open: "rpc" }),
      async () => (await route.refresh?.(), secure.reverify()),
    )("GET", "/endorsement", undefined, 0, signal);
    if (!(await endorsed(monitor, endorsement, name, owner, signal)))
      throw new Error(
        "This bunker was not shared with you by the Perimeter's owner.",
      );
    return openShell(
      await admitted({ open: "shell", ...size }),
      handlers,
      signal,
    );
  };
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
