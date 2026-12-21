import {
  For,
  Match,
  Show,
  Switch,
  createEffect,
  createMemo,
  createOptimistic,
  createSignal,
  createUniqueId,
  flush,
  onSettled,
  refresh,
  untrack,
} from "solid-js";
import {
  Virtualizer,
  elementScroll,
  observeElementOffset,
  observeElementRect,
  type VirtualizerOptions,
} from "@tanstack/virtual-core";
import type { JSX } from "@solidjs/web";
import * as owner from "./owner.js";
import {
  Copy,
  CopyField,
  askConfirm,
  askText,
  ConnectorIcon,
  Disclosure,
  Empty,
  DisclosureHeading,
  Icon,
  Loading,
  Modal,
  PiSpinner,
  RemoveItem,
  RemoveRule,
  RenameItem,
  RowMenu,
  RuleText,
  Search,
  SectionHeading,
  SkeletonRows,
  href,
} from "./components";
import { useMonitor } from "./monitor";
import { Connection } from "./Connections";

const DASHBOARD_BUNKERS = "https://dash.tinfoil.sh/?tab=sandboxes";
const INVITE_LIFETIME_SECONDS = 60 * 60;
export function Agents(props: { expanded?: string; group?: string }) {
  const m = useMonitor();
  const type = (name: string) => owner.identityType(m.view()!, name);
  const summaries = createMemo(() => {
    const view = m.view()!;
    const rank = Object.keys(owner.IDENTITY_TYPES);
    return new Map(
      Object.keys(view.config.identities ?? {})
        .sort()
        .sort((a, b) => rank.indexOf(type(a)) - rank.indexOf(type(b)))
        .map((name) => {
          const connections = owner
            .agentAccess(view, name)
            .filter(
              (access) => access.reaches && !owner.isBuiltin(access.connection),
            ).length;
          const description =
            owner.identityType(view, name) !== "bunker"
              ? owner.publishesRoutes(view, name)
                ? "Can reach bunkers"
                : "Bunker access off"
              : `${connections} ${connections === 1 ? "connection" : "connections"}`;
          return [name, { description }];
        }),
    );
  });
  const names = createMemo(() => [...summaries().keys()]);
  const joins = () => (m.options.joinCode && m.view()!.joins) || [];
  const loading = () =>
    m.sandboxesLoading() &&
    !owner.sandboxNames(m.view()!).length &&
    !m.waiting().length;
  return (
    <>
      <div class="resource-list collection-list">
        <div class="resource-heading">
          <h2>
            Identities{" "}
            <span class="count">
              {loading()
                ? "…"
                : names().length + m.waiting().length + joins().length}
            </span>
          </h2>
          <a class="button" href="#pair">
            <Icon name="plus" />
            Add identity
          </a>
        </div>
        <Show
          when={
            !m.sandboxesLoading() &&
            !names().length &&
            !m.waiting().length &&
            !joins().length
          }
        >
          <Empty
            icon="sandboxes"
            title="Create your first bunker"
            action={<AddSandbox class="button primary" />}
          >
            A bunker runs your agent in an isolated environment. This Perimeter
            guards what it can reach and holds its credentials.{" "}
            <Show
              when={m.mode() !== "bearer"}
              fallback={
                <>
                  Add one by its SSH public key, or run{" "}
                  <code>perimeter launch shell</code>.
                </>
              }
            >
              If yours is missing, run{" "}
              <code>tinfoil attest-ssh &lt;bunker-name&gt;</code>.
            </Show>
          </Empty>
        </Show>
        <Show when={loading()}>
          <SkeletonRows label="Loading your bunkers…" />
        </Show>
        <For each={m.waiting()}>
          {(name) => {
            const manual = () =>
              m.stalled().includes(name) && m.accepting() !== name;
            return (
              <div class="resource-row waiting-row">
                <Icon name="sandboxes" />
                <strong class="collection-name" title={name}>
                  {name}
                </strong>
                <Show when={manual()} fallback={<PiSpinner />}>
                  <span class="collection-description">
                    Accepting adds it to this Perimeter and unlocks its
                    workspace
                  </span>
                  <button
                    type="button"
                    class="primary"
                    disabled={!!m.accepting()}
                    onClick={() => void m.accept(name)}
                  >
                    Accept
                  </button>
                </Show>
              </div>
            );
          }}
        </For>
        <For each={joins()} keyed={(request) => request.key}>
          {(request) => <JoinRequest request={request()} />}
        </For>
        <For each={names()}>
          {(name) => (
            <div class="menu-row">
              <Disclosure
                class="resource-disclosure agent-item"
                open={props.expanded === name}
                persist={href("agents", name)}
                summary={
                  <>
                    <Icon name={owner.IDENTITY_TYPES[type(name)].icon} />
                    <strong class="collection-name" title={name}>
                      {name}
                    </strong>
                    <span class="collection-description">
                      {summaries().get(name)?.description}
                    </span>
                    <span class="resource-meta">
                      <Show when={type(name) === "bunker" && m.shellFor(name)}>
                        <button
                          type="button"
                          class="icon-button ghost open-shell"
                          aria-label="Open shell"
                          title="Open shell"
                          onClick={() => {
                            location.hash = href("agents", name, "terminal");
                          }}
                        >
                          <Icon name="integrations" />
                        </button>
                      </Show>
                    </span>
                  </>
                }
              >
                {() => (
                  <div class="agent-inline">
                    <AgentAccess name={name} />
                    <AgentSettings name={name} />
                  </div>
                )}
              </Disclosure>
              <AgentMenu name={name} />
            </div>
          )}
        </For>
      </div>
      <Groups expanded={props.group} />
    </>
  );
}
function Groups(props: { expanded?: string }) {
  const m = useMonitor();
  const summary = (group: string) => {
    const view = m.view()!,
      own = owner.holders(view, "groups")[group]?.connections ?? {},
      members = owner
        .groupMembers(view, group)
        .filter((name) => owner.identityType(view, name) === "bunker");
    return (
      <>
        <For
          each={owner
            .agentAccess(view, group, undefined, "groups")
            .filter(
              (access) =>
                access.reaches &&
                Object.hasOwn(own, access.connection) &&
                !owner.isBuiltin(access.connection),
            )}
        >
          {(access) => <ConnectorIcon preset={access.preset} />}
        </For>
        <Show when={members.length}>
          <span class="collection-description">→ {members.join(", ")}</span>
        </Show>
      </>
    );
  };
  const add = async () => {
    const name = (
      await askText({
        title: "New group",
        description: "Bunkers you add to a group share the access you give it.",
        confirmLabel: "Create group",
        value: "",
        validate: (name) => {
          try {
            owner.edits.addGroup(m.view()!, name.trim());
          } catch (cause) {
            return (cause as Error).message;
          }
        },
      })
    )?.trim();
    if (name)
      await m.edit(owner.edits.addGroup(m.view()!, name), href("group", name));
  };
  return (
    <div class="resource-list collection-list group-list">
      <div class="resource-heading">
        <h2>
          Groups <span class="count">{owner.groupNames(m.view()!).length}</span>
        </h2>
        <button class="button" disabled={m.busy()} onClick={() => void add()}>
          <Icon name="plus" />
          New group
        </button>
      </div>
      <For each={owner.groupNames(m.view()!)}>
        {(group) => (
          <div class="menu-row">
            <Disclosure
              class="resource-disclosure agent-item"
              open={props.expanded === group}
              persist={href("group", group)}
              summary={
                <>
                  <Icon name="tag" />
                  <strong class="collection-name" title={group}>
                    {group}
                  </strong>
                  <span class="collection-description">{summary(group)}</span>
                  <span class="resource-meta" />
                </>
              }
            >
              {() => (
                <div class="agent-inline">
                  <AgentAccess name={group} holder="groups" />
                  <Show when={group !== owner.GLOBAL}>
                    <GroupMembers group={group} />
                  </Show>
                </div>
              )}
            </Disclosure>
            <Show when={group !== owner.GLOBAL}>
              <GroupMenu group={group} />
            </Show>
          </div>
        )}
      </For>
    </div>
  );
}
function GroupMembers(props: { group: string }) {
  const m = useMonitor();
  return (
    <div class="agent-settings">
      <section>
        <div class="setting-row">
          <span>
            Members
            <small>
              Bunkers here get the group's access wherever their own is not set.
            </small>
          </span>
        </div>
        <div class="agent-access">
          <For
            each={owner.sandboxNames(m.view()!)}
            fallback={
              <p class="muted">Enroll a bunker to add it to this group.</p>
            }
          >
            {(name) => (
              <div class="acct">
                <label class="row">
                  <span class="access-toggle">
                    <Icon name="sandboxes" />
                    <b class="truncate">{name}</b>
                  </span>
                  <input
                    type="checkbox"
                    role="switch"
                    checked={owner
                      .groupMembers(m.view()!, props.group)
                      .includes(name)}
                    onChange={(e) =>
                      void m.edit(
                        owner.edits.setGroup(
                          m.view()!,
                          name,
                          props.group,
                          e.currentTarget.checked,
                        ),
                      )
                    }
                  />
                </label>
              </div>
            )}
          </For>
        </div>
      </section>
    </div>
  );
}
function GroupMenu(props: { group: string }) {
  const m = useMonitor();
  return (
    <RowMenu name={props.group}>
      <RenameItem
        name={props.group}
        description="Bunkers in it keep its access. A certificate that names the old group no longer joins it."
        changes={(to) => owner.edits.renameGroup(m.view()!, props.group, to)}
        href={(to) => href("group", to)}
      />
      <RemoveItem
        name={props.group}
        kind="group"
        description="Bunkers in it lose the access it gives them."
        changes={() => owner.edits.removeGroup(m.view()!, props.group)}
        href="#agents"
      />
    </RowMenu>
  );
}
function AgentMenu(props: { name: string }) {
  const m = useMonitor();
  const type = () => owner.identityType(m.view()!, props.name),
    kind = () => owner.IDENTITY_TYPES[type()].label.toLowerCase();
  const leaveBunkers = () => {
    const view = m.view()!,
      key = view.config.identities![props.name].key,
      joined = Object.keys(owner.identityData(view, props.name) ?? {}).flatMap(
        (bunker) => m.membersFor(bunker) ?? [],
      );
    return () =>
      Promise.all(
        joined.map((members) => members.remove(key!).catch(m.report)),
      );
  };
  return (
    <RowMenu name={props.name}>
      <RenameItem
        name={props.name}
        description={
          type() !== "bunker"
            ? "Its key and access are kept."
            : "Other bunkers reach this one by its name, so its address changes too. Its access and rules are kept."
        }
        changes={(to) => owner.edits.renameAgent(m.view()!, props.name, to)}
        href={(to) => href("agents", to)}
      />
      <RemoveItem
        name={props.name}
        kind={kind()}
        description={
          type() !== "bunker"
            ? `This ${kind()} can no longer reach your bunkers through the Perimeter.`
            : "The Perimeter forgets this bunker, along with its access and rules."
        }
        changes={() => owner.edits.removeAgent(m.view()!, props.name)}
        cleanup={leaveBunkers}
        href="#agents"
      />
    </RowMenu>
  );
}
function AddSandbox(props: { class: string }) {
  const m = useMonitor();
  // Only a Tinfoil-deployed Perimeter takes bunkers from the dashboard.
  return (
    <Show
      when={m.mode() !== "bearer"}
      fallback={
        <a class={props.class} href="#pair">
          <Icon name="plus" />
          Add bunker
        </a>
      }
    >
      <a
        class={props.class}
        href={DASHBOARD_BUNKERS}
        target="_blank"
        rel="noopener noreferrer"
      >
        <Icon name="plus" />
        Create bunker
      </a>
    </Show>
  );
}
async function addIdentity(
  m: ReturnType<typeof useMonitor>,
  name: string,
  pub: string,
  kind: owner.IdentityType,
  draft: owner.DeviceDraft,
  bunkers: string[],
  unlock: boolean,
) {
  const bunker = kind === "bunker",
    members = bunker
      ? []
      : bunkers.flatMap((b) => {
          const added = m.membersFor(b);
          return added ? [{ bunker: b, ...added }] : [];
        });
  if (m.view()!.config.identities?.[name])
    throw new Error(
      kind === "device"
        ? "This key is already in use."
        : "This name is already in use.",
    );
  const records = await Promise.all(
    members.map(
      async (added) => [added.bunker, await added.record(pub, unlock)] as const,
    ),
  );
  if (
    await m.edit(
      owner.edits.addIdentity(
        name,
        pub,
        kind,
        bunker ? undefined : draft,
        Object.fromEntries(records),
        unlock,
      ),
      href("agents", name),
    )
  )
    await Promise.all(members.map(({ add }) => add(pub).catch(m.report)));
}
// Adds a member by name and key, or a TRUSTED DEVICE by its key, named like
// the CLI names devices (`device-<hash>`) so it sorts with the others. A
// local Perimeter also adds bunkers here by name; a deployed one gets them
// from the dashboard.
export function AddAgent(props: {
  onInvite: (invite: { name: string; link: string }) => void;
}) {
  const m = useMonitor(),
    [kind, setKind] = createSignal<owner.IdentityType>("bunker"),
    [key, setKey] = createSignal(""),
    [nameInput, setNameInput] = createSignal(""),
    [draft, setDraft] = createSignal(owner.devicePreset(m.view()!, "basic")),
    [bunkers, setBunkers] = createSignal<string[]>([]),
    [admin, setAdmin] = createSignal(false),
    [withKey, setWithKey] = createSignal(false);
  const admins = () => kind() === "member" && m.options.admins;
  const invites = () => kind() === "member" && m.options.invite && !withKey();
  const parsed = () => {
    const [type, blob] = key().trim().split(/\s+/);
    if (/^(ssh-|ecdsa-|sk-)/.test(type ?? "") && blob) return `${type} ${blob}`;
  };
  const target = () =>
    kind() === "device" ? owner.deviceName(parsed() ?? "") : nameInput();
  const preset = () =>
    (Object.keys(owner.DEVICE_PRESETS) as owner.DevicePreset[]).find((p) =>
      owner.same(owner.devicePreset(m.view()!, p), draft()),
    ) ?? "custom";
  const change = (next: Record<string, owner.Mode | null>) =>
    setDraft((current) => {
      const actions = { ...current.actions };
      for (const [action, mode] of Object.entries(next))
        if (mode) actions[action] = mode;
        else delete actions[action];
      return { ...current, actions };
    });
  const memberBunkers = () =>
    owner.sandboxNames(m.view()!).filter((name) => m.membersFor(name));
  const submit = async (event: SubmitEvent) => {
    event.preventDefault();
    try {
      const pub = parsed(),
        name = target(),
        unlock = !!(admins() && admin());
      if (invites()) {
        if (m.view()!.config.identities?.[name])
          throw new Error("This name is already in use.");
        return props.onInvite({
          name,
          link: m.options.invite!({
            name,
            actions: draft().actions,
            bunkers: bunkers(),
            admin: unlock,
            expires: Math.floor(Date.now() / 1000) + INVITE_LIFETIME_SECONDS,
          }),
        });
      }
      if (!pub) throw new Error("Paste an SSH public key.");
      await addIdentity(m, name, pub, kind(), draft(), bunkers(), unlock);
    } catch (cause) {
      m.report(cause);
    }
  };
  return (
    <form onSubmit={submit} class="form-fields">
      <div class="network-options" role="radiogroup" aria-label="Identity">
        <For each={Object.keys(owner.IDENTITY_TYPES) as owner.IdentityType[]}>
          {(value) => (
            <label class="network-option">
              <input
                type="radio"
                name="identity"
                checked={kind() === value}
                onChange={() => setKind(value)}
              />
              <Icon name={owner.IDENTITY_TYPES[value].icon} />
              <strong>{owner.IDENTITY_TYPES[value].label}</strong>
            </label>
          )}
        </For>
      </div>
      <Show
        when={kind() !== "bunker" || m.mode() === "bearer"}
        fallback={
          <p class="connection-warning" role="note">
            Open the{" "}
            <a
              href={DASHBOARD_BUNKERS}
              target="_blank"
              rel="noopener noreferrer"
            >
              Tinfoil Dashboard
              <Icon name="external" />
            </a>{" "}
            to make a bunker.
          </p>
        }
      >
        <Show when={kind() !== "device"}>
          <label>
            Name
            <input
              required
              pattern="[a-z0-9][a-z0-9\-]{0,62}"
              title="Lowercase letters, digits and hyphens"
              value={nameInput()}
              onInput={(e) => setNameInput(e.currentTarget.value)}
              placeholder={kind() === "bunker" ? "work" : "alice"}
            />
          </label>
        </Show>
        <Show when={!invites()}>
          <label>
            SSH public key
            <textarea
              required
              rows={3}
              value={key()}
              onInput={(e) => setKey(e.currentTarget.value)}
              placeholder="ssh-ed25519 …"
            />
          </label>
        </Show>
        <Show when={kind() === "member" && m.options.invite}>
          <button
            type="button"
            class="link"
            onClick={() => setWithKey(!withKey())}
          >
            {withKey()
              ? "Create an invite link instead"
              : "Add with their SSH public key instead"}
          </button>
        </Show>
        <Show when={kind() !== "bunker"}>
          <div class="field">
            <span>Perimeter access</span>
            <div class="agent-access">
              <AgentConnectionAccess
                name={target()}
                connection={owner.PERIMETER}
                title={owner.presetOf(m.view()!, owner.PERIMETER).title}
                access={owner.deviceAccess(m.view()!, target(), draft())}
                onActions={change}
                control={
                  <AccessSelect
                    kind="preset"
                    label="Perimeter access preset"
                    value={preset()}
                    options={{
                      ...owner.DEVICE_PRESETS,
                      ...(preset() === "custom" && { custom: "Custom" }),
                    }}
                    disabled={["custom"]}
                    onChange={(choice) => {
                      if (choice !== "custom")
                        setDraft(owner.devicePreset(m.view()!, choice));
                    }}
                  />
                }
              />
              <Show when={admins()}>
                <div class="acct">
                  <label class="row">
                    <span class="access-toggle">
                      <Icon name="key" />
                      <b class="truncate">
                        Admin: unlocks this Perimeter and their bunkers
                      </b>
                    </span>
                    <input
                      type="checkbox"
                      role="switch"
                      checked={admin()}
                      onChange={(e) => setAdmin(e.currentTarget.checked)}
                    />
                  </label>
                </div>
              </Show>
            </div>
          </div>
          <Show when={memberBunkers().length}>
            <div class="field">
              <span>Bunkers</span>
              <div class="agent-access">
                <For each={memberBunkers()}>
                  {(bunker) => (
                    <div class="acct">
                      <label class="row">
                        <span class="access-toggle">
                          <Icon name="sandboxes" />
                          <b class="truncate">{bunker}</b>
                        </span>
                        <input
                          type="checkbox"
                          role="switch"
                          checked={bunkers().includes(bunker)}
                          onChange={(e) =>
                            setBunkers((chosen) =>
                              e.currentTarget.checked
                                ? [...chosen, bunker]
                                : chosen.filter((n) => n !== bunker),
                            )
                          }
                        />
                      </label>
                    </div>
                  )}
                </For>
              </div>
            </div>
          </Show>
        </Show>
        <button class="primary" disabled={m.busy()}>
          {invites()
            ? "Create invite link"
            : `Add ${owner.IDENTITY_TYPES[kind()].label.toLowerCase()}`}
        </button>
      </Show>
    </form>
  );
}
export function InviteSent(props: {
  name: string;
  link: string;
  back: () => void;
}) {
  const m = useMonitor();
  const requests = () =>
    (m.view()!.joins ?? []).filter(({ grant }) => grant.name === props.name);
  return (
    <div class="form-fields">
      <CopyField
        label={`Send ${props.name} this link. It works for an hour.`}
        value={props.link}
        copyLabel="Copy invite link"
      />
      <Show
        when={requests().length}
        fallback={
          <Loading label={`Waiting for ${props.name} to open the link…`} />
        }
      >
        <p>Type the code {props.name} sends you to approve them.</p>
        <div class="agent-access">
          <For each={requests()} keyed={(request) => request.key}>
            {(request) => <JoinRequest request={request()} />}
          </For>
        </div>
      </Show>
      <button type="button" onClick={props.back}>
        Back
      </button>
    </div>
  );
}
// Typing the code, rather than glancing at it, keeps a request made with someone else's key from passing.
function JoinRequest(props: {
  request: { key: string; grant: owner.InviteGrant };
}) {
  const m = useMonitor(),
    [typed, setTyped] = createSignal("");
  const code = (key: string) => m.options.joinCode!(key);
  const plain = (value: string) => value.replace(/[\s-]/g, "").toUpperCase();
  const clashes = () =>
    m
      .view()!
      .joins?.some(
        (other) =>
          other.key !== props.request.key &&
          code(other.key) === code(props.request.key),
      );
  return (
    <form
      class="resource-row waiting-row"
      onSubmit={(event) => {
        event.preventDefault();
        void addIdentity(
          m,
          props.request.grant.name,
          props.request.key,
          "member",
          { actions: props.request.grant.actions },
          props.request.grant.bunkers,
          props.request.grant.admin,
        ).catch(m.report);
      }}
    >
      <Icon name={owner.IDENTITY_TYPES.member.icon} />
      <strong class="collection-name" title={props.request.key}>
        {props.request.grant.name}
      </strong>
      <Show
        when={!clashes()}
        fallback={
          <span class="collection-description">
            Another request shows the same code. Decline both.
          </span>
        }
      >
        <input
          class="mono"
          aria-label={`Code ${props.request.grant.name} sent you`}
          placeholder="Code they sent you"
          autocomplete="off"
          value={typed()}
          onInput={(e) => setTyped(e.currentTarget.value)}
        />
      </Show>
      <button
        class="primary"
        disabled={
          m.busy() ||
          clashes() ||
          plain(typed()) !== plain(code(props.request.key))
        }
      >
        Approve
      </button>
      <button
        type="button"
        disabled={m.busy()}
        onClick={() =>
          void m.perform((client) => client.declineJoin(props.request.key))
        }
      >
        Decline
      </button>
    </form>
  );
}
// One compact choice per row, the same width in every row so they line up;
// a dot marks the level. A mixed group has no single value until one is chosen.
export function AccessSelect<T extends string>(props: {
  label: string;
  value: T | null;
  options: { [K in T]?: string };
  kind: "level" | "mode" | "preset";
  disabled?: T[];
  title?: string;
  inherited?: boolean;
  onChange: (value: T) => Promise<boolean> | void;
}) {
  // The server resolves the shown value, so the choice is held until its edit returns.
  const [chosen, setChosen] = createOptimistic<T | undefined>(undefined);
  const value = () => chosen() ?? props.value;
  return (
    <select
      class={`access-select ${props.kind}`}
      data-value={value() ?? "mixed"}
      data-inherited={props.inherited ? "" : undefined}
      aria-label={props.label}
      title={props.title}
      value={value() ?? ""}
      onClick={(event) => event.stopPropagation()}
      onChange={(event) => {
        const choice = event.currentTarget.value as T;
        setChosen(() => choice);
        void props.onChange(choice);
      }}
    >
      <Show when={value() === null}>
        <option value="" disabled>
          Mixed
        </option>
      </Show>
      {/* Keyed by value, so a refreshed list keeps the chosen option in place. */}
      <For each={Object.keys(props.options) as T[]}>
        {(value) => (
          <option value={value} disabled={props.disabled?.includes(value)}>
            {props.options[value]}
          </option>
        )}
      </For>
    </select>
  );
}
function ResetAccess(props: { label: string; onReset: () => unknown }) {
  return (
    <button
      type="button"
      class="icon-button ghost access-reset"
      aria-label={`Reset ${props.label}`}
      title="Reset"
      onClick={(event) => {
        // Inside a group's summary, the click would also open or close it.
        event.preventDefault();
        props.onReset();
      }}
    >
      <Icon name="reset" />
    </button>
  );
}
function Actions(props: {
  holder?: owner.Holder;
  connection: string;
  own?: Record<string, owner.Mode>;
  nodes: owner.AccessNode[];
  noun?: string;
  persist?: string;
  // Shows only rows matching this, with their groups open.
  search?: string;
  floors?: Map<string, owner.Mode>;
  onSet: (
    actions: Record<string, owner.Mode | null>,
  ) => Promise<boolean> | void;
}) {
  const modes = (node: owner.AccessNode): owner.Mode[] => [
    node.mode,
    ...node.children.flatMap(modes),
  ];
  const display = (node: owner.AccessNode): owner.Mode | null =>
    new Set(modes(node)).size === 1 ? node.mode : null;
  const builtin = () => owner.isBuiltin(props.connection);
  const descendants = (node: owner.AccessNode): string[] => [
    node.key,
    ...node.children.flatMap(descendants),
  ];
  // The holder's own access to a row's actions; a resource setting below it changes nothing.
  const floor = (node: owner.AccessNode) =>
    descendants(node)
      .map((key) => props.floors?.get(key) ?? "off")
      .reduce((a, b) => (owner.atLeast(a, b) ? b : a));
  const set = (node: owner.AccessNode, value: owner.Mode | null) => {
    const actions: Record<string, owner.Mode | null> = Object.fromEntries(
      descendants(node).map((k) => [k, null]),
    );
    actions[node.key] = value;
    return props.onSet(actions);
  };
  // A chain of single children is one row, set at its deepest action.
  const merge = (
    node: owner.AccessNode & { lead?: string },
  ): owner.AccessNode & { lead?: string } =>
    node.children.length === 1
      ? merge({
          ...node.children[0],
          lead: node.lead ? `${node.lead} · ${node.title}` : node.title,
        })
      : node;
  // Keyed by action name: node objects are rebuilt on every view update,
  // and keying by them would recreate (and close) the rows.
  const byKey = createMemo(
    () =>
      new Map(
        props.nodes
          .filter((n) => !props.search || matches(n, props.search))
          .map(merge)
          .map((n) => [n.key, n]),
      ),
  );
  return (
    <For each={[...byKey().keys()]}>
      {(key) => {
        const node = () => byKey().get(key)!;
        const value = () => display(node());
        const label = () =>
          node().lead ? `${node().lead} · ${node().title}` : node().title;
        // A group whose own title matches shows every action in it.
        const hit = () =>
          !props.search || label().toLowerCase().includes(props.search);
        const controls = () => (
          <>
            <span
              class={[
                "access-action-title",
                { "access-group-title": !!node().children.length },
              ]}
            >
              <Show when={node().children.length}>
                <Icon name="arrow" />
              </Show>
              <Show
                when={node().lead && !node().children.length}
                fallback={label()}
              >
                {node().lead}
                <small class="access-action-leaf"> · {node().title}</small>
              </Show>
              <Show when={value() === null}>
                <span class="access-modified" title="Actions inside differ">
                  *
                </span>
              </Show>
              <Show when={builtin() && node().effects.includes("admin")}>
                <small class="access-warning">
                  Grants control of the Perimeter
                </small>
              </Show>
            </span>
            <span class="access-action-leader" aria-hidden="true" />
            <Show when={props.own?.[node().key]}>
              <ResetAccess
                label={`${label()}${props.noun ? ` ${props.noun}` : ""}`}
                onReset={() => set(node(), null)}
              />
            </Show>
            <AccessSelect
              kind="mode"
              label={`${label()} ${props.noun ?? "permission"}`}
              value={value()}
              inherited={!props.own?.[node().key]}
              title={owner.provenance(node(), props.holder)}
              options={
                props.floors
                  ? Object.fromEntries(
                      (
                        Object.entries(owner.MODES) as [owner.Mode, string][]
                      ).filter(([mode]) => owner.atLeast(mode, floor(node()))),
                    )
                  : owner.MODES
              }
              onChange={(mode) => {
                if (value() !== mode) return set(node(), mode);
              }}
            />
          </>
        );
        const children = () => (
          <div class="access-children">
            <Actions
              holder={props.holder}
              connection={props.connection}
              own={props.own}
              nodes={node().children}
              persist={props.persist}
              search={hit() ? undefined : props.search}
              floors={props.floors}
              onSet={props.onSet}
            />
          </div>
        );
        return (
          <Show
            when={node().children.length}
            fallback={
              <div class="access-action hstack gap-12">{controls()}</div>
            }
          >
            <Disclosure
              class="access-action-group"
              summaryClass="access-action hstack gap-12"
              persist={props.persist && `${props.persist}/${key}`}
              open={!!props.search}
              label={label()}
              chevron={false}
              summary={controls()}
            >
              {children}
            </Disclosure>
          </Show>
        );
      }}
    </For>
  );
}
// Short lists are scanned by eye; past this many actions a search helps.
const ACTION_SEARCH_THRESHOLD = 20;
// A search showing more rows than this leaves groups as they were, since opening them all would bury the matches.
const SEARCH_REVEAL_LIMIT = 50;
const matches = (node: owner.AccessNode, q: string): boolean =>
  node.title.toLowerCase().includes(q) ||
  node.children.some((child) => matches(child, q));
export function AgentConnectionAccess(props: {
  name: string;
  holder?: owner.Holder;
  connection: string;
  title?: string;
  // Starts with actions listed unless the bunker has no access, for short lists of rows.
  defaultOpen?: boolean;
  // A draft shown in place of saved access, whose action changes go to onActions.
  access?: ReturnType<typeof owner.agentAccess>[number];
  onActions?: (actions: Record<string, owner.Mode | null>) => void;
  control?: JSX.Element;
  settings?: boolean;
  index?: number;
  ref?: (row: HTMLDivElement) => void;
}) {
  const m = useMonitor();
  const entry = createMemo(
    () =>
      props.access ??
      owner.agentAccess(
        m.view()!,
        props.name,
        props.connection,
        props.holder,
      )[0],
  );
  const key = href(
    "access",
    props.holder ?? "identities",
    props.name,
    props.connection,
  );
  const [expanded, setExpanded] = m.disclosure(
    key,
    !!props.defaultOpen && (entry().reaches || entry().overrides > 0),
  );
  // The shared tree has the holder's shape; reading entry().actions would settle every closed row's tree.
  const singleAction = () => {
    const nodes =
      m.view()!.config.action_trees?.[props.connection] ?? entry().actions;
    return nodes.length === 1 && !nodes[0].children?.length;
  };
  const leaves = (nodes: owner.AccessNode[]): number =>
    nodes.reduce(
      (sum, node) => sum + (node.children.length ? leaves(node.children) : 1),
      0,
    );
  const searchable = () => leaves(entry().actions) > ACTION_SEARCH_THRESHOLD;
  const effectRows = () =>
    !owner.isBuiltin(props.connection) && entry().effects.length > 0;
  // A kind's parent is named by fewer parts, so it sorts first; kinds that receive sort after those that hold.
  const kinds = () =>
    Object.entries(owner.presetOf(m.view()!, props.connection).resources ?? {})
      .sort(
        ([, a], [, b]) =>
          Number(a.reach === "recipient") - Number(b.reach === "recipient") ||
          a.names[0].split("/").length - b.names[0].split("/").length,
      )
      .map(([kind]) => kind);
  const ownResources = () =>
    Object.values(entry().own?.resources ?? {}).flatMap(Object.keys);
  const effectsSet = () => Object.keys(entry().own?.effects ?? {}).length;
  const expandable = () =>
    props.settings ||
    !singleAction() ||
    rules().length > 0 ||
    effectRows() ||
    kinds().length > 0;
  const open = () => expanded() && expandable();
  const id = createUniqueId();
  const [query, setQuery] = createSignal("");
  const needle = () => query().trim().toLowerCase();
  // Whole top-level groups match, so setting a group still covers every action in it.
  const shown = createMemo(
    () => entry().actions.filter((node) => matches(node, needle())),
    { lazy: true },
  );
  const found = (nodes: owner.AccessNode[]): number =>
    nodes.reduce(
      (sum, node) =>
        sum + (matches(node, needle()) ? 1 + found(node.children) : 0),
      0,
    );
  const rules = createMemo(() =>
    Object.entries(
      owner.holders(m.view()!, props.holder)[props.name]?.rules ?? {},
    ).filter(([, rule]) =>
      rule.grants.some((grant) => grant.connection === props.connection),
    ),
  );
  const setAccess = (access: Parameters<typeof owner.edits.setAccess>[2]) =>
    m.edit(
      owner.edits.setAccess(props.name, props.connection, access, props.holder),
    );
  // A search renders its own rows, so the groups it opens leave the saved ones as they were.
  const list = (searching?: boolean) => (
    <Actions
      holder={props.holder}
      connection={props.connection}
      own={entry().own?.actions}
      nodes={shown()}
      persist={searching ? undefined : key}
      search={searching ? needle() : undefined}
      onSet={(actions) =>
        props.onActions ? props.onActions(actions) : setAccess({ actions })
      }
    />
  );
  const general = () => (
    <Show when={!singleAction() || effectRows()}>
      <div class="access-block">
        <div class="access-heading">
          <h4>General access</h4>
          <Show when={searchable() || query()}>
            <Search label="Search actions" value={query()} onInput={setQuery} />
          </Show>
        </div>
        <div class="access-actions">
          <Show when={!singleAction()}>
            <Show
              when={needle() && found(shown()) <= SEARCH_REVEAL_LIMIT}
              fallback={list()}
            >
              {list(true)}
            </Show>
            <Show when={query() && !shown().length}>
              <p class="muted">No matching actions.</p>
            </Show>
          </Show>
          <Show when={effectRows()}>
            <Disclosure
              class="access-action-group"
              summaryClass="access-action hstack gap-12"
              persist={`${key}/effects`}
              label="Effects"
              chevron={false}
              summary={
                <span class="access-action-title access-group-title">
                  <Icon name="arrow" />
                  Effects
                  <Show when={effectsSet()}>
                    <small class="access-action-leaf">
                      {" "}
                      · {effectsSet()}{" "}
                      {effectsSet() === 1 ? "effect set" : "effects set"}
                    </small>
                  </Show>
                </span>
              }
            >
              {() => (
                <div class="access-children">
                  <Actions
                    holder={props.holder}
                    connection={props.connection}
                    own={entry().own?.effects}
                    noun="effect"
                    nodes={entry().effects.map((row) => ({
                      ...row,
                      effects: [],
                      children: [],
                    }))}
                    onSet={(effects) => setAccess({ effects })}
                  />
                </div>
              )}
            </Disclosure>
          </Show>
        </div>
      </div>
    </Show>
  );
  const scoped = () => kinds().length > 0 && !props.access;
  const title = () => (
    <>
      <Show
        when={props.connection === owner.BUNKERS}
        fallback={<ConnectorIcon preset={entry().preset} />}
      >
        <Icon name="agents" />
      </Show>
      <b class="truncate" title={props.title ?? props.connection}>
        {props.title ?? props.connection}
      </b>
      <span
        class={["access-caret", { hidden: !expandable(), expanded: open() }]}
        aria-hidden="true"
      >
        <Icon name="arrow" />
      </span>
      <Show when={entry().overrides}>
        <small class="muted">
          {entry().overrides}{" "}
          {entry().overrides === 1 ? "action set" : "actions set"}
        </small>
      </Show>
      <Show when={rules().length}>
        <small class="muted">
          {rules().length} {rules().length === 1 ? "rule" : "rules"}
        </small>
      </Show>
      <Show when={ownResources().length}>
        <small class="muted" title={ownResources().join(", ")}>
          {ownResources().length}{" "}
          {ownResources().length === 1 ? "resource" : "resources"}
        </small>
      </Show>
    </>
  );
  return (
    <div class="acct" ref={props.ref} data-index={props.index}>
      <div class="row">
        <button
          class={["access-toggle", { off: !entry().reaches }]}
          type="button"
          aria-label={`Actions for ${props.title ?? props.connection}`}
          aria-expanded={open() ? "true" : "false"}
          aria-controls={id}
          disabled={!expandable()}
          onClick={() => setExpanded(!expanded())}
        >
          {title()}
        </button>
        <Show when={!owner.isBuiltin(props.connection)}>
          <Show when={entry().own?.level}>
            <ResetAccess
              label={`access for ${props.title ?? props.connection}`}
              onReset={() => setAccess({ level: null })}
            />
          </Show>
          <AccessSelect<owner.Level>
            kind="level"
            label={`Access for ${props.title ?? props.connection}`}
            value={entry().level}
            options={Object.fromEntries(entry().levels)}
            disabled={entry().preset === owner.BUNKERS ? ["allow"] : []}
            onChange={(value) => {
              if (entry().own?.level !== value)
                return m.edit(
                  owner.edits.setLevel(
                    m.view()!,
                    props.name,
                    props.connection,
                    value,
                    props.holder,
                  ),
                );
            }}
          />
        </Show>
        {props.control}
      </div>
      <div
        id={id}
        class={["access-disclosure", { expanded: open() }]}
        inert={!open()}
        aria-hidden={open() ? undefined : "true"}
      >
        <div>
          <Show when={open()}>
            <Show when={scoped()}>
              <For each={kinds()}>
                {(kind) => (
                  <ResourceKind
                    name={props.name}
                    holder={props.holder}
                    connection={props.connection}
                    kind={kind}
                    persist={key}
                    entry={entry()}
                    onSet={(selector, access) =>
                      setAccess({
                        resources: { [kind]: { [selector]: access } },
                      })
                    }
                  />
                )}
              </For>
            </Show>
            {general()}
            <Show when={rules().length}>
              <div class="access-block access-rules">
                <h4>Rules</h4>
                <p class="muted">
                  Narrow, least-scoped actions you approved and saved.{" "}
                  <a href="#connections/rules">All saved rules</a>
                </p>
                <For each={rules()}>
                  {([id, rule]) => (
                    <div class="access-rule hstack gap-12">
                      <RuleText rule={rule} agent={props.name} id={id} />
                      <RemoveRule agent={props.name} id={id} />
                    </div>
                  )}
                </For>
              </div>
            </Show>
            <Show when={props.settings}>
              <div class="access-block">
                <Connection name={props.connection} />
              </div>
            </Show>
          </Show>
        </div>
      </div>
    </div>
  );
}
// The resources of one kind a holder has access set for, and a box to add another.
function ResourceKind(props: {
  name: string;
  holder?: owner.Holder;
  connection: string;
  kind: string;
  persist: string;
  entry: ReturnType<typeof owner.agentAccess>[number];
  onSet: (selector: string, access: owner.AccessEdit) => Promise<boolean>;
}) {
  const m = useMonitor();
  const id = createUniqueId();
  const spec = () =>
    owner.presetOf(m.view()!, props.connection).resources![props.kind];
  // Suggestions are the resources that requests on the connection have named.
  const seen = createMemo(() => [
    ...new Set(
      m
        .requests()
        .filter((r) => r.facts.connection === props.connection)
        .map((r) => r.facts.resources?.[props.kind])
        .flatMap((g) => [...(g?.names ?? []), ...(g?.private ?? [])]),
    ),
  ]);
  const resources = () =>
    props.entry.resources.filter((r) => r.kind === props.kind);
  const [resource, setResource] = createSignal("");
  const [adding, setAdding] = createSignal(false);
  let addField: HTMLInputElement | undefined;
  const closeAdd = () => {
    setResource("");
    setAdding(false);
  };
  return (
    <div class="access-block">
      <div class="access-heading">
        <h4>By {props.kind}</h4>
        <Show
          when={adding()}
          fallback={
            <button
              type="button"
              onClick={() => {
                setAdding(true);
                flush();
                addField?.focus();
              }}
            >
              <Icon name="plus" />
              Add {props.kind}
            </button>
          }
        >
          <form
            class="access-add"
            onSubmit={async (event) => {
              event.preventDefault();
              const selector = spec().ignore_case
                ? resource().toLowerCase()
                : resource();
              if (await props.onSet(selector, {})) closeAdd();
            }}
          >
            <input
              ref={addField}
              aria-label={`Add ${props.kind}`}
              list={`${id}-resources`}
              placeholder={
                spec().names[0].includes("/")
                  ? spec().names[0].replace(/[{}*]/g, "")
                  : props.kind
              }
              required
              value={resource()}
              onInput={(event) => setResource(event.currentTarget.value)}
              onKeyDown={(event) => {
                if (event.key === "Escape") closeAdd();
              }}
              onBlur={() => {
                if (!resource()) closeAdd();
              }}
            />
            <button type="submit" disabled={m.busy()}>
              Add
            </button>
            <datalist id={`${id}-resources`}>
              <For
                each={seen().filter(
                  (name) => !resources().some((own) => own.key === name),
                )}
              >
                {(name) => <option value={name} />}
              </For>
            </datalist>
          </form>
        </Show>
      </div>
      <Show when={adding()}>
        <p class="muted">
          Access for requests to a matching {props.kind}; the closest match
          decides. Use * within a part and ** across the parts of a path.
        </p>
      </Show>
      <Show when={resources().length}>
        <div class="access-actions">
          <For each={resources().map((r) => r.key)}>
            {(selector) => (
              <ResourceAccess
                name={props.name}
                holder={props.holder}
                connection={props.connection}
                persist={`${props.persist}/resources/${props.kind}/${selector}`}
                resource={resources().find((r) => r.key === selector)!}
                levels={props.entry.levels}
                floor={props.entry.level}
                onSet={(access) => props.onSet(selector, access)}
              />
            )}
          </For>
        </div>
      </Show>
    </div>
  );
}
function ResourceAccess(props: {
  name: string;
  holder?: owner.Holder;
  connection: string;
  persist: string;
  resource: ReturnType<typeof owner.agentAccess>[number]["resources"][number];
  levels: [owner.Level, string][];
  floor: owner.Level;
  onSet: (access: owner.AccessEdit) => Promise<boolean>;
}) {
  const own = () => props.resource.own;
  const set = () => Object.keys(own()?.actions ?? {}).length;
  return (
    <Disclosure
      class="access-action-group"
      summaryClass="access-action hstack gap-12"
      persist={props.persist}
      label={props.resource.key}
      chevron={false}
      summary={
        <>
          <span class="access-action-title access-group-title">
            <Icon name="arrow" />
            {props.resource.key}
            <Show when={set()}>
              <small class="access-action-leaf">
                {" "}
                · {set()} {set() === 1 ? "action set" : "actions set"}
              </small>
            </Show>
          </span>
          <span class="access-action-leader" aria-hidden="true" />
          <Show when={own()}>
            <RowMenu name={props.resource.key} class="access-menu">
              <RemoveItem
                name={props.resource.key}
                kind="resource"
                description="Its access goes back to a broader match's, or the connection's."
                changes={() =>
                  owner.edits.removeResource(
                    props.name,
                    props.connection,
                    props.resource.kind,
                    props.resource.key,
                    props.holder,
                  )
                }
              />
            </RowMenu>
          </Show>
          <Show when={own()?.level}>
            <ResetAccess
              label={`access for ${props.resource.key}`}
              onReset={() => props.onSet({ level: null })}
            />
          </Show>
          <AccessSelect<owner.Level>
            kind="level"
            label={`Access for ${props.resource.key}`}
            value={props.resource.level}
            inherited={!own()?.level}
            options={Object.fromEntries(
              props.levels.filter(([level]) =>
                owner.atLeast(level, props.floor),
              ),
            )}
            onChange={(level) => {
              if (props.resource.level !== level) return props.onSet({ level });
            }}
          />
        </>
      }
    >
      {() => (
        <div class="access-children">
          <Actions
            holder={props.holder}
            connection={props.connection}
            own={own()?.actions}
            nodes={props.resource.actions}
            floors={props.resource.floors}
            persist={props.persist}
            onSet={(actions) => props.onSet({ actions })}
          />
        </div>
      )}
    </Disclosure>
  );
}
// Rows are drawn only around the visible part of the list, at this height until measured.
const ROW_ESTIMATE_PX = 49;
const OVERSCAN_ROWS = 6;
// Named for its bunker, so the rows below read as that bunker's settings.
function AgentAccess(props: { name: string; holder?: owner.Holder }) {
  const m = useMonitor();
  const rows = createMemo(() => [
    ...(owner.sandboxNames(m.view()!).length > 1 ? [owner.BUNKERS] : []),
    ...Object.keys(m.view()!.config.connections ?? {})
      .filter((connection) => connection !== owner.BUNKERS)
      .sort(owner.byConnector(m.view()!)),
  ]);
  let list!: HTMLDivElement;
  const [version, setVersion] = createSignal(0);
  const options = (): VirtualizerOptions<HTMLDivElement, HTMLDivElement> => ({
    count: rows().length,
    getScrollElement: () => list,
    estimateSize: () => ROW_ESTIMATE_PX,
    getItemKey: (index) => rows()[index],
    overscan: OVERSCAN_ROWS,
    scrollToFn: elementScroll,
    observeElementRect,
    observeElementOffset,
    useAnimationFrameWithResizeObserver: true,
    onChange: (instance) => {
      instance._willUpdate();
      setVersion((v) => v + 1);
    },
  });
  const virtualizer = new Virtualizer(untrack(options));
  createEffect(options, (next) => {
    virtualizer.setOptions(next);
    virtualizer._willUpdate();
    setVersion((v) => v + 1);
  });
  onSettled(() => {
    const cleanup = virtualizer._didMount();
    virtualizer._willUpdate();
    return cleanup;
  });
  const items = createMemo(() => (version(), virtualizer.getVirtualItems()));
  return (
    <section
      class="stack gap-12"
      aria-label={`Connection access for ${props.name}`}
    >
      <SectionHeading
        title="Connection access"
        description={
          props.name === owner.GLOBAL && props.holder === "groups"
            ? "What every identity can reach wherever neither its own access nor another group's is set."
            : props.holder === "groups"
              ? `What bunkers in ${props.name} can reach wherever their own access is not set.`
              : `What ${props.name} can reach through the Perimeter, and what asks you first.`
        }
      />
      <div class="agent-access virtual" ref={list}>
        <div
          style={{
            "padding-top": `${items()[0]?.start ?? 0}px`,
            "padding-bottom": `${virtualizer.getTotalSize() - (items().at(-1)?.end ?? 0)}px`,
          }}
        >
          <For each={items().map((item) => rows()[item.index])}>
            {(connection, i) => (
              <AgentConnectionAccess
                ref={virtualizer.measureElement}
                index={items()[i()]?.index}
                name={props.name}
                holder={props.holder}
                connection={connection}
                settings={owner.serviceNames(m.view()!).includes(connection)}
                title={
                  connection === owner.BUNKERS
                    ? m.view()!.presets[owner.BUNKERS].title
                    : owner.isBuiltin(connection)
                      ? owner.presetOf(m.view()!, connection).title
                      : undefined
                }
              />
            )}
          </For>
        </div>
        <Show
          when={
            !owner
              .serviceNames(m.view()!)
              .some((connection) => connection !== owner.BUNKERS)
          }
        >
          <p>
            No connections yet.{" "}
            <a href="#connections/catalog">Add a connection</a>
          </p>
        </Show>
      </div>
    </section>
  );
}
function SandboxAccess(props: { name: string }) {
  const m = useMonitor(),
    id = createUniqueId();
  return (
    <div class="setting-row">
      <span>
        <label for={id}>Bunker access</label>
        <small id={`${id}-description`}>
          Turning this off closes existing SSH sessions.
        </small>
      </span>
      <input
        id={id}
        type="checkbox"
        role="switch"
        aria-describedby={`${id}-description`}
        checked={owner.publishesRoutes(m.view()!, props.name)}
        onChange={(e) =>
          void m.edit(
            owner.edits.setRoutes(props.name, e.currentTarget.checked),
          )
        }
      />
    </div>
  );
}
function WebTerminal(props: { name: string }) {
  const m = useMonitor(),
    id = createUniqueId();
  return (
    <div class="setting-row">
      <span>
        <label for={id}>Web terminal</label>
        <small id={`${id}-description`}>
          Open shells in this bunker from the browser.
        </small>
      </span>
      <input
        id={id}
        type="checkbox"
        role="switch"
        aria-describedby={`${id}-description`}
        checked={owner.webTerminal(m.view()!, props.name)}
        onChange={async (e) => {
          const on = e.currentTarget.checked;
          if ((await m.edit(owner.edits.setWebTerminal(props.name, on))) && !on)
            m.closeShell(props.name);
        }}
      />
    </div>
  );
}
function IdentityPolicy(props: { name: string }) {
  const m = useMonitor();
  const identity = () => m.view()!.config.identities?.[props.name];
  const binding = () =>
    identity()?.certificate ? `certificate key ID ${props.name}` : undefined;
  const groups = () =>
    (identity()?.groups ?? []).filter((group) =>
      owner.groupNames(m.view()!).includes(group),
    );
  return (
    <>
      <Show when={binding()}>
        {(text) => (
          <div class="setting-row">
            <span>
              Signs in with
              <small>
                Certificates from the identity CA with this key ID sign in as
                it.
              </small>
            </span>
            <span class="key-pill">
              <code>{text()}</code>
            </span>
          </div>
        )}
      </Show>
      <Show when={groups().length}>
        <div class="setting-row">
          <span>
            Groups
            <small>Gets each group's access wherever its own is not set.</small>
          </span>
          <span class="agent-advanced-actions">
            <For each={groups()}>
              {(group) => (
                <a class="key-pill" href={href("group", group)}>
                  <Icon name="tag" />
                  {group}
                </a>
              )}
            </For>
          </span>
        </div>
      </Show>
    </>
  );
}
const MEMBER_ROLES = {
  member: { label: "Member", description: "Opens shells in this bunker." },
  admin: {
    label: "Administrator",
    description: "Opens shells in this bunker and can unlock it.",
  },
};
type MemberRole = keyof typeof MEMBER_ROLES;
type BunkerKeys = { keys?: string[]; error?: string };
function MemberAccess(props: { name: string }) {
  const m = useMonitor(),
    [adding, setAdding] = createSignal(false),
    [saving, setSaving] = createSignal(false),
    [who, setWho] = createSignal(""),
    [role, setRole] = createSignal<MemberRole>("member");
  // Untracked, so the bunker is asked on opening and after an add, not on every inventory refresh.
  const listed = createMemo(
    () =>
      untrack(() => m.membersFor(props.name)!)
        .list()
        .then(
          (keys): BunkerKeys => ({ keys }),
          (cause): BunkerKeys => ({ error: cause?.message ?? String(cause) }),
        ),
    { loadingValue: undefined },
  );
  const identities = () => m.view()!.config.identities ?? {};
  const holder = (key: string) =>
    Object.keys(identities()).find((name) => identities()[name].key === key);
  const record = (name = "") =>
    (owner.identityData(m.view()!, name) as Record<string, owner.Json>)?.[
      props.name
    ];
  const admin = (name?: string) => typeof record(name) === "object";
  const candidates = () =>
    Object.keys(identities()).filter(
      (name) =>
        owner.identityType(m.view()!, name) !== "bunker" &&
        identities()[name].key &&
        !admin(name),
    );
  const add = async (event: SubmitEvent) => {
    event.preventDefault();
    const members = m.membersFor(props.name)!,
      key = identities()[who()].key!;
    setSaving(true);
    try {
      const record = await members.record(key, role() === "admin");
      await members.add(key);
      void refresh(listed);
      if (
        await m.edit(
          owner.edits.addBunker(m.view()!, who(), props.name, record),
        )
      )
        setAdding(false);
    } catch (cause) {
      m.report(cause);
    } finally {
      setSaving(false);
    }
  };
  const remove = async (key: string) => {
    const name = holder(key);
    if (
      !(await askConfirm({
        title: `Remove ${name ?? "this key"} from ${props.name}?`,
        description: admin(name)
          ? "They can no longer open or unlock this bunker. They keep the disk key they were given."
          : "They can no longer open this bunker.",
        confirmLabel: "Remove member",
        destructive: true,
      }))
    )
      return;
    setSaving(true);
    try {
      // The bunker's list offers the removal again if only the record was dropped.
      if (
        record(name) === undefined ||
        (await m.edit(owner.edits.removeBunker(m.view()!, name!, props.name)))
      ) {
        await m.membersFor(props.name)!.remove(key);
        void refresh(listed);
      }
    } catch (cause) {
      m.report(cause);
    } finally {
      setSaving(false);
    }
  };
  return (
    <section>
      <div class="setting-row">
        <span>
          Member access
          <small>Who may open this bunker besides you.</small>
        </span>
        <button
          disabled={!candidates().length}
          title={
            candidates().length
              ? undefined
              : "Add a member or trusted device to this Perimeter first"
          }
          onClick={() => {
            setWho(candidates()[0]);
            setRole("member");
            setAdding(true);
          }}
        >
          <Icon name="plus" />
          Add member
        </button>
      </div>
      <div class="agent-access">
        <Switch>
          <Match when={!listed()}>
            <div class="acct">
              <Loading label="Asking the bunker for its members…" />
            </div>
          </Match>
          <Match when={listed()?.error}>
            {(error) => (
              <div class="acct">
                <div class="row">
                  <span role="alert">{error()}</span>
                  <button
                    type="button"
                    class="link"
                    onClick={() => void refresh(listed)}
                  >
                    Try again
                  </button>
                </div>
              </div>
            )}
          </Match>
          <Match when={!listed()?.keys?.length}>
            <div class="acct">
              <span class="collection-description">No members yet.</span>
            </div>
          </Match>
          <Match when={true}>
            <For each={listed()?.keys}>
              {(key) => (
                <div class="acct">
                  <div class="row">
                    <span class="access-toggle">
                      <Icon name={holder(key) ? "person" : "key"} />
                      <b class="truncate" title={key}>
                        {holder(key) ?? key}
                      </b>
                    </span>
                    <span class="count">
                      {
                        MEMBER_ROLES[admin(holder(key)) ? "admin" : "member"]
                          .label
                      }
                    </span>
                    <button
                      type="button"
                      class="icon-button ghost"
                      aria-label={`Remove ${holder(key) ?? "this key"}`}
                      title="Remove"
                      disabled={saving() || m.busy()}
                      onClick={() => void remove(key)}
                    >
                      <Icon name="close" />
                    </button>
                  </div>
                </div>
              )}
            </For>
          </Match>
        </Switch>
      </div>
      <Modal
        class="dialog-panel"
        title={`Add a member to ${props.name}`}
        description="They reach it through this Perimeter with their own key."
        notice={m.message()}
        open={adding()}
        onClose={() => setAdding(false)}
      >
        <div class="dialog-body">
          <form onSubmit={add} class="form-fields">
            <label>
              Identity
              <select
                value={who()}
                onChange={(e) => setWho(e.currentTarget.value)}
              >
                <For each={candidates()}>
                  {(name) => <option>{name}</option>}
                </For>
              </select>
            </label>
            <div class="network-options" role="radiogroup" aria-label="Role">
              <For each={Object.keys(MEMBER_ROLES) as MemberRole[]}>
                {(value) => (
                  <label class="network-option">
                    <input
                      type="radio"
                      name="role"
                      checked={role() === value}
                      onChange={() => setRole(value)}
                    />
                    <span>
                      <strong>{MEMBER_ROLES[value].label}</strong>
                      <small>{MEMBER_ROLES[value].description}</small>
                    </span>
                  </label>
                )}
              </For>
            </div>
            <button class="primary" disabled={saving() || m.busy()}>
              Add member
            </button>
          </form>
        </div>
      </Modal>
    </section>
  );
}
function AgentSettings(props: { name: string }) {
  const m = useMonitor();
  return (
    <Show
      when={owner.identityType(m.view()!, props.name) === "bunker"}
      fallback={
        <div class="agent-settings">
          <section>
            <SandboxAccess name={props.name} />
            <IdentityPolicy name={props.name} />
          </section>
        </div>
      }
    >
      <BunkerSettings name={props.name} />
    </Show>
  );
}
function BunkerSettings(props: { name: string }) {
  const m = useMonitor();
  const [copyFrom, setCopyFrom] = createSignal("");
  const identity = () => m.view()!.config.identities?.[props.name];
  const copySources = () =>
    owner.sandboxNames(m.view()!).filter((name) => name !== props.name);
  const address = () => `${props.name}.sandbox`;
  return (
    <div class="agent-settings">
      <section>
        <div class="setting-row">
          <span>
            Address
            <small>Other bunkers connect to this one here.</small>
          </span>
          <span class="key-pill">
            <code>{address()}</code>
            <Copy icon text={address()} label="Copy address" />
          </span>
        </div>
        <WebTerminal name={props.name} />
        <IdentityPolicy name={props.name} />
      </section>
      <Show when={m.membersFor(props.name)}>
        <MemberAccess name={props.name} />
      </Show>
      <Show when={identity()}>
        <Disclosure
          class="resource-disclosure section-disclosure agent-maintenance"
          summary={
            <DisclosureHeading
              title="Advanced"
              description="Perimeter keys and profile"
              small
            />
          }
        >
          {() => (
            <div class="section-content agent-advanced">
              <div class="setting-row">
                <span>
                  Perimeter keys
                  <small>Only needed if you set up SSH by hand.</small>
                </span>
                <span class="agent-advanced-actions">
                  <span class="key-pill" title={m.view()!.host_key}>
                    <span class="key-pill-label">Host key</span>
                    <code>{m.view()!.host_key.trim().slice(0, 24)}…</code>
                    <Copy
                      icon
                      text={m.view()!.host_key.trim()}
                      label="Copy host key"
                    />
                  </span>
                  <span class="key-pill">
                    <span class="key-pill-label">CA certificate</span>
                    <Copy
                      icon
                      text={m.view()!.ca}
                      label="Copy CA certificate"
                    />
                  </span>
                </span>
              </div>
              <Show when={copySources().length}>
                <div class="setting-row">
                  <span>
                    Copy bunker profile
                    <small>
                      Takes its connection access, actions, rules and groups.
                    </small>
                  </span>
                  <span class="agent-advanced-actions">
                    <select
                      aria-label="Copy profile from"
                      value={copyFrom()}
                      onChange={(e) => setCopyFrom(e.currentTarget.value)}
                    >
                      <option value="">Choose bunker</option>
                      <For each={copySources()}>
                        {(name) => <option>{name}</option>}
                      </For>
                    </select>
                    <button
                      disabled={!copyFrom() || m.busy()}
                      onClick={() =>
                        void m.edit(
                          owner.edits.copySettings(
                            m.view()!,
                            copyFrom(),
                            props.name,
                          ),
                        )
                      }
                    >
                      Override
                    </button>
                  </span>
                </div>
              </Show>
            </div>
          )}
        </Disclosure>
      </Show>
    </div>
  );
}
