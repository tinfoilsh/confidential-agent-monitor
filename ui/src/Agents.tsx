import {
  For,
  Show,
  createMemo,
  createSignal,
  createUniqueId,
  type JSX,
} from "solid-js";
import * as owner from "./owner.js";
import {
  Copy,
  CopyField,
  askConfirm,
  askText,
  ConnectorIcon,
  Empty,
  DisclosureHeading,
  Icon,
  LazyDetails,
  PiSpinner,
  RemoveRule,
  RenameItem,
  ResourceDisclosure,
  RowMenu,
  RuleText,
  Search,
  SectionHeading,
  SkeletonRows,
  href,
} from "./components";
import { useMonitor, type BunkerMembers } from "./monitor";

export function Agents(props: { expanded?: string; group?: string }) {
  const m = useMonitor();
  // Two kinds of row, nothing else: SANDBOXES are what the Monitor
  // contains and what you configure; TRUSTED DEVICES are your own keys
  // (enrolled by `tinfoil attest-ssh`) that may reach sandboxes through
  // the Monitor. Anything that is neither is listed with the sandboxes.
  const type = (name: string) =>
    owner.isDevice(name) ? "devices" : "sandboxes";
  const summaries = createMemo(() => {
    const view = m.view()!;
    return new Map(
      Object.keys(view.config.identities ?? {})
        .sort()
        .map((name) => {
          const connections = owner
            .agentAccess(view, name)
            .filter(
              (access) =>
                access.reaches && !owner.isBuiltin(access.connection),
            ).length;
          const description = owner.isDevice(name)
            ? owner.publishesRoutes(view, name)
              ? "Can reach bunkers"
              : "Bunker access off"
            : `${connections} ${connections === 1 ? "connection" : "connections"}`;
          return [name, { description }];
        }),
    );
  });
  const names = createMemo(() => [...summaries().keys()]);
  return (
    <>
      <Show
        when={!m.sandboxesLoading() && !names().length && !m.waiting().length}
      >
        <div class="resource-list">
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
        </div>
      </Show>
      <For
        each={
          [
            ["sandboxes", "Bunkers"],
            ["devices", "Trusted devices"],
          ] as const
        }
      >
        {([kind, title]) => {
          const members = createMemo(() =>
            names().filter((name) => type(name) === kind),
          );
          const waiting = () => (kind === "sandboxes" ? m.waiting() : []);
          const loading = () =>
            kind === "sandboxes" &&
            m.sandboxesLoading() &&
            !members().length &&
            !waiting().length;
          return (
            <Show
              when={
                members().length ||
                waiting().length ||
                loading() ||
                (kind === "devices" && m.options.invite)
              }
            >
              <div class="resource-list collection-list">
                <div class="resource-heading">
                  <h2>
                    {title}{" "}
                    <span class="count">
                      {loading() ? "…" : members().length + waiting().length}
                    </span>
                  </h2>
                  <Show
                    when={kind === "devices"}
                    fallback={<AddSandbox class="button" />}
                  >
                    <a class="button" href="#pair">
                      <Icon name="plus" />
                      Add trusted device
                    </a>
                  </Show>
                </div>
                <Show when={loading()}>
                  <SkeletonRows label="Loading your bunkers…" />
                </Show>
                <For each={waiting()}>
                  {(name) => {
                    const manual = () =>
                      m.stalled().includes(name) && m.accepting() !== name;
                    return (
                      <div class="resource-row waiting-row">
                        <Icon name="sandboxes" />
                        <strong class="collection-name" title={name}>
                          {name}
                        </strong>
                        <Show
                          when={manual()}
                          fallback={<PiSpinner />}
                        >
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
                <For each={members()}>
                  {(name) => (
                    <div class="menu-row">
                      <ResourceDisclosure
                        class="agent-item"
                        open={props.expanded === name}
                        summary={
                          <>
                            <Icon name={kind} />
                            <strong class="collection-name" title={name}>
                              {name}
                            </strong>
                            <span class="collection-description">
                              {summaries().get(name)?.description}
                            </span>
                            <span class="resource-meta">
                              <Show when={kind === "devices"}>
                                <span class="badge">CLI</span>
                              </Show>
                              <Show
                                when={kind !== "devices" && m.shellFor(name)}
                              >
                                <button
                                  type="button"
                                  class="icon-button open-shell"
                                  aria-label="Open shell"
                                  title="Open shell"
                                  onClick={() => {
                                    location.hash = href(
                                      "agents",
                                      name,
                                      "terminal",
                                    );
                                  }}
                                >
                                  <Icon name="integrations" />
                                </button>
                              </Show>
                            </span>
                            <span class="collection-chevron">
                              <Icon name="arrow" />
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
                      </ResourceDisclosure>
                      <AgentMenu name={name} />
                    </div>
                  )}
                </For>
              </div>
            </Show>
          );
        }}
      </For>
      <Show when={names().length || owner.groupNames(m.view()!).length}>
        <Groups expanded={props.group} />
      </Show>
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
        .filter((name) => !owner.isDevice(name));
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
      <For
        each={owner.groupNames(m.view()!)}
        fallback={
          <Empty title="No groups yet" icon="tag">
            Groups let you manage sets of permissions at a time.
          </Empty>
        }
      >
        {(group) => (
          <div class="menu-row">
            <ResourceDisclosure
              class="agent-item"
              open={props.expanded === group}
              summary={
                <>
                  <Icon name="tag" />
                  <strong class="collection-name" title={group}>
                    {group}
                  </strong>
                  <span class="collection-description">{summary(group)}</span>
                  <span class="resource-meta" />
                  <span class="collection-chevron">
                    <Icon name="arrow" />
                  </span>
                </>
              }
            >
              {() => (
                <div class="agent-inline">
                  <AgentAccess name={group} holder="groups" />
                  <GroupMembers group={group} />
                </div>
              )}
            </ResourceDisclosure>
            <GroupMenu group={group} />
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
        <For
          each={owner.sandboxNames(m.view()!)}
          fallback={
            <p class="muted">Enroll a bunker to add it to this group.</p>
          }
        >
          {(name) => {
            const id = createUniqueId();
            return (
              <div class="setting-row agent-connectivity">
                <label for={id}>{name}</label>
                <input
                  id={id}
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
              </div>
            );
          }}
        </For>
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
      <button
        class="danger"
        disabled={m.busy()}
        onClick={async () => {
          if (
            (await askConfirm({
              title: `Remove ${props.group}?`,
              description: "Bunkers in it lose the access it gives them.",
              confirmLabel: "Remove group",
              destructive: true,
            })) &&
            (await m.edit(owner.edits.removeGroup(m.view()!, props.group)))
          )
            location.hash = "#agents";
        }}
      >
        Remove group
      </button>
    </RowMenu>
  );
}
function AgentMenu(props: { name: string }) {
  const m = useMonitor();
  const kind = owner.isDevice(props.name) ? "device" : "bunker";
  return (
    <RowMenu name={props.name}>
      <Show when={kind === "bunker"}>
        <RenameItem
          name={props.name}
          description="Other bunkers reach this one by its name, so its address changes too. Its access and rules are kept."
          changes={(to) => owner.edits.renameAgent(m.view()!, props.name, to)}
          href={(to) => href("agents", to)}
        />
      </Show>
      <button
        class="danger"
        disabled={m.busy()}
        onClick={async () => {
          if (
            (await askConfirm({
              title: `Remove ${props.name}?`,
              description:
                kind === "device"
                  ? "This device can no longer reach your bunkers through the Perimeter."
                  : "The Perimeter forgets this bunker, along with its access and rules.",
              confirmLabel: `Remove ${kind}`,
              destructive: true,
            })) &&
            (await m.edit(owner.edits.removeAgent(props.name)))
          )
            location.hash = "#agents";
        }}
      >
        Remove {kind}
      </button>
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
        <a class={props.class} href="#pair-bunker">
          <Icon name="plus" />
          Add bunker
        </a>
      }
    >
      <a
        class={props.class}
        href="https://dash.tinfoil.sh/?tab=sandboxes"
        target="_blank"
        rel="noopener noreferrer"
      >
        <Icon name="plus" />
        Create bunker
      </a>
    </Show>
  );
}
// Adds a TRUSTED DEVICE: your own key, allowed to reach sandboxes through
// the Monitor. Named like the CLI names them (`device-<hash>`) so it sorts
// with the others. A local Perimeter also adds bunkers
// here by name; a deployed one gets them from the dashboard.
export function AddAgent(props: { bunker?: boolean }) {
  const m = useMonitor(),
    [key, setKey] = createSignal(""),
    [bunkerName, setBunkerName] = createSignal(""),
    [draft, setDraft] = createSignal(owner.devicePreset(m.view()!, "basic")),
    [bunkers, setBunkers] = createSignal<string[]>([]);
  const parsed = () => {
    const [type, blob] = key().trim().split(/\s+/);
    if (/^(ssh-|ecdsa-)/.test(type ?? "") && blob) return `${type} ${blob}`;
  };
  const target = () =>
    props.bunker ? bunkerName() : owner.deviceName(parsed() ?? "");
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
        name = target();
      if (!pub) throw new Error("Paste an SSH public key.");
      if (m.view()!.config.identities?.[name])
        throw new Error(
          props.bunker
            ? "This name is already in use."
            : "This key is already a trusted device.",
        );
      if (
        await m.edit(
          owner.edits.addIdentity(
            name,
            pub,
            props.bunker ? undefined : draft(),
          ),
          href("agents", name),
        )
      )
        await Promise.all(
          bunkers().map((bunker) =>
            m.membersFor(bunker)?.("add", pub).catch(m.report),
          ),
        );
    } catch (cause) {
      m.report(cause);
    }
  };
  return (
    <form onSubmit={submit} class="form-fields">
      <Show when={!props.bunker && m.options.invite}>
        {(link) => (
          <CopyField
            label="Adding someone else? Send them this link, then paste the key they send back."
            value={link()}
            copyLabel="Copy invite link"
          />
        )}
      </Show>
      <Show when={props.bunker}>
        <label>
          Name
          <input
            required
            pattern="[a-z0-9][a-z0-9\-]{0,62}"
            title="Lowercase letters, digits and hyphens"
            value={bunkerName()}
            onInput={(e) => setBunkerName(e.currentTarget.value)}
            placeholder="work"
          />
        </label>
      </Show>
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
      <Show when={!props.bunker}>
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
                        <b>{bunker}</b>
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
      <p class="muted">
        {props.bunker
          ? "An agent with this key connects to the Perimeter as this bunker."
          : "This key will be able to SSH into your bunkers through the Perimeter."}
      </p>
      <button class="primary" disabled={m.busy()}>
        {props.bunker ? "Add bunker" : "Add trusted device"}
      </button>
    </form>
  );
}
// One compact choice per row, the same width in every row so they line up;
// a dot marks the level. A mixed group has no single value until one is chosen.
function AccessSelect<T extends string>(props: {
  label: string;
  value: T | null;
  options: { [K in T]?: string };
  kind: "level" | "mode" | "preset";
  disabled?: T[];
  title?: string;
  onChange: (value: T) => Promise<boolean> | void;
}) {
  // The server resolves the shown value, so the choice is held until its edit returns.
  const [chosen, setChosen] = createSignal<T>();
  let latest = 0;
  const value = () => chosen() ?? props.value;
  return (
    <select
      class={`access-select ${props.kind}`}
      data-value={value() ?? "mixed"}
      aria-label={props.label}
      title={props.title}
      value={value() ?? ""}
      onClick={(event) => event.stopPropagation()}
      onChange={async (event) => {
        const choice = event.currentTarget.value as T,
          change = ++latest;
        setChosen(() => choice);
        await props.onChange(choice);
        if (change === latest) setChosen(undefined);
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
      class="icon-button access-reset"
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
  own?: owner.Access;
  nodes: owner.AccessNode[];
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
  const set = (node: owner.AccessNode, value: owner.Mode | null) => {
    const actions: Record<string, owner.Mode | null> = Object.fromEntries(
      descendants(node).map((k) => [k, null]),
    );
    actions[node.key] = value;
    return props.onSet(actions);
  };
  // A chain of single children is one row, set at its deepest action.
  const merge = (node: owner.AccessNode): owner.AccessNode =>
    node.children.length === 1
      ? merge({
          ...node.children[0],
          title: `${node.title} · ${node.children[0].title}`,
        })
      : node;
  // Keyed by action name: node objects are rebuilt on every view update,
  // and keying by them would recreate (and close) the rows.
  const byKey = createMemo(
    () => new Map(props.nodes.map(merge).map((n) => [n.key, n])),
  );
  return (
    <For each={[...byKey().keys()]}>
      {(key) => {
        const node = () => byKey().get(key)!;
        const value = () => display(node());
        const controls = () => (
          <>
            <span
              class="access-action-title"
              classList={{ "access-group-title": !!node().children.length }}
            >
              <Show when={node().children.length}>
                <Icon name="arrow" />
              </Show>
              {node().title}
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
            <Show when={props.own?.actions?.[node().key]}>
              <ResetAccess
                label={node().title}
                onReset={() => set(node(), null)}
              />
            </Show>
            <AccessSelect
              kind="mode"
              label={`${node().title} permission`}
              value={value()}
              title={owner.provenance(node(), props.holder)}
              options={owner.MODES}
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
              onSet={props.onSet}
            />
          </div>
        );
        return (
          <Show
            when={node().children.length}
            fallback={<div class="access-action">{controls()}</div>}
          >
            <LazyDetails
              class="access-action-group"
              summaryClass="access-action"
              label={node().title}
              summary={controls()}
            >
              {children}
            </LazyDetails>
          </Show>
        );
      }}
    </For>
  );
}
// Short lists are scanned by eye; past this many actions a search helps.
const ACTION_SEARCH_THRESHOLD = 20;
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
  const [expanded, setExpanded] = createSignal(
    !!props.defaultOpen && (entry().reaches || entry().overrides > 0),
  );
  const singleAction = () => {
    const nodes = entry().actions;
    return nodes.length === 1 && !nodes[0].children.length;
  };
  const leaves = (nodes: owner.AccessNode[]): number =>
    nodes.reduce(
      (sum, node) => sum + (node.children.length ? leaves(node.children) : 1),
      0,
    );
  const searchable = () => leaves(entry().actions) > ACTION_SEARCH_THRESHOLD;
  const effectRows = () =>
    !owner.isBuiltin(props.connection) && entry().effects.length > 0;
  const expandable = () =>
    !singleAction() || rules().length > 0 || effectRows();
  const open = () => expanded() && expandable();
  const id = createUniqueId();
  const [query, setQuery] = createSignal("");
  const matches = (node: owner.AccessNode, q: string): boolean =>
    node.title.toLowerCase().includes(q) ||
    node.children.some((child) => matches(child, q));
  // Whole top-level groups match, so setting a group still covers every action in it.
  const shown = createMemo(() => {
    const q = query().trim().toLowerCase();
    return entry().actions.filter((node) => matches(node, q));
  });
  const rules = createMemo(() =>
    Object.entries(
      owner.holders(m.view()!, props.holder)[props.name]?.rules ?? {},
    ).filter(([, rule]) => rule.connection === props.connection),
  );
  const setEffect = (key: string, mode: owner.Mode | null) =>
    m.edit(
      owner.edits.setAccess(
        props.name,
        props.connection,
        { effects: { [key]: mode } },
        props.holder,
      ),
    );
  const title = () => (
    <>
      <Show
        when={props.connection === owner.BUNKERS}
        fallback={<ConnectorIcon preset={entry().preset} />}
      >
        <Icon name="agents" />
      </Show>
      <b title={props.title ?? props.connection}>
        {props.title ?? props.connection}
      </b>
      <span
        class="access-caret"
        aria-hidden="true"
        classList={{ hidden: !expandable(), expanded: open() }}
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
    </>
  );
  return (
    <div class="acct">
      <div class="row">
        <button
          class="access-toggle"
          classList={{ off: !entry().reaches }}
          type="button"
          aria-label={`Actions for ${props.title ?? props.connection}`}
          aria-expanded={open()}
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
              onReset={() =>
                m.edit(
                  owner.edits.setAccess(
                    props.name,
                    props.connection,
                    { level: null },
                    props.holder,
                  ),
                )
              }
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
        class="access-disclosure"
        classList={{ expanded: open() }}
        inert={!open()}
        aria-hidden={!open()}
      >
        <div>
          <Show when={open()}>
            <Show when={effectRows()}>
              <div class="access-block">
                <h4>Effects</h4>
                <div class="access-actions">
                  <For each={entry().effects.map((row) => row.key)}>
                    {(key) => {
                      const row = () =>
                        entry().effects.find((r) => r.key === key)!;
                      return (
                        <div class="access-action">
                          <span class="access-action-title">{row().title}</span>
                          <span
                            class="access-action-leader"
                            aria-hidden="true"
                          />
                          <Show when={entry().own?.effects?.[key]}>
                            <ResetAccess
                              label={`${row().title} effect`}
                              onReset={() => setEffect(key, null)}
                            />
                          </Show>
                          <AccessSelect
                            kind="mode"
                            label={`${row().title} effect`}
                            value={row().mode}
                            title={owner.provenance(row(), props.holder)}
                            options={owner.MODES}
                            onChange={(mode) => {
                              if (row().mode !== mode)
                                return setEffect(key, mode);
                            }}
                          />
                        </div>
                      );
                    }}
                  </For>
                </div>
              </div>
            </Show>
            <Show when={!singleAction()}>
              <div class="access-block">
                <Show when={searchable() || query()}>
                  <Search
                    label="Search actions"
                    value={query()}
                    onInput={setQuery}
                  />
                </Show>
                <div class="access-actions">
                  <Actions
                    holder={props.holder}
                    connection={props.connection}
                    own={entry().own}
                    nodes={shown()}
                    onSet={(actions) =>
                      props.onActions
                        ? props.onActions(actions)
                        : m.edit(
                            owner.edits.setAccess(
                              props.name,
                              props.connection,
                              { actions },
                              props.holder,
                            ),
                          )
                    }
                  />
                  <Show when={query() && !shown().length}>
                    <p class="muted">No matching actions.</p>
                  </Show>
                </div>
              </div>
            </Show>
            <Show when={rules().length}>
              <div class="access-block access-rules">
                <h4>Rules</h4>
                <p class="muted">
                  Narrow, least-scoped actions you approved and saved.
                </p>
                <For each={rules()}>
                  {([id, rule]) => (
                    <a class="access-rule" href="#connections/rules">
                      <RuleText rule={rule} agent={props.name} id={id} />
                      <RemoveRule agent={props.name} id={id} />
                      <Icon name="arrow" />
                    </a>
                  )}
                </For>
              </div>
            </Show>
          </Show>
        </div>
      </div>
    </div>
  );
}
// Named for its bunker, so the rows below read as that bunker's settings.
function AgentAccess(props: { name: string; holder?: owner.Holder }) {
  const m = useMonitor();
  return (
    <section
      class="agent-access-section"
      aria-label={`Connection access for ${props.name}`}
    >
      <SectionHeading
        title="Connection access"
        description={
          props.holder === "groups"
            ? `What bunkers in ${props.name} can reach wherever their own access is not set.`
            : `What ${props.name} can reach through the Perimeter, and what asks you first.`
        }
      />
      <div class="agent-access">
        <Show when={owner.sandboxNames(m.view()!).length > 1}>
          <AgentConnectionAccess
            name={props.name}
            holder={props.holder}
            connection={owner.BUNKERS}
            title={m.view()!.presets[owner.BUNKERS].title}
          />
        </Show>
        <For
          each={Object.keys(m.view()!.config.connections ?? {}).filter(
            (connection) => connection !== owner.BUNKERS,
          )}
        >
          {(connection) => (
            <AgentConnectionAccess
              name={props.name}
              holder={props.holder}
              connection={connection}
              title={
                owner.isBuiltin(connection)
                  ? owner.presetOf(m.view()!, connection).title
                  : undefined
              }
            />
          )}
        </For>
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
    <div class="setting-row agent-connectivity">
      <label for={id}>Bunker access</label>
      <input
        id={id}
        type="checkbox"
        role="switch"
        aria-describedby={`${id}-description`}
        checked={owner.publishesRoutes(m.view()!, props.name)}
        onChange={(e) =>
          void m.edit(
            owner.edits.setRoutes(
              m.view()!,
              props.name,
              e.currentTarget.checked,
            ),
          )
        }
      />
      <p id={`${id}-description`}>
        Turning this off closes existing SSH sessions.
      </p>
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
              <small>Certificates from the identity CA with this key ID sign in as it.</small>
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
// Each change goes to the bunker over its owner channel, so the list is the bunker's own.
function MemberKeys(props: { edit: BunkerMembers }) {
  const m = useMonitor(),
    [members, setMembers] = createSignal<{ keys: string[]; command: string }>(),
    [pending, setPending] = createSignal(false),
    [key, setKey] = createSignal("");
  const run = (change?: "add" | "remove", value?: string) => {
    setPending(true);
    return props
      .edit(change, value)
      .then((next) => {
        setMembers(next);
        if (change === "add") setKey("");
      }, m.report)
      .finally(() => setPending(false));
  };
  void run();
  return (
    <div class="section-content">
      <Show
        when={members()}
        fallback={
          pending() ? (
            <SkeletonRows label="Connecting to the bunker…" />
          ) : (
            <button type="button" onClick={() => void run()}>
              Try again
            </button>
          )
        }
      >
        {(list) => (
          <>
            <For each={list().keys}>
              {(member) => (
                <div class="setting-row">
                  <code title={member}>
                    {member.split(" ")[0]} …{member.slice(-12)}
                  </code>
                  <button
                    type="button"
                    disabled={pending()}
                    onClick={() => void run("remove", member)}
                  >
                    Remove
                  </button>
                </div>
              )}
            </For>
            <CopyField
              label="Members log in with this command"
              value={list().command}
              copyLabel="Copy command"
            />
            <p class="muted">
              They reach this bunker through this Perimeter, so also add their
              key as a trusted device.
            </p>
            <form
              class="form-fields"
              onSubmit={(event) => {
                event.preventDefault();
                void run("add", key());
              }}
            >
              <label>
                SSH public key
                <textarea
                  required
                  rows={2}
                  value={key()}
                  onInput={(e) => setKey(e.currentTarget.value)}
                  placeholder="ssh-ed25519 …"
                />
              </label>
              <button class="primary" disabled={pending()}>
                Add member
              </button>
            </form>
          </>
        )}
      </Show>
    </div>
  );
}
function AgentSettings(props: { name: string }) {
  if (owner.isDevice(props.name))
    return (
      <div class="agent-settings">
        <section>
          <SandboxAccess name={props.name} />
          <IdentityPolicy name={props.name} />
        </section>
      </div>
    );
  const m = useMonitor(),
    [copyFrom, setCopyFrom] = createSignal("");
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
        <IdentityPolicy name={props.name} />
      </section>
      <Show when={m.membersFor(props.name)}>
        {(edit) => (
          <ResourceDisclosure
            class="section-disclosure agent-maintenance"
            summary={
              <DisclosureHeading
                title="Members"
                description="SSH keys that may log in besides yours"
                small
              />
            }
          >
            {() => <MemberKeys edit={edit()} />}
          </ResourceDisclosure>
        )}
      </Show>
      <Show when={identity()}>
        <ResourceDisclosure
          class="section-disclosure agent-maintenance"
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
        </ResourceDisclosure>
      </Show>
    </div>
  );
}
