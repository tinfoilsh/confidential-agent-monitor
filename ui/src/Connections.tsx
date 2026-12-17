import {
  For,
  Match,
  Show,
  Switch,
  children,
  createDeferred,
  createMemo,
  createSignal,
  createStore,
  createUniqueId,
  flush,
  onSettled,
} from "solid-js";
import type { JSX } from "@solidjs/web";
import * as owner from "./owner.js";
import {
  askConfirm,
  askText,
  ConnectorIcon,
  Copy,
  CopyField,
  Disclosure,
  Empty,
  DisclosureHeading,
  SectionHeading,
  Field,
  Icon,
  Modal,
  PiSpinner,
  RemoveItem,
  RenameItem,
  RowMenu,
  Search,
  href,
  TabBar,
} from "./components";
import { useMonitor } from "./monitor";
import { AccessSelect, AgentConnectionAccess } from "./Agents";
import { SavedRules, ToolReview } from "./Approvals";

const CATALOG_MATCH_LIMIT = 3;
const inCatalog =
  (search: string, group: { title: string }) =>
  (p: { name: string; title: string; aliases: string }) =>
    `${p.name} ${p.title} ${group.title} ${p.aliases}`
      .toLowerCase()
      .includes(search);
// Ties keep the catalog's own order, which ranks presets by importance.
const byRelevance = (search: string) => {
  const rank = ({ title }: { title: string }) => {
    const words = title.toLowerCase();
    return words.startsWith(search)
      ? 0
      : words.split(/\W+/).some((word) => word.startsWith(search))
        ? 1
        : words.includes(search)
          ? 2
          : 3;
  };
  return (a: { title: string }, b: { title: string }) => rank(a) - rank(b);
};

export function DeviceSignInDialog(props: {
  attempt: (owner.DeviceSignIn & { title: string; preset: string }) | undefined;
}) {
  const m = useMonitor();
  const [waiting, setWaiting] = createSignal<string>();
  let code!: HTMLElement;
  return (
    <Modal
      id="device-sign-in-dialog"
      class="dialog-panel"
      aria-labelledby="device-sign-in-title"
      aria-describedby="device-sign-in-description"
      open={props.attempt}
      onClose={m.cancelSignIn}
      persistent
    >
      {(attempt) => (
        <>
          <header class="device-sign-in-heading">
            <ConnectorIcon preset={attempt.preset} />
            <h1 id="device-sign-in-title">Sign in with {attempt.title}</h1>
            <button
              class="dialog-close icon-button ghost"
              aria-label="Cancel sign-in"
              onClick={m.cancelSignIn}
            >
              <Icon name="close" />
            </button>
          </header>
          <div class="dialog-body device-sign-in-body">
            <p id="device-sign-in-description">
              Enter this code on the sign-in page.
            </p>
            <div class="device-sign-in-code">
              <code
                ref={code}
                id="device-sign-in-code"
                aria-label="One-time code"
              >
                {attempt.user_code}
              </code>
              <Copy
                text={attempt.user_code}
                label="Copy one-time code"
                target={() => code}
                icon
              />
            </div>
            <a
              class="button primary device-sign-in-continue"
              href={attempt.url}
              target="_blank"
              rel="noopener noreferrer"
              onClick={() => setWaiting(attempt.state)}
            >
              <Show
                when={waiting() === attempt.state}
                fallback={
                  <>
                    Continue to {attempt.title}
                    <Icon name="external" />
                  </>
                }
              >
                <PiSpinner />
                Waiting for {attempt.title}…
              </Show>
            </a>
          </div>
        </>
      )}
    </Modal>
  );
}

// Shown in the page header, so the views stay in reach while the page scrolls.
export function PermissionTabs(props: { view?: "catalog" | "rules" | "keys" }) {
  return (
    <TabBar
      class="page-tabs"
      label="Permission views"
      value={props.view ?? "mine"}
      options={[
        { value: "mine", label: "Mine", href: "#connections" },
        { value: "catalog", label: "Catalog", href: "#connections/catalog" },
        { value: "rules", label: "Saved rules", href: "#connections/rules" },
        { value: "keys", label: "Keys", href: "#connections/keys" },
      ]}
    />
  );
}
export function Connections(props: {
  view?: "catalog" | "rules" | "keys";
  expanded?: string;
}) {
  return (
    <Show
      when={props.view}
      fallback={<MyConnections expanded={props.expanded} />}
    >
      <Switch fallback={<SavedRules />}>
        <Match when={props.view === "catalog"}>
          <Catalog />
        </Match>
        <Match when={props.view === "keys"}>
          <Keys />
        </Match>
      </Switch>
    </Show>
  );
}
function MyConnections(props: { expanded?: string }) {
  const m = useMonitor(),
    [query, setQuery] = m.search("connections");
  onSettled(() => {
    if (props.expanded) setQuery("");
  });
  const searchable = createMemo(() =>
    owner
      .serviceNames(m.view()!)
      .sort(owner.byConnector(m.view()!))
      .map((name) => ({
        name,
        search:
          `${name} ${owner.presetOf(m.view()!, name).title}`.toLowerCase(),
      })),
  );
  const names = createMemo(() => {
    const search = query().toLowerCase();
    return searchable()
      .filter((entry) => entry.search.includes(search))
      .map((entry) => entry.name);
  });
  const [chosen, setChosen] = createSignal<string>();
  const catalogMatches = createMemo(() => {
    const search = query().trim().toLowerCase();
    if (!search) return { shown: [], total: 0 };
    const all = owner
      .catalog(m.view()!)
      .flatMap((group) => group.presets.filter(inCatalog(search, group)))
      .sort(byRelevance(search));
    return { shown: all.slice(0, CATALOG_MATCH_LIMIT), total: all.length };
  });
  return (
    <>
      <div class="resource-list collection-list">
        <div class="resource-heading">
          <h2>
            Connections <span class="count">{names().length}</span>
          </h2>
          <Search
            label="Search connections"
            autofocus
            value={query()}
            onInput={setQuery}
          />
        </div>
        <For
          each={names()}
          fallback={
            <Empty
              title={query() ? "None match" : "No connections yet"}
              action={
                <Show when={!query()}>
                  <a class="button primary" href="#connections/catalog">
                    <Icon name="plus" />
                    Add a connection
                  </a>
                </Show>
              }
            >
              <Show when={!query()}>
                Add a connection from the catalog to let your bunkers use it.
              </Show>
            </Empty>
          }
        >
          {(name) => {
            const status = createMemo(() =>
              owner.connectionStatus(owner.review(m.view()!, name)),
            );
            return (
              <div class="menu-row">
                <Disclosure
                  class="resource-disclosure connection-item"
                  open={props.expanded === name}
                  summary={
                    <>
                      <ConnectorIcon connection={name} />
                      <strong class="collection-name" title={name}>
                        {name}
                      </strong>
                      <Show
                        when={
                          owner
                            .presetOf(m.view()!, name)
                            .title.toLowerCase() !== name.toLowerCase()
                        }
                      >
                        <span class="collection-description">
                          {owner.presetOf(m.view()!, name).title}
                        </span>
                      </Show>
                      <span class="resource-meta">
                        <Show when={owner.matchOnly(m.view()!, name)}>
                          <span
                            class="connection-status"
                            data-state="match-only"
                          >
                            Unrestricted API
                          </span>
                        </Show>
                        <Show when={status()}>
                          {(status) => (
                            <span
                              class="connection-status"
                              data-state={status().state}
                            >
                              {status().text}
                            </span>
                          )}
                        </Show>
                      </span>
                    </>
                  }
                >
                  {() => (
                    <div class="connection-inline">
                      <Connection name={name} bunkerAccess />
                    </div>
                  )}
                </Disclosure>
                <ServiceMenu name={name} />
              </div>
            );
          }}
        </For>
      </div>
      <Show when={catalogMatches().shown.length}>
        <div class="resource-list collection-list">
          <div class="resource-heading">
            <h2>
              From the catalog{" "}
              <span class="count">{catalogMatches().total}</span>
            </h2>
            <a class="button" href="#connections/catalog">
              Browse the catalog
              <Icon name="arrow" />
            </a>
          </div>
          <For each={catalogMatches().shown}>
            {(p) => (
              <CatalogRow
                name={p.name}
                added={p.connections}
                kind={
                  owner.CATALOG_GROUPS[m.view()!.presets[p.name].group ?? "api"]
                }
                onOpen={() => setChosen(p.name)}
              />
            )}
          </For>
        </div>
      </Show>
      <CatalogDialog preset={chosen()} onClose={() => setChosen()} />
      <Show when={!query()}>
        <GlobalPermissions />
      </Show>
    </>
  );
}
// Account-wide rules that apply to every bunker and connection.
function GlobalPermissions() {
  const m = useMonitor();
  return (
    <div class="settings">
      <section class="settings-section settings-danger resource-list">
        <div class="resource-heading">
          <h2>Dangerous</h2>
        </div>
        <label class="settings-card setting-toggle">
          <span>
            <span class="setting-title">Allow everything</span>
            <small>
              Ignore these permissions. Every bunker can reach any host on any
              port, and nothing asks.
            </small>
          </span>
          <input
            type="checkbox"
            role="switch"
            checked={owner.networkingOpen(m.view()!)}
            onChange={async (e) => {
              const toggle = e.currentTarget,
                open = toggle.checked;
              if (
                open &&
                !(await askConfirm({
                  title: "Allow everything?",
                  description:
                    "Bunkers will be able to reach any host without asking.",
                  confirmLabel: "Allow everything",
                  destructive: true,
                }))
              ) {
                toggle.checked = false;
                return;
              }
              void m.edit(owner.edits.setNetworkingOpen(m.view()!, open));
            }}
          />
        </label>
      </section>
    </div>
  );
}
function CatalogRow(props: {
  name: string;
  added?: number;
  kind?: string;
  onOpen: () => void;
}) {
  const m = useMonitor();
  return (
    <button
      type="button"
      class="resource-row collection-row catalog-row"
      onClick={() => props.onOpen()}
    >
      <ConnectorIcon preset={props.name} />
      <strong
        class="collection-name"
        title={m.view()!.presets[props.name].title}
      >
        {m.view()!.presets[props.name].title}
      </strong>
      <span class="resource-meta">
        <span class="muted">{props.kind}</span>
        <Show when={props.added}>
          {(count) => <span class="muted">added ({count()})</span>}
        </Show>
      </span>
      <span class="collection-chevron">
        <Icon name="arrow" />
      </span>
    </button>
  );
}
function CatalogDialog(props: { preset?: string; onClose: () => void }) {
  const m = useMonitor();
  return (
    <Modal
      id="catalog-dialog"
      class="dialog-panel"
      title={(preset) => (
        <>
          <ConnectorIcon preset={preset} />
          Add {m.view()!.presets[preset].title}
        </>
      )}
      notice={m.message(location.hash)}
      open={props.preset}
      onClose={props.onClose}
    >
      {(preset) => (
        <div class="dialog-body">
          {preset === "custom_api" ? (
            <AddCustomApi />
          ) : (
            <AddConnection preset={preset} />
          )}
        </div>
      )}
    </Modal>
  );
}
const PIN_SHOWN = 12;
// The Catalog workflow publishes each catalog as <SHA-256>.json.
const PIN_IN_URL = /\/([0-9a-f]{64})\.json$/;
const PIN = /^[0-9a-f]{64}$/;
function CatalogSources(props: {
  updates: Record<string, owner.CatalogUpdate>;
}) {
  const m = useMonitor();
  const catalogs = () => m.view()!.config.catalogs ?? {};
  const builtIn = () =>
    Object.values(props.updates).find((update) => update.shipped);
  const move = (to: owner.CatalogUpdate, from?: string) => {
    const changes: owner.Change[] = [
      { path: ["catalogs", to.pin!], value: to.url! },
    ];
    if (from) changes.push({ path: ["catalogs", from], delete: true });
    return m.edit(changes);
  };
  const add = async () => {
    const url = (
      await askText({
        title: "Add source",
        description:
          "Paste the catalog's URL. A URL ending in <SHA-256>.json also pins it.",
        confirmLabel: "Add source",
        value: "",
        placeholder:
          "https://github.com/acme/presets/releases/download/catalog/<SHA-256>.json",
        validate: (url) => (URL.canParse(url) ? undefined : "Enter a URL."),
      })
    )?.trim();
    if (!url) return;
    const pin =
      PIN_IN_URL.exec(url)?.[1] ??
      (await askText({
        title: "Pin this source",
        description:
          "The URL does not name the catalog's SHA-256. Paste it to pin the source.",
        confirmLabel: "Add source",
        value: "",
        validate: (pin) =>
          PIN.test(pin) ? undefined : "64 lowercase hexadecimal characters",
      }));
    if (pin) await m.edit([{ path: ["catalogs", pin], value: url }]);
  };
  return (
    <div class="resource-list collection-list">
      <div class="resource-heading">
        <h2>
          Sources <span class="count">{Object.keys(catalogs()).length}</span>
        </h2>
        <button class="button" onClick={() => void add()}>
          <Icon name="plus" />
          Add source
        </button>
      </div>
      <Show when={builtIn()}>
        {(update) => (
          <div class="resource-row collection-row">
            <Icon name="stack" />
            <strong class="collection-name">Built-in presets</strong>
            <span class="resource-meta">
              <button
                class="button"
                disabled={m.busy()}
                onClick={() => void move(update())}
              >
                Update
              </button>
            </span>
          </div>
        )}
      </Show>
      <For
        each={Object.keys(catalogs())}
        fallback={
          <Empty title="No preset sources configured" icon="stack">
            You only have built-in presets. Add a source for more.
          </Empty>
        }
      >
        {(pin) => (
          <div class="menu-row">
            <Disclosure
              class="resource-disclosure connection-item"
              summary={
                <>
                  <Icon name="globe" />
                  <strong class="collection-name" title={catalogs()[pin]}>
                    {catalogs()[pin]}
                  </strong>
                  <span class="resource-meta">
                    <Show when={props.updates[pin]?.error}>
                      {(error) => (
                        <span class="muted" title={error()}>
                          Could not check for updates
                        </span>
                      )}
                    </Show>
                    <Show
                      when={
                        props.updates[pin]?.pin ? props.updates[pin] : undefined
                      }
                    >
                      {(update) => (
                        <button
                          class="button"
                          disabled={m.busy()}
                          onClick={() => void move(update(), pin)}
                        >
                          Update
                        </button>
                      )}
                    </Show>
                    <code>{pin.slice(0, PIN_SHOWN)}</code>
                  </span>
                </>
              }
            >
              {() => (
                <div class="agent-inline form-fields">
                  <CopyField
                    label="URL"
                    value={catalogs()[pin]}
                    copyLabel="Copy URL"
                  />
                  <CopyField
                    label="SHA-256"
                    value={pin}
                    copyLabel="Copy SHA-256"
                  />
                </div>
              )}
            </Disclosure>
            <RowMenu name={catalogs()[pin]}>
              <RemoveItem
                name="this source"
                kind="source"
                description="Its connections leave the catalog. With no sources left, you see only the built-in presets."
                changes={() => [{ path: ["catalogs", pin], delete: true }]}
              />
            </RowMenu>
          </div>
        )}
      </For>
    </div>
  );
}
function Catalog() {
  let catalog!: HTMLDivElement;
  const m = useMonitor(),
    [query, setQuery] = m.search("connections");
  const [chosen, setChosen] = createSignal<string>();
  const [sources, setSources] = createSignal(false);
  const catalogs = () => m.view()!.config.catalogs ?? {};
  // The view shows an edit before the Perimeter saves it; the revision moves once it has.
  const checked = createDeferred(
    () => {
      void m.view()!.revision;
      return m
        .api()!
        .catalogUpdates()
        .catch((): Record<string, owner.CatalogUpdate> => ({}));
    },
    { loadingValue: {} },
  );
  // A check from before the last change can name a version that is listed by now.
  const updates = createMemo(() =>
    Object.fromEntries(
      Object.entries(checked() ?? {}).filter(
        ([, update]) => !update.pin || !(update.pin in catalogs()),
      ),
    ),
  );
  const groups = createMemo(() => owner.catalog(m.view()!));
  const filtered = createMemo(() => {
    const search = query().toLowerCase();
    return new Map(
      groups().map((group) => [
        group.group,
        {
          ...group,
          presets: group.presets
            .filter(inCatalog(search, group))
            .sort(byRelevance(search)),
        },
      ]),
    );
  });
  return (
    <div ref={catalog}>
      <div class="catalog-toolbar">
        <Search
          label="Search connections"
          autofocus
          value={query()}
          onInput={setQuery}
          onEnter={() =>
            catalog
              .querySelector<HTMLButtonElement>("details[open] .collection-row")
              ?.click()
          }
        />
        <Show when={Object.values(updates()).some((update) => update.pin)}>
          <button class="button" onClick={() => setSources(true)}>
            Update available
          </button>
        </Show>
        <button
          class="icon-button"
          aria-label="Catalog sources"
          title="Catalog sources"
          aria-expanded={sources() ? "true" : "false"}
          onClick={() => setSources(!sources())}
        >
          <Icon name="setting" />
        </button>
      </div>
      <Show when={sources()}>
        <CatalogSources updates={updates()} />
      </Show>
      <For each={groups().map((g) => g.group)}>
        {(id) => {
          const group = () => filtered().get(id)!;
          const presets = createMemo(
            () => new Map(group().presets.map((p) => [p.name, p])),
          );
          return (
            <Show when={group().presets.length}>
              <details
                open={id === "common" || !!query()}
                class="resource-list collection-list"
              >
                <summary class="resource-heading">
                  <span class="collection-chevron">
                    <Icon name="arrow" />
                  </span>
                  <h2>
                    {group().title}{" "}
                    <span class="count">{group().presets.length}</span>
                  </h2>
                </summary>
                <div class="collection-rows">
                  <For each={[...presets().keys()]}>
                    {(name) => (
                      <CatalogRow
                        name={name}
                        added={presets().get(name)?.connections}
                        onOpen={() => setChosen(name)}
                      />
                    )}
                  </For>
                </div>
              </details>
            </Show>
          );
        }}
      </For>
      <Show when={![...filtered().values()].some((g) => g.presets.length)}>
        <Empty title="No matching connections">Try a different search.</Empty>
      </Show>
      <CatalogDialog preset={chosen()} onClose={() => setChosen()} />
    </div>
  );
}
function ConnectionWarning(props: { warning?: string }) {
  return (
    <Show when={props.warning}>
      {(warning) => (
        <p class="connection-warning" role="note">
          {warning()}
        </p>
      )}
    </Show>
  );
}

function ApiFields(props: {
  value: owner.ApiSettings;
  onChange: (value: owner.ApiSettings) => void;
}) {
  const urlId = createUniqueId();
  const field = (key: keyof owner.ApiSettings, value: string) =>
    props.onChange({ ...props.value, [key]: value });
  return (
    <>
      <div class="field">
        <label for={urlId}>API URL</label>
        <input
          id={urlId}
          type="url"
          required
          placeholder="https://api.example.com"
          value={props.value.url}
          onInput={(e) => field("url", e.currentTarget.value)}
        />
        <p class="muted field-help">
          The credential is used only at this address and its paths.
        </p>
      </div>
      <label>
        Authentication
        <select
          value={props.value.auth}
          onChange={(e) => field("auth", e.currentTarget.value)}
        >
          <option value="bearer">Bearer token</option>
          <option value="header">API key in a header</option>
          <option value="query">API key in a query parameter</option>
        </select>
      </label>
      <Show when={props.value.auth === "header"}>
        <label>
          Header name
          <input
            value={props.value.header}
            onInput={(e) => field("header", e.currentTarget.value)}
          />
        </label>
        <label>
          Prefix, if required
          <input
            value={props.value.prefix}
            onInput={(e) => field("prefix", e.currentTarget.value)}
          />
        </label>
      </Show>
      <Show when={props.value.auth === "query"}>
        <label>
          Parameter name
          <input
            value={props.value.query}
            onInput={(e) => field("query", e.currentTarget.value)}
          />
        </label>
      </Show>
    </>
  );
}
// Discrete edits commit; typing a path waits for the form to save on blur.
function Endpoints(props: {
  api: owner.ApiSettings;
  onChange: (endpoints: owner.Endpoint[] | undefined, commit?: boolean) => void;
}) {
  const group = createUniqueId();
  const base = () =>
    URL.parse(props.api.url)?.pathname.replace(/\/$/, "") ?? "";
  let kept: owner.Endpoint[] | undefined;
  const update = (i: number, endpoint: owner.Endpoint, commit?: boolean) =>
    props.onChange(
      props.api.endpoints!.map((e, j) => (j === i ? endpoint : e)),
      commit,
    );
  return (
    <>
      <div class="field">
        <span>Bunkers can call</span>
        <div class="inline-radios" role="radiogroup" aria-label="Endpoints">
          <label>
            <input
              type="radio"
              name={group}
              checked={!!props.api.endpoints}
              onChange={() =>
                props.onChange(kept ?? [owner.newEndpoint()], !!kept)
              }
            />
            Only these endpoints
          </label>
          <label>
            <input
              type="radio"
              name={group}
              checked={!props.api.endpoints}
              onChange={() => {
                kept = props.api.endpoints;
                props.onChange(undefined, true);
              }}
            />
            The whole API
          </label>
        </div>
        <Show when={!props.api.endpoints}>
          <small class="muted field-help">
            Any path under {props.api.url || "the API URL"}, with any method.
          </small>
        </Show>
      </div>
      <Show when={props.api.endpoints}>
        {(list) => (
          <>
            <For each={list()} keyed={false}>
              {(endpoint, i) => (
                <div class="endpoint">
                  <input
                    aria-label="Endpoint path"
                    required
                    autocomplete="off"
                    spellcheck={false}
                    placeholder={base() + "/items/{id}"}
                    value={endpoint().path}
                    onInput={(e) =>
                      update(i, { ...endpoint(), path: e.currentTarget.value })
                    }
                  />
                  <button
                    type="button"
                    class="icon-button ghost"
                    aria-label={`Remove ${endpoint().path || "endpoint"}`}
                    onClick={() =>
                      props.onChange(
                        list().filter((_, j) => j !== i),
                        true,
                      )
                    }
                  >
                    <Icon name="close" />
                  </button>
                  <RowMenu
                    class="endpoint-methods"
                    keepOpen
                    label={`Methods for ${endpoint().path || "this endpoint"}`}
                    icon={
                      <Show
                        when={endpoint().methods[0]}
                        fallback={<span class="muted">Methods</span>}
                      >
                        {(first) => (
                          <span
                            class="method-summary"
                            title={endpoint().methods.join(", ")}
                          >
                            <MethodBadge method={first()} />
                            <Show when={endpoint().methods.length > 1}>
                              <span class="muted">
                                +{endpoint().methods.length - 1}
                              </span>
                            </Show>
                          </span>
                        )}
                      </Show>
                    }
                  >
                    <For each={owner.HTTP_METHODS}>
                      {(method) => (
                        <label class="endpoint-method mono">
                          <input
                            type="checkbox"
                            checked={endpoint().methods.includes(method)}
                            onChange={(e) => {
                              const on = e.currentTarget.checked;
                              update(
                                i,
                                {
                                  ...endpoint(),
                                  methods: owner.HTTP_METHODS.filter((m) =>
                                    m === method
                                      ? on
                                      : endpoint().methods.includes(m),
                                  ),
                                },
                                true,
                              );
                            }}
                          />
                          <MethodBadge method={method} />
                        </label>
                      )}
                    </For>
                  </RowMenu>
                </div>
              )}
            </For>
            <p class="muted field-help">
              {
                "Use {name} to match one path segment, as in /users/{id}, and end with {name*} to match everything below, as in /files/{path*}."
              }
            </p>
            <button
              type="button"
              onClick={() => props.onChange([...list(), owner.newEndpoint()])}
            >
              Add endpoint
            </button>
          </>
        )}
      </Show>
    </>
  );
}
function MethodBadge(props: { method: string }) {
  return (
    <span class="mono method-badge" data-method={props.method}>
      {props.method}
    </span>
  );
}
const CUSTOM_API_STEPS = 3;
function AddCustomApi() {
  const m = useMonitor();
  const [step, setStep] = createSignal(0);
  const [name, setName] = createSignal("");
  const [api, setApi] = createSignal(owner.apiSettings(m.view()!)),
    [token, setToken] = createSignal("");
  const names = () => owner.sandboxNames(m.view()!);
  const [access, setAccess] = createSignal<Record<string, owner.Level>>(
    names().length === 1 ? { [names()[0]]: "ask" } : {},
  );
  // Each step checks what it and the steps before it entered.
  const next = async () => {
    try {
      const connection = name().trim();
      const { changes, credentials } = owner.edits.addCustomApi(m.view()!, {
        name: connection,
        api: step() ? api() : { ...api(), endpoints: undefined },
        token: token(),
        access: access(),
        answers: m.view()!.presets.custom_api.defaults,
      });
      if (step() < CUSTOM_API_STEPS - 1) return setStep(step() + 1);
      await m.edit(changes, href("connection", connection), {
        [connection]: credentials,
      });
    } catch (cause) {
      m.report(cause);
    }
  };
  return (
    <form
      class="form-fields"
      onSubmit={(e) => {
        e.preventDefault();
        void next();
      }}
    >
      <Switch>
        <Match when={step() === 0}>
          <ConnectionWarning warning={m.view()!.presets.custom_api.warning} />
          <label>
            Name
            <input
              required
              value={name()}
              onInput={(e) => setName(e.currentTarget.value)}
              autocomplete="off"
            />
          </label>
          <ApiFields value={api()} onChange={setApi} />
          <Field
            field={{ key: "token", label: "API key or token", secret: true }}
            value={token()}
            onInput={setToken}
            help="Leave blank to configure later."
          />
        </Match>
        <Match when={step() === 1}>
          <Endpoints
            api={api()}
            onChange={(endpoints) => setApi({ ...api(), endpoints })}
          />
        </Match>
        <Match when={step() === 2}>
          <div class="field">
            <span>Bunker access</span>
            <div class="agent-access">
              <For
                each={names()}
                fallback={
                  <p class="muted">Enroll a bunker to use this connection.</p>
                }
              >
                {(bunker) => (
                  <div class="acct">
                    <div class="row">
                      <span class="access-toggle">
                        <Icon name="sandboxes" />
                        <b class="truncate">{bunker}</b>
                      </span>
                      <AccessSelect<owner.Level>
                        kind="level"
                        label={`Access for ${bunker}`}
                        value={access()[bunker] ?? "off"}
                        options={Object.fromEntries(
                          owner.levelsOf({
                            preset: "custom_api",
                          } as owner.Connection),
                        )}
                        onChange={(level) => {
                          setAccess({ ...access(), [bunker]: level });
                        }}
                      />
                    </div>
                  </div>
                )}
              </For>
            </div>
          </div>
        </Match>
      </Switch>
      <div class="form-actions">
        <Show when={step()}>
          <button type="button" onClick={() => setStep(step() - 1)}>
            Back
          </button>
        </Show>
        <button class="primary" disabled={m.busy()}>
          {step() < CUSTOM_API_STEPS - 1 ? "Continue" : "Add connection"}
        </button>
      </div>
    </form>
  );
}
function LocalSignIn() {
  const m = useMonitor();
  return (
    <div class="connection-warning" role="note">
      <CopyField
        label={`Sign-in unavailable on ${m.options.product?.name}. Open locally to sign in.`}
        value={`tinfoil perimeter open ${m.options.perimeter}`}
        copyLabel="Copy command"
      />
    </div>
  );
}
export function AddConnection(props: { preset: string }) {
  const m = useMonitor();
  const preset = m.view()!.presets[props.preset];
  const fields = owner.setupFields(m.view()!, props.preset);
  const [name, setName] = createSignal(props.preset);
  const [values, setValues] = createStore<Record<string, string>>(
    Object.fromEntries(
      fields.map((f) => [f.key, owner.fieldText(f, f.default)]),
    ),
  );
  const [tokens, setTokens] = createStore<Record<string, boolean>>({});
  const local = (f: owner.PresetField) =>
    !!m.options.product && owner.loopbackSignIn(f, values);
  const signIns = () =>
    fields.filter((f) => f.oauth && !tokens[f.key] && !local(f));
  const [savedKey, setSavedKey] = createSignal("");
  const add = async (signInKey?: string) => {
    try {
      const connection = name().trim();
      const { changes, credentials } = owner.edits.addConnection(
        m.view()!,
        props.preset,
        {
          name: connection,
          answers: preset.defaults,
          values: Object.fromEntries(
            fields.map((f) => [
              f.key,
              f.generate && savedKey()
                ? { key: savedKey() }
                : owner.readField(f, values[f.key]),
            ]),
          ),
          oauth: fields
            .filter((f) => f.oauth && !tokens[f.key])
            .map((f) => f.key),
        },
      );
      if (
        !(await m.edit(changes, href("connection", connection), {
          [connection]: credentials,
        }))
      )
        return;
      if (signInKey) {
        const field = owner
          .credentialFields(m.view()!, connection)
          .find((f) => f.key === signInKey);
        if (field) await m.signIn(connection, field);
      }
    } catch (cause) {
      m.report(cause);
    }
  };
  return (
    <Show when={preset} fallback={<Empty title="Preset not found" />}>
      <form
        class="form-fields"
        onSubmit={(e) => {
          e.preventDefault();
          void add();
        }}
      >
        <ConnectionWarning warning={preset?.warning} />
        <Show when={fields.some((f) => f.oauth && !tokens[f.key] && local(f))}>
          <LocalSignIn />
        </Show>
        <label>
          Name
          <input
            required
            value={name()}
            onInput={(e) => setName(e.currentTarget.value)}
            autocomplete="off"
          />
        </label>
        <For each={fields.filter((f) => !f.compose)}>
          {(field) => {
            const id = createUniqueId();
            return (
              <>
                <Show when={field.generate && owner.keyNames(m.view()!).length}>
                  <label>
                    Saved key
                    <select
                      value={savedKey()}
                      onChange={(e) => setSavedKey(e.currentTarget.value)}
                    >
                      <option value="">None</option>
                      <For each={owner.keyNames(m.view()!)}>
                        {(key) => <option>{key}</option>}
                      </For>
                    </select>
                  </label>
                </Show>
                <div
                  id={id}
                  hidden={
                    (!!field.oauth && !tokens[field.key]) ||
                    (!!field.generate && !!savedKey())
                  }
                >
                  <Field
                    field={
                      field.oauth
                        ? {
                            ...field,
                            label: "Access token",
                            hint: "Paste your access token here",
                          }
                        : field
                    }
                    value={values[field.key]}
                    onInput={(value) =>
                      setValues((values) => {
                        values[field.key] = value;
                      })
                    }
                    help={
                      field.generate
                        ? "Leave blank to have the Perimeter generate a key. Its private half never leaves the Perimeter."
                        : field.secret && !field.optional
                          ? "Leave blank to configure later."
                          : undefined
                    }
                  />
                </div>
                <Show when={field.oauth}>
                  <button
                    type="button"
                    class="link"
                    aria-controls={id}
                    aria-expanded={tokens[field.key] ? "true" : "false"}
                    onClick={() => {
                      setTokens((tokens) => {
                        tokens[field.key] = !tokens[field.key];
                      });
                      flush();
                      if (tokens[field.key])
                        document
                          .getElementById(id)
                          ?.querySelector<
                            HTMLInputElement | HTMLTextAreaElement
                          >("input, textarea")
                          ?.focus();
                    }}
                  >
                    {tokens[field.key]
                      ? "Use sign-in instead"
                      : "Use an access token instead"}
                  </button>
                </Show>
              </>
            );
          }}
        </For>
        <div class="form-actions">
          <button class={{ primary: !signIns().length }} disabled={m.busy()}>
            {signIns().length ? "Add without signing in" : "Add connection"}
          </button>
          <For each={signIns()}>
            {(field) => (
              <button
                type="button"
                class="primary"
                disabled={m.busy()}
                onClick={() => void add(field.key)}
              >
                {owner.signInLabel(m.view()!, props.preset)}
              </button>
            )}
          </For>
        </div>
      </form>
      <Show when={props.preset === owner.SSH_PRESET}>
        <ImportSSHConfig />
      </Show>
    </Show>
  );
}
// Jump hosts forward through this key, so port forwarding stays allowed.
const AUTHORIZED_KEY_OPTIONS =
  "no-agent-forwarding,no-X11-forwarding,no-user-rc";
const authorizeKeyCommand = (key: string) =>
  `(umask 077; mkdir -p ~/.ssh && echo '${AUTHORIZED_KEY_OPTIONS} ${key.replaceAll("'", "'\\''")}' >> ~/.ssh/authorized_keys)`;
function ImportSSHConfig() {
  const m = useMonitor();
  const [config, setConfig] = createSignal(""),
    [knownHosts, setKnownHosts] = createSignal("");
  return (
    <form
      class="form-fields"
      onSubmit={async (e) => {
        e.preventDefault();
        if (
          await m.perform((client) =>
            client.importSSHConfig(m.view()!, config(), knownHosts()),
          )
        )
          location.hash = href("connections");
      }}
    >
      <SectionHeading
        title="Import from an SSH config"
        description="Each host the config names becomes an SSH server, reached through its ProxyJump hosts. New servers share one generated key."
      />
      <Field
        field={{ key: "config", label: "SSH config", multiline: true }}
        value={config()}
        onInput={setConfig}
      />
      <Field
        field={{
          key: "known_hosts",
          label: "Known hosts",
          multiline: true,
          hint: "ssh-keyscan output for each host",
        }}
        value={knownHosts()}
        onInput={setKnownHosts}
      />
      <div class="form-actions">
        <button class="primary" disabled={m.busy()}>
          Import servers
        </button>
      </div>
    </form>
  );
}
function Keys() {
  const m = useMonitor();
  const types =
    owner.setupFields(m.view()!, owner.SSH_PRESET).find((f) => f.generate)
      ?.generate ?? [];
  const [name, setName] = createSignal(""),
    [type, setType] = createSignal(""),
    [privateKey, setPrivateKey] = createSignal("");
  const users = (key: string) =>
    owner
      .serviceNames(m.view()!)
      .filter((c) => m.view()!.fields[c]?.some((f) => f.shared_key === key));
  const add = async () => {
    const key = name().trim();
    if (Object.hasOwn(m.view()!.keys ?? {}, key))
      return m.report(
        new Error("A key with that name already exists. Choose another name."),
      );
    if (
      await m.edit([], undefined, undefined, {
        [key]: privateKey() || { generate: type() || types[0] },
      })
    ) {
      setName("");
      setPrivateKey("");
    }
  };
  return (
    <div class="resource-list collection-list">
      <div class="resource-heading">
        <h2>
          Keys <span class="count">{owner.keyNames(m.view()!).length}</span>
        </h2>
      </div>
      <For
        each={owner.keyNames(m.view()!)}
        fallback={
          <Empty title="No saved keys yet" icon="key">
            An SSH connection can use a saved key instead of its own.
          </Empty>
        }
      >
        {(key) => (
          <Disclosure
            class="resource-disclosure connection-item"
            summary={
              <>
                <Icon name="key" />
                <strong class="collection-name">{key}</strong>
                <span class="resource-meta muted">
                  {users(key).length
                    ? `Used by ${users(key).join(", ")}`
                    : "Not used by any connection"}
                </span>
              </>
            }
          >
            {() => (
              <div class="agent-inline form-fields">
                <CopyField
                  label="Public key"
                  value={m.view()!.keys![key]}
                  copyLabel={`Copy public key for ${key}`}
                />
                <CopyField
                  label="Command to authorize it on a server"
                  value={authorizeKeyCommand(m.view()!.keys![key])}
                  copyLabel={`Copy the command that authorizes ${key}`}
                />
                <div class="form-actions">
                  <button
                    type="button"
                    disabled={m.busy() || !!users(key).length}
                    onClick={async () => {
                      if (
                        await askConfirm({
                          title: `Delete ${key}?`,
                          description:
                            "Its private half is deleted with it and cannot be recovered.",
                          confirmLabel: "Delete key",
                          destructive: true,
                        })
                      )
                        void m.edit([], undefined, undefined, { [key]: null });
                    }}
                  >
                    Delete key
                  </button>
                </div>
              </div>
            )}
          </Disclosure>
        )}
      </For>
      <form
        class="form-fields"
        onSubmit={(e) => {
          e.preventDefault();
          void add();
        }}
      >
        <SectionHeading
          title="Add a key"
          description="Its private half never leaves the Perimeter."
        />
        <label>
          Name
          <input
            required
            value={name()}
            onInput={(e) => setName(e.currentTarget.value)}
            autocomplete="off"
          />
        </label>
        <Field
          field={{
            key: "private_key",
            label: "Private key",
            secret: true,
            multiline: true,
          }}
          value={privateKey()}
          onInput={setPrivateKey}
          help="Leave blank to have the Perimeter generate a key."
        />
        <Show when={!privateKey()}>
          <label>
            Key type
            <select
              value={type() || types[0]}
              onChange={(e) => setType(e.currentTarget.value)}
            >
              <For each={types}>{(t) => <option>{t}</option>}</For>
            </select>
          </label>
        </Show>
        <div class="form-actions">
          <button class="primary" disabled={m.busy()}>
            Add key
          </button>
        </div>
      </form>
    </div>
  );
}
function ConnectionForm(props: { name: string; setup?: JSX.Element }) {
  const m = useMonitor(),
    initial = m.view()!.config.connections![props.name];
  const setup = children(() => props.setup);
  let form!: HTMLFormElement;
  const fields = owner.plainFields(m.view()!, props.name);
  const saved = createMemo(() =>
    Object.fromEntries(
      owner
        .plainFields(m.view()!, props.name)
        .map((f) => [f.key, owner.fieldText(f, f.value)]),
    ),
  );
  const [values, setValues] = createStore<Record<string, string>>({});
  const [drafts, setDrafts] = createStore<Record<string, string | undefined>>(
    {},
  );
  const clientFields = owner.clientFields(m.view()!, props.name);
  const [clients, setClients] = createStore<Record<string, string>>({});
  const credentials = createMemo(
    () =>
      new Map(
        owner
          .credentialFields(m.view()!, props.name, clients)
          .map((field) => [field.key, field]),
      ),
  );
  const [apiDraft, setApi] = createSignal<owner.ApiSettings>();
  const api = () => apiDraft() ?? owner.apiSettings(m.view()!, props.name);
  const configurable = () =>
    fields.length || credentials().size || initial.preset === "custom_api";
  const save = async () => {
    if (!form.reportValidity()) return;
    const entered = { ...drafts },
      typed = { ...values },
      drafted = apiDraft();
    try {
      const { changes, credentials: stored } = owner.edits.saveConnection(
        m.view()!,
        props.name,
        {
          api: initial.preset === "custom_api" ? api() : undefined,
          values: Object.fromEntries(
            fields
              .filter((f) => f.key in typed)
              .map((f) => [f.key, owner.readField(f, typed[f.key])]),
          ),
          client: Object.fromEntries(
            clientFields.map((c) => [
              c.key,
              owner.readField(c, entered[c.key] ?? ""),
            ]),
          ),
          credentials: Object.fromEntries(
            [...credentials().values()].map((field) => [
              field.key,
              {
                mode: entered[field.key] ? "replace" : "keep",
                value: entered[field.key]
                  ? owner.readField(field, entered[field.key]!)
                  : undefined,
              },
            ]),
          ),
        },
      );
      const forget = () => {
        for (const [key, text] of Object.entries(typed))
          if (values[key] === text)
            setValues((values) => {
              delete values[key];
            });
        if (apiDraft() === drafted) setApi();
      };
      if (!changes.length && !Object.keys(stored).length) return forget();
      if (!(await m.edit(changes, undefined, { [props.name]: stored }))) return;
      forget();
      for (const [key, text] of Object.entries(entered))
        if (drafts[key] === text)
          setDrafts((drafts) => {
            delete drafts[key];
          });
    } catch (cause) {
      m.report(cause);
    }
  };
  return (
    <Show when={setup() || configurable()}>
      <section class="connection-section connection-config">
        <SectionHeading title="Connection settings" />
        <div class="connection-settings">
          {setup()}
          <Show when={configurable()}>
            <form
              ref={form}
              class="form-fields"
              onSubmit={(event) => {
                event.preventDefault();
                void save();
              }}
              onFocusOut={(event) => {
                // A credential's inputs save together once focus leaves them.
                const credential = (event.target as Element).closest(
                  ".credential",
                );
                if (credential?.contains(event.relatedTarget as Node | null))
                  return;
                if (
                  credential ||
                  event.target instanceof HTMLInputElement ||
                  event.target instanceof HTMLTextAreaElement ||
                  event.target instanceof HTMLSelectElement
                )
                  void save();
              }}
              onChange={(event) => {
                if (event.target instanceof HTMLSelectElement) void save();
              }}
            >
              <Show when={initial.preset === "custom_api"}>
                <ApiFields value={api()} onChange={setApi} />
                <Endpoints
                  api={api()}
                  onChange={(endpoints, commit) => {
                    setApi({ ...api(), endpoints });
                    if (!commit) return;
                    flush();
                    void save();
                  }}
                />
              </Show>
              <For each={fields}>
                {(field) => (
                  <Field
                    field={field}
                    value={values[field.key] ?? saved()[field.key]}
                    onInput={(value) =>
                      setValues((values) => {
                        values[field.key] = value;
                      })
                    }
                  />
                )}
              </For>
              <For each={[...credentials().keys()]}>
                {(key) => {
                  const field = () => credentials().get(key)!;
                  const collapsed = () =>
                    drafts[key] === undefined &&
                    (field().signIn || field().stored);
                  const status = () =>
                    field().status +
                    (field().account ? ` · ${field().account}` : "");
                  const local = () =>
                    !!m.options.product &&
                    field().signIn &&
                    owner.loopbackSignIn(field(), {
                      ...Object.fromEntries(
                        clientFields.map((c) => [c.key, ""]),
                      ),
                      ...values,
                      ...clients,
                    });
                  const signIn = () => (
                    <Show when={field().signIn}>
                      <button
                        type="button"
                        disabled={m.busy()}
                        onClick={() => void m.signIn(props.name, field())}
                      >
                        {owner.signInLabel(m.view()!, initial.preset)}
                      </button>
                    </Show>
                  );
                  const [keyType, setKeyType] = createSignal("");
                  const generate = () => (
                    <Show when={field().generate}>
                      <Show when={owner.keyNames(m.view()!).length}>
                        <select
                          aria-label="Saved key"
                          value={field().shared_key ?? ""}
                          disabled={m.busy()}
                          onChange={(e) => {
                            // The form saves on change too; this choice saves itself.
                            e.stopPropagation();
                            void m.edit([], undefined, {
                              [props.name]: {
                                [key]: { key: e.currentTarget.value },
                              },
                            });
                          }}
                        >
                          <option value="" disabled>
                            Use a saved key
                          </option>
                          <For each={owner.keyNames(m.view()!)}>
                            {(name) => <option>{name}</option>}
                          </For>
                        </select>
                      </Show>
                      <select
                        aria-label="Key type"
                        value={keyType() || field().generate![0]}
                        onChange={(e) => setKeyType(e.currentTarget.value)}
                      >
                        <For each={field().generate}>
                          {(type) => <option>{type}</option>}
                        </For>
                      </select>
                      <button
                        type="button"
                        disabled={m.busy()}
                        onClick={async () => {
                          if (
                            field().stored &&
                            !(await askConfirm({
                              title: "Generate a new key?",
                              description:
                                "It replaces the current key. Servers refuse the new key until you add its public key to them.",
                              confirmLabel: "Generate new key",
                              destructive: true,
                            }))
                          )
                            return;
                          if (
                            await m.edit([], undefined, {
                              [props.name]: {
                                [key]: {
                                  generate: keyType() || field().generate![0],
                                },
                              },
                            })
                          )
                            setDrafts((drafts) => {
                              delete drafts[key];
                            });
                        }}
                      >
                        {field().stored ? "Generate new key" : "Generate key"}
                      </button>
                    </Show>
                  );
                  const entry = () => (
                    <div
                      class="credential"
                      onFocusOut={(event) => {
                        if (field().compose && !document.hasFocus())
                          event.stopPropagation();
                      }}
                    >
                      <Show when={field().oauth}>
                        <For each={clientFields}>
                          {(c) => (
                            <Field
                              field={{
                                ...c,
                                hint:
                                  field().signIn && !field().grant
                                    ? "Leave blank to keep the current client"
                                    : owner.fieldText(c, c.default) || c.hint,
                              }}
                              value={clients[c.key] ?? ""}
                              onInput={(text) =>
                                setClients((clients) => {
                                  clients[c.key] = text;
                                })
                              }
                            />
                          )}
                        </For>
                      </Show>
                      <Show
                        when={!collapsed()}
                        fallback={
                          <div class="setting-row">
                            <div>
                              <span>{field().label}</span>
                              <p>{status()}</p>
                            </div>
                            <div class="form-actions">
                              {signIn()}
                              {generate()}
                              <button
                                type="button"
                                onClick={() =>
                                  setDrafts((drafts) => {
                                    drafts[key] = "";
                                  })
                                }
                              >
                                {field().ready ? "Replace" : "Enter credential"}
                              </button>
                            </div>
                          </div>
                        }
                      >
                        <Show
                          when={field().compose}
                          fallback={
                            <Field
                              field={{
                                ...field(),
                                hint: field().stored
                                  ? "Leave blank to keep the current credential"
                                  : field().hint,
                              }}
                              value={drafts[key] ?? ""}
                              onInput={(text) =>
                                setDrafts((drafts) => {
                                  drafts[key] = text;
                                })
                              }
                            />
                          }
                        >
                          <For each={clientFields}>
                            {(c) => (
                              <Field
                                field={c}
                                value={drafts[c.key] ?? ""}
                                onInput={(text) =>
                                  setDrafts((drafts) => {
                                    drafts[c.key] = text;
                                  })
                                }
                              />
                            )}
                          </For>
                        </Show>
                        <div class="credential-header">
                          <p class="muted field-help">{status()}</p>
                          <div class="form-actions">
                            {signIn()}
                            {generate()}
                          </div>
                        </div>
                      </Show>
                      <Show when={field().public_key}>
                        {(key) => (
                          <>
                            <CopyField
                              label="Public key"
                              value={key()}
                              copyLabel={`Copy public key for ${props.name}`}
                            />
                            <CopyField
                              label="Command to authorize it on a server"
                              value={authorizeKeyCommand(key())}
                              copyLabel={`Copy the command that authorizes ${props.name}'s key`}
                            />
                            <p class="muted field-help">
                              Run this on each server. The key may not forward
                              an SSH agent or X11, or run ~/.ssh/rc. To accept
                              it only from the Perimeter, add from="ADDRESS" to
                              the line with the address your server sees it
                              connect from. The private key stays in the
                              Perimeter.
                            </p>
                          </>
                        )}
                      </Show>
                      <Show when={local()}>
                        <LocalSignIn />
                      </Show>
                    </div>
                  );
                  return (
                    <Show
                      when={
                        m.options.tinfoilApiKeys &&
                        !field().signIn &&
                        owner.tinfoilSetup(m.view()!, props.name)
                      }
                      fallback={entry()}
                    >
                      <TinfoilKeySelect
                        name={props.name}
                        field={field()}
                        fallback={entry}
                      />
                    </Show>
                  );
                }}
              </For>
            </form>
          </Show>
        </div>
      </section>
    </Show>
  );
}

// A Tinfoil connection uses one of the owner's API keys; choosing one saves it.
function TinfoilKeySelect(props: {
  name: string;
  field: owner.CredentialField;
  fallback: () => JSX.Element;
}) {
  const m = useMonitor();
  const id = createUniqueId();
  // Undefined while loading and null when the keys could not be loaded.
  const keys = createMemo(() => m.options.tinfoilApiKeys!().catch(() => null), {
    loadingValue: undefined,
  });
  const current = () => props.field.fingerprint;
  const known = () =>
    !!keys()?.some((k) => owner.keyFingerprint(k.key) === current());
  return (
    <Show
      when={keys() === undefined || !!keys()?.length}
      fallback={props.fallback()}
    >
      <div class="field">
        <label for={id}>{props.field.label}</label>
        <select
          id={id}
          disabled={!keys() || m.busy()}
          onChange={(event) => {
            // The form saves on change too; this choice saves itself.
            event.stopPropagation();
            const chosen = keys()?.find(
              (k) => owner.keyFingerprint(k.key) === event.currentTarget.value,
            );
            if (!chosen) return;
            const { changes, credentials } = owner.edits.setTinfoilKey(
              props.name,
              props.field.key,
              chosen.key,
            );
            void m.edit(changes, undefined, credentials);
          }}
        >
          {/* Each option carries its own selection, so options that arrive
              after the list loads still show the chosen key. */}
          <Show when={!known()}>
            <option value="" disabled selected>
              {keys() === undefined
                ? "Loading keys…"
                : props.field.stored
                  ? "Current key"
                  : "Choose an API key"}
            </option>
          </Show>
          <For each={keys()}>
            {(k) => (
              <option
                value={owner.keyFingerprint(k.key)}
                selected={owner.keyFingerprint(k.key) === current()}
              >
                {owner.apiKeyLabel(k)}
              </option>
            )}
          </For>
        </select>
      </div>
    </Show>
  );
}

export function Connection(props: { name: string; bunkerAccess?: boolean }) {
  const m = useMonitor(),
    connection = () => m.view()!.config.connections?.[props.name];
  const setups = createMemo(() => {
    const groups = new Map<
      string,
      NonNullable<ReturnType<typeof owner.apiSetup>>[]
    >();
    const slots = owner.setupOf(connection())?.slots;
    for (let index = 0; Array.isArray(slots) && index < slots.length; index++) {
      const setup = owner.apiSetup(m.view()!, props.name, index);
      if (!setup) continue;
      const group = groups.get(setup.credential);
      if (group) group.push(setup);
      else groups.set(setup.credential, [setup]);
    }
    return [...groups.values()];
  });
  const codex = () => owner.codexSetup(m.view()!, props.name);
  const url = () => owner.serviceURL(m.view()!, props.name);
  const tinfoil = createMemo(() => owner.tinfoilSetup(m.view()!, props.name));
  const review = createMemo(() => {
    const review = owner.review(m.view()!, props.name);
    return owner.connectionStatus(review) && review;
  });
  return (
    <div class="connection-detail">
      <Show
        when={connection()}
        fallback={<Empty title="Connection not found" />}
      >
        <Show when={owner.presetOf(m.view()!, props.name).warning}>
          {(warning) => (
            <section class="connection-section">
              <ConnectionWarning warning={warning()} />
            </section>
          )}
        </Show>
        <Show when={review()}>
          {(review) => (
            <section class="connection-section" aria-label="Connection status">
              <SectionHeading
                title={review().blocked ? "Review tools" : "Connection status"}
                description={
                  review().blocked
                    ? owner.toolReviewDescription(review())
                    : undefined
                }
              />
              <div class="settings-group">
                <Show when={!review().blocked}>
                  <span
                    class="connection-status"
                    data-state={owner.connectionStatus(review())!.state}
                    role="status"
                  >
                    {owner.connectionStatus(review())!.text}
                  </span>
                </Show>
                <Show when={review().error && !review().signIn}>
                  <p class="muted" role="alert">
                    Can't connect: {review().error}
                  </p>
                  <button
                    class="button"
                    disabled={m.busy()}
                    onClick={() =>
                      void m.perform((client) => client.retry(props.name))
                    }
                  >
                    Retry
                  </button>
                </Show>
                <Show when={review().blocked}>
                  <ToolReview name={props.name} review={review()} />
                </Show>
              </div>
            </section>
          )}
        </Show>
        <Show when={props.bunkerAccess}>
          <section class="connection-section">
            <SectionHeading title="Bunker access" />
            <div class="connection-access">
              <For
                each={owner.sandboxNames(m.view()!)}
                fallback={
                  <p class="muted">Enroll a bunker to use this connection.</p>
                }
              >
                {(name) => (
                  <AgentConnectionAccess
                    name={name}
                    connection={props.name}
                    title={name}
                    defaultOpen
                  />
                )}
              </For>
            </div>
          </section>
        </Show>
        <MatchOnlySetting name={props.name} />
        <ConnectionForm
          name={props.name}
          setup={
            <Show when={tinfoil() || setups().length || codex() || url()}>
              <div class="connection-setup">
                <Show when={url()}>
                  {(url) => (
                    <CopyField
                      label="Connection URL"
                      value={url()}
                      copyLabel={`Copy ${props.name} URL`}
                    />
                  )}
                </Show>
                <Show when={owner.kindOf(connection()) === "mcp"}>
                  <p class="muted field-help">
                    Use this URL to access the MCP.
                  </p>
                </Show>
                <Show when={tinfoil()}>
                  {(setup) => (
                    <CopyField
                      label={setup().mcp ? "Web search (MCP)" : "Inference API"}
                      value={setup().url}
                      copyLabel={`Copy ${props.name} URL`}
                    />
                  )}
                </Show>
                <Show when={setups().length}>
                  <div class="agent-setup-body">
                    <For each={setups()}>
                      {(group) => {
                        const setup = group[0];
                        return (
                          <div class="agent-setup-item">
                            <Show when={setups().length > 1}>
                              <h3>
                                {setup.connection} · {setup.credential}
                              </h3>
                            </Show>
                            <CopyField
                              label="Bunker placeholder"
                              value={setup.placeholder}
                              copyLabel={`Copy placeholder for ${setup.connection} ${setup.credential}`}
                            />
                            <details class="agent-setup-usage">
                              <summary>Where this placeholder is used</summary>
                              <Show when={group.length > 1}>
                                <p>
                                  The same placeholder works in each of these
                                  formats. Use the format your tool expects.
                                </p>
                              </Show>
                              <For each={group}>
                                {(use) => (
                                  <dl class="agent-setup-details">
                                    <dt>Address</dt>
                                    <dd>
                                      <code>{use.address}</code>
                                    </dd>
                                    <dt>
                                      {use.header
                                        ? "Header"
                                        : use.query
                                          ? "Query parameter"
                                          : "Authentication"}
                                    </dt>
                                    <dd>
                                      <code>
                                        {use.header
                                          ? `${use.header}: ${use.value}`
                                          : use.query
                                            ? `${use.query}=${use.value}`
                                            : use.placement}
                                      </code>
                                    </dd>
                                  </dl>
                                )}
                              </For>
                            </details>
                          </div>
                        );
                      }}
                    </For>
                  </div>
                </Show>
                <Show when={codex()}>
                  {(text) => {
                    let code!: HTMLPreElement;
                    return (
                      <Disclosure
                        class="resource-disclosure section-disclosure setup-disclosure"
                        summary={
                          <DisclosureHeading title="Codex setup" small />
                        }
                      >
                        {() => (
                          <div class="agent-setup-body">
                            <p>
                              Save this in <code>~/.codex/config.toml</code>,
                              then run Codex in your Perimeter-connected bunker
                              or with <code>perimeter run -- codex</code>.
                              Choose a model available to your ChatGPT account.
                              Grant your bunker access to this connection, then
                              approve its requests when asked.
                            </p>
                            <pre ref={code}>{text()}</pre>
                            <Copy text={text()} target={() => code} />
                            <p>
                              <a
                                href="https://chatgpt.com/#settings/Usage"
                                target="_blank"
                                rel="noopener noreferrer"
                              >
                                Manage ChatGPT usage
                              </a>
                            </p>
                          </div>
                        )}
                      </Disclosure>
                    );
                  }}
                </Show>
              </div>
            </Show>
          }
        />
      </Show>
    </div>
  );
}
// Unrestricted API (match_only) lets requests the connection does not recognize through instead of
// failing closed, so the owner confirms turning it on.
function MatchOnlySetting(props: { name: string }) {
  const m = useMonitor();
  return (
    <section class="connection-section" aria-label="Request matching">
      <SectionHeading title="API access" />
      <div class="settings-group">
        <label class="settings-card setting-toggle">
          <span>
            <span class="setting-title">Unrestricted API</span>
            <small>
              Do not limit access to the API paths the Perimeter knows. Bunkers
              can send any request to this API with your credential.
            </small>
          </span>
          <input
            type="checkbox"
            role="switch"
            aria-label={`Unrestricted API for ${props.name}`}
            checked={owner.matchOnly(m.view()!, props.name)}
            disabled={m.busy()}
            onChange={async (e) => {
              const toggle = e.currentTarget,
                on = toggle.checked;
              if (
                on &&
                !(await askConfirm({
                  title: `Allow any request to ${props.name}?`,
                  description:
                    "Bunkers will be able to send requests the Perimeter does not recognize, including endpoints it has no definition for, with your credential. " +
                    "Access and effect settings still apply, but such requests are judged like Custom API requests, without knowing what they do.",
                  confirmLabel: "Allow any request",
                  destructive: true,
                }))
              ) {
                toggle.checked = false;
                return;
              }
              if (!(await m.edit(owner.edits.setMatchOnly(props.name, on))))
                toggle.checked = owner.matchOnly(m.view()!, props.name);
            }}
          />
        </label>
        <Show when={owner.matchOnly(m.view()!, props.name)}>
          <p class="connection-warning" role="note">
            Unrestricted API is on. Requests the Perimeter does not recognize
            still reach this API with your credential and are judged like Custom
            API requests.
          </p>
        </Show>
      </div>
    </section>
  );
}
function ServiceMenu(props: { name: string }) {
  const m = useMonitor();
  return (
    <RowMenu name={props.name}>
      <Show when={props.name !== owner.BUNKERS}>
        <RenameItem
          name={props.name}
          description="Bunkers reach this connection by its name, so point any that use the old name at the new one. Its credentials, access and rules are kept."
          changes={(to) =>
            owner.edits.renameConnection(m.view()!, props.name, to)
          }
          href={(to) => href("connections", to)}
        />
      </Show>
      <RemoveItem
        name={props.name}
        kind="connection"
        description="Bunkers lose access to this connection, and its saved credentials are deleted."
        changes={() => owner.edits.removeConnection(props.name)}
        href="#connections"
      />
    </RowMenu>
  );
}
