import {
  Errored,
  For,
  Match,
  Show,
  Switch,
  createEffect,
  createMemo,
  createSignal,
  lazy,
  onCleanup,
  onSettled,
  untrack,
} from "solid-js";
import * as owner from "./owner.js";
import { MonitorProvider, useMonitor, type MonitorOptions } from "./monitor";
import { Activity } from "./Activity";
import { ApprovalToasts } from "./Approvals";
import { Agents, AddAgent } from "./Agents";
import { Connections, DeviceSignInDialog, PermissionTabs } from "./Connections";
import { Onboarding } from "./Onboarding";
import {
  AuthCard,
  AuthScreen,
  ConfirmDialog,
  Empty,
  Icon,
  type IconName,
  Loading,
  Modal,
  TabBar,
  href,
} from "./components";
import { THEME, applyTheme, savedTheme } from "./theme";
import bell from "@phosphor-icons/core/regular/bell.svg?raw";
import bellSlash from "@phosphor-icons/core/regular/bell-slash.svg?raw";

const SandboxTerminal = lazy(() => import("./SandboxTerminal"));
const headings: Record<string, [title: string, description: string]> = {
  activity: [
    "Activity",
    "Requests from your bunkers and how each was answered.",
  ],
  agents: [
    "Bunkers",
    "Your bunkers and the devices that may reach them. The Perimeter can always be accessed by you.",
  ],
  connections: [
    "Permissions",
    "Choose what your bunkers can reach and what needs your approval.",
  ],
};
const PAIR_ROUTE = "pair";
const SECTION_OF: Record<string, string> = {
  connection: "connections",
  group: "agents",
};
const parse = (path: string) => {
  try {
    return path.split("/").map(decodeURIComponent);
  } catch {
    return ["connections"];
  }
};

export default function App(props: MonitorOptions) {
  return (
    <Errored
      fallback={(error) => (
        <div class="start-page">
          <AuthScreen id="gate" title="Could not show Perimeter">
            <AuthCard icon={<Icon name="warning" />}>
              <p role="alert">{String(error())}</p>
              <button class="primary" onClick={() => location.reload()}>
                Reload
              </button>
            </AuthCard>
          </AuthScreen>
        </div>
      )}
    >
      <MonitorProvider {...props}>
        <Shell />
      </MonitorProvider>
    </Errored>
  );
}
function Shell() {
  const m = useMonitor();
  const initial = location.hash.slice(1) || "agents";
  const [route, setRoute] = createSignal(initial),
    [page, setPage] = createSignal(initial === PAIR_ROUTE ? "agents" : initial);
  const [mobile, setMobile] = createSignal(false),
    [theme, setTheme] = createSignal(savedTheme());
  const media = matchMedia("(prefers-color-scheme: dark)"),
    [dark, setDark] = createSignal(media.matches);
  const pairing = () => route() === PAIR_ROUTE;
  const kind = () => parse(page())[0];
  const section = () => SECTION_OF[kind()] ?? kind();
  const heading = () => headings[kind()] ?? headings[section()];
  const permissionView = () => {
    const [kind, view] = parse(page());
    return kind === "connections" && (view === "catalog" || view === "rules")
      ? view
      : undefined;
  };
  // Sections stick below the page header, which shows a divider once content
  // scrolls beneath it.
  let workspace!: HTMLElement;
  const [pinned, setPinned] = createSignal(false);
  // Runs while the header renders, so its branch owns the observer.
  const measureHeader = () => {
    const resized = new ResizeObserver(([{ target }]) =>
      workspace.style.setProperty(
        "--page-header-height",
        `${(target as HTMLElement).offsetHeight}px`,
      ),
    );
    onCleanup(() => resized.disconnect());
    return (header: HTMLElement) => resized.observe(header);
  };
  const count = (section: string) =>
    section === "activity"
      ? m.pendingCount()
      : section === "agents"
        ? Object.keys(m.view()?.config.identities ?? {}).length
        : 0;
  // Each open shell is a sidebar tab; other pages keep its session running.
  const shellShown = () => {
    const [kind, name, view] = parse(page());
    return kind === "agents" && view === "terminal" && m.shells().includes(name)
      ? name
      : undefined;
  };
  // The Activity page lists the same approvals the notices would.
  const approvalsListed = () => !shellShown() && kind() === "activity";
  const closeShell = (name: string) => {
    if (shellShown() === name) location.hash = "agents";
    m.closeShell(name);
  };
  const NavItem = (props: { key: IconName }) => (
    <a
      class={["nav-item", { on: section() === props.key && !shellShown() }]}
      aria-current={
        section() === props.key && !shellShown() ? "page" : undefined
      }
      href={href(props.key)}
    >
      <Icon name={props.key} />
      <span>{headings[props.key][0]}</span>
      <Show when={count(props.key)}>
        <small
          class={["nav-count", { "nav-attention": props.key === "activity" }]}
        >
          {count(props.key)}
          <Show when={props.key === "activity"}>
            <span class="sr-only"> waiting for approval</span>
          </Show>
        </small>
      </Show>
    </a>
  );
  const close = () => {
    location.hash = page();
  };
  onSettled(() => {
    const hash = () => {
      // A restarted SSH tunnel can reuse this origin with a new owner session.
      if (new URLSearchParams(location.hash.slice(1)).has("session")) {
        location.reload();
        return;
      }
      const next = location.hash.slice(1) || "agents";
      setRoute(next);
      if (next !== PAIR_ROUTE) setPage(next);
      setMobile(false);
    };
    const changed = (event: MediaQueryListEvent) => setDark(event.matches);
    window.addEventListener("hashchange", hash);
    media.addEventListener("change", changed);
    return () => {
      window.removeEventListener("hashchange", hash);
      media.removeEventListener("change", changed);
    };
  });
  createEffect(
    () => parse(page()),
    ([kind, name, view]) => {
      if (kind === "agents" && view === "terminal") m.openShell(name);
    },
  );
  const ready = () => m.view() && !m.locked() && owner.onboarded(m.view()!);
  createEffect(
    () => [theme(), dark()] as const,
    ([theme, dark]) => {
      applyTheme(theme, dark);
      localStorage.setItem(THEME, theme);
    },
  );
  return (
    <>
      <Show when={ready()} fallback={<Gate />}>
        <div class="app-frame">
          <div id="app" class={{ "navigation-open": mobile() }}>
            <aside id="navigation" aria-label="Perimeter navigation">
              <a class="brand" href="#activity">
                <img
                  src={import.meta.env.BASE_URL + "icons/tinfoil.svg"}
                  alt="Tinfoil"
                />
                <Show when={m.options.product}>
                  {(product) => (
                    <span class="brand-name">
                      {product().name}
                      <small>{product().tagline}</small>
                    </span>
                  )}
                </Show>
              </a>
              <button
                class="mobile-toggle"
                aria-label="Toggle navigation"
                aria-controls="tree"
                aria-expanded={mobile() ? "true" : "false"}
                onClick={() => setMobile(!mobile())}
              >
                Menu
              </button>
              <nav id="tree" aria-label="Management">
                <For each={["agents", "activity", "connections"] as const}>
                  {(key) => <NavItem key={key} />}
                </For>
                <Show when={m.shells().length}>
                  <div
                    class="nav-group"
                    role="group"
                    aria-labelledby="open-bunkers"
                  >
                    <span id="open-bunkers" class="nav-section">
                      Open bunkers
                    </span>
                    <For each={m.shells()}>
                      {(name) => (
                        <div
                          class={[
                            "nav-item nav-shell",
                            { on: shellShown() === name },
                          ]}
                        >
                          <a
                            class="hstack gap-8"
                            href={href("agents", name, "terminal")}
                            aria-current={
                              shellShown() === name ? "page" : undefined
                            }
                            title={name}
                          >
                            <Icon name="terminal" />
                            <span class="truncate">{name}</span>
                          </a>
                          <button
                            type="button"
                            class="icon-button nav-shell-close"
                            aria-label={`Close shell in ${name}`}
                            title="Close shell"
                            onClick={() => closeShell(name)}
                          >
                            <Icon name="close" />
                          </button>
                        </div>
                      )}
                    </For>
                  </div>
                </Show>
              </nav>
              <MonitorFooter theme={theme()} onThemeChange={setTheme} />
            </aside>
            <main
              ref={workspace}
              id="workspace"
              tabindex={-1}
              class={{ "shell-shown": !!shellShown() }}
              onScroll={(event) => setPinned(event.currentTarget.scrollTop > 0)}
            >
              <Show when={!shellShown()}>
                <header
                  ref={measureHeader()}
                  id="page-header"
                  class={{ pinned: pinned() }}
                >
                  <div class="page-heading">
                    <div>
                      <h1>{heading()?.[0] ?? "Perimeter"}</h1>
                      <p>{heading()?.[1]}</p>
                    </div>
                    <Show
                      when={
                        section() === "activity" &&
                        "PushManager" in window &&
                        "serviceWorker" in navigator &&
                        m.view()?.push_key
                      }
                    >
                      {(key) => <PushToggle pushKey={key()} />}
                    </Show>
                  </div>
                  <BrokenConnections
                    open={
                      kind() === "connection" ? parse(page())[1] : undefined
                    }
                  />
                  <Switch>
                    <Match when={section() === "connections"}>
                      <div class="page-header-tabs">
                        <PermissionTabs view={permissionView()} />
                      </div>
                    </Match>
                  </Switch>
                </header>
                <div id="page-content">
                  <Show when={page()} keyed>
                    {(path) => (
                      <Errored
                        fallback={(error) => (
                          <p role="alert">{String(error())}</p>
                        )}
                      >
                        <Page path={path} />
                      </Errored>
                    )}
                  </Show>
                  <div id="notices">
                    <Show when={m.message() && !pairing()}>
                      <div id="toast" role="status">
                        {m.message()}
                      </div>
                    </Show>
                  </div>
                </div>
              </Show>
              <For each={m.shells()}>
                {(name) => (
                  <section class="shell-view" hidden={shellShown() !== name}>
                    <Show
                      when={untrack(() => m.shellFor(name))}
                      fallback={
                        <Empty title="Shell unavailable">
                          This Perimeter cannot open a shell in {name}.
                        </Empty>
                      }
                    >
                      {(open) => (
                        <SandboxTerminal
                          open={open()}
                          name={name}
                          active={shellShown() === name}
                        />
                      )}
                    </Show>
                  </section>
                )}
              </For>
            </main>
            <ApprovalToasts hidden={approvalsListed()} />
            <PairDialog open={pairing()} close={close} />
            <DeviceSignInDialog attempt={m.deviceSignIn()} />
            <ConfirmDialog />
          </div>
        </div>
      </Show>
      <Show when={m.busy()}>
        <div id="saving" role="status">
          Saving…
        </div>
      </Show>
    </>
  );
}
const THEMES = [
  ["system", "System theme", "devices"],
  ["light", "Light theme", "sun"],
  ["dark", "Dark theme", "moon"],
] as const;

function MonitorFooter(props: {
  theme: string;
  onThemeChange: (theme: string) => void;
}) {
  const m = useMonitor();
  return (
    <footer class="monitor-footer">
      <Show when={m.options.backTo}>
        {(back) => (
          <a class="nav-item back-terminal" href={back()} link>
            <Icon name="arrow" />
            <span>Back</span>
          </a>
        )}
      </Show>
      <TabBar
        class="theme-switch"
        label="Color theme"
        compact
        value={props.theme}
        onChange={props.onThemeChange}
        options={THEMES.map(([value, label, icon]) => ({
          value,
          label: <Icon name={icon} />,
          ariaLabel: label,
          title: label,
        }))}
      />
    </footer>
  );
}

// A registration per Perimeter key, so each Perimeter this origin opens keeps its own subscription.
const pushScope = (key: string) => `${import.meta.env.BASE_URL}push/${key}/`;
const activated = (registration: ServiceWorkerRegistration) =>
  new Promise<void>((resolve) => {
    const worker = registration.installing ?? registration.waiting;
    if (registration.active || !worker) return resolve();
    worker.addEventListener("statechange", () => {
      if (worker.state === "activated") resolve();
    });
  });

function PushToggle(props: { pushKey: string }) {
  const m = useMonitor();
  const [subscription, setSubscription] = createSignal<PushSubscription>();
  onSettled(() => {
    void navigator.serviceWorker
      .getRegistration(pushScope(props.pushKey))
      .then((registration) => registration?.pushManager.getSubscription())
      .then((current) => setSubscription(current ?? undefined));
  });
  const toggle = async () => {
    const current = subscription();
    if (current) {
      await m.api()!.push({ endpoint: current.endpoint }, true);
      await current.unsubscribe();
      return setSubscription();
    }
    if ((await Notification.requestPermission()) !== "granted")
      throw new Error(
        "Notifications are blocked. Allow them for this site in your browser settings.",
      );
    const registration = await navigator.serviceWorker.register(
      `${import.meta.env.BASE_URL}sw.js`,
      { scope: pushScope(props.pushKey) },
    );
    await activated(registration);
    const next = await registration.pushManager.subscribe({
      userVisibleOnly: true,
      applicationServerKey: props.pushKey,
    });
    await m.api()!.push({
      endpoint: next.endpoint,
      keys: next.toJSON().keys,
      url: `${location.origin}${location.pathname}${location.search}#activity`,
    });
    setSubscription(next);
  };
  return (
    <button
      type="button"
      class="notify-button"
      aria-pressed={subscription() ? "true" : "false"}
      title={
        subscription()
          ? "Stop notifying this device"
          : "Notify this device when a request needs approval or a connection stops working"
      }
      onClick={() => void toggle().catch(m.report)}
    >
      <span
        class="icon"
        aria-hidden="true"
        innerHTML={subscription() ? bell : bellSlash}
      />
      <span>
        {subscription() ? "Notifications on" : "Enable notifications"}
      </span>
    </button>
  );
}

const BROKEN_NAMES = 3;

// Every page names the broken connections, other than the one it shows.
function BrokenConnections(props: { open?: string }) {
  const m = useMonitor();
  const names = createMemo(() =>
    owner.brokenConnections(m.view()!).filter((name) => name !== props.open),
  );
  return (
    <Show when={names().length}>
      {(count) => (
        <p class="attention-banner" role="status">
          <Icon name="warning" />
          <span>
            {count()} {count() === 1 ? "connection needs" : "connections need"}{" "}
            attention:{" "}
            <For each={names().slice(0, BROKEN_NAMES)}>
              {(name, i) => (
                <>
                  {i() ? ", " : ""}
                  <a href={href("connection", name)}>{name}</a>
                </>
              )}
            </For>
            <Show when={count() > BROKEN_NAMES}>
              {" and "}
              <a href={href("connections")}>{count() - BROKEN_NAMES} more</a>
            </Show>
          </span>
        </p>
      )}
    </Show>
  );
}

function Page(props: { path: string }) {
  const [kind, name = "", request] = parse(props.path);
  return (
    <Switch
      fallback={
        <Empty title="Page not found">
          <a href="#connections">Open permissions</a>
        </Empty>
      }
    >
      <Match when={kind === "activity"}>
        <Activity scope={name} name={request} />
      </Match>
      <Match when={kind === "agents"}>
        <Agents expanded={name} />
      </Match>
      <Match when={kind === "group"}>
        <Agents group={name} />
      </Match>
      <Match when={kind === "connections"}>
        <Connections
          view={name === "catalog" || name === "rules" ? name : undefined}
        />
      </Match>
      <Match when={kind === "connection"}>
        <Connections expanded={name} />
      </Match>
    </Switch>
  );
}
function PairDialog(props: { open: boolean; close: () => void }) {
  const m = useMonitor();
  return (
    <Modal
      id="creation-dialog"
      class="dialog-panel"
      title="Add an identity"
      description="Choose what to add to this Perimeter."
      notice={m.message(`#${PAIR_ROUTE}`)}
      open={props.open}
      onClose={props.close}
    >
      <div class="dialog-body">
        <AddAgent />
      </div>
    </Modal>
  );
}
function Gate() {
  const m = useMonitor(),
    // Local dev (bun run dev) only: a prefilled passphrase so the dev
    // server unlocks with one click. Stripped from production builds.
    [key, setKey] = createSignal(import.meta.env.DEV ? "testtesttesttest" : "");
  const finish = async (
    choices: owner.OnboardingChoices,
    signIns: string[],
  ) => {
    const existing = new Set(Object.keys(m.view()!.config.connections ?? {}));
    if (
      m.busy() ||
      !(await m.perform((client) => client.onboard(m.view()!, choices)))
    )
      return;
    // Setup continues into the first sign-in; any others wait in Permissions.
    const view = m.view()!;
    for (const preset of signIns) {
      const name = Object.keys(view.config.connections ?? {}).find(
        (name) =>
          !existing.has(name) &&
          view.config.connections![name].preset === preset,
      );
      const field =
        name && owner.credentialFields(view, name).find((f) => f.signIn);
      if (field) return void m.signIn(name, field);
    }
  };
  const error = () => (
    <Show when={m.error()}>
      <p role="alert">{m.error()}</p>
    </Show>
  );
  return (
    <div class="start-page">
      {m.options.header}
      <Switch
        fallback={
          <AuthScreen
            id="gate"
            title={m.error() ? "Could not load Perimeter" : undefined}
          >
            <Show
              when={m.error()}
              fallback={<Loading label="Loading Perimeter…" />}
            >
              <AuthCard icon={<Icon name="warning" />}>
                {error()}
                <button class="primary" onClick={() => location.reload()}>
                  Reload
                </button>
              </AuthCard>
            </Show>
          </AuthScreen>
        }
      >
        <Match when={m.locked()}>
          <AuthScreen id="gate" title="Perimeter is locked">
            <AuthCard icon={<Icon name="lock" />}>
              <p>Unlock the Perimeter to continue.</p>
              <button
                class="primary"
                disabled={m.busy()}
                onClick={() => void m.unlock()}
              >
                Unlock
              </button>
            </AuthCard>
          </AuthScreen>
        </Match>
        <Match when={m.mode() && !m.credential()}>
          <AuthScreen id="gate" title="Open Perimeter">
            <AuthCard
              icon={<Icon name={m.mode() === "ssh" ? "terminal" : "key"} />}
            >
              <Show
                when={m.mode() === "ssh"}
                fallback={
                  <form
                    class="form-fields"
                    onSubmit={(e) => {
                      e.preventDefault();
                      m.login(key());
                    }}
                  >
                    <label>
                      Owner passphrase
                      <input
                        type="password"
                        required
                        autocomplete="current-password"
                        value={key()}
                        onInput={(e) => setKey(e.currentTarget.value)}
                      />
                    </label>
                    <button class="primary">Continue</button>
                  </form>
                }
              >
                <p>
                  Open this Perimeter through the attested owner SSH connection.
                </p>
                <pre>tinfoil perimeter open NAME</pre>
              </Show>
              {error()}
            </AuthCard>
          </AuthScreen>
        </Match>
        <Match when={m.view() && !owner.onboarded(m.view()!)}>
          <Onboarding busy={m.busy()} error={error()} onFinish={finish} />
        </Match>
      </Switch>
    </div>
  );
}
