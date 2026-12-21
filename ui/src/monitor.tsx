/* @refresh reload */
// Replace the owner session and its shared context together during development.
import {
  action,
  createContext,
  createEffect,
  createMemo,
  createOptimistic,
  createSignal,
  createStore,
  onCleanup,
  onSettled,
  refresh,
  untrack,
  useContext,
  type ParentProps,
} from "solid-js";
import type { JSX } from "@solidjs/web";
import * as owner from "./owner.js";

const KEY = "monitor-owner-key",
  SESSION = "monitor-local-session",
  GENERATION = "monitor-generation",
  RETURN = "monitor-sign-in-return",
  DEVICE_POLL_MS = 2000,
  // A page served apart from its Monitor reaches the bearer owner API there.
  ENDPOINT: string | undefined =
    import.meta.env.VITE_MONITOR_ENDPOINT || undefined;

export type MonitorOptions = {
  // Hosted builds name the product in the sidebar and the browser tab.
  product?: { name: string; tagline: string; title: string };
  // Where the hosted Back link returns: the Terminal home or the dashboard.
  backTo?: string;
  // Hosted builds show their site header above the setup screens.
  header?: JSX.Element;
  client?: owner.OwnerApi;
  snapshot?: owner.Snapshot;
  // Hosted builds own sandbox signers; other builds have no browser shell.
  shell?: (name: string, view: owner.View) => owner.ShellOpener | undefined;
  // Sandboxes routed here whose keys a hosted build holds, by the agent key
  // each would enroll; accepting one adds it to this Monitor.
  candidates?: () => { name: string; key: string }[];
  sandboxesLoading?: () => boolean;
  accept?: (name: string, restore: boolean) => Promise<void>;
  // Hosted builds sign a link that lets someone ask to join this Perimeter with the access it grants.
  invite?: (grant: owner.InviteGrant) => string;
  // Hosted builds derive the code a member sees for their request to join from the key it asks with.
  joinCode?: (key: string) => string;
  // Hosted builds let the Perimeter's owner make a member an admin.
  admins?: boolean;
  // Hosted builds manage the SSH keys that may log in to a bunker besides its owner's.
  members?: (name: string, identity: string) => BunkerMembers | undefined;
  // Hosted builds list the signed-in account's Tinfoil API keys.
  tinfoilApiKeys?: () => Promise<TinfoilApiKey[]>;
  // Hosted builds name the Perimeter in the command that opens it locally.
  perimeter?: string;
};
export type TinfoilApiKey = { name: string; key: string };
// Lists the keys that may log in to the bunker besides its owner's, and adds or removes one; members find the bunker by its record.
export type BunkerMembers = {
  list: () => Promise<string[]>;
  record: (key: string, unlock: boolean) => Promise<owner.Json>;
  add: (key: string) => Promise<void>;
  remove: (key: string) => Promise<void>;
};

function createMonitor(options: MonitorOptions) {
  const lifetime = new AbortController();
  const fragment = new URLSearchParams(location.hash.slice(1));
  if (fragment.has("session")) {
    sessionStorage.setItem(SESSION, fragment.get("session")!);
    history.replaceState(null, "", location.pathname + location.search);
  }
  const mode = createMemo<"bearer" | "ssh" | undefined>(
    async () => {
      if (options.client) return;
      if (ENDPOINT) return "bearer";
      try {
        const response = await fetch("/app/auth.json", {
          cache: "no-store",
          credentials: "omit",
          redirect: "error",
          signal: lifetime.signal,
        });
        if (!response.ok)
          throw new Error(
            "Could not load Perimeter sign-in options. Reload to retry.",
          );
        const { mode } = await response.json();
        if (mode !== "bearer" && mode !== "ssh")
          throw new Error("Unknown Perimeter sign-in method.");
        sessionStorage.removeItem(mode === "ssh" ? KEY : SESSION);
        return mode;
      } catch (cause) {
        report(cause);
      }
    },
    { loadingValue: undefined },
  );
  const [credential, setCredential] = createSignal(() =>
    mode()
      ? (sessionStorage.getItem(mode() === "ssh" ? SESSION : KEY) ?? "")
      : "",
  );
  const [locked, setLocked] = createSignal(false);
  const [busy, setBusy] = createOptimistic(false);
  const [error, setError] = createSignal("");
  const [notice, setNotice] = createSignal<{ text: string; path: string }>();
  const message = (path?: string) =>
    path === undefined || notice()?.path === path ? (notice()?.text ?? "") : "";
  const [now, setNow] = createSignal(Date.now());
  const icons = createMemo<owner.IconManifest>(
    () =>
      fetch(import.meta.env.BASE_URL + "icons/manifest.json", {
        signal: lifetime.signal,
      })
        .then((r) => r.json())
        .catch(() => ({})),
    { loadingValue: {} },
  );
  const [shells, setShells] = createSignal<string[]>([]);
  const [accepting, setAccepting] = createSignal<string>();
  const [stalled, setStalled] = createSignal<string[]>([]);
  const [signInAttempt, setDeviceSignIn] = createSignal<
    owner.DeviceSignIn & {
      title: string;
      preset: string;
      source: owner.OwnerApi;
    }
  >();
  const [activity, setActivity] = createStore({
    page: 0,
    anchor: 0,
  });
  const [searches, setSearches] = createStore<Record<string, string>>({});
  const search = (section: string) =>
    [
      () => searches[section] ?? "",
      (value: string) =>
        setSearches((draft) => {
          draft[section] = value;
        }),
    ] as const;
  // Open rows by key, so a row re-created by scrolling or revisiting a page stays open.
  const [disclosed, setDisclosed] = createStore<Record<string, boolean>>({});
  const disclosure = (key: string, initial = false) =>
    [
      () => disclosed[key] ?? initial,
      (open: boolean) =>
        setDisclosed((draft) => {
          draft[key] = open;
        }),
    ] as const;
  const [dismissed, setDismissed] = createSignal<string[]>(
    (() => {
      try {
        const value = JSON.parse(
          localStorage.getItem("monitor-dismissed") ?? "[]",
        );
        return Array.isArray(value)
          ? value.filter((id) => typeof id === "string")
          : [];
      } catch {
        return [];
      }
    })(),
  );
  const dismiss = (id: string) => {
    const ids = [...new Set([...dismissed(), id])];
    setDismissed(ids);
    localStorage.setItem("monitor-dismissed", JSON.stringify(ids));
  };
  let toastTimer: ReturnType<typeof setTimeout>;

  const notify = (text: string, path = location.hash) => {
    if (lifetime.signal.aborted) return;
    setNotice({ text, path });
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => setNotice(undefined), 5000);
  };
  const report = (cause: unknown, path = location.hash) => {
    if (lifetime.signal.aborted) return;
    if ((cause as owner.OwnerError)?.status === 423) setLocked(true);
    const text = cause instanceof Error ? cause.message : String(cause);
    setError(text);
    notify(text, path);
  };
  const observe: typeof fetch = async (input, options) => {
    const signal = options?.signal
      ? AbortSignal.any([options.signal, lifetime.signal])
      : lifetime.signal;
    const response = await fetch(input, { ...options, signal });
    if (response.status === 401) {
      sessionStorage.removeItem(KEY);
      sessionStorage.removeItem(SESSION);
      setCredential("");
    }
    if (response.status === 423) setLocked(true);
    return response;
  };
  const api = createMemo(
    () =>
      options.client ??
      (!mode() || !credential()
        ? undefined
        : mode() === "ssh"
          ? owner.localOwnerClient({ token: credential(), fetch: observe })
          : owner.ownerClient({
              endpoint: ENDPOINT,
              key: credential(),
              fetch: observe,
            })),
  );
  // A write that returns the requests with its view stands in for the next read.
  let written: owner.Snapshot | undefined;
  // A failed read keeps the view on screen; edits overlay it until they settle.
  const [snapshot, setSnapshot] = createOptimistic<owner.Snapshot | undefined>(
    async (previous = options.snapshot) => {
      const source = api(),
        wrote = written;
      written = undefined;
      if (!source) return;
      const controller = new AbortController();
      onCleanup(() => controller.abort());
      try {
        // Awaiting a written snapshot too keeps the writes below out of this computation's scope.
        const next = await (wrote ??
          source.read(AbortSignal.any([controller.signal, lifetime.signal])));
        setLocked(false);
        setError("");
        if (!options.client)
          localStorage.setItem(
            GENERATION,
            String(
              Math.max(
                next.view.generation,
                Number(localStorage.getItem(GENERATION)) || 0,
              ),
            ),
          );
        untrack(() => {
          if (older() === "" && !loadingOlder()) void loadOlder(source);
        });
        return next;
      } catch (cause) {
        if (!controller.signal.aborted) report(cause);
        return previous;
      }
    },
    { loadingValue: options.snapshot },
  );
  const view = () => snapshot()?.view;
  // A renamed bunker keeps the key that names its sandbox.
  const sandboxName = (name: string) => {
    const key = view()?.config.identities?.[name]?.key;
    return options.candidates?.().find((c) => c.key === key)?.name ?? name;
  };
  // Archived records continue past the live log, which the monitor caps and clears on restart.
  const [archived, setArchived] = createSignal<owner.RequestRecord[]>([]);
  const [older, setOlder] = createSignal<string | null>("");
  const [loadingOlder, setLoadingOlder] = createSignal(false);
  const loadOlder = async (source = api()!) => {
    setLoadingOlder(true);
    try {
      const page = await source.archive(older()!, lifetime.signal);
      setArchived([...archived(), ...page.records]);
      setOlder(page.next ?? null);
    } catch (cause) {
      report(cause);
    } finally {
      setLoadingOlder(false);
    }
  };
  const log = createMemo(() => [
    ...(snapshot()?.requests ?? []),
    ...archived(),
  ]);
  // States are recomputed only when another pending record expires, not on every tick.
  const expired = createMemo(
    () =>
      log().filter(
        (record) =>
          record.state === "pending" &&
          Date.parse(record.expires ?? "") <= now(),
      ).length,
  );
  const records = createMemo(() => {
    const current = log();
    if (!expired()) return current;
    const time = untrack(now);
    return current.map((record) => {
      const state = owner.stateAt(record, time);
      return state === record.state ? record : { ...record, state };
    });
  });
  const recordsById = createMemo(
    () => new Map(records().map((record) => [record.id, record])),
  );
  const requests = createMemo(() =>
    records().filter((record) => !owner.isProposal(record)),
  );
  const pendingRequests = createMemo(() =>
    owner.ordered(requests().filter((record) => record.state === "pending")),
  );
  const pendingProposals = createMemo(() =>
    records().filter(
      (record) => owner.isProposal(record) && record.state === "pending",
    ),
  );
  const pendingCount = () =>
    pendingRequests().length +
    pendingProposals().length +
    (view() ? owner.toolReviewCount(view()!) : 0);

  // Writes name the revision of the last view, so they reach the server one at a time.
  let writes: Promise<unknown> = Promise.resolve();
  const perform = action(function* (
    task: (client: owner.OwnerApi) => Promise<unknown>,
    text = "",
    {
      update,
      to,
    }: { update?: (state: owner.Snapshot) => void; to?: string } = {},
  ) {
    const source = api(),
      from = location.hash;
    if (!source || lifetime.signal.aborted) return false;
    const current = () => source === api() && !lifetime.signal.aborted;
    setBusy(true);
    try {
      if (update)
        setSnapshot((current) => {
          if (!current) return current;
          const next = { ...current, view: { ...current.view } };
          update(next);
          return next;
        });
      if (to) location.hash = to;
      const write = writes.then(() => current() && task(source));
      writes = write.catch(() => {});
      const result = yield write;
      if (!current()) return false;
      if (result?.requests)
        written = { view: result, requests: result.requests };
      if (text) notify(text, to ?? from);
      return true;
    } catch (cause) {
      if (!current()) return false;
      report(cause, from);
      if (to && location.hash === to) location.hash = from;
      return false;
    } finally {
      refresh(snapshot);
    }
  });
  const edit = (
    changes: owner.Change[],
    to?: string,
    credentials?: { [connection: string]: owner.Credentials },
  ) =>
    perform((client) => client.edit(changes, credentials), "", {
      update: (state) => {
        owner.previewChanges(state.view, changes);
      },
      to,
    });
  // Once and save answer the gaps of the full record the owner was shown.
  const decide = (
    record: owner.RequestRecord,
    decision: owner.Choice,
    shown?: owner.RequestRecord,
    minutes?: number,
    cover?: owner.Cover,
  ) =>
    perform(
      (client) =>
        client.decide(
          record.id,
          decision,
          decision === "deny" ? undefined : owner.gapIds(shown),
          minutes,
          cover,
        ),
      decision === "save" && owner.stateAt(record, Date.now()) === "expired"
        ? "Rule saved. Retry the request from your bunker."
        : "",
      {
        update: (state) => {
          state.requests = state.requests.map((r) =>
            r.id === record.id
              ? {
                  ...r,
                  state: decision === "deny" ? "denied" : r.state,
                  reviews: [
                    ...(r.reviews ?? []),
                    { by: "owner", decision, time: new Date().toISOString() },
                  ],
                  savingDecision: true,
                }
              : r,
          );
        },
      },
    );
  const signIn = (connection: string, field: owner.CredentialField) => {
    // The tab opens within the click and copies this session, so the provider's redirect can finish there.
    sessionStorage.setItem(RETURN, location.search + location.hash);
    const tab = open();
    if (tab) tab.opener = null;
    let sent = false;
    return perform(async (client) => {
      setDeviceSignIn(undefined);
      const result = await client.signIn(
        connection,
        field.key,
        location.origin + location.pathname,
        field.grant,
      );
      if ("user_code" in result) {
        setDeviceSignIn({
          ...result,
          source: client,
          title: owner.presetOf(view()!, connection).title,
          preset: view()!.config.connections![connection].preset,
        });
        return;
      }
      sent = true;
      (tab ?? window).location.assign(result.url);
    }, "").finally(() => {
      if (!sent) tab?.close();
    });
  };
  const deviceSignIn = () => {
    const attempt = signInAttempt();
    return attempt?.source === api() ? attempt : undefined;
  };

  createEffect(deviceSignIn, (attempt) => {
    if (!attempt) return;
    const controller = new AbortController();
    let completed = false;
    let timer: ReturnType<typeof setTimeout>;
    const poll = async () => {
      try {
        if (Date.now() >= Date.parse(attempt.expires))
          throw new Error(
            "Sign-in code expired. Sign in again to get a new code.",
          );
        const result = await attempt.source.finishSignIn(
          attempt.state,
          {},
          controller.signal,
        );
        if (controller.signal.aborted) return;
        if (result && "pending" in result) {
          timer = setTimeout(poll, DEVICE_POLL_MS);
          return;
        }
        completed = true;
        setDeviceSignIn(undefined);
        void refresh(snapshot);
      } catch (cause) {
        if (!controller.signal.aborted) {
          setDeviceSignIn(undefined);
          report(cause);
        }
      }
    };
    timer = setTimeout(poll, DEVICE_POLL_MS);
    return () => {
      clearTimeout(timer);
      controller.abort();
      if (!completed)
        void attempt.source
          .finishSignIn(attempt.state, { cancel: true })
          .catch(() => {});
    };
  });
  // Each first approval is tried once per session, so a failing save is not retried on every refresh.
  const triedApprovals = new Set<string>();
  let triedClient: unknown;
  createEffect(
    () => {
      const current = view(),
        client = api();
      return {
        client,
        changes:
          current && client && !busy() && !locked()
            ? owner.setupToolApprovals(current)
            : [],
      };
    },
    ({ client, changes }) => {
      if (client !== triedClient) {
        triedApprovals.clear();
        triedClient = client;
      }
      const key = JSON.stringify(changes);
      if (!changes.length || triedApprovals.has(key)) return;
      triedApprovals.add(key);
      void edit(changes);
    },
  );
  createEffect(pendingCount, (count) => {
    const name = options.product?.title ?? "Perimeter";
    document.title = count ? `(${count}) ${name}` : name;
  });
  const back = new URLSearchParams(location.search);
  if (back.has("state") || back.has("code") || back.has("error")) {
    history.replaceState(
      null,
      "",
      location.pathname + (sessionStorage.getItem(RETURN) ?? ""),
    );
    sessionStorage.removeItem(RETURN);
    let returned = true;
    createEffect(api, (client) => {
      if (!client || !returned) return;
      returned = false;
      if (
        !back.get("state") ||
        ["state", "code", "client_id", "error"].some(
          (key) => back.getAll(key).length > 1,
        )
      )
        return report(
          new Error("Invalid sign-in callback. Start sign-in again."),
        );
      void perform(async (client) => {
        const result = await client.finishSignIn(
          back.get("state")!,
          Object.fromEntries(
            ["code", "client_id", "error"]
              .filter((key) => back.has(key))
              .map((key) => [key, back.get(key)!]),
          ),
        );
        if (!result || "pending" in result)
          throw new Error("Sign-in was not completed. Start again.");
      });
    });
  }
  onSettled(() => {
    const visible = () => {
      if (!document.hidden) {
        setNow(Date.now());
        if (!locked() && !busy()) void refresh(snapshot);
      }
    };
    document.addEventListener("visibilitychange", visible);
    const poll = setInterval(visible, 5000);
    const clock = setInterval(() => {
      if (!document.hidden) setNow(Date.now());
    }, 1000);
    return () => {
      document.removeEventListener("visibilitychange", visible);
      clearInterval(poll);
      clearInterval(clock);
    };
  });
  onCleanup(() => {
    lifetime.abort();
    clearTimeout(toastTimer);
  });
  const waiting = () => {
    const keys = Object.values(view()?.config.identities ?? {}).map(
      (identity) => identity.key,
    );
    return (options.candidates?.() ?? [])
      .filter((candidate) => !keys.includes(candidate.key))
      .map((candidate) => candidate.name);
  };
  const accept = async (name: string, restore = true) => {
    if (accepting()) return;
    setAccepting(name);
    try {
      await options.accept!(name, restore);
      await refresh(snapshot);
    } catch (cause) {
      if (restore) report(cause);
      else setStalled((names) => [...names, name]);
    } finally {
      setAccepting();
    }
  };
  createEffect(
    () =>
      !accepting() &&
      view() &&
      waiting().find((name) => !stalled().includes(name)),
    (next) => {
      if (next) void accept(next, false);
    },
  );

  return {
    options,
    mode,
    credential,
    view,
    requests,
    pendingRequests,
    pendingProposals,
    recordsById,
    pendingCount,
    older,
    loadingOlder,
    loadOlder,
    locked,
    busy,
    error,
    message,
    now,
    icons,
    activity,
    setActivity,
    search,
    disclosure,
    dismissed,
    dismiss,
    api,
    notify,
    report,
    perform,
    edit,
    decide,
    signIn,
    deviceSignIn,
    shells,
    openShell: (name: string) =>
      setShells((open) => (open.includes(name) ? open : [...open, name])),
    closeShell: (name: string) =>
      setShells((open) => open.filter((n) => n !== name)),
    shellFor: (name: string) =>
      owner.webTerminal(view()!, name)
        ? options.shell?.(sandboxName(name), view()!)
        : undefined,
    membersFor: (name: string) => options.members?.(sandboxName(name), name),
    sandboxesLoading: () => options.sandboxesLoading?.() ?? false,
    waiting,
    accepting,
    stalled,
    accept,
    cancelSignIn: () => setDeviceSignIn(undefined),
    unlock: () =>
      perform((client) =>
        // Rollback floor: never unlock a state older than the newest
        // generation this browser has seen. Local dev wipes its store,
        // which looks identical to a rollback, so the floor is off there.
        client.unlock(
          options.client
            ? undefined
            : import.meta.env.DEV
              ? 0
              : Number(localStorage.getItem(GENERATION)) || 0,
        ),
      ),
    login: (value: string) => {
      try {
        const key = owner.encodeOwnerKey(value);
        sessionStorage.setItem(KEY, key);
        setCredential(key);
      } catch (cause) {
        report(cause);
      }
    },
  };
}

export const MonitorContext = createContext<ReturnType<
  typeof createMonitor
> | null>(null);
export function MonitorProvider(props: ParentProps<MonitorOptions>) {
  return (
    <MonitorContext value={createMonitor(props)}>
      {props.children}
    </MonitorContext>
  );
}
export function useMonitor() {
  const monitor = useContext(MonitorContext);
  if (!monitor) throw new Error("MonitorProvider is required");
  return monitor;
}
