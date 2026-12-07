import { useParams } from "@solidjs/router";
import {
  For,
  Match,
  Show,
  Switch,
  createEffect,
  createSignal,
  on,
  onCleanup,
} from "solid-js";
import App from "../App";
import {
  AuthCard,
  AuthScreen,
  CopyField,
  Icon,
  Loading,
  askConfirm,
  href,
} from "../components";
import type { TinfoilApiKey } from "../monitor";
import { OwnerError, UPGRADE_REQUIRED, type View } from "../owner";
import { UUID, b64u, inviteKey, ownerSSHKey, unb64u } from "./contract";
import { Header, openedFromHome } from "./Header";
import * as keys from "./keys";
import { KeyGate } from "./KeyPanel";
import {
  joinMonitor,
  joinRequests,
  openMonitor,
  requestJoin,
  type OpenedMonitor,
} from "./monitors";
import { PRODUCT } from "./product";
import {
  RestoreRequired,
  acceptSandbox,
  approving,
  bunkerMembers,
  memberShell,
  relinkSandboxes,
  sandboxCandidates,
  shellOpener,
} from "./sandboxes";
import {
  MONITOR_REPO,
  STARTING,
  ownerKey,
  type Container,
  type Session,
} from "./session";
import "./console.css";

const UPDATE_PERIMETER = "https://dash.tinfoil.sh/?tab=bunkers";
const KEY_GROUP = /.{1,4}/g;
// Owner keys read "<type> <base64>" or "ed25519:<base64>".
const KEY_TYPE_END = /[ :]/;

// A Monitor link names only its resource; inventory and saved keys supply the rest.
// The signed-in user's own inference keys that still work. In an organization,
// other members' keys are listed masked and are left out.
function usableApiKeys(value: unknown): TinfoilApiKey[] {
  if (!Array.isArray(value))
    throw new Error("Your API keys could not be read.");
  return value.flatMap((row) =>
    typeof row?.key === "string" &&
    !row.chat &&
    !row.disabled &&
    !row.is_admin &&
    row.is_owner !== false &&
    !(
      typeof row.expires_at === "string" &&
      Date.parse(row.expires_at) <= Date.now()
    )
      ? [{ key: row.key, name: typeof row.name === "string" ? row.name : "" }]
      : [],
  );
}

export default function Monitor(props: { session: Session }) {
  document.title = PRODUCT.title;
  const manager = keys.passkeys();
  const id = decodeURIComponent(useParams().id ?? "");
  // An OAuth sign-in returns without the marker, then restores it in the URL.
  const [fromHome, setFromHome] = createSignal(openedFromHome());
  const restored = () => setFromHome(openedFromHome());
  addEventListener("hashchange", restored);
  onCleanup(() => removeEventListener("hashchange", restored));
  const back = () => (fromHome() ? "/" : keys.TARGETS.dashboard);
  const bunker = /^#agents\/([^/]+)/.exec(location.hash)?.[1];
  // An invite names the owner whose Perimeter a member joins; it grants nothing by itself.
  const [, inviter, inviteSecret]: (string | undefined)[] =
    /^#join\/([^/]+)(?:\/([^/]+))?$/.exec(location.hash) ?? [];
  const [invite, setInvite] = createSignal(
    inviter ? decodeURIComponent(inviter) : undefined,
  );
  const [error, setError] = createSignal("");
  const [outdated, setOutdated] = createSignal(false);
  const [notice, setNotice] = createSignal("");
  const [busy, setBusy] = createSignal(false);
  const [cancelled, setCancelled] = createSignal(false);
  const [linking, setLinking] = createSignal(false);
  const [session, setSession] = createSignal<OpenedMonitor>();
  // A member's list leaves out a Perimeter it did not create, so it is read by ID.
  const [detail, setDetail] = createSignal<Container | null>();
  let attempt: AbortController | undefined;
  const cancel = () => {
    attempt?.abort();
    attempt = undefined;
    setBusy(false);
  };
  onCleanup(cancel);
  // Keys opened for one user and account never outlive a switch.
  let opening = true;
  createEffect(
    on([() => props.session.user()?.id, props.session.account], () => {
      cancel();
      opening = true;
      setError("");
      setCancelled(false);
      setNotice("");
      setLinking(false);
      setDetail(undefined);
      if (session() && !session()!.scope.live()) setSession(undefined);
    }),
  );
  const inventory = () => props.session.inventory();
  const listed = () =>
    inventory().value?.find((r) => r.id === id && r.repo === MONITOR_REPO);
  createEffect(
    on(
      () => inventory().loading,
      (loading) => {
        if (loading || !inventory().value || listed() || !UUID.test(id)) return;
        const scope = props.session.bind();
        scope.api(`/api/containers/${id}`).then(
          (value) => {
            const found = value as Container;
            if (scope.live())
              setDetail(
                found.id === id && found.repo === MONITOR_REPO ? found : null,
              );
          },
          () => scope.live() && setDetail(null),
        );
      },
    ),
  );
  const row = () => listed() ?? detail() ?? undefined;
  const missing = () =>
    inventory().value && !inventory().loading && !row() && detail() === null;
  const addedKey = () => {
    const owner = ownerKey(row());
    const resource = props.session
      .unlocked()
      ?.payload.resources.find(
        (r) =>
          r.kind === "monitor" &&
          r.binding?.container_id === id &&
          !!owner &&
          r.binding.owner === owner,
      );
    return resource && ownerSSHKey(unb64u(resource.owner_seed));
  };
  const booting = () => STARTING.includes(row()?.status ?? "");
  const title = () => {
    if (!UUID.test(id)) return "Choose a Perimeter";
    if (!props.session.user()) return "Sign in to open your Perimeter";
    const name = row()?.name ?? "your Perimeter";
    if (props.session.keyState().error) return "Could not load your keys";
    if (inventory().error) return "Could not load your Perimeter";
    if (error())
      return addedKey() && !invite()
        ? `You don't have access to ${name}`
        : `Could not open ${name}`;
    if (cancelled()) return `Open ${name}`;
    if (booting()) return `Waiting for ${name} to start…`;
    if (row() && row()!.status !== "running")
      return `${name} is ${row()!.status}`;
    if (missing()) return "Perimeter not found";
    if (invite()) return `Join ${name}?`;
    return "Connecting to bunker…";
  };
  createEffect(
    on(
      [
        props.session.unlocked,
        () => row()?.status,
        () => inventory().error,
        invite,
      ],
      ([unlocked, status, readError, pending]) => {
        if (
          opening &&
          unlocked &&
          status === "running" &&
          !readError &&
          !pending &&
          !session()
        ) {
          opening = false;
          void open();
        }
      },
    ),
  );

  const join = async () => {
    setBusy(true);
    setError("");
    try {
      await joinMonitor(props.session.bind(), id, invite()!);
      const member = addedKey();
      if (inviteSecret && member)
        await requestJoin(row()!, member, unb64u(inviteSecret, 32));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
      return;
    } finally {
      setBusy(false);
    }
    history.replaceState(null, "", location.pathname + location.search);
    setInvite();
  };

  const open = async () => {
    if (busy() || row()?.status !== "running" || inventory().error) return;
    cancel();
    const current = (attempt = new AbortController());
    setBusy(true);
    setError("");
    setCancelled(false);
    try {
      const opened = await openMonitor({
        scope: props.session.bind(),
        id,
        signal: current.signal,
        onCheckpoint: (problem) => setNotice(problem ?? ""),
      });
      if (!current.signal.aborted && opened.scope.live()) {
        setSession(opened);
        setLinking(true);
        void relinkSandboxes(opened)
          .then(
            (failures) => {
              if (opened.scope.live() && failures.length)
                setNotice(
                  `Some bunkers could not be re-linked: ${failures.join("; ")}`,
                );
            },
            (cause) => {
              if (opened.scope.live())
                setNotice(
                  `Bunkers could not be re-linked: ${cause instanceof Error ? cause.message : cause}`,
                );
            },
          )
          .finally(() => {
            if (opened.scope.live()) setLinking(false);
          });
      }
    } catch (cause) {
      if (!current.signal.aborted) {
        setError(
          cause instanceof Error
            ? cause.message
            : "Could not open the Perimeter.",
        );
        setOutdated(
          cause instanceof OwnerError && cause.status === UPGRADE_REQUIRED,
        );
      }
      current.abort();
    } finally {
      if (attempt === current) setBusy(false);
    }
  };

  const owns = (opened: OpenedMonitor) =>
    opened.resource.owner_public_key === ownerKey(opened.row);

  // Restoring a removed sandbox identity is an explicit owner choice.
  const shell = (opened: OpenedMonitor) => (name: string, view: View) => {
    const rows = props.session.inventory().value ?? [];
    const opener = owns(opened)
      ? shellOpener(opened, rows, name)
      : memberShell(opened, view, name);
    if (!opener) return undefined;
    return (async (size, handlers, signal) => {
      try {
        return await approving(name, () => opener(size, handlers, signal));
      } catch (cause) {
        if (
          !(cause instanceof RestoreRequired) ||
          !(await askConfirm({
            title: `Restore ${name}'s access to this Perimeter?`,
            description: cause.message,
            confirmLabel: "Restore access",
          }))
        )
          throw cause;
        return shellOpener(opened, rows, name, true)!(size, handlers, signal);
      }
    }) satisfies NonNullable<ReturnType<typeof shellOpener>>;
  };

  return (
    <div class="hosted-monitor">
      <Show
        when={session()}
        keyed
        fallback={
          <div class="start-page">
            <Header session={props.session} />
            <Show
              when={UUID.test(id) && props.session.user()}
              fallback={
                <AuthScreen title={title()}>
                  <AuthCard icon={<Icon name="rules" />}>
                    <Show
                      when={UUID.test(id)}
                      fallback={
                        <a class="button primary" href="/" link>
                          Choose a Perimeter
                        </a>
                      }
                    >
                      <p>Use the account that owns this Perimeter.</p>
                      <button
                        class="primary"
                        onClick={() => void props.session.signIn()}
                      >
                        Sign in
                      </button>
                    </Show>
                  </AuthCard>
                </AuthScreen>
              }
            >
              <KeyGate
                session={props.session}
                manager={manager}
                purpose={`connect to ${bunker ?? "your bunkers"}`}
              >
                <AuthScreen title={title()}>
                  <AuthCard>
                    <Show when={error() && (!addedKey() || invite())}>
                      <p role="alert">
                        {error()}
                        <Show when={outdated()}>
                          {" "}
                          <a href={UPDATE_PERIMETER}>Update it</a> to manage it
                          here, or view it without updating with{" "}
                          <code>tinfoil perimeter open {row()?.name}</code>.
                        </Show>
                      </p>
                    </Show>
                    <Switch>
                      <Match when={inventory().loading && !inventory().value}>
                        <Loading stacked label="Loading your Perimeter…" />
                      </Match>
                      <Match when={inventory().error}>
                        <p role="alert">
                          Could not load your Perimeter: {inventory().error}
                        </p>
                        <button
                          class="primary"
                          onClick={() => void props.session.refresh()}
                        >
                          Try again
                        </button>
                      </Match>
                      <Match when={missing()}>
                        <p role="alert">
                          This Perimeter is not in the selected account. Switch
                          accounts or choose another Perimeter.
                        </p>
                      </Match>
                      <Match when={booting()}>
                        <Loading
                          stacked
                          label="Your Perimeter will open automatically when it is ready."
                        />
                      </Match>
                      <Match when={row() && row()!.status !== "running"}>
                        <p>
                          Open the dashboard to start this Perimeter or check
                          its status.
                        </p>
                        <a class="button primary" href={keys.TARGETS.dashboard}>
                          Open dashboard
                        </a>
                      </Match>
                      <Match when={invite()}>
                        {(owner) => (
                          <>
                            <p>
                              Join if you know who sent this link. The Perimeter
                              was created using the key below.
                            </p>
                            <p class="auth-key mono">
                              <span>{owner().split(KEY_TYPE_END)[0]}</span>
                              <For
                                each={owner()
                                  .split(KEY_TYPE_END)[1]
                                  ?.match(KEY_GROUP)}
                              >
                                {(group) => <span>{group}</span>}
                              </For>
                            </p>
                            <button
                              class="primary"
                              disabled={busy() || !row()}
                              onClick={() => void join()}
                            >
                              {busy() ? "Joining…" : "Join"}
                            </button>
                          </>
                        )}
                      </Match>
                      <Match
                        when={
                          busy() ||
                          (!error() &&
                            !cancelled() &&
                            row()?.status === "running")
                        }
                      >
                        <Loading
                          stacked
                          label="Verifying and connecting to your bunker…"
                        />
                        <Show when={busy()}>
                          <button
                            class="link"
                            onClick={() => {
                              cancel();
                              setCancelled(true);
                            }}
                          >
                            Cancel
                          </button>
                        </Show>
                      </Match>
                      <Match
                        when={
                          (error() || cancelled()) &&
                          row()?.status === "running"
                        }
                      >
                        <Show when={error() && addedKey()}>
                          {(key) => (
                            <CopyField
                              label={
                                inviteSecret
                                  ? "The owner was asked to accept your key. Check again once they have."
                                  : "If the owner hasn't added you, send them your key, then try again."
                              }
                              value={key()}
                              copyLabel="Copy key"
                            />
                          )}
                        </Show>
                        <button class="primary" onClick={() => void open()}>
                          {!error()
                            ? "Open Perimeter"
                            : addedKey()
                              ? "Check again"
                              : "Try again"}
                        </button>
                      </Match>
                    </Switch>
                  </AuthCard>
                  <Show when={props.session.keyState().error}>
                    <button
                      class="link auth-link"
                      onClick={() => void props.session.refresh()}
                    >
                      Try again
                    </button>
                  </Show>
                  <a class="auth-link" href={back()} link>
                    {fromHome()
                      ? "Back to your Perimeters"
                      : "Back to dashboard"}
                  </a>
                </AuthScreen>
              </KeyGate>
            </Show>
          </div>
        }
      >
        {(opened) => (
          <>
            <Show when={notice()}>
              <p class="start-notice" role="alert">
                {notice()}
              </p>
            </Show>
            <App
              product={PRODUCT}
              perimeter={row()?.name ?? id}
              backTo={back()}
              header={<Header session={props.session} />}
              client={opened.client}
              snapshot={opened.snapshot}
              shell={shell(opened)}
              sandboxesLoading={() =>
                linking() || (!!inventory().loading && !inventory().value)
              }
              candidates={() =>
                sandboxCandidates(opened, props.session.inventory().value ?? [])
              }
              accept={(name, restore) => {
                const run = () =>
                  acceptSandbox(
                    opened,
                    props.session.inventory().value ?? [],
                    name,
                    restore,
                  );
                // Only a click asks; an automatic accept stalls into one.
                return restore ? approving(name, run) : run();
              }}
              invite={
                owns(opened)
                  ? location.origin +
                    location.pathname +
                    href(
                      "join",
                      opened.resource.owner_public_key,
                      b64u(inviteKey(unb64u(opened.resource.owner_seed), id)),
                    )
                  : undefined
              }
              joins={
                owns(opened) ? (drop) => joinRequests(opened, drop) : undefined
              }
              members={(name, identity) =>
                bunkerMembers(
                  opened,
                  props.session.inventory().value ?? [],
                  name,
                  identity,
                )
              }
              tinfoilApiKeys={async () =>
                usableApiKeys(await opened.scope.api("/api/keys/"))
              }
            />
          </>
        )}
      </Show>
    </div>
  );
}
