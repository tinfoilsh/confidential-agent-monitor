import { useParams } from "@solidjs/router";
import {
  For,
  Match,
  Show,
  createEffect,
  createSignal,
  onCleanup,
} from "solid-js";
import App from "../App";
import { CopyField, Loading, askConfirm, href } from "../components";
import type { TinfoilApiKey } from "../monitor";
import { OwnerError, UPGRADE_REQUIRED, type View } from "../owner";
import { UUID, joinCode, ownerSSHKey, signInvite, unb64u } from "./contract";
import { Header, openedFromHome } from "./Header";
import * as keys from "./keys";
import { useAction } from "./KeyPanel";
import {
  joinMonitor,
  openMonitor,
  requestJoin,
  type OpenedMonitor,
} from "./monitors";
import { PRODUCT } from "./product";
import { ResourceGate, useResource } from "./ResourcePage";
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
  ownerKey,
  type Container,
  type Session,
} from "./session";
import "./console.css";

const UPDATE_PERIMETER = "https://dash.tinfoil.sh/?tab=bunkers";
const REOPENING = "The Perimeter was updated. Reopening…";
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
  const id = useParams().id ?? "";
  // An OAuth sign-in returns without the marker, then restores it in the URL.
  const [fromHome, setFromHome] = createSignal(openedFromHome());
  const restored = () => setFromHome(openedFromHome());
  addEventListener("hashchange", restored);
  onCleanup(() => removeEventListener("hashchange", restored));
  const back = () => (fromHome() ? "/" : keys.TARGETS.dashboard);
  const bunker = /^#agents\/([^/]+)/.exec(location.hash)?.[1];
  // An invite names the owner whose Perimeter a member joins; it grants nothing by itself.
  const [, inviter, grant] =
    /^#join\/([^/]+)(?:\/([^/]+))?$/.exec(location.hash) ?? [];
  const [invite, setInvite] = createSignal(
    inviter ? decodeURIComponent(inviter) : undefined,
  );
  const [withKey, setWithKey] = createSignal(false);
  const [outdated, setOutdated] = createSignal(false);
  const [notice, setNotice] = createSignal("");
  const [cancelled, setCancelled] = createSignal(false);
  const [linking, setLinking] = createSignal(false);
  const [session, setSession] = createSignal<OpenedMonitor>();
  // A member's list leaves out a Perimeter it did not create, so it is read by ID.
  const [detail, setDetail] = createSignal<Container | null>();
  const inventory = () => props.session.inventory();
  const listed = () =>
    inventory().value?.find((r) => r.id === id && r.repo === MONITOR_REPO);
  createEffect(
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
  );
  const row = () => listed() ?? detail() ?? undefined;
  const relink = async (opened: OpenedMonitor, fresh = false) => {
    setLinking(true);
    try {
      const failures = await relinkSandboxes(
        opened,
        fresh ? await opened.client.read(opened.scope.signal) : undefined,
      );
      if (opened.scope.live() && failures.length)
        setNotice(
          `Some bunkers could not be re-linked: ${failures.join("; ")}`,
        );
    } catch (cause) {
      if (opened.scope.live())
        setNotice(
          `Bunkers could not be re-linked: ${cause instanceof Error ? cause.message : cause}`,
        );
    } finally {
      if (opened.scope.live()) setLinking(false);
    }
  };
  const page = useResource({
    session: props.session,
    noun: "Perimeter",
    row,
    pending: () => detail() === undefined,
    wait: () => invite() || session(),
    // Keys opened for one user and account never outlive a switch.
    reset: () => {
      setCancelled(false);
      setWithKey(false);
      setNotice("");
      setLinking(false);
      setDetail(undefined);
      if (session() && !session()!.scope.live()) setSession(undefined);
    },
    open: async (scope, signal) => {
      setCancelled(false);
      let opened: OpenedMonitor | undefined;
      opened = await openMonitor({
        scope,
        id,
        signal,
        onCheckpoint: (problem) => setNotice(problem ?? ""),
        onReopen: (reopened) => {
          setNotice(REOPENING);
          void reopened
            .then(
              () => opened && relink(opened, true),
              () => {},
            )
            .finally(() =>
              setNotice((text) => (text === REOPENING ? "" : text)),
            );
        },
      });
      if (!signal.aborted && opened.scope.live()) {
        setSession(opened);
        void relink(opened);
      }
    },
    onError: (cause) =>
      setOutdated(
        cause instanceof OwnerError && cause.status === UPGRADE_REQUIRED,
      ),
  });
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
  const title = () => {
    if (!UUID.test(id)) return "Choose a Perimeter";
    if (!props.session.user()) return "Sign in to open your Perimeter";
    const name = page.name();
    if (props.session.keyState().error) return "Could not load your keys";
    if (inventory().error) return "Could not load your Perimeter";
    if (page.error())
      return addedKey()
        ? !withKey()
          ? `Waiting for approval to join ${name}`
          : `You don't have access to ${name}`
        : `Could not open ${name}`;
    if (cancelled()) return `Open ${name}`;
    if (page.booting()) return `Waiting for ${name} to start…`;
    if (row() && row()!.status !== "running")
      return `${name} is ${row()!.status}`;
    if (page.missing()) return "Perimeter not found";
    if (invite()) return `Join ${name}?`;
    return "Connecting to bunker…";
  };

  const joining = useAction(props.session);
  const join = () =>
    joining.run(async (scope) => {
      await joinMonitor(scope, id, invite()!);
      if (grant) await requestJoin(scope, id, grant);
      history.replaceState(null, "", location.pathname + location.search);
      setInvite();
    });

  // Restoring a removed sandbox identity is an explicit owner choice.
  const shell = (opened: OpenedMonitor) => (name: string, view: View) => {
    const rows = props.session.inventory().value ?? [];
    const opener =
      shellOpener(opened, rows, name) ?? memberShell(opened, view, name);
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
          <ResourceGate
            resource={page}
            icon="rules"
            title={title()}
            valid={UUID.test(id)}
            purpose={`connect to ${bunker ?? "your bunkers"}`}
            alert={
              <Show when={page.error() && !addedKey()}>
                <p role="alert">
                  {page.error()}
                  <Show when={outdated()}>
                    {" "}
                    <a href={UPDATE_PERIMETER}>Update it</a> to manage it here,
                    or view it without updating with{" "}
                    <code>tinfoil perimeter open {row()?.name}</code>.
                  </Show>
                </p>
              </Show>
            }
            footer={
              <>
                <Show when={props.session.keyState().error}>
                  <button
                    class="link auth-link"
                    onClick={() => void props.session.refresh()}
                  >
                    Try again
                  </button>
                </Show>
                <a class="auth-link" href={back()} link>
                  {fromHome() ? "Back to your Perimeters" : "Back to dashboard"}
                </a>
              </>
            }
          >
            <Match when={invite()}>
              {(owner) => (
                <>
                  <p>
                    Join if you know who sent this link. The Perimeter was
                    created using the key below.
                  </p>
                  <p class="auth-key mono">
                    <span>{owner().split(KEY_TYPE_END)[0]}</span>
                    <For
                      each={owner().split(KEY_TYPE_END)[1]?.match(KEY_GROUP)}
                    >
                      {(group) => <span>{group}</span>}
                    </For>
                  </p>
                  <Show when={joining.error()}>
                    <p role="alert">{joining.error()}</p>
                  </Show>
                  <button
                    class="primary"
                    disabled={joining.busy()}
                    onClick={() => void join()}
                  >
                    {joining.busy() ? "Joining…" : "Join"}
                  </button>
                </>
              )}
            </Match>
            <Match
              when={
                page.busy() ||
                (!page.error() && !cancelled() && row()?.status === "running")
              }
            >
              <Loading
                stacked
                label="Verifying and connecting to your bunker…"
              />
              <Show when={page.busy()}>
                <button
                  class="link"
                  onClick={() => {
                    page.cancel();
                    setCancelled(true);
                  }}
                >
                  Cancel
                </button>
              </Show>
            </Match>
            <Match
              when={
                (page.error() || cancelled()) && row()?.status === "running"
              }
            >
              <Show when={page.error() && addedKey()}>
                {(key) => (
                  <>
                    <CopyField
                      label={
                        withKey()
                          ? "Send the owner your public key. They add you with it, then check again."
                          : "Send the owner this code. Check again once they approve the request that shows it. If they don't see one, ask for a new invite link."
                      }
                      value={
                        withKey()
                          ? key()
                          : joinCode(id, ownerKey(row())!, key())
                      }
                      copyLabel={withKey() ? "Copy key" : "Copy code"}
                    />
                    <button class="link" onClick={() => setWithKey(!withKey())}>
                      {withKey()
                        ? "Join with a code instead"
                        : "Join with a public key instead"}
                    </button>
                  </>
                )}
              </Show>
              <button class="primary" onClick={() => void page.open()}>
                {!page.error()
                  ? "Open Perimeter"
                  : addedKey()
                    ? "Check again"
                    : "Try again"}
              </button>
            </Match>
          </ResourceGate>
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
                opened.resource.owner_public_key === ownerKey(opened.row)
                  ? (grant) =>
                      location.origin +
                      location.pathname +
                      href(
                        "join",
                        opened.resource.owner_public_key,
                        signInvite(grant, unb64u(opened.resource.owner_seed)),
                      )
                  : undefined
              }
              joinCode={
                opened.resource.owner_public_key === ownerKey(opened.row)
                  ? (key) => joinCode(id, ownerKey(opened.row)!, key)
                  : undefined
              }
              admins={opened.resource.owner_public_key === ownerKey(opened.row)}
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
