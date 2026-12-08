import type { JSX } from "@solidjs/web";
import {
  Match,
  Show,
  Switch,
  createEffect,
  createSignal,
  onCleanup,
} from "solid-js";
import {
  AuthCard,
  AuthScreen,
  Icon,
  Loading,
  type IconName,
} from "../components";
import { Header } from "./Header";
import * as keys from "./keys";
import { KeyGate } from "./KeyPanel";
import { PRODUCT } from "./product";
import { STARTING, type Container, type Scope, type Session } from "./session";

// Opens a page's bunker or Perimeter once its keys are unlocked and it runs;
// a switch of user or account cancels the attempt and resets the page.
export function useResource(props: {
  session: Session;
  noun: string;
  row: () => Container | undefined;
  // A row still being looked up is not reported missing.
  pending?: () => boolean;
  // Holds the automatic open while it returns a truthy value.
  wait?: () => unknown;
  reset: () => void;
  open: (scope: Scope, signal: AbortSignal) => Promise<void>;
  onError?: (cause: unknown) => void;
}) {
  document.title = PRODUCT.title;
  const [error, setError] = createSignal("");
  const [busy, setBusy] = createSignal(false);
  let attempt: AbortController | undefined;
  const cancel = () => {
    attempt?.abort();
    attempt = undefined;
    setBusy(false);
  };
  onCleanup(cancel);
  let opening = true;
  createEffect(
    () => [props.session.user()?.id, props.session.account()],
    () => {
      cancel();
      opening = true;
      setError("");
      props.reset();
    },
  );
  const inventory = () => props.session.inventory();
  createEffect(
    () =>
      [
        props.session.unlocked(),
        props.row()?.status,
        inventory().error,
        props.wait?.(),
      ] as const,
    ([unlocked, status, readError, waiting]) => {
      if (
        opening &&
        unlocked &&
        status === "running" &&
        !readError &&
        !waiting
      ) {
        opening = false;
        void open();
      }
    },
  );

  const open = async () => {
    if (busy() || props.row()?.status !== "running" || inventory().error)
      return;
    cancel();
    const current = (attempt = new AbortController());
    setBusy(true);
    setError("");
    try {
      await props.open(props.session.bind(), current.signal);
    } catch (cause) {
      if (!current.signal.aborted) {
        setError(
          cause instanceof Error
            ? cause.message
            : `Could not open the ${props.noun}.`,
        );
        props.onError?.(cause);
      }
      current.abort();
    } finally {
      if (attempt === current) setBusy(false);
    }
  };
  return {
    session: props.session,
    noun: props.noun,
    row: props.row,
    inventory,
    error,
    busy,
    cancel,
    open,
    name: () => props.row()?.name ?? `your ${props.noun}`,
    booting: () => STARTING.includes(props.row()?.status ?? ""),
    missing: () =>
      !!inventory().value &&
      !inventory().loading &&
      !props.row() &&
      !props.pending?.(),
  };
}

// Stands in for the page until it opens: sign-in, keys, then the states every
// such page shares; children add the page's own Match cases after those.
export function ResourceGate(props: {
  resource: ReturnType<typeof useResource>;
  icon: IconName;
  title: string;
  valid?: boolean;
  purpose?: string;
  alert?: JSX.Element;
  fallback?: JSX.Element;
  footer: JSX.Element;
  children: JSX.Element;
}) {
  const manager = keys.passkeys();
  const { session, noun, row, inventory, missing, booting } = props.resource;
  return (
    <div class="start-page">
      <Header session={session} />
      <Show
        when={props.valid !== false && session.user()}
        fallback={
          <AuthScreen title={props.title}>
            <AuthCard icon={<Icon name={props.icon} />}>
              <Show
                when={props.valid !== false}
                fallback={
                  <a class="button primary" href="/" link>
                    Choose a {noun}
                  </a>
                }
              >
                <p>Use the account that owns this {noun}.</p>
                <button class="primary" onClick={() => void session.signIn()}>
                  Sign in
                </button>
              </Show>
            </AuthCard>
          </AuthScreen>
        }
      >
        <KeyGate session={session} manager={manager} purpose={props.purpose}>
          <AuthScreen title={props.title}>
            <AuthCard>
              {props.alert}
              <Switch fallback={props.fallback}>
                <Match when={inventory().loading && !inventory().value}>
                  <Loading stacked label={`Loading your ${noun}…`} />
                </Match>
                <Match when={inventory().error}>
                  <p role="alert">
                    Could not load your {noun}: {inventory().error}
                  </p>
                  <button
                    class="primary"
                    onClick={() => void session.refresh()}
                  >
                    Try again
                  </button>
                </Match>
                <Match when={missing()}>
                  <p role="alert">
                    This {noun} is not in the selected account. Switch accounts
                    or choose another {noun}.
                  </p>
                </Match>
                <Match when={booting()}>
                  <Loading
                    stacked
                    label={`Your ${noun} will open automatically when it is ready.`}
                  />
                </Match>
                <Match when={row() && row()!.status !== "running"}>
                  <p>
                    Open the dashboard to start this {noun} or check its status.
                  </p>
                  <a class="button primary" href={keys.TARGETS.dashboard}>
                    Open dashboard
                  </a>
                </Match>
                {props.children}
              </Switch>
            </AuthCard>
            {props.footer}
          </AuthScreen>
        </KeyGate>
      </Show>
    </div>
  );
}
