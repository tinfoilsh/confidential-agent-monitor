import type { PasskeyKeyManager } from "@tinfoilsh/passkey-kit";
import {
  For,
  Match,
  Show,
  Switch,
  createDeferred,
  createSignal,
  onCleanup,
  onSettled,
} from "solid-js";
import type { JSX } from "@solidjs/web";
import { renderSVG } from "uqr";
import {
  AuthCard,
  AuthCardSkeleton,
  AuthScreen,
  Copy,
  download,
  Icon,
} from "../components";
import type { MKResource } from "./contract";
import * as keys from "./keys";
import type { Scope, Session } from "./session";

const MAX_RECOVERY_FILE_BYTES = 16_000;
const QR_QUIET_ZONE_MODULES = 4;
const RECOVERY_KINDS = {
  passkey: { icon: "fingerprint", label: "Passkey" },
  manual: { icon: "key", label: "Recovery key" },
  device: { icon: "devices", label: "Browser" },
} as const;
const message = (cause: unknown) => keys.passkeyMessage(cause);

// One action at a time, bound to the user and account it started in;
// closing the page or switching accounts cancels it and any passkey prompt.
export function useAction(session: Session, manager?: PasskeyKeyManager) {
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal("");
  let current: AbortController | undefined;
  onCleanup(() => {
    current?.abort();
    manager?.cancelActiveCeremony();
  });
  const run = async (
    task: (scope: Scope, signal: AbortSignal) => Promise<void>,
  ) => {
    if (busy()) return;
    const scope = session.bind();
    const attempt = (current = new AbortController());
    const signal = AbortSignal.any([attempt.signal, scope.signal]);
    signal.addEventListener("abort", () => manager?.cancelActiveCeremony(), {
      once: true,
    });
    setBusy(true);
    setError("");
    try {
      await task(scope, signal);
    } catch (cause) {
      if (!signal.aborted) setError(message(cause));
    } finally {
      if (current === attempt) setBusy(false);
    }
  };
  return { busy, error, run };
}

// With no passkey yet, the file is the only way back in, so Continue waits for it.
export function RecoveryDownload(props: {
  file: keys.RecoveryFile;
  onContinue?: () => void;
  onBack?: () => void;
}) {
  const [saved, setSaved] = createSignal(false);
  return (
    <AuthCard icon={<Icon name="key" />} title="Recovery key">
      <p>
        It opens your bunkers after you sign out or switch browsers. This
        browser keeps a copy only until you sign out.
      </p>
      <button
        class={{ primary: !saved() }}
        onClick={() => {
          download(props.file.text, props.file.filename, "text/plain");
          setSaved(true);
        }}
      >
        <Icon name="download" />{" "}
        {saved() ? "Download recovery key again" : "Download recovery key"}
      </button>
      <Show when={props.onContinue}>
        {(next) => (
          <button class="primary" disabled={!saved()} onClick={() => next()()}>
            Continue
          </button>
        )}
      </Show>
      <Show when={props.onBack}>
        {(back) => (
          <button class="link" onClick={() => back()()}>
            Use a passkey instead
          </button>
        )}
      </Show>
    </AuthCard>
  );
}

// First setup commits MK and its first recovery together, with any new
// resource keys; a manual recovery key is saved in this browser first.
export function SetupKeys(props: {
  session: Session;
  manager: PasskeyKeyManager;
  resources?: () => MKResource[];
  onDone: (file?: keys.RecoveryFile) => void;
}) {
  const action = useAction(props.session, props.manager);
  const setup = (method: keys.RecoveryMethod) =>
    action.run(async (scope, signal) => {
      const state = scope.keyState();
      if (!state || !scope.user)
        throw new Error("Your account is still loading.");
      const { unlocked, file } = await keys.setupMK({
        api: scope.api,
        manager: props.manager,
        user_id: scope.user,
        state,
        method,
        resources: props.resources?.() ?? [],
        signal,
        fence: await scope.fence,
      });
      // The next step is chosen before the keys open, so nothing that waits
      // on open keys shows in between.
      props.onDone(file);
      await scope.setUnlocked(unlocked);
      void props.session.refresh();
    });
  return (
    <PasskeyChoice
      action={action}
      onPasskey={() => void setup("passkey")}
      onSkip={() => void setup("manual")}
    />
  );
}

function PasskeyChoice(props: {
  action: ReturnType<typeof useAction>;
  onPasskey: () => void;
  onSkip: () => void;
}) {
  return (
    <AuthCard icon={<Icon name="key" />} title="Passkey">
      <p>
        Use your fingerprint, face, screen lock, or a security key to open your
        bunker keys on any device.
      </p>
      <Show when={props.action.error()}>
        <p role="alert">{props.action.error()}</p>
      </Show>
      <button
        class="primary"
        disabled={props.action.busy()}
        aria-busy={props.action.busy() ? "true" : "false"}
        onClick={() => props.onPasskey()}
      >
        <Icon name="fingerprint" />
        {props.action.busy()
          ? "Follow your device's prompt…"
          : "Set up a passkey"}
      </button>
      <Show when={props.action.busy()}>
        <p class="auth-help" role="status">
          Your browser may ask you to confirm twice. A security key needs a
          second touch.
        </p>
      </Show>
      <button
        class="link"
        disabled={props.action.busy()}
        onClick={() => props.onSkip()}
      >
        Save a recovery key file instead
      </button>
    </AuthCard>
  );
}

const addPasskey = (
  session: Session,
  manager: PasskeyKeyManager,
  action: ReturnType<typeof useAction>,
  onAdded?: () => void,
) =>
  action.run(async (scope, signal) => {
    const { unlocked } = await keys.addRecovery({
      api: scope.api,
      manager,
      unlocked: scope.unlocked()!,
      method: "passkey",
      signal,
      fence: await scope.fence,
    });
    await scope.setUnlocked(unlocked);
    await session.refresh();
    onAdded?.();
  });

// Saves this browser's recovery key, or makes one that replaces any other.
const saveRecovery = (
  manager: PasskeyKeyManager,
  action: ReturnType<typeof useAction>,
  saved: keys.RecoveryFile | undefined,
  onMade: (file: keys.RecoveryFile) => unknown,
) =>
  action.run(async (scope, signal) => {
    let file = saved;
    if (!file) {
      const result = await keys.addRecovery({
        api: scope.api,
        manager,
        unlocked: scope.unlocked()!,
        method: "manual",
        signal,
        fence: await scope.fence,
      });
      await scope.setUnlocked(result.unlocked);
      file = result.file!;
      await onMade(file);
    }
    download(file.text, file.filename, "text/plain");
  });

export function AddPasskey(props: {
  session: Session;
  manager: PasskeyKeyManager;
  onContinue: () => void;
}) {
  const action = useAction(props.session, props.manager);
  const [recovery, setRecovery] = createSignal<keys.RecoveryFile>();
  // Without a passkey, this browser's recovery key is saved before going on;
  // keys opened from a file need nothing more.
  const skip = () =>
    action.run(async (scope) => {
      const state = scope.keyState();
      const file = state && (await keys.savedRecoveryFile(state, scope.user));
      if (file) setRecovery(file);
      else props.onContinue();
    });
  return (
    <Show
      when={recovery()}
      fallback={
        <PasskeyChoice
          action={action}
          onPasskey={() =>
            void addPasskey(
              props.session,
              props.manager,
              action,
              props.onContinue,
            )
          }
          onSkip={() => void skip()}
        />
      }
    >
      {(file) => (
        <RecoveryDownload
          file={file()}
          onContinue={props.onContinue}
          onBack={() => setRecovery()}
        />
      )}
    </Show>
  );
}

export function UnlockKeys(props: {
  session: Session;
  manager: PasskeyKeyManager;
  loading?: JSX.Element;
  frame?: (card: JSX.Element) => JSX.Element;
  manualApproval?: boolean;
}) {
  const frame = (card: JSX.Element) => (props.frame ? props.frame(card) : card);
  const action = useAction(props.session, props.manager);
  const state = () => props.session.keyState().value!;
  const hasPasskey = () => state().recovery.some((r) => r.type === "passkey");
  const [noPasskey, setNoPasskey] = createSignal(false);
  const [remember, setRemember] = createSignal(false);
  const [confirming, setConfirming] = createSignal(false);
  let picker!: HTMLInputElement;
  const unlock = (
    task: (
      state: keys.KeyState,
      scope: Scope,
      signal: AbortSignal,
    ) => Promise<keys.Unlocked | undefined>,
  ) =>
    action.run(async (scope, signal) => {
      const current = scope.keyState();
      if (!current) throw new Error("Your account is still loading.");
      const unlocked = await task(current, scope, signal);
      if (!unlocked)
        throw new Error("No recovery key is saved in this browser.");
      await scope.setUnlocked(unlocked);
    });
  const startOver = () =>
    action.run(async (scope, signal) => {
      const current = scope.keyState();
      if (!current) throw new Error("Your account is still loading.");
      await keys.resetKeyState(scope.api, current, signal);
      await props.session.refresh();
    });
  // A recovery key saved in this browser opens without a prompt, so the
  // choices wait until it has been tried.
  const [checking, setChecking] = createSignal(true);
  onSettled(() => {
    void action
      .run(async (scope, signal) => {
        const current = scope.keyState();
        const unlocked =
          current &&
          (await keys.unlockSaved(
            current,
            scope.user,
            await scope.fence,
            signal,
          ));
        if (unlocked) await scope.setUnlocked(unlocked);
      })
      .finally(() => setChecking(false));
  });
  const error = () => (
    <Show when={action.error()}>
      <p role="alert">{action.error()}</p>
    </Show>
  );
  return (
    <Show
      when={!checking()}
      fallback={
        props.loading ?? frame(<AuthCardSkeleton label="Opening your keys…" />)
      }
    >
      {frame(
        <Show
          when={!confirming()}
          fallback={
            <AuthCard icon={<Icon name="warning" />} title="Start over?">
              <p>
                <strong>You will lose your bunkers.</strong> Starting over makes
                new keys. Bunkers and Perimeters that use your current keys
                can't be opened again, and their data can't be recovered. CLI
                keys you added stay.
              </p>
              {error()}
              <button
                class="danger"
                disabled={action.busy()}
                aria-busy={action.busy() ? "true" : "false"}
                onClick={() => void startOver()}
              >
                Yes, start over
              </button>
              <button
                disabled={action.busy()}
                onClick={() => setConfirming(false)}
              >
                Go back
              </button>
            </AuthCard>
          }
        >
          <Show
            when={hasPasskey() && !noPasskey()}
            fallback={
              <>
                <ApproveDevice
                  session={props.session}
                  manager={props.manager}
                  manualApproval={props.manualApproval}
                >
                  <Show when={hasPasskey()}>
                    <button
                      class="link"
                      disabled={action.busy()}
                      onClick={() => setNoPasskey(false)}
                    >
                      Use a passkey instead
                    </button>
                  </Show>
                </ApproveDevice>
                <AuthCard icon={<Icon name="document" />} title="Recovery key">
                  <p>
                    Choose the recovery key file you saved when you set up your
                    keys.
                  </p>
                  {error()}
                  <input
                    ref={picker}
                    class="start-file"
                    type="file"
                    accept=".txt,text/plain"
                    onChange={(event) => {
                      const file = event.currentTarget.files?.[0];
                      event.currentTarget.value = "";
                      if (file)
                        void unlock(async (current, scope) => {
                          if (file.size > MAX_RECOVERY_FILE_BYTES)
                            throw new Error(
                              "This file is too large to be a recovery key.",
                            );
                          return keys.unlockFile(
                            await file.text(),
                            current,
                            scope.user,
                          );
                        });
                    }}
                  />
                  <button
                    disabled={action.busy()}
                    aria-busy={action.busy() ? "true" : "false"}
                    onClick={() => picker.click()}
                  >
                    {action.busy() ? "Unlocking…" : "Choose recovery key file"}
                  </button>
                  <button
                    class="link"
                    disabled={action.busy()}
                    onClick={() => setConfirming(true)}
                  >
                    I lost my recovery key
                  </button>
                </AuthCard>
              </>
            }
          >
            <AuthCard icon={<Icon name="lock" />} title="Passkey">
              <p>
                When you're ready, unlock with your fingerprint, face, screen
                lock, or security key.
              </p>
              {error()}
              <button
                class="primary unlock"
                disabled={action.busy()}
                aria-busy={action.busy() ? "true" : "false"}
                onClick={() =>
                  void unlock(async (current, scope, signal) =>
                    keys.unlockPasskey(props.manager, current, scope.user, {
                      remember: remember(),
                      fence: await scope.fence,
                      signal,
                    }),
                  )
                }
              >
                <Icon name="fingerprint" />
                {action.busy() ? "Unlocking…" : "Unlock with passkey"}
              </button>
              <label class="auth-remember">
                <input
                  type="checkbox"
                  checked={remember()}
                  disabled={action.busy()}
                  onChange={(event) => setRemember(event.currentTarget.checked)}
                />
                Remember me for {keys.REMEMBER_PASSKEY_DAYS} days
              </label>
              <button
                class="link"
                disabled={action.busy()}
                onClick={() => setNoPasskey(true)}
              >
                Link from another device
              </button>
            </AuthCard>
          </Show>
        </Show>,
      )}
    </Show>
  );
}

// After a first passkey, offers a recovery key file once: it is the only
// other way in if the passkey is lost. Nothing is made unless it is downloaded.
export function OfferRecovery(props: {
  session: Session;
  manager: PasskeyKeyManager;
  onDone: () => void;
}) {
  const action = useAction(props.session, props.manager);
  const [file, setFile] = createSignal<keys.RecoveryFile>();
  const save = () =>
    saveRecovery(props.manager, action, file(), (made) => {
      setFile(made);
      void props.session.refresh();
    });
  return (
    <AuthCard icon={<Icon name="key" />} title="Recovery key">
      <p>
        If you lose your passkey, this file is the only other way to open your
        bunkers.
      </p>
      <Show when={action.error()}>
        <p role="alert">{action.error()}</p>
      </Show>
      <button
        class={{ primary: !file() }}
        disabled={action.busy()}
        aria-busy={action.busy() ? "true" : "false"}
        onClick={() => void save()}
      >
        <Icon name="download" />
        {file() ? "Download recovery key again" : "Download recovery key"}
      </button>
      <Show
        when={file()}
        fallback={
          <button
            class="link"
            disabled={action.busy()}
            onClick={() => props.onDone()}
          >
            Skip for now
          </button>
        }
      >
        <button class="primary" onClick={() => props.onDone()}>
          Continue
        </button>
      </Show>
    </AuthCard>
  );
}

function ApproveDevice(props: {
  session: Session;
  manager: PasskeyKeyManager;
  manualApproval?: boolean;
  children?: JSX.Element;
}) {
  const action = useAction(props.session, props.manager);
  const [request, setRequest] = createSignal<keys.DeviceRequest>();
  const start = () =>
    action.run(async (scope, signal) => {
      const state = scope.keyState();
      if (!state) throw new Error("Your account is still loading.");
      const pending = await keys.requestDevice(scope.user, scope.account);
      setRequest(pending);
      try {
        await scope.setUnlocked(
          await keys.receiveDevice({
            api: scope.api,
            manager: props.manager,
            state,
            user_id: scope.user,
            pending,
            fence: await scope.fence,
            signal,
          }),
        );
        void props.session.refresh();
      } finally {
        setRequest();
      }
    });
  onSettled(() => {
    if (!props.manualApproval) void start();
  });
  return (
    <AuthCard icon={<Icon name="devices" />} title="Another device">
      <Show
        when={request()}
        fallback={
          <>
            <p>Approve this browser from a device where your keys are open.</p>
            <Show when={action.error()}>
              <p role="alert">{action.error()}</p>
            </Show>
            <button
              class="primary"
              disabled={action.busy()}
              onClick={() => void start()}
            >
              Approve from another device
            </button>
          </>
        }
      >
        {(pending) => (
          <>
            <p>
              On that device, scan this code or open the link, then type{" "}
              <strong>{pending().code}</strong>.
            </p>
            <img
              class="start-qr"
              alt="Approval link"
              src={`data:image/svg+xml,${encodeURIComponent(
                renderSVG(pending().link, { border: QR_QUIET_ZONE_MODULES }),
              )}`}
            />
            <Copy link text={pending().link} label="Copy link" />
          </>
        )}
      </Show>
      {props.children}
    </AuthCard>
  );
}

export function RecoveryMethods(props: {
  session: Session;
  manager: PasskeyKeyManager;
}) {
  const action = useAction(props.session, props.manager);
  const state = () => props.session.keyState().value;
  const user = () => props.session.user()!.id;
  const saved = createDeferred<{ file?: keys.RecoveryFile; error?: unknown }>(
    async () => {
      const s = state();
      if (!s) return {};
      try {
        return { file: await keys.savedRecoveryFile(s, user()) };
      } catch (error) {
        return { error };
      }
    },
    { loadingValue: {} },
  );
  const replaces = () =>
    !saved().file && !!state()?.recovery.some((r) => r.type === "manual");
  const save = () =>
    saveRecovery(props.manager, action, saved().file, () =>
      props.session.refresh(),
    );
  return (
    <>
      <For each={state()?.recovery ?? []}>
        {(r) => (
          <div class="start-key-choice">
            <Icon name={RECOVERY_KINDS[r.type].icon} />
            <div>
              <h2>{RECOVERY_KINDS[r.type].label}</h2>
              <p>Added {new Date(r.created_at).toLocaleDateString()}</p>
            </div>
            <Show when={(state()?.recovery.length ?? 0) > 1}>
              <button
                class="link"
                disabled={action.busy()}
                onClick={() =>
                  void action.run(async (scope, signal) => {
                    await scope.setUnlocked(
                      await keys.removeRecovery(
                        scope.api,
                        scope.unlocked()!,
                        r.recovery_id,
                        signal,
                      ),
                    );
                    await props.session.refresh();
                  })
                }
              >
                Remove
              </button>
            </Show>
          </div>
        )}
      </For>
      <Show when={action.error() || saved().error}>
        <p class="start-notice" role="alert">
          {action.error() || message(saved().error)}
        </p>
      </Show>
      <div class="monitor-actions">
        <button
          disabled={action.busy()}
          onClick={() => void addPasskey(props.session, props.manager, action)}
        >
          Add a passkey
        </button>
        <button disabled={action.busy()} onClick={() => void save()}>
          <Icon name="download" /> Save recovery key
        </button>
      </div>
      <Show when={replaces()}>
        <p class="start-help">
          This browser doesn't have your recovery key, so saving makes a new one
          and the old file stops working.
        </p>
      </Show>
    </>
  );
}

// Stands in for its page, showing setup to new users and unlock to returning
// ones, until the user's keys are open in memory.
export function KeyGate(props: {
  session: Session;
  manager: PasskeyKeyManager;
  purpose?: string;
  loading?: JSX.Element;
  manualApproval?: boolean;
  children: JSX.Element;
}) {
  const [file, setFile] = createSignal<keys.RecoveryFile>();
  const [offer, setOffer] = createSignal(false);
  const read = () => props.session.keyState();
  const purpose = () => props.purpose ?? "open your bunkers";
  return (
    <Show
      when={props.session.unlocked() && !file() && !offer()}
      fallback={
        <Show
          when={read().value}
          fallback={
            <Show
              when={read().error}
              fallback={
                props.loading ?? (
                  <AuthScreen>
                    <AuthCardSkeleton label="Loading your keys…" />
                  </AuthScreen>
                )
              }
            >
              <AuthScreen title="Could not load your keys">
                <AuthCard icon={<Icon name="warning" />}>
                  <p role="alert">{read().error}</p>
                  <button
                    class="primary"
                    onClick={() => void props.session.refresh()}
                  >
                    Try again
                  </button>
                </AuthCard>
              </AuthScreen>
            </Show>
          }
        >
          {(state) => (
            <Switch>
              <Match when={offer()}>
                <AuthScreen title="Save a recovery key">
                  <OfferRecovery
                    session={props.session}
                    manager={props.manager}
                    onDone={() => setOffer(false)}
                  />
                </AuthScreen>
              </Match>
              <Match when={file()}>
                {(recovery) => (
                  <AuthScreen title="Save your recovery key">
                    <RecoveryDownload
                      file={recovery()}
                      onContinue={() => setFile()}
                    />
                  </AuthScreen>
                )}
              </Match>
              <Match when={!state().dek_id}>
                <AuthScreen
                  title="Set up your keys"
                  description={`Your keys ${purpose()}. They're encrypted with your account, so only you can open them.`}
                >
                  <SetupKeys
                    session={props.session}
                    manager={props.manager}
                    onDone={(saved) =>
                      saved ? setFile(saved) : setOffer(true)
                    }
                  />
                </AuthScreen>
              </Match>
              <Match when={state().dek_id}>
                <UnlockKeys
                  session={props.session}
                  manager={props.manager}
                  loading={props.loading}
                  manualApproval={props.manualApproval}
                  frame={(card) => (
                    <AuthScreen
                      title="Unlock your keys"
                      description={`You need them to ${purpose()}.`}
                    >
                      {card}
                    </AuthScreen>
                  )}
                />
              </Match>
            </Switch>
          )}
        </Show>
      }
    >
      {props.children}
    </Show>
  );
}
