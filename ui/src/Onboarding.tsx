import {
  For,
  Match,
  Show,
  Switch,
  createDeferred,
  createSignal,
  createStore,
  refresh,
} from "solid-js";
import type { JSX } from "@solidjs/web";
import * as owner from "./owner.js";
import { AuthCard, AuthScreen, Field, Icon, Loading } from "./components";
import { useMonitor } from "./monitor";

type Connection = {
  preset: string;
  title: string;
  level: owner.Level;
  // Signed in to after setup, so this step takes no key.
  signIn?: boolean;
  keyUrl?: string;
};
// The agents, model providers, and work tools offered at first setup, in the
// order shown: three rows of three.
const CONNECTIONS: Connection[] = [
  {
    preset: "tinfoil",
    title: "Tinfoil",
    level: "allow",
    keyUrl: "https://dash.tinfoil.sh/?tab=api-keys",
  },
  {
    preset: "anthropic",
    title: "Claude Code",
    level: "allow",
    keyUrl: "https://console.anthropic.com/settings/keys",
  },
  {
    preset: "codex",
    title: "Codex",
    level: "allow",
    signIn: true,
  },
  {
    preset: "openai",
    title: "OpenAI",
    level: "allow",
    keyUrl: "https://platform.openai.com/api-keys",
  },
  {
    preset: "google_gemini",
    title: "Gemini",
    level: "allow",
    keyUrl: "https://aistudio.google.com/apikey",
  },
  {
    preset: "open_router",
    title: "OpenRouter",
    level: "allow",
    keyUrl: "https://openrouter.ai/settings/keys",
  },
  // Work tools: reads go through; changes such as pushes or posts ask first.
  {
    preset: "github",
    title: "GitHub",
    level: "ask",
    signIn: true,
  },
  {
    preset: "linear_mcp",
    title: "Linear",
    level: "ask",
    signIn: true,
  },
  {
    preset: "slack_mcp",
    title: "Slack",
    level: "ask",
    signIn: true,
  },
];
const NETWORK = [
  ["ask", "Ask", "Ask for approval for unknown requests."],
  [
    "allow",
    "Always allow",
    "Bunkers reach any host. The Perimeter still records where they connect.",
  ],
  ["off", "Reject", "Bunkers reach only the connections you added."],
] as const;

export function Onboarding(props: {
  busy: boolean;
  error: JSX.Element;
  onFinish(choices: owner.OnboardingChoices, signIns: string[]): void;
}) {
  const m = useMonitor();
  const [step, setStep] = createSignal<"connections" | "keys" | "network">(
    "connections",
  );
  // Steps slide in from the side they are reached from.
  const [back, setBack] = createSignal(false);
  const go = (next: ReturnType<typeof step>, backward = false) => {
    setBack(backward);
    setStep(next);
  };
  const stepClass = () => `onboarding-step${back() ? " back" : ""}`;
  const [picked, setPicked] = createSignal<string[]>([]);
  const [keys, setKeys] = createStore<Record<string, string>>({});
  const [network, setNetwork] =
    createSignal<owner.OnboardingChoices["network"]>("ask");
  const [registries, setRegistries] = createSignal(true);
  const [missing, setMissing] = createSignal("");
  const offered = () =>
    CONNECTIONS.filter(
      (s) =>
        m.view()!.presets[s.preset] &&
        !(
          m.options.product &&
          owner
            .setupFields(m.view()!, s.preset)
            .some((f) => owner.loopbackSignIn(f, {}))
        ),
    );
  const chosen = () => offered().filter((s) => picked().includes(s.preset));
  const toggle = (preset: string) =>
    setPicked((list) =>
      list.includes(preset)
        ? list.filter((p) => p !== preset)
        : [...list, preset],
    );
  const listKeys = m.options.tinfoilApiKeys;
  // Undefined while loading and null when the keys could not be loaded.
  const apiKeys = createDeferred(
    () =>
      listKeys && picked().includes("tinfoil")
        ? listKeys().catch(() => null)
        : undefined,
    { loadingValue: undefined },
  );
  // A single key needs no choosing.
  const tinfoilKey = () =>
    keys.tinfoil || (apiKeys()?.length === 1 ? apiKeys()![0].key : "");
  const keyOf = (s: Connection) =>
    s.preset === "tinfoil" ? tinfoilKey() : (keys[s.preset] ?? "");
  const credentialField = (preset: string) =>
    owner.setupFields(m.view()!, preset).find((f) => f.credential && !f.oauth);
  const checkKeys = () => {
    const without = chosen().find((s) => !s.signIn && !keyOf(s).trim());
    setMissing(
      without
        ? `Add a key for ${without.title}, or go back and unselect it.`
        : "",
    );
    if (!without) go("network");
  };
  const finish = () =>
    props.onFinish(
      {
        connections: chosen().map((s) => ({
          preset: s.preset,
          level: s.level,
          credential: s.signIn ? undefined : keyOf(s),
        })),
        network: network(),
        registries: registries(),
      },
      chosen()
        .filter((s) => s.signIn)
        .map((s) => s.preset),
    );
  return (
    <Switch>
      <Match when={step() === "connections"}>
        <AuthScreen
          id="gate"
          class={stepClass()}
          title="What will your bunkers use?"
          description="Pick the connections your agents need. You can add more from Permissions later."
        >
          <AuthCard>
            <div class="connection-grid" role="group" aria-label="Connections">
              <For each={offered()}>
                {(s) => (
                  <button
                    type="button"
                    class="connection-tile"
                    aria-pressed={
                      picked().includes(s.preset) ? "true" : "false"
                    }
                    onClick={() => toggle(s.preset)}
                  >
                    <ServiceMark preset={s.preset} />
                    {s.title}
                    <span class="connection-check" aria-hidden="true">
                      <Icon name="check" />
                    </span>
                  </button>
                )}
              </For>
            </div>
            <button
              class="primary"
              onClick={() => go(picked().length ? "keys" : "network")}
            >
              Continue
            </button>
          </AuthCard>
        </AuthScreen>
      </Match>
      <Match when={step() === "keys"}>
        <AuthScreen
          id="gate"
          class={stepClass()}
          title="Add your keys"
          description="The Perimeter keeps your keys. Your bunkers never see them."
        >
          <form
            class="auth-card"
            onSubmit={(event) => {
              event.preventDefault();
              checkKeys();
            }}
          >
            <span class="auth-icon">
              <Icon name="key" />
            </span>
            <For each={chosen()}>
              {(s) => (
                <section class="onboarding-connection stack gap-8">
                  <header class="hstack gap-8">
                    <ServiceMark preset={s.preset} />
                    <h2>{s.title}</h2>
                    <Show when={s.keyUrl}>
                      {(url) => (
                        <a
                          href={url()}
                          target="_blank"
                          rel="noopener noreferrer"
                        >
                          Get a key
                          <Icon name="external" />
                        </a>
                      )}
                    </Show>
                  </header>
                  <Switch
                    fallback={
                      <Field
                        field={{
                          key: s.preset,
                          label: credentialField(s.preset)?.label ?? "API key",
                          secret: true,
                        }}
                        value={keys[s.preset] ?? ""}
                        onInput={(value) =>
                          setKeys((keys) => {
                            keys[s.preset] = value;
                          })
                        }
                      />
                    }
                  >
                    <Match when={s.signIn}>
                      <p>
                        {owner.signInLabel(m.view()!, s.preset)} after setup.
                      </p>
                    </Match>
                    <Match when={s.preset === "tinfoil" && listKeys}>
                      <Switch>
                        <Match when={apiKeys() === undefined}>
                          <Loading label="Loading your API keys…" />
                        </Match>
                        <Match when={apiKeys() === null}>
                          <p role="alert">
                            Your API keys could not be loaded.{" "}
                            <button
                              type="button"
                              class="link"
                              onClick={() => void refresh(apiKeys)}
                            >
                              Try again
                            </button>
                          </p>
                        </Match>
                        <Match when={!apiKeys()!.length}>
                          <p>
                            You have no Tinfoil API keys yet.{" "}
                            <a
                              href={s.keyUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                            >
                              Create one in the dashboard
                            </a>
                            , then{" "}
                            <button
                              type="button"
                              class="link"
                              onClick={() => void refresh(apiKeys)}
                            >
                              check again
                            </button>
                            .
                          </p>
                        </Match>
                        <Match when={apiKeys()}>
                          {(list) => (
                            <select
                              aria-label="Tinfoil API key"
                              value={tinfoilKey()}
                              onChange={(event) =>
                                setKeys((keys) => {
                                  keys.tinfoil = event.currentTarget.value;
                                })
                              }
                            >
                              <option value="" disabled>
                                Choose an API key
                              </option>
                              <For each={list()}>
                                {(k) => (
                                  <option value={k.key}>
                                    {owner.apiKeyLabel(k)}
                                  </option>
                                )}
                              </For>
                            </select>
                          )}
                        </Match>
                      </Switch>
                    </Match>
                  </Switch>
                </section>
              )}
            </For>
            <Show when={missing()}>
              <p role="alert">{missing()}</p>
            </Show>
            <button class="primary">Continue</button>
            <button
              type="button"
              class="link"
              onClick={() => {
                setMissing("");
                go("connections", true);
              }}
            >
              Back
            </button>
          </form>
        </AuthScreen>
      </Match>
      <Match when={step() === "network"}>
        <AuthScreen
          id="gate"
          class={stepClass()}
          title="Network access"
          description="When a bunker connects to a host that isn't one of your connections:"
        >
          <form
            class="auth-card"
            onSubmit={(event) => {
              event.preventDefault();
              finish();
            }}
          >
            <span class="auth-icon">
              <Icon name={network() === "off" ? "globe-x" : "globe"} />
            </span>
            <div
              class="network-options"
              role="radiogroup"
              aria-label="Network access"
            >
              <For each={NETWORK}>
                {([value, title, description]) => (
                  <label class="network-option">
                    <input
                      type="radio"
                      name="network"
                      value={value}
                      checked={network() === value}
                      onChange={() => setNetwork(value)}
                    />
                    <span>
                      <strong>{title}</strong>
                      <small>{description}</small>
                    </span>
                  </label>
                )}
              </For>
            </div>
            <label class="network-option setting-toggle">
              <span>
                <strong>Allow package registries</strong>
                <small>
                  Allow npm, PyPI, Ubuntu repositories, and more without
                  approval.
                </small>
              </span>
              <input
                type="checkbox"
                role="switch"
                checked={registries()}
                onChange={(event) => setRegistries(event.currentTarget.checked)}
              />
            </label>
            {props.error}
            <button class="primary" disabled={props.busy}>
              {props.busy ? "Saving…" : "Finish setup"}
            </button>
            <button
              type="button"
              class="link"
              disabled={props.busy}
              onClick={() => go(picked().length ? "keys" : "connections", true)}
            >
              Back
            </button>
          </form>
        </AuthScreen>
      </Match>
    </Switch>
  );
}

// Logos as one-color silhouettes, so the set reads evenly in either theme.
function ServiceMark(props: { preset: string }) {
  const m = useMonitor();
  const src = () =>
    owner.connectorIcon(m.icons(), props.preset, import.meta.env.BASE_URL).src;
  return (
    <span
      class="connection-mark"
      aria-hidden="true"
      style={{ "--mark": `url("${src()}")` }}
    />
  );
}
