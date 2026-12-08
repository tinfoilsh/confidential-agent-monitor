import { useParams } from "@solidjs/router";
import { Match, Show, createSignal, lazy } from "solid-js";
import { Loading } from "../components";
import type { ShellOpener } from "../owner";
import { openShell } from "./channel";
import { ResourceGate, useResource } from "./ResourcePage";
import { approving, openBunker, type SandboxClient } from "./sandboxes";
import { isSandbox, type Session } from "./session";
import "./console.css";

const SandboxTerminal = lazy(() => import("../SandboxTerminal"));

export default function Bunker(props: { session: Session }) {
  const id = useParams().id ?? "";
  const [ready, setReady] = createSignal(false);
  // The first shell uses the page's verification; a reconnect verifies again.
  let verified: SandboxClient | undefined;
  const row = () =>
    props.session.inventory().value?.find((r) => r.id === id && isSandbox(r));
  const page = useResource({
    session: props.session,
    noun: "bunker",
    row,
    // An open bunker never outlives a switch of user or account.
    reset: () => {
      verified = undefined;
      setReady(false);
    },
    open: async (scope, signal) => {
      const sandbox = await approving(page.name(), () =>
        openBunker(scope, id, signal),
      );
      if (!signal.aborted && scope.live()) {
        verified = sandbox;
        setReady(true);
      }
    },
  });
  const title = () => {
    if (!props.session.user()) return "Sign in to open your bunker";
    if (page.inventory().error) return "Could not load your bunker";
    if (page.error()) return `Could not open ${page.name()}`;
    if (page.booting()) return `Waiting for ${page.name()} to start…`;
    if (row() && row()!.status !== "running")
      return `${page.name()} is ${row()!.status}`;
    if (page.missing()) return "Bunker not found";
    return `Connecting to ${page.name()}…`;
  };
  const shell: ShellOpener = async (size, handlers, signal) => {
    const sandbox =
      verified ?? (await openBunker(props.session.bind(), id, signal));
    verified = undefined;
    return openShell(await sandbox.shell(size, signal), handlers, signal);
  };

  return (
    <Show
      when={ready()}
      fallback={
        <ResourceGate
          resource={page}
          icon="terminal"
          title={title()}
          fallback={
            <Loading stacked label="Verifying and unlocking your bunker…" />
          }
          footer={
            <a class="auth-link" href="/" link>
              Back to home
            </a>
          }
        >
          <Match when={page.error()}>
            <p role="alert">{page.error()}</p>
            <button class="primary" onClick={() => void page.open()}>
              Try again
            </button>
          </Match>
        </ResourceGate>
      }
    >
      <div class="app-frame">
        <SandboxTerminal open={shell} name={page.name()} active />
      </div>
    </Show>
  );
}
