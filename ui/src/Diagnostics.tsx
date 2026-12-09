import {
  For,
  Match,
  Show,
  Switch,
  createDeferred,
  createSignal,
  isPending,
  onCleanup,
} from "solid-js";
import * as owner from "./owner.js";
import { Copy } from "./components";
import { useMonitor } from "./monitor";

const MIB = 1 << 20,
  GIB = 1 << 30;
const size = (bytes = 0) =>
  bytes >= GIB
    ? `${(bytes / GIB).toFixed(1)} GiB`
    : `${Math.round(bytes / MIB)} MiB`;
const utc = (time: string) =>
  new Date(time).toISOString().slice(0, 19).replace("T", " ") + " UTC";
const times = (count: number) => (count === 1 ? "once" : `${count} times`);

// Read only when asked for, since the log can be large.
export function Diagnostics() {
  const m = useMonitor();
  const [asked, setAsked] = createSignal(0);
  const result = createDeferred(
    () => {
      if (!asked()) return;
      const controller = new AbortController();
      onCleanup(() => controller.abort());
      return m
        .api()!
        .diagnostics(controller.signal)
        .then(
          (report) => ({ report, error: undefined }),
          (cause: unknown) => ({
            report: undefined,
            error: cause instanceof Error ? cause.message : String(cause),
          }),
        );
    },
    { loadingValue: undefined },
  );
  return (
    <div class="settings">
      <section class="settings-section resource-list">
        <div class="resource-heading">
          <h2>Diagnostics</h2>
          <button
            type="button"
            disabled={isPending(result)}
            onClick={() => setAsked((n) => n + 1)}
          >
            {asked() ? "Refresh" : "Show"}
          </button>
        </div>
        <div class="settings-card">
          <Switch
            fallback={
              <p class="muted">
                {asked()
                  ? "Loading diagnostics…"
                  : "Uptime, memory, connector workers and the recent log of this Perimeter. The log is kept in memory only and starts over when the Perimeter restarts."}
              </p>
            }
          >
            <Match when={result()?.error}>
              {(error) => <p role="alert">{error()}</p>}
            </Match>
            <Match when={result()?.report}>
              {(report) => <Report report={report()} />}
            </Match>
          </Switch>
        </div>
      </section>
    </div>
  );
}
function Report(props: { report: owner.Diagnostics }) {
  let box!: HTMLPreElement;
  const memory = () => props.report.memory;
  const running = () => props.report.workers.filter((w) => w.pid).length;
  const failing = () =>
    props.report.connections.filter((c) => c.state === "error");
  const log = () =>
    props.report.log
      .map((line) => `${utc(line.time)}  ${line.text}`)
      .join("\n");
  return (
    <dl class="request-context">
      <div>
        <dt>Uptime</dt>
        <dd>
          {owner.duration(
            Date.parse(props.report.now) - Date.parse(props.report.started),
          )}
          , since {utc(props.report.started)}
        </dd>
      </div>
      <div>
        <dt>Out-of-memory kills</dt>
        <dd>{memory().cgroup?.oom_kill ?? "Unknown"}</dd>
      </div>
      <div>
        <dt>Build</dt>
        <dd>
          <code title={props.report.build}>
            {props.report.build.slice(0, 12)}
          </code>{" "}
          ({props.report.go})
        </dd>
      </div>
      <div class="request-context-wide">
        <dt>Memory</dt>
        <dd>
          Perimeter {size(memory().rss)} resident, Go heap{" "}
          {size(memory().heap_inuse)} of {size(memory().sys)} reserved
          <Show when={memory().cgroup}>
            {(c) => (
              <>
                ; container {size(c().current)}{" "}
                {c().max === null ? "with no limit" : `of ${size(c().max!)}`}
              </>
            )}
          </Show>
        </dd>
      </div>
      <div class="request-context-wide">
        <dt>Connector workers</dt>
        <dd>
          <Show when={props.report.workers.length} fallback="None">
            <p>{running()} running</p>
            <For each={props.report.workers}>
              {(w) => (
                <p>
                  {w.connection}: {w.pid ? size(w.rss) : "not running"}
                  {w.exits ? `, exited ${times(w.exits)}` : ""}
                </p>
              )}
            </For>
          </Show>
        </dd>
      </div>
      <div class="request-context-wide">
        <dt>Connection errors</dt>
        <dd>
          <Show when={failing().length} fallback="None">
            <For each={failing()}>
              {(c) => (
                <p>
                  {c.name}: {c.error}
                  {c.since ? ` (since ${utc(c.since)})` : ""}
                </p>
              )}
            </For>
          </Show>
        </dd>
      </div>
      <div class="request-context-wide">
        <dt>Recent log</dt>
        <dd>
          <pre ref={box}>{log() || "Nothing logged since the start."}</pre>
          <Copy text={log()} target={() => box} label="Copy log" />
        </dd>
      </div>
    </dl>
  );
}
