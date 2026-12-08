import {
  For,
  Show,
  createEffect,
  createSignal,
  createUniqueId,
  onSettled,
} from "solid-js";
import type { JSX } from "@solidjs/web";
import "./TabBar.css";

export type TabOption<T extends string> = {
  value: T;
  label: JSX.Element;
  // Page tabs link to their view; options without one are radio buttons.
  href?: string;
  title?: string;
  ariaLabel?: string;
};

// Radios take arrow keys natively; links mark the current page.
export function TabBar<T extends string>(props: {
  label: string;
  options: TabOption<T>[];
  value: T | null | undefined;
  class?: string;
  compact?: boolean;
  onChange?: (value: T) => void;
}) {
  const name = createUniqueId();
  const [pill, setPill] = createSignal<{ left: number; width: number }>();
  const [ready, setReady] = createSignal(false);
  let track!: HTMLDivElement;
  const tabs = () =>
    track.querySelectorAll<HTMLElement>(":scope > :is(a, label)");
  const place = () => {
    const tab = [...tabs()].find((tab) =>
      tab.matches('[aria-current="page"], :has(:checked)'),
    );
    setPill(
      tab?.offsetWidth
        ? { left: tab.offsetLeft, width: tab.offsetWidth }
        : undefined,
    );
  };
  const resized = new ResizeObserver(place);
  createEffect(
    () => [props.value, props.options],
    () => {
      for (const tab of tabs()) resized.observe(tab);
      place();
    },
  );
  onSettled(() => {
    resized.observe(track);
    void document.fonts.ready.then(() => track.isConnected && place());
    // The pill appears in place, then slides between options.
    const frame = requestAnimationFrame(() => setReady(true));
    return () => {
      resized.disconnect();
      cancelAnimationFrame(frame);
    };
  });
  return (
    <div
      ref={track}
      class={[
        "tab-bar",
        props.class,
        { compact: props.compact, ready: ready() },
      ]}
      role={
        props.options.some((option) => option.href)
          ? "navigation"
          : "radiogroup"
      }
      aria-label={props.label}
    >
      <Show when={pill()}>
        {(at) => (
          <span
            class="tab-bar-pill"
            aria-hidden="true"
            style={{
              transform: `translateX(${at().left}px)`,
              width: `${at().width}px`,
            }}
          />
        )}
      </Show>
      <For each={props.options}>
        {(option) =>
          option.href ? (
            <a
              href={option.href}
              aria-current={props.value === option.value ? "page" : undefined}
            >
              {option.label}
            </a>
          ) : (
            <label title={option.title}>
              <input
                type="radio"
                class="sr-only"
                name={name}
                aria-label={option.ariaLabel}
                checked={props.value === option.value}
                onChange={() => props.onChange?.(option.value)}
              />
              {option.label}
            </label>
          )
        }
      </For>
    </div>
  );
}
