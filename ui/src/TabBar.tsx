import { For, createUniqueId } from "solid-js";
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
  return (
    <div
      class={["tab-bar", props.class, { compact: props.compact }]}
      role={
        props.options.some((option) => option.href)
          ? "navigation"
          : "radiogroup"
      }
      aria-label={props.label}
    >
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
