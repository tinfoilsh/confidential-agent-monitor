import {
  For,
  Show,
  createDeferred,
  createEffect,
  createMemo,
  createSignal,
  createUniqueId,
  omit,
  onCleanup,
  onSettled,
  untrack,
  useContext,
  type Accessor,
} from "solid-js";
import {
  Virtualizer,
  elementScroll,
  observeElementOffset,
  observeElementRect,
  type VirtualizerOptions,
} from "@tanstack/virtual-core";
import type { JSX } from "@solidjs/web";
import { normalizeProps, useMachine } from "@zag-js/solid";
import * as tagsInput from "@zag-js/tags-input";
import piSpinner from "@phosphor-icons/core/regular/spinner.svg?raw";
import * as owner from "./owner.js";
import { icons } from "./dashboard-icons.js";
import { MonitorContext, useMonitor } from "./monitor";
export { TabBar, type TabOption } from "./TabBar";

// SVG markup comes from our icon set and Phosphor, never server data.
export type IconName = keyof typeof icons;

export function Icon(props: { name: IconName }) {
  return <span class="icon" aria-hidden="true" innerHTML={icons[props.name]} />;
}
export function PiSpinner() {
  return (
    <span class="loading-spinner" aria-hidden="true" innerHTML={piSpinner} />
  );
}
export function Loading(props: { label: string; stacked?: boolean }) {
  return (
    <p
      class={["loading-status", { "loading-stacked": props.stacked }]}
      role="status"
    >
      <PiSpinner />
      <span class="loading-label">{props.label}</span>
    </p>
  );
}

export function AuthScreen(props: {
  id?: string;
  class?: string;
  title?: JSX.Element;
  description?: JSX.Element;
  children: JSX.Element;
}) {
  const titleId = createUniqueId();
  return (
    <main
      id={props.id}
      class={`auth ${props.class ?? ""}`}
      aria-labelledby={props.title ? titleId : undefined}
    >
      <Show when={props.title}>
        <h1 id={titleId}>{props.title}</h1>
      </Show>
      <Show when={props.description}>
        <p class="auth-description">{props.description}</p>
      </Show>
      {props.children}
    </main>
  );
}

export function AuthCard(props: {
  icon?: JSX.Element;
  title?: JSX.Element;
  children: JSX.Element;
}) {
  return (
    <section class="auth-card">
      <Show when={props.icon}>
        <span class="auth-icon">{props.icon}</span>
      </Show>
      <Show when={props.title}>
        <h2>{props.title}</h2>
      </Show>
      {props.children}
    </section>
  );
}

// Holds a card's place while it loads, shaped like the passkey cards that replace it.
export function AuthCardSkeleton(props: { label: string }) {
  return (
    <section
      class="auth-card auth-skeleton"
      role="status"
      aria-label={props.label}
    >
      <span class="sr-only">{props.label}</span>
      <span class="loading-skeleton auth-skeleton-icon" aria-hidden="true" />
      <span class="loading-skeleton auth-skeleton-title" aria-hidden="true" />
      <span class="auth-skeleton-text" aria-hidden="true">
        <span class="loading-skeleton" />
        <span class="loading-skeleton" />
      </span>
      <span class="loading-skeleton auth-skeleton-button" aria-hidden="true" />
      <span class="loading-skeleton auth-skeleton-link" aria-hidden="true" />
    </section>
  );
}

export function SkeletonRows(props: { label: string; cards?: boolean }) {
  return (
    <div
      class={["loading-skeletons", { "loading-skeleton-cards": props.cards }]}
      role="status"
      aria-label={props.label}
    >
      <span class="sr-only">{props.label}</span>
      <For each={[0, 1]}>
        {() => (
          <div class="loading-skeleton-row hstack gap-12" aria-hidden="true">
            <span class="loading-skeleton loading-skeleton-icon" />
            <div class="loading-skeleton-lines">
              <span class="loading-skeleton loading-skeleton-title" />
              <span class="loading-skeleton loading-skeleton-description" />
            </div>
          </div>
        )}
      </For>
    </div>
  );
}

export function ConnectorIcon(props: { preset?: string; connection?: string }) {
  const m = useMonitor();
  const icon = createMemo(() =>
    owner.connectorIcon(
      m.icons(),
      props.preset ??
        m.view()?.config.connections?.[props.connection!]?.preset ??
        "",
      import.meta.env.BASE_URL,
    ),
  );
  return (
    <span class="connector-icon" aria-hidden="true">
      <Show when={icon().dark}>
        <img
          class="dark-icon"
          loading="lazy"
          decoding="async"
          src={icon().dark}
          width="20"
          height="20"
          alt=""
        />
      </Show>
      <img
        class="light-icon"
        loading="lazy"
        decoding="async"
        src={icon().src}
        width="20"
        height="20"
        alt=""
      />
    </span>
  );
}
export const href = (kind: string, ...args: string[]) =>
  "#" + [kind, ...args].map(encodeURIComponent).join("/");

export function SectionHeading(props: {
  title: string;
  description?: JSX.Element;
}) {
  return (
    <header class="heading-text">
      <h3 class="section-title">{props.title}</h3>
      <Show when={props.description}>
        <p class="section-description">{props.description}</p>
      </Show>
    </header>
  );
}

export function DisclosureHeading(props: {
  title: string;
  description?: string;
  small?: boolean;
}) {
  return (
    <span class={["heading-text", { "heading-small": props.small }]}>
      <span class="heading-row">
        <strong class="section-title">{props.title}</strong>
      </span>
      <Show when={props.description}>
        <small class="section-description">{props.description}</small>
      </Show>
    </span>
  );
}

// Text entry a dialog focuses on open when nothing in it asks for autofocus.
const DIALOG_FIELD =
  "input:not([type=checkbox], [type=radio], [type=hidden], :disabled), textarea";
export function Modal<T>(
  props: Omit<
    JSX.DialogHtmlAttributes<HTMLDialogElement>,
    "open" | "onClose" | "title" | "children"
  > & {
    // Content renders from the last truthy value, so it stays while the dialog closes.
    open: T | undefined | false;
    onClose?(): void;
    title?: JSX.Element | ((shown: T) => JSX.Element);
    description?: string;
    notice?: string;
    persistent?: boolean;
    children: JSX.Element | ((shown: T) => JSX.Element);
  },
) {
  const rest = omit(
    props,
    "open",
    "onClose",
    "title",
    "description",
    "notice",
    "persistent",
    "children",
  );
  const shown = createMemo<T | undefined | false>(
    (previous) => props.open || previous,
  );
  const part = (
    content: JSX.Element | ((shown: T) => JSX.Element),
    value: T,
  ) => (typeof content === "function" ? content(value) : content);
  const titleId = createUniqueId(),
    descriptionId = createUniqueId();
  let dialog!: HTMLDialogElement;
  createEffect(
    () => !!props.open,
    (open) => {
      if (!open) return dialog.close();
      dialog.showModal();
      if (!dialog.querySelector("[autofocus]"))
        dialog.querySelector<HTMLElement>(DIALOG_FIELD)?.focus();
    },
  );
  return (
    <dialog
      aria-labelledby={props.title ? titleId : undefined}
      aria-describedby={
        props.title && props.description ? descriptionId : undefined
      }
      {...rest}
      ref={dialog}
      onCancel={(event) => {
        event.preventDefault();
        props.onClose?.();
      }}
      onClick={(event) => {
        const r = dialog.getBoundingClientRect();
        if (
          !props.persistent &&
          event.target === dialog &&
          (event.clientX < r.left ||
            event.clientX > r.right ||
            event.clientY < r.top ||
            event.clientY > r.bottom)
        )
          props.onClose?.();
      }}
    >
      <Show when={shown()} keyed>
        {(value) => (
          <>
            <Show when={props.title}>
              <header class="dialog-header">
                <div>
                  <h1 id={titleId}>{part(props.title, value)}</h1>
                  <Show when={props.description}>
                    <p id={descriptionId}>{props.description}</p>
                  </Show>
                </div>
                <button
                  class="dialog-close icon-button ghost"
                  aria-label="Close dialog"
                  onClick={() => props.onClose?.()}
                >
                  <Icon name="close" />
                </button>
              </header>
            </Show>
            {part(props.children, value)}
          </>
        )}
      </Show>
      <Show when={props.notice}>
        <p class="dialog-notice" role="status">
          {props.notice}
        </p>
      </Show>
    </dialog>
  );
}

type ConfirmRequest = {
  title: string;
  description: string;
  confirmLabel: string;
  destructive?: boolean;
  // Asks for a line of text, starting from this one.
  value?: string;
  placeholder?: string;
  // Names what is wrong with the text, which then cannot be submitted.
  validate?: (text: string) => string | undefined;
};
const [confirming, setConfirming] = createSignal<
  ConfirmRequest & { resolve: (answer?: string) => void }
>();

// Asks in the app's own dialog, which ConfirmDialog shows; resolves the text only on confirm.
export function askText(request: ConfirmRequest): Promise<string | undefined> {
  confirming()?.resolve();
  return new Promise((resolve) => setConfirming({ ...request, resolve }));
}
export const askConfirm = (request: ConfirmRequest) =>
  askText(request).then((answer) => answer !== undefined);

export function ConfirmDialog() {
  const answer = (confirmed: boolean) => {
    const current = confirming();
    setConfirming(undefined);
    current?.resolve(confirmed ? (input?.value ?? "") : undefined);
  };
  let input: HTMLInputElement | undefined;
  const titleId = createUniqueId(),
    descriptionId = createUniqueId();
  return (
    <Modal
      class="dialog-panel confirm-dialog"
      aria-labelledby={titleId}
      aria-describedby={descriptionId}
      open={confirming()}
      onClose={() => answer(false)}
    >
      {(request) => (
        <form
          onSubmit={(event) => {
            event.preventDefault();
            answer(true);
          }}
        >
          <h1 id={titleId}>{request.title}</h1>
          <p id={descriptionId}>{request.description}</p>
          <Show when={request.value !== undefined}>
            <input
              ref={input}
              aria-labelledby={titleId}
              value={request.value}
              placeholder={request.placeholder}
              required
              autofocus
              onInput={(event) =>
                event.currentTarget.setCustomValidity(
                  request.validate?.(event.currentTarget.value) ?? "",
                )
              }
            />
          </Show>
          <div class="confirm-actions">
            <button type="button" onClick={() => answer(false)}>
              Cancel
            </button>
            <button
              class={{
                primary: !request.destructive,
                danger: request.destructive,
              }}
            >
              {request.confirmLabel}
            </button>
          </div>
        </form>
      )}
    </Modal>
  );
}

// Renders its contents once first opened, and tells them whether it is open.
export function Disclosure(props: {
  class: string;
  summaryClass?: string;
  label?: string;
  open?: boolean;
  // Keeps the open state in the monitor under this key, so it outlives the row.
  persist?: string;
  chevron?: boolean;
  summary: JSX.Element;
  children: (open: Accessor<boolean>) => JSX.Element;
}) {
  const [open, setOpen] = props.persist
    ? useMonitor().disclosure(props.persist, !!props.open)
    : createSignal(() => !!props.open);
  const visited = createMemo((was: boolean = false) => was || open());
  return (
    <details
      class={props.class}
      open={open()}
      onToggle={(event) => setOpen(event.currentTarget.open)}
    >
      <summary
        class={props.summaryClass ?? "resource-row collection-row"}
        aria-label={props.label}
      >
        {props.summary}
        <Show when={props.chevron ?? true}>
          <span class="collection-chevron">
            <Icon name="arrow" />
          </span>
        </Show>
      </summary>
      <Show when={visited()}>{props.children(open)}</Show>
    </details>
  );
}
// Rows are drawn only around the visible part of a list, at this height until measured.
const ROW_ESTIMATE_PX = 49;
const OVERSCAN_ROWS = 6;
// Each drawn row takes ref={virtualizer.measureElement} and its data-index; the list takes padding().
export function createVirtualRows(
  options: () => Pick<
    VirtualizerOptions<Element, Element>,
    "count" | "getScrollElement" | "getItemKey"
  > &
    Partial<VirtualizerOptions<Element, Element>>,
) {
  const [version, setVersion] = createSignal(0);
  const all = (): VirtualizerOptions<Element, Element> => ({
    estimateSize: () => ROW_ESTIMATE_PX,
    overscan: OVERSCAN_ROWS,
    scrollToFn: elementScroll,
    observeElementRect,
    observeElementOffset,
    useAnimationFrameWithResizeObserver: true,
    ...options(),
    onChange: () => setVersion((v) => v + 1),
  });
  const virtualizer = new Virtualizer(untrack(all));
  createEffect(all, (next) => {
    virtualizer.setOptions(next);
    setVersion((v) => v + 1);
  });
  onSettled(() => {
    const cleanup = virtualizer._didMount();
    virtualizer._willUpdate();
    return cleanup;
  });
  const items = createMemo(() => (version(), virtualizer.getVirtualItems()));
  // Item offsets count from the top of the scroll element, which is scrollMargin above the list.
  const padding = () => {
    const margin = virtualizer.options.scrollMargin;
    return {
      "padding-top": `${(items()[0]?.start ?? margin) - margin}px`,
      "padding-bottom": `${virtualizer.getTotalSize() - ((items().at(-1)?.end ?? margin) - margin)}px`,
    };
  };
  return { virtualizer, items, padding };
}
export function Empty(props: {
  title: string;
  icon?: IconName;
  children?: JSX.Element;
  action?: JSX.Element;
}) {
  return (
    <div class="empty-state">
      <Show when={props.icon}>
        <span class="empty-icon">
          <Icon name={props.icon!} />
        </span>
      </Show>
      <h2>{props.title}</h2>
      <Show when={props.children}>
        <p>{props.children}</p>
      </Show>
      <Show when={props.action}>
        <div class="empty-action">{props.action}</div>
      </Show>
    </div>
  );
}
export function Search(props: {
  label: string;
  value: string;
  onInput: (value: string) => void;
  onEnter?: () => void;
  autofocus?: boolean;
}) {
  let input!: HTMLInputElement;
  onSettled(() => {
    if (props.autofocus) input.focus({ preventScroll: true });
  });
  return (
    <div class="search-field">
      <Icon name="search" />
      <input
        ref={input}
        type="search"
        aria-label={props.label}
        placeholder={`${props.label}…`}
        value={props.value}
        onInput={(e) => props.onInput(e.currentTarget.value)}
        onKeyDown={(e) => {
          if (e.key === "Enter" && !e.isComposing && props.onEnter) {
            e.preventDefault();
            props.onEnter();
          }
        }}
      />
      <Show when={props.value}>
        <button
          type="button"
          class="search-clear"
          aria-label="Clear search"
          onClick={() => {
            props.onInput("");
            input.focus();
          }}
        >
          <Icon name="close" />
        </button>
      </Show>
    </div>
  );
}
export function Field(props: {
  field: owner.PresetField;
  value: string;
  onInput: (value: string) => void;
  help?: JSX.Element;
}) {
  const id = createUniqueId(),
    [shown, setShown] = createSignal(false);
  const help = () => props.help ?? props.field.help;
  return (
    <div class="field">
      <label for={id}>{props.field.label}</label>
      <Show
        when={props.field.list || props.field.multiline || props.field.json}
        fallback={
          <div class="secret-input">
            <input
              id={id}
              aria-describedby={help() ? `${id}-help` : undefined}
              type="text"
              class={{ "secret-value": !!props.field.secret }}
              data-concealed={props.field.secret && !shown()}
              data-1p-ignore={props.field.secret ? true : undefined}
              data-lpignore={props.field.secret ? "true" : undefined}
              autocomplete="off"
              spellcheck={false}
              placeholder={
                props.field.hint ||
                (props.field.secret ? "Paste your secret here" : undefined)
              }
              autocapitalize="off"
              value={props.value}
              onInput={(e) => props.onInput(e.currentTarget.value)}
            />
            <Show when={props.field.secret}>
              <button
                type="button"
                aria-controls={id}
                aria-label={`${shown() ? "Hide" : "Show"} ${props.field.label}`}
                aria-pressed={shown() ? "true" : "false"}
                onClick={() => setShown(!shown())}
              >
                {shown() ? "Hide" : "Show"}
              </button>
            </Show>
          </div>
        }
      >
        {props.field.list ? (
          <ListInput
            id={id}
            field={props.field}
            value={props.value}
            onInput={props.onInput}
            describedBy={help() ? `${id}-help` : undefined}
          />
        ) : (
          <textarea
            id={id}
            aria-describedby={help() ? `${id}-help` : undefined}
            rows={3}
            value={props.value}
            onInput={(e) => props.onInput(e.currentTarget.value)}
          />
        )}
      </Show>
      <Show when={help()}>
        <p id={`${id}-help`} class="muted field-help">
          {help()}
        </p>
      </Show>
    </div>
  );
}
// The form keeps list fields as text, so tags round-trip through owner.listItems.
function ListInput(props: {
  id: string;
  field: owner.PresetField;
  value: string;
  onInput: (value: string) => void;
  describedBy?: string;
}) {
  const [draft, setDraft] = createSignal("");
  const invalid = (text: string) =>
    owner
      .listItems(text)
      .map((item) => owner.fieldError(props.field, item))
      .find(Boolean);
  const error = () => invalid(`${props.value} ${draft()}`);
  const value = createMemo(() => owner.listItems(props.value));
  // Zag clears the input even when validate rejects a tag, so invalid tags are kept and marked instead.
  const service = useMachine(tagsInput.machine, () => ({
    id: props.id,
    ids: { input: props.id },
    value: value(),
    invalid: !!error(),
    placeholder: props.field.hint,
    delimiter: owner.listDelimiter,
    blurBehavior: "add" as const,
    onInputValueChange: ({ inputValue }) => setDraft(inputValue),
    onValueChange: ({ value }) =>
      props.onInput([...new Set(owner.listItems(value.join(" ")))].join(", ")),
  }));
  const api = createMemo(() => tagsInput.connect(service, normalizeProps));
  let input!: HTMLInputElement;
  createEffect(error, (message) => input.setCustomValidity(message ?? ""));
  return (
    <div class="list-input" {...api().getRootProps()}>
      <div class="list-input-control" {...api().getControlProps()}>
        <For each={api().value}>
          {(value, index) => (
            <span {...api().getItemProps({ index: index(), value })}>
              <span
                class="list-input-tag"
                {...api().getItemPreviewProps({ index: index(), value })}
                data-invalid={
                  owner.fieldError(props.field, value) ? "" : undefined
                }
              >
                <span {...api().getItemTextProps({ index: index(), value })}>
                  {value}
                </span>
                <button
                  class="icon-button"
                  {...api().getItemDeleteTriggerProps({
                    index: index(),
                    value,
                  })}
                >
                  <Icon name="close" />
                </button>
              </span>
              <input {...api().getItemInputProps({ index: index(), value })} />
            </span>
          )}
        </For>
        <input
          ref={input}
          {...api().getInputProps()}
          aria-describedby={props.describedBy}
        />
      </div>
      <Show when={error()}>
        <p class="field-help field-error" role="alert">
          {error()}
        </p>
      </Show>
    </div>
  );
}
const COPIED_MS = 2000;
// Shows its own confirmation, so it also works on pages outside a Monitor.
export function Copy(props: {
  text: string;
  label?: string;
  target?: () => HTMLElement;
  icon?: boolean;
}) {
  const m = useContext(MonitorContext);
  const [copied, setCopied] = createSignal(false);
  let reset: ReturnType<typeof setTimeout> | undefined;
  onCleanup(() => clearTimeout(reset));
  const label = () => (copied() ? "Copied" : (props.label ?? "Copy"));
  return (
    <button
      type="button"
      class={{ "icon-button": props.icon }}
      aria-label={label()}
      title={props.icon ? label() : undefined}
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(props.text);
          m?.notify("Copied");
          setCopied(true);
          clearTimeout(reset);
          reset = setTimeout(() => setCopied(false), COPIED_MS);
        } catch (cause) {
          const target = props.target?.();
          if (!target) {
            m?.report(cause);
            return;
          }
          if (target instanceof HTMLInputElement) {
            target.focus();
            target.select();
          } else {
            const range = document.createRange(),
              selection = window.getSelection();
            range.selectNodeContents(target);
            selection?.removeAllRanges();
            selection?.addRange(range);
          }
          m?.notify("Text selected. Press Cmd-C or Ctrl-C to copy.");
        }
      }}
    >
      <Show when={props.icon} fallback={copied() ? "Copied" : "Copy"}>
        <Icon name={copied() ? "check" : "copy"} />
      </Show>
    </button>
  );
}
// A read-only value in a box, copied with the icon inside it.
export function CopyField(props: {
  label: string;
  value: string;
  copyLabel: string;
}) {
  let input!: HTMLInputElement;
  const id = createUniqueId();
  return (
    <div class="copy-field">
      <label for={id}>{props.label}</label>
      <div class="copy-field-box">
        <input
          ref={input}
          id={id}
          class="mono"
          readonly
          value={props.value}
          onClick={(e) => e.currentTarget.select()}
        />
        <Copy
          icon
          text={props.value}
          label={props.copyLabel}
          target={() => input}
        />
      </div>
    </div>
  );
}
export function RuleText(props: {
  rule: owner.Rule;
  agent?: string;
  id?: string;
  children?: JSX.Element;
}) {
  const m = useMonitor();
  const scope = () =>
    owner.scopeText(m.view()!, props.rule.connection, props.rule.scope);
  const stale = () =>
    props.agent !== undefined && props.id !== undefined
      ? m.view()!.config.stale?.[props.agent]?.[props.id]
      : undefined;
  return (
    <span>
      <strong>
        {owner.ruleTitle(m.view()!, props.rule)}
        <Show when={stale()}>
          {" "}
          <span class="badge">Stale</span>
        </Show>
      </strong>
      <small class="rule-scope">
        {(() => {
          const text = scope();
          return typeof text === "string" ? (
            <code title={text}>{text}</code>
          ) : (
            <For each={text} fallback="Any request">
              {(t) => <code title={t}>{t}</code>}
            </For>
          );
        })()}
      </small>
      <Show when={props.rule.expires}>
        {(expires) => (
          <small class="muted">
            {Date.parse(expires()) > m.now()
              ? `Expires in ${owner.duration(Date.parse(expires()) - m.now())}`
              : "Expired"}
          </small>
        )}
      </Show>
      <Show when={stale()}>
        {(reason) => <small class="muted">{reason()}</small>}
      </Show>
      {props.children}
    </span>
  );
}
// Row actions stay outside the disclosure so they are available when it is closed.
const MENU_GAP = 4;
export function RowMenu(props: {
  name?: string;
  children: JSX.Element;
  label?: string;
  icon?: JSX.Element;
  class?: string;
  disabled?: boolean;
  // The menu spans from this element to its trigger.
  from?: () => HTMLElement;
}) {
  const id = createUniqueId();
  let trigger!: HTMLButtonElement, menu!: HTMLDivElement;
  // A menu placed in the viewport would drift from its button on scroll.
  const close = () => menu.hidePopover();
  onCleanup(() => removeEventListener("scroll", close, true));
  return (
    <div class={props.class ?? "row-menu"}>
      <button
        ref={trigger}
        type="button"
        class="icon-button ghost"
        aria-label={props.label ?? `More actions for ${props.name}`}
        title={props.label ?? "More actions"}
        disabled={props.disabled}
        popovertarget={id}
      >
        {props.icon ?? <Icon name="more" />}
      </button>
      <div
        ref={menu}
        id={id}
        class="popover-menu"
        popover
        onClick={close}
        onBeforeToggle={(event) => {
          if (event.newState !== "open") return;
          const anchor = trigger.getBoundingClientRect();
          menu.style.top = `${anchor.bottom + MENU_GAP}px`;
          menu.style.right = `${innerWidth - anchor.right}px`;
          menu.style.setProperty(
            "--anchor-width",
            `${anchor.right - (props.from?.() ?? trigger).getBoundingClientRect().left}px`,
          );
        }}
        onToggle={(event) => {
          if (event.newState === "open")
            addEventListener("scroll", close, true);
          else removeEventListener("scroll", close, true);
        }}
      >
        {props.children}
      </div>
    </div>
  );
}
export function RenameItem(props: {
  name: string;
  description: string;
  changes: (to: string) => owner.Change[];
  href: (to: string) => string;
}) {
  const m = useMonitor();
  return (
    <button
      disabled={m.busy()}
      onClick={async () => {
        const to = (
          await askText({
            title: `Rename ${props.name}`,
            description: props.description,
            confirmLabel: "Rename",
            value: props.name,
            validate: (to) => {
              try {
                if (to.trim() !== props.name) props.changes(to.trim());
              } catch (cause) {
                return (cause as Error).message;
              }
            },
          })
        )?.trim();
        if (to && to !== props.name)
          await m.edit(props.changes(to), props.href(to));
      }}
    >
      Rename
    </button>
  );
}
export function RemoveItem(props: {
  name: string;
  kind: string;
  description: string;
  changes: () => owner.Change[];
  href?: string;
}) {
  const m = useMonitor();
  return (
    <button
      class="danger"
      disabled={m.busy()}
      onClick={async () => {
        if (
          await askConfirm({
            title: `Remove ${props.name}?`,
            description: props.description,
            confirmLabel: `Remove ${props.kind}`,
            destructive: true,
          })
        )
          await m.edit(props.changes(), props.href);
      }}
    >
      Remove {props.kind}
    </button>
  );
}
export function RemoveRule(props: { agent: string; id: string }) {
  const m = useMonitor();
  return (
    <button
      disabled={m.busy()}
      onClick={() => void m.edit(owner.edits.removeRule(props.agent, props.id))}
    >
      Remove
    </button>
  );
}
export function createRecord<
  S extends { api: owner.OwnerApi; id: string; segment?: string },
>(source: Accessor<S | undefined>) {
  const key = createMemo(source, {
    equals: (a, b) =>
      !!a &&
      !!b &&
      (Object.keys(b) as (keyof S)[]).every((field) => a[field] === b[field]),
  });
  // Deferred, so a refetch never holds the monitor's own updates.
  return createDeferred<owner.RequestRecord | undefined>(
    () => {
      const s = key();
      if (!s) return;
      const controller = new AbortController();
      onCleanup(() => controller.abort());
      return s.segment
        ? s.api.archived(s.segment, s.id, controller.signal)
        : s.api.request(s.id, controller.signal);
    },
    { loadingValue: undefined },
  );
}
export function download(text: string, name: string, type: string) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
