import {
  For,
  Show,
  createEffect,
  createMemo,
  createResource,
  createSignal,
  createUniqueId,
  on,
  onMount,
  onCleanup,
  splitProps,
  useContext,
  type Accessor,
  type JSX,
} from "solid-js";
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
      class="loading-status"
      classList={{ "loading-stacked": props.stacked }}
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
      class="loading-skeletons"
      classList={{ "loading-skeleton-cards": props.cards }}
      role="status"
      aria-label={props.label}
    >
      <span class="sr-only">{props.label}</span>
      <For each={[0, 1]}>
        {() => (
          <div class="loading-skeleton-row" aria-hidden="true">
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
    <>
      <span class="heading-text" classList={{ "heading-small": props.small }}>
        <span class="heading-row">
          <strong class="section-title">{props.title}</strong>
        </span>
        <Show when={props.description}>
          <small class="section-description">{props.description}</small>
        </Show>
      </span>
      <span class="collection-chevron">
        <Icon name="arrow" />
      </span>
    </>
  );
}

// Keep the native modal open until its exit animation finishes.
export function createDialogMotion(
  element: Accessor<HTMLDialogElement>,
  open: Accessor<boolean>,
) {
  let motion: Animation | undefined;
  createEffect(() => {
    const dialog = element(),
      opening = open();
    if (opening && dialog.open && !dialog.hasAttribute("data-closing")) return;
    if (!opening && !dialog.open) return;
    const style = dialog.open ? getComputedStyle(dialog) : undefined;
    const from = {
      opacity: style?.opacity ?? "0",
      transform: style?.transform ?? "scale(.98)",
    };
    motion?.cancel();
    motion = undefined;
    if (opening && !dialog.open) dialog.showModal();
    dialog.toggleAttribute("data-closing", !opening);
    if (matchMedia("(prefers-reduced-motion: reduce)").matches) {
      if (!opening) dialog.close();
      dialog.removeAttribute("data-closing");
      return;
    }
    const next = dialog.animate(
      [
        from,
        {
          opacity: opening ? "1" : "0",
          transform: opening ? "none" : "scale(.98)",
        },
      ],
      {
        duration: 120,
        easing: opening ? "ease-out" : "ease-in",
        fill: "forwards",
      },
    );
    motion = next;
    next.onfinish = () => {
      if (motion !== next) return;
      if (!opening) dialog.close();
      next.cancel();
      motion = undefined;
      dialog.removeAttribute("data-closing");
    };
  });
  onCleanup(() => {
    motion?.cancel();
    element().close();
  });
}

export function Modal(
  props: Omit<JSX.DialogHtmlAttributes<HTMLDialogElement>, "onClose"> & {
    open: boolean;
    onClose?(): void;
  },
) {
  const [own, rest] = splitProps(props, ["open", "onClose"]);
  let dialog!: HTMLDialogElement;
  createDialogMotion(
    () => dialog,
    () => own.open,
  );
  return (
    <dialog
      {...rest}
      ref={dialog}
      onCancel={(event) => {
        event.preventDefault();
        own.onClose?.();
      }}
      onClick={(event) => {
        const r = dialog.getBoundingClientRect();
        if (
          event.target === dialog &&
          (event.clientX < r.left ||
            event.clientX > r.right ||
            event.clientY < r.top ||
            event.clientY > r.bottom)
        )
          own.onClose?.();
      }}
    />
  );
}

type ConfirmRequest = {
  title: string;
  description: string;
  confirmLabel: string;
  destructive?: boolean;
  // Asks for a line of text, starting from this one.
  value?: string;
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
  // Keep the question while the dialog fades out.
  const shown = createMemo<ConfirmRequest | undefined>(
    (previous) => confirming() ?? previous,
  );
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
      open={!!confirming()}
      onClose={() => answer(false)}
    >
      <Show when={shown()}>
        {(request) => (
          <form
            onSubmit={(event) => {
              event.preventDefault();
              answer(true);
            }}
          >
            <h1 id={titleId}>{request().title}</h1>
            <p id={descriptionId}>{request().description}</p>
            <Show when={request().value !== undefined}>
              <input
                ref={input}
                aria-labelledby={titleId}
                value={request().value}
                required
                autofocus
                onInput={(event) =>
                  event.currentTarget.setCustomValidity(
                    request().validate?.(event.currentTarget.value) ?? "",
                  )
                }
              />
            </Show>
            <div class="confirm-actions">
              <button type="button" onClick={() => answer(false)}>
                Cancel
              </button>
              <button
                classList={{
                  primary: !request().destructive,
                  danger: request().destructive,
                }}
              >
                {request().confirmLabel}
              </button>
            </div>
          </form>
        )}
      </Show>
    </Modal>
  );
}

// Keep native keyboard disclosure behavior while animating the full row in
// browsers that cannot interpolate details-content from zero to auto.
export function ResourceDisclosure(props: {
  class: string;
  summaryClass?: string;
  open?: boolean;
  summary: JSX.Element;
  children: (active: Accessor<boolean>) => JSX.Element;
}) {
  const [expanded, setExpanded] = createSignal(!!props.open);
  const [visited, setVisited] = createSignal(!!props.open);
  let element!: HTMLDetailsElement, summary!: HTMLElement;
  let animation: Animation | undefined;
  createEffect(
    on(
      () => props.open,
      (open) => {
        if (!open) return;
        setExpanded(true);
        setVisited(true);
        element.open = true;
      },
    ),
  );
  const toggle = (event: MouseEvent) => {
    if (
      (event.target as HTMLElement).closest(
        "button, a, input, select, textarea",
      )
    )
      return;
    event.preventDefault();
    const from = element.getBoundingClientRect().height;
    animation?.cancel();
    animation = undefined;
    const opening = !expanded();
    setExpanded(opening);
    if (opening) {
      setVisited(true);
      element.open = true;
    }
    queueMicrotask(() => {
      if (!element.isConnected) return;
      if (matchMedia("(prefers-reduced-motion: reduce)").matches) {
        element.open = opening;
        return;
      }
      const border = element.offsetHeight - element.clientHeight;
      const to = opening
        ? element.getBoundingClientRect().height
        : summary.getBoundingClientRect().height + border;
      const next = element.animate(
        [{ height: `${from}px` }, { height: `${to}px` }],
        {
          duration: 120,
          easing: "ease-out",
          fill: "forwards",
        },
      );
      animation = next;
      next.onfinish = () => {
        if (animation !== next) return;
        element.open = opening;
        next.cancel();
        animation = undefined;
      };
    });
  };
  onCleanup(() => animation?.cancel());
  return (
    <details
      ref={element}
      class={`resource-disclosure ${props.class}`}
      open={props.open}
    >
      <summary
        ref={summary}
        class={`resource-row ${props.summaryClass ?? "collection-row"}`}
        aria-expanded={expanded()}
        onClick={toggle}
      >
        {props.summary}
      </summary>
      <div inert={!expanded()} aria-hidden={!expanded()}>
        <Show when={visited()}>{props.children(expanded)}</Show>
      </div>
    </details>
  );
}
export function LazyDetails(props: {
  class?: string;
  summaryClass?: string;
  label?: string;
  summary: JSX.Element;
  children: () => JSX.Element;
}) {
  const [visited, setVisited] = createSignal(false);
  return (
    <details
      class={props.class}
      onToggle={(event) => {
        if (event.currentTarget.open) setVisited(true);
      }}
    >
      <summary class={props.summaryClass} aria-label={props.label}>
        {props.summary}
      </summary>
      <Show when={visited()}>{props.children()}</Show>
    </details>
  );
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
  onMount(() => props.autofocus && input.focus({ preventScroll: true }));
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
  if (props.field.boolean)
    return (
      <label class="setting-toggle">
        <span>
          <strong>{props.field.label}</strong>
          <small>{help()}</small>
        </span>
        <input
          type="checkbox"
          role="switch"
          checked={props.value === "true"}
          onChange={(e) => props.onInput(String(e.currentTarget.checked))}
        />
      </label>
    );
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
              classList={{ "secret-value": !!props.field.secret }}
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
                aria-pressed={shown()}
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
            rows={6}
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
  createEffect(() => input.setCustomValidity(error() ?? ""));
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
      classList={{ "icon-button": props.icon }}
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
      <Show when={stale()}>
        {(reason) => <small class="muted">{reason()}</small>}
      </Show>
      {props.children}
    </span>
  );
}
// Row actions stay outside the disclosure so they are available when it is closed.
const MENU_GAP = 4;
export function RowMenu(props: { name: string; children: JSX.Element }) {
  const id = createUniqueId();
  let trigger!: HTMLButtonElement, menu!: HTMLDivElement;
  // A menu placed in the viewport would drift from its button on scroll.
  const close = () => menu.hidePopover();
  onCleanup(() => removeEventListener("scroll", close, true));
  return (
    <div class="row-menu">
      <button
        ref={trigger}
        type="button"
        class="icon-button"
        aria-label={`More actions for ${props.name}`}
        title="More actions"
        popovertarget={id}
      >
        <Icon name="more" />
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
export function RemoveRule(props: { agent: string; id: string }) {
  const m = useMonitor();
  return (
    <button
      disabled={m.busy()}
      onClick={(e) => {
        e.preventDefault();
        void m.edit(owner.edits.removeRule(props.agent, props.id));
      }}
    >
      Remove
    </button>
  );
}
export function createRecord<
  S extends { api: owner.OwnerApi; id: string; segment?: string },
>(source: Accessor<S | undefined>) {
  const lifetime = new AbortController();
  onCleanup(() => lifetime.abort());
  const key = createMemo(source, undefined, {
    equals: (a, b) =>
      !!a &&
      !!b &&
      (Object.keys(b) as (keyof S)[]).every((field) => a[field] === b[field]),
  });
  return createResource(key, (s) =>
    s.segment
      ? s.api.archived(s.segment, s.id, lifetime.signal)
      : s.api.request(s.id, lifetime.signal),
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
