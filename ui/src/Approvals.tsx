import {
  Errored,
  For,
  Show,
  createEffect,
  createMemo,
  createRoot,
  createSignal,
  getOwner,
  onCleanup,
  refresh,
  runWithOwner,
} from "solid-js";
import type { JSX } from "@solidjs/web";
import { Toaster, toast } from "solid-sonner";
import caretDown from "@phosphor-icons/core/regular/caret-down.svg?raw";
import * as owner from "./owner.js";
import {
  ConnectorIcon,
  Disclosure,
  Empty,
  Icon,
  RemoveRule,
  RowMenu,
  RuleText,
  createRecord,
  href,
} from "./components";
import { useMonitor } from "./monitor";
import { ConnectionProposals } from "./PolicyProposals";

type ToolChange = owner.Review["changes"][number];
// Below the 64px top bar that holds the menu on narrow screens.
const MOBILE_TOAST_TOP = 72;
// The first is the default; the menu offers the rest.
const ALLOW_FOR = [15, 1, 5, 2 * 60, 8 * 60, 3 * 24 * 60];

// Allow once and Deny sit together; Allow always, which saves a rule, stands apart.
export function ApprovalActions(props: {
  record: owner.RequestRecord;
  shown?: owner.RequestRecord;
  saveTitle?: string;
  always?: boolean;
  onDismiss?: () => void;
  onFailed?: () => void;
}) {
  const m = useMonitor();
  const can = () => owner.decisions(props.record, m.now());
  // A saved rule covers this request's scope alone, the path's last segment, or what an earlier segment's cover names.
  const covers = () => props.shown?.covers ?? [];
  // An older Perimeter sends no covers and saves an expiring rule for any request of the operation.
  const exact = () =>
    owner.grantText(
      props.record.facts.operation?.id,
      props.shown?.covers && props.shown.scope,
      props.shown?.facts.parameters,
    );
  const path = createMemo(() =>
    covers().length
      ? [
          ...covers().map((c, i) => {
            const [kind, [name] = []] =
              Object.entries(c.resources ?? {})[0] ?? [];
            const [above] =
              Object.values(covers()[i - 1]?.resources ?? {})[0] ?? [];
            return {
              kind: kind ? "resource" : c.action ? "action" : "connection",
              label: kind
                ? name.slice(above ? above.length + 1 : 0)
                : c.action
                  ? (owner.titlesOf(m.view()!, c.connection)[c.action] ??
                    c.action.split(".").at(-1))
                  : c.connection,
              text: owner.coverText(m.view()!, c),
            };
          }),
          { kind: "request", label: "This request", text: exact() },
        ]
      : [],
  );
  const [depth, setDepth] = createSignal<number>();
  const selected = () => depth() ?? path().length - 1;
  const cover = () => covers()[selected()];
  const answer = async (decision: owner.Choice, minutes?: number) => {
    if (
      !(await m.decide(
        props.record,
        decision,
        props.shown,
        minutes,
        decision === "save" ? cover() : undefined,
      ))
    )
      props.onFailed?.();
  };
  const [first, ...longer] = ALLOW_FOR;
  let allowFor!: HTMLButtonElement;
  return (
    <Show when={Object.values(can()).some(Boolean)}>
      <Show when={can().save}>
        <div
          class="scope-path"
          role="radiogroup"
          aria-label="What Allow for and Allow always cover"
        >
          <For each={path()}>
            {(segment, i) => (
              <button
                type="button"
                role="radio"
                aria-checked={i() === selected() ? "true" : "false"}
                class={[
                  `scope-${segment.kind}`,
                  { "scope-in": i() <= selected() },
                ]}
                title={segment.text}
                onClick={() => setDepth(i())}
              >
                {segment.label}
              </button>
            )}
          </For>
        </div>
      </Show>
      <div class="decision-buttons">
        <Show when={can().once}>
          <button
            class="allow"
            disabled={!props.shown}
            onClick={() => void answer("once")}
          >
            Allow once
          </button>
        </Show>
        <Show when={can().deny}>
          <button class="danger" onClick={() => void answer("deny")}>
            Deny
          </button>
        </Show>
        <Show when={can().dismiss && props.onDismiss}>
          {(dismiss) => <button onClick={() => dismiss()()}>Dismiss</button>}
        </Show>
        <Show when={can().save}>
          <div class="split-button">
            <button
              ref={allowFor}
              class="allow"
              title={`${path()[selected()]?.text ?? exact()}, until it expires`}
              disabled={!props.shown}
              onClick={() => void answer("save", first)}
            >
              Allow for {owner.duration(first * owner.MINUTE)}
            </button>
            <RowMenu
              label="Allow for longer"
              class="split-menu"
              from={() => allowFor}
              icon={
                <span class="icon" aria-hidden="true" innerHTML={caretDown} />
              }
              disabled={!props.shown}
            >
              <For each={longer}>
                {(minutes) => (
                  <button onClick={() => void answer("save", minutes)}>
                    Allow for {owner.duration(minutes * owner.MINUTE)}
                  </button>
                )}
              </For>
            </RowMenu>
          </div>
        </Show>
        <Show when={can().save && props.always}>
          <button
            class="primary"
            title={
              cover() ? owner.coverText(m.view()!, cover()!) : props.saveTitle
            }
            disabled={!props.shown}
            onClick={() => void answer("save")}
          >
            Allow always
          </button>
        </Show>
      </div>
    </Show>
  );
}

function ApprovalNotice(props: {
  icon: JSX.Element;
  title: string;
  meta: JSX.Element;
  onClose?: () => void;
  children: JSX.Element;
}) {
  return (
    <article class="approval-card" aria-label={props.title}>
      {props.icon}
      <strong class="approval-title" title={props.title}>
        {props.title}
      </strong>
      <p class="approval-meta">{props.meta}</p>
      {props.children}
      <Show when={props.onClose}>
        {(close) => (
          <button
            type="button"
            class="icon-button ghost approval-close"
            aria-label="Hide this notice"
            title="Hide"
            onClick={() => close()()}
          >
            <Icon name="close" />
          </button>
        )}
      </Show>
    </article>
  );
}

// The full record adds what Allow always would save and, in lists, why the
// request asks. Toasts keep to the summary: Sonner sizes a toast as it mounts.
function RequestApproval(props: {
  record: owner.RequestRecord;
  icon: JSX.Element;
  reasons?: boolean;
  always?: boolean;
  onClose?: () => void;
}) {
  const m = useMonitor();
  const full = createRecord(() => ({
    api: m.api()!,
    id: props.record.id,
    segment: props.record.segment,
  }));
  // Without the full record, the notice answers from the summary.
  const notice = (loaded: () => owner.RequestRecord | undefined) => (
    <ApprovalNotice
      icon={props.icon}
      title={owner.requestTitle((props.reasons && loaded()) || props.record)}
      meta={
        <>
          {props.record.facts.principal.name} ·{" "}
          {props.record.facts.connection || "Policy"} ·{" "}
          <span class="approval-time">
            {owner.timeLeft(props.record, m.now())} left
          </span>
        </>
      }
      onClose={props.onClose}
    >
      <For each={props.reasons && loaded() ? owner.reasons(loaded()!) : []}>
        {(reason) => <p class="approval-reason">{reason}</p>}
      </For>
      <ApprovalActions
        record={props.record}
        shown={loaded()}
        saveTitle={loaded() && owner.saveText(loaded()!)}
        always={props.always}
        onFailed={() => void refresh(full)}
      />
    </ApprovalNotice>
  );
  return <Errored fallback={notice(() => undefined)}>{notice(full)}</Errored>;
}

function ProposalApproval(props: {
  proposal: owner.RequestRecord;
  onClose: () => void;
}) {
  return (
    <ApprovalNotice
      icon={<Icon name="policy" />}
      title={props.proposal.facts.title || "Proposed change"}
      meta={
        <>
          {props.proposal.facts.principal.name} proposes a change to{" "}
          {props.proposal.facts.connection || "policy"}
        </>
      }
      onClose={props.onClose}
    >
      <div class="decision-buttons">
        <button
          type="button"
          onClick={() => {
            location.hash = href("activity", "pending", props.proposal.id);
          }}
        >
          Review request
          <Icon name="arrow" />
        </button>
      </div>
    </ApprovalNotice>
  );
}

// Stacked notices for each pending request and proposal, shown until answered
// or closed. While hidden, they stay in place and new ones wait.
export function ApprovalToasts(props: { hidden: boolean }) {
  const m = useMonitor();
  const parent = getOwner();
  // Toast contents are created up front, so each lives in its own root.
  const shown = new Map<string, () => void>();
  const closed = new Set<string>();
  const release = (id: string) => {
    shown.get(id)?.();
    shown.delete(id);
  };
  const remove = (id: string) => {
    toast.dismiss(id);
    release(id);
  };
  const close = (id: string) => {
    closed.add(id);
    remove(id);
  };
  // The most urgent request comes last, so it lands at the front of the stack.
  const wanted = createMemo(
    () =>
      new Map<string, () => JSX.Element>([
        ...m.pendingProposals().map((proposal) => {
          const id = `proposal:${proposal.id}`;
          return [
            id,
            () => (
              <ProposalApproval
                proposal={m.recordsById().get(proposal.id) ?? proposal}
                onClose={() => close(id)}
              />
            ),
          ] as const;
        }),
        ...[...m.pendingRequests()].reverse().map((record) => {
          const id = `request:${record.id}`;
          return [
            id,
            () => (
              <RequestApproval
                record={m.recordsById().get(record.id) ?? record}
                icon={<Icon name="approval" />}
                onClose={() => close(id)}
              />
            ),
          ] as const;
        }),
      ]),
  );
  // Sonner stacks toasts by the order their heights are measured, so each
  // one is added in its own update, after the last one has mounted, and only
  // while shown, since a hidden toast measures no height.
  const queue: string[] = [];
  let draining = false;
  const next = () => {
    if (props.hidden || !queue.length) return void (draining = false);
    const id = queue.shift()!;
    const content = wanted().get(id);
    if (content && !shown.has(id) && !closed.has(id))
      runWithOwner(parent, () =>
        createRoot((dispose) => {
          shown.set(id, dispose);
          toast.custom(content, {
            id,
            class: "approval-toast",
            duration: Infinity,
            onDismiss: () => {
              closed.add(id);
              release(id);
            },
          });
        }),
      );
    queueMicrotask(next);
  };
  createEffect(
    () => [wanted(), props.hidden] as const,
    ([current, hidden]) => {
      for (const id of [...shown.keys()]) if (!current.has(id)) remove(id);
      for (const id of current.keys())
        if (!shown.has(id) && !closed.has(id) && !queue.includes(id))
          queue.push(id);
      if (!hidden && queue.length && !draining) {
        draining = true;
        queueMicrotask(next);
      }
    },
  );
  onCleanup(() => {
    queue.length = 0;
    [...shown.keys()].forEach(remove);
  });
  return (
    <div hidden={props.hidden}>
      <Toaster
        position="top-right"
        mobileOffset={{ top: MOBILE_TOAST_TOP }}
        gap={8}
        visibleToasts={3}
        containerAriaLabel="Approvals"
      />
    </div>
  );
}

// Everything waiting for the owner: requests, proposed changes, and MCP tools.
export function NeedsApproval(props: { proposal?: string }) {
  const m = useMonitor();
  const tools = createMemo(() => owner.toolReviews(m.view()!));
  return (
    <>
      <Show
        when={
          props.proposal &&
          !m
            .pendingProposals()
            .some((proposal) => proposal.id === props.proposal)
        }
      >
        <div class="resource-list">
          <Empty title="Proposal no longer pending" icon="policy">
            It may have been reviewed, become outdated, or been discarded when
            the Perimeter restarted.
          </Empty>
        </div>
      </Show>
      <Show when={m.pendingCount()}>
        <section
          class="resource-list collection-list approval-list"
          aria-label="Needs approval"
        >
          <div class="resource-heading">
            <h2>
              Needs approval <span class="count">{m.pendingCount()}</span>
            </h2>
          </div>
          <For each={m.pendingRequests().map((record) => record.id)}>
            {(id) => (
              <Show when={m.recordsById().get(id)}>
                {(record) => (
                  <RequestApproval
                    record={record()}
                    icon={
                      <ConnectorIcon connection={record().facts.connection} />
                    }
                    reasons
                    always
                  />
                )}
              </Show>
            )}
          </For>
          <ConnectionProposals id={props.proposal} />
          <For each={tools()}>{(name) => <ToolReviewItem name={name} />}</For>
        </section>
      </Show>
    </>
  );
}

function ToolReviewItem(props: { name: string }) {
  const m = useMonitor();
  const review = createMemo(() => owner.review(m.view()!, props.name));
  return (
    <Show when={review()}>
      {(review) => (
        <Disclosure
          class="approval-tools-item"
          summary={
            <>
              <ConnectorIcon connection={props.name} />
              <span class="proposal-summary">
                <strong>{props.name}</strong>
                <small>{owner.connectionStatus(review())?.text}</small>
              </span>
            </>
          }
        >
          {() => (
            <div class="approval-tools-body">
              <p class="muted">{owner.toolReviewDescription(review())}</p>
              <ToolReview name={props.name} review={review()} />
            </div>
          )}
        </Disclosure>
      )}
    </Show>
  );
}

// One line per tool; its description, parameters, and definition open on demand.
export function ToolReview(props: { name: string; review: owner.Review }) {
  const m = useMonitor();
  return (
    <div class="tool-review">
      <ul class="tool-list">
        <For each={props.review.changes} keyed={false}>
          {(change) => (
            <ToolItem
              change={change()}
              showKind={props.review.previouslyApproved}
            />
          )}
        </For>
      </ul>
      <div class="tool-review-actions">
        <button
          class="allow"
          disabled={m.busy()}
          onClick={() =>
            void m.edit(owner.edits.approveTools(m.view()!, props.name))
          }
        >
          {props.review.previouslyApproved
            ? "Approve changes"
            : "Approve tools"}
        </button>
      </div>
    </div>
  );
}

const KIND_BADGE: Record<string, string> = {
  New: "status-approved",
  Changed: "status-pending",
  Removed: "status-denied",
};
const firstSentence = (text: string) =>
  text.trim().split(/(?<=[.!?])\s|\n/)[0] ?? "";

function ToolItem(props: { change: ToolChange; showKind: boolean }) {
  const description = () => props.change.tool?.description?.trim() ?? "";
  return (
    <li>
      <Disclosure
        class="tool-item"
        summaryClass="tool-item-summary hstack gap-12"
        summary={
          <>
            <span class="tool-item-text">
              <Show
                when={!props.change.instructions}
                fallback={<strong>Server instructions</strong>}
              >
                <code class="tool-name">{props.change.name}</code>
              </Show>
              <span class="tool-summary">
                {props.change.instructions
                  ? "What the server tells agents about its tools"
                  : firstSentence(description())}
              </span>
            </span>
            <span class="tool-badges">
              <Show when={props.change.tool?.annotations?.destructiveHint}>
                <span class="badge effect-delete">Destructive</span>
              </Show>
              <Show when={props.change.tool?.annotations?.readOnlyHint}>
                <span
                  class="badge"
                  title="The server says this tool only reads. The Perimeter treats it as a read, but cannot check that it changes nothing."
                >
                  Read-only
                </span>
              </Show>
              <Show when={props.showKind}>
                <span class={`badge ${KIND_BADGE[props.change.kind] ?? ""}`}>
                  {props.change.kind}
                </span>
              </Show>
            </span>
          </>
        }
      >
        {() => <ToolDetails change={props.change} />}
      </Disclosure>
    </li>
  );
}

function ToolDetails(props: { change: ToolChange }) {
  return (
    <div class="tool-item-body stack gap-12">
      <Show
        when={props.change.tool}
        fallback={
          <Show when={props.change.text}>
            <pre>{props.change.text}</pre>
          </Show>
        }
      >
        {(tool) => (
          <>
            <Show
              when={
                tool().description?.trim() !==
                firstSentence(tool().description ?? "")
              }
            >
              <p class="tool-source">Description from the service</p>
              <p class="tool-description">{tool().description}</p>
            </Show>
            <Show when={props.change.changedFields.length}>
              <div class="tool-detail">
                <h4>What changed</h4>
                <ul class="tool-field-changes">
                  <For each={props.change.changedFields}>
                    {(field) => (
                      <li>
                        {field.kind}: <code>{field.name}</code>
                      </li>
                    )}
                  </For>
                </ul>
              </div>
            </Show>
            <Show when={props.change.parameters.length}>
              <details class="tool-inputs">
                <summary>
                  Parameters{" "}
                  <span class="count">{props.change.parameters.length}</span>
                </summary>
                <dl class="tool-parameters">
                  <For each={props.change.parameters}>
                    {(parameter) => (
                      <div>
                        <dt>
                          <code>{parameter.name}</code>
                          <span class="muted">
                            {[
                              parameter.type,
                              parameter.required ? "required" : "optional",
                            ]
                              .filter(Boolean)
                              .join(" · ")}
                          </span>
                        </dt>
                        <Show when={parameter.description}>
                          <dd>{parameter.description}</dd>
                        </Show>
                      </div>
                    )}
                  </For>
                </dl>
              </details>
            </Show>
            <details class="tool-definition">
              <summary>Full definition</summary>
              <pre>{props.change.text || JSON.stringify(tool(), null, 2)}</pre>
            </details>
          </>
        )}
      </Show>
    </div>
  );
}

export function SavedRules() {
  const m = useMonitor(),
    rules = () =>
      Object.entries(m.view()!.config.identities ?? {}).flatMap(
        ([name, identity]) =>
          Object.keys(identity.rules ?? {}).map((id) => [name, id] as const),
      );
  return (
    <div class="resource-list">
      <div class="resource-heading">
        <h2>
          Saved rules <span class="count">{rules().length}</span>
        </h2>
      </div>
      <For
        each={rules()}
        fallback={
          <Empty title="No saved rules yet" icon="rules">
            Choose Allow always on a request to allow matching requests from
            then on.
          </Empty>
        }
      >
        {([name, id]) => {
          const rule = () => m.view()!.config.identities![name].rules![id];
          const connection = () => rule().grants[0]?.connection ?? "";
          return (
            <div class="resource-row">
              <a
                class="resource-link"
                href={
                  owner.isBuiltin(connection())
                    ? href("agents", name)
                    : href("connection", connection())
                }
              >
                <ConnectorIcon connection={connection()} />
                <RuleText rule={rule()} agent={name} id={id}>
                  <small>
                    {name} ·{" "}
                    {[
                      ...new Set(
                        rule().grants.map((grant) => grant.connection),
                      ),
                    ].join(", ")}
                  </small>
                </RuleText>
              </a>
              <RemoveRule agent={name} id={id} />
            </div>
          );
        }}
      </For>
    </div>
  );
}
