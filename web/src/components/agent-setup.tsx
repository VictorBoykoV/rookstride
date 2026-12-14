"use client";
import { useMessages } from "@/i18n/client";
import { formatMessage } from "@/i18n/format";
import { RichMessage } from "@/i18n/rich-message";
import { useRef, useState } from "react";
import { Icon } from "./icons";

export type Host = "Codex" | "Claude Code" | "Cursor" | "Gemini CLI" | "Antigravity";
const displayName = (host: Host) => host === "Cursor" ? "Grok Build (Cursor)" : host;
const hosts: Host[] = ["Codex", "Claude Code", "Cursor", "Gemini CLI", "Antigravity"];
const slugs = {
  Codex: "codex",
  "Claude Code": "claude",
  Cursor: "cursor",
  "Gemini CLI": "gemini",
  Antigravity: "antigravity",
} as const satisfies Record<Host, string>;
const clients: Record<Host, { file: string; url: string; icon?: string; install?: string }> = {
  Codex: {
    file: "~/.codex/config.toml",
    url: "https://developers.openai.com/codex/mcp",
    icon: "codex.webp",
    install: "https://developers.openai.com/codex/cli/",
  },
  "Claude Code": {
    file: ".mcp.json",
    url: "https://code.claude.com/docs/en/mcp",
    icon: "claude-code.webp",
    install: "https://code.claude.com/docs/en/quickstart",
  },
  Cursor: {
    file: ".cursor/mcp.json",
    url: "https://cursor.com/docs/mcp",
    icon: "cursor-cube.svg",
  },
  "Gemini CLI": {
    file: ".gemini/settings.json",
    url: "https://geminicli.com/docs/tools/mcp-server/",
    icon: "gemini-cli.svg",
    install: "https://geminicli.com/docs/get-started/installation/",
  },
  Antigravity: {
    file: "mcp_config.json",
    url: "https://antigravity.google/docs/mcp/?tab=ide",
  },
};
type OperatorMode = "single" | "pair";
type OperatorPaths = { nodePath: string; runnerPath: string };
const targetSettings = {
  single: {
    name: "rookstride-operator",
    variable: "ROOKSTRIDE_MCP_TARGET_FILE",
    path: "ABSOLUTE_PATH_TO_PRIVATE_TARGET_JSON",
  },
  pair: {
    name: "rookstride-pair-operator",
    variable: "ROOKSTRIDE_MCP_PAIR_TARGET_FILE",
    path: "ABSOLUTE_PATH_TO_PRIVATE_PAIR_TARGETS_JSON",
  },
};

function operatorSettings(host: Host, operator: OperatorPaths, mode: OperatorMode) {
  const { name, variable, path } = targetSettings[mode];
  const args = [operator.runnerPath];
  const env = { [variable]: path };
  if (host === "Codex") {
    return [
      `[mcp_servers.${name}]`,
      `command = ${JSON.stringify(operator.nodePath)}`,
      `args = ${JSON.stringify(args)}`,
      "",
      `[mcp_servers.${name}.env]`,
      `${variable} = ${JSON.stringify(path)}`,
    ].join("\n");
  }
  const settings = { ...(host === "Claude Code" && { type: "stdio" }), command: operator.nodePath, args, env };
  return JSON.stringify({ mcpServers: { [name]: settings } }, null, 2);
}

function previewSettings(host: Host, url: string) {
  // The URL comes from the reader deployment and can also point to a local preview.
  const argument = /^[A-Za-z0-9:/._-]+$/.test(url) ? url : "'" + url.replaceAll("'", "'\\''") + "'";
  if (host === "Codex") return `codex mcp add rookstride-preview --url ${argument}`;
  if (host === "Claude Code") return `claude mcp add --scope local --transport http rookstride-preview ${argument}`;
  if (host === "Gemini CLI") return `gemini mcp add --scope project --transport http rookstride-preview ${argument}`;
  const entry = host === "Antigravity" ? { serverUrl: url } : { url };
  return JSON.stringify({ mcpServers: { "rookstride-preview": entry } }, null, 2);
}

function CopyBlock({ label, value, action, onCopy }: {
  label: string; value: string; action: string; onCopy: () => void;
}) {
  return (
    <div className="code-block">
      <div className="code-toolbar">
        <span>{label}</span>
        <button type="button" className="copy-button" onClick={onCopy}>
          <Icon name="copy" />{action}
        </button>
      </div>
      <pre dir="ltr" tabIndex={0} aria-label={label}><code>{value}</code></pre>
    </div>
  );
}

export function PublicExampleAddress({ url }: { url: string }) {
  const copy = useMessages("site").assistant;
  const [notice, setNotice] = useState("");
  async function copyAddress() {
    try {
      await navigator.clipboard.writeText(url);
      setNotice(copy.copiedUrl);
    } catch {
      setNotice(copy.copyFailed);
    }
  }
  return (
    <div className="guide-address">
      <Icon name="agent" aria-hidden="true" />
      <strong>{copy.publicUrl}</strong>
      <a dir="ltr" href={url}>{url}</a>
      <button type="button" className="copy-button" onClick={copyAddress}>
        <Icon name="copy" />{copy.copyUrl}
      </button>
      <span role="status">{notice}</span>
    </div>
  );
}

export function AgentSetup({
  operator = { nodePath: "ABSOLUTE_PATH_TO_NODE_24", runnerPath: "ABSOLUTE_PATH_TO_MCP_GATEWAY_SCRIPT" },
  previewUrl = "https://rookstride.com/mcp",
  initialHost = "Codex",
}: {
  operator?: OperatorPaths;
  previewUrl?: string;
  initialHost?: Host;
}) {
  const copy = useMessages("site").assistant;
  const [host, setHost] = useState<Host>(initialHost);
  const [mode, setMode] = useState<OperatorMode>("single");
  const [feedback, setFeedback] = useState("");
  const instructions = useRef<HTMLHeadingElement>(null);
  const feedbackVersion = useRef(0);
  const task = mode === "single" ? copy.singleTask : copy.pairTask;
  const config = operatorSettings(host, operator, mode);
  const example = previewSettings(host, previewUrl);
  const terminal = host === "Codex" || host === "Claude Code" || host === "Gemini CLI";
  const slug = slugs[host];
  function clearFeedback() {
    feedbackVersion.current++;
    setFeedback("");
  }
  function choose(name: Host) {
    clearFeedback();
    setHost(name);
    const url = new URL(location.href);
    url.searchParams.set("client", slugs[name]);
    history.replaceState(null, "", url);
    requestAnimationFrame(() => instructions.current?.focus());
  }
  async function copyText(text: string, success: string) {
    const version = ++feedbackVersion.current;
    try {
      await navigator.clipboard.writeText(text);
      if (version === feedbackVersion.current) setFeedback(success);
    } catch {
      if (version === feedbackVersion.current) setFeedback(copy.copyFailed);
    }
  }
  return (
    <div className="agent-setup" id="assistant-setup">
      <div className="assistant-picker">
        <h2>{copy.choose}</h2>
        <p>{copy.lead}</p>
        <div className="assistant-buttons">
          {hosts.map((name) => (
            <button
              type="button"
              key={name}
              aria-label={formatMessage(copy.show, { host: displayName(name) })}
              aria-pressed={host === name}
              onClick={() => choose(name)}
            >
              <span className="assistant-symbol" aria-hidden="true">
                {clients[name].icon
                  ? <img src={`/brand/assistants/${clients[name].icon}`} width="32" height="32" alt="" />
                  : <Icon name="agent" width="28" height="28" />}
              </span>
              <strong>{displayName(name)}</strong>
              <span>
                {copy.steps}
                <Icon name="arrow" />
              </span>
            </button>
          ))}
        </div>
      </div>
      <div className="agent-instructions">
        <h2 ref={instructions} tabIndex={-1}>
          {formatMessage(copy.connect, { host: displayName(host) })}
        </h2>
        <ol className="connection-steps">
          <li>
            {copy.previewLead[slug]}
            <CopyBlock label={terminal ? copy.terminal : copy.previewConfig} value={example}
              action={terminal ? copy.copyCommand : copy.copyConfig}
              onCopy={() => copyText(example, copy.previewCopied)} />
          </li>
          <li>{copy.previewCheck[slug]}</li>
        </ol>
        {clients[host].install && (
          <details className="agent-terminal-help">
            <summary>{copy.terminalMissing}</summary>
            <a className="text-link" href={clients[host].install} target="_blank" rel="noreferrer">
              {formatMessage(copy.installGuide, { host: displayName(host) })}<Icon name="external" />
            </a>
          </details>
        )}
        <section className="agent-task">
          <h3>{copy.previewTaskHeading}</h3>
          <blockquote className="prepared-task">{copy.previewTask}</blockquote>
          <button type="button" className="copy-button" onClick={() => copyText(copy.previewTask, copy.previewTaskCopied)}>
            <Icon name="copy" />{copy.previewTaskCopy}
          </button>
          <p>{copy.previewExpected}</p>
        </section>
        <p className="agent-help">
          <a href={clients[host].url} target="_blank" rel="noreferrer">
            {formatMessage(copy.docs, { host: displayName(host) })}
            <Icon name="external" />
          </a>
        </p>
        {/* A direct link to the paragraph can open this disclosure before React hydrates. */}
        <details className="agent-preview" suppressHydrationWarning>
          <summary>{copy.advancedTitle}</summary>
          <p id="local-operator">{copy.localScope}</p>
          <fieldset className="agent-scope">
            <legend>{copy.selectMode}</legend>
            {(["single", "pair"] as const).map((choice) => (
              <label key={choice}>
                <input
                  type="radio"
                  name="agent-mode"
                  checked={mode === choice}
                  onChange={() => {
                    clearFeedback();
                    setMode(choice);
                  }}
                />
                {choice === "single" ? copy.single : copy.pair}
              </label>
            ))}
          </fieldset>
          <ol className="connection-steps">
            <li>
              <RichMessage
                text={copy.prepare}
                values={{
                  guide: (
                    <a
                      className="text-link"
                      href="https://github.com/VictorBoykoV/rookstride/blob/main/web/README.md#operate-one-real-vps-with-a-local-assistant"
                    >
                      {copy.operatorGuide}
                    </a>
                  ),
                }}
              />
            </li>
            <li>
              <RichMessage
                text={copy.open}
                values={{
                  host: displayName(host),
                  file: (
                    <bdi dir="ltr" className="config-location">
                      {clients[host].file}
                    </bdi>
                  ),
                }}
              />
            </li>
            <li>{copy.merge}</li>
            <li>{copy.reload}</li>
          </ol>
          <CopyBlock label={formatMessage(copy.settings, { host: displayName(host) })} value={config} action={copy.copySettings}
            onCopy={() => copyText(config, formatMessage(copy.settingsCopied, { host: displayName(host) }))} />
          <section className="agent-task">
            <h3>{copy.taskHeading}</h3>
            <p className="prepared-task" tabIndex={0}>
              {task}
            </p>
            <button
              type="button"
              className="copy-button"
              onClick={() => copyText(task, copy.taskCopied)}
            >
              <Icon name="copy" />
              {copy.copyTask}
            </button>
            {host === "Codex" && (
              <div className="draft-launch">
                <a
                  className="button secondary"
                  href={`codex://new?prompt=${encodeURIComponent(task)}`}
                >
                  {copy.draft}
                  <Icon name="external" />
                </a>
                <p>{copy.draftHelp}</p>
              </div>
            )}
          </section>
        </details>
        <p className="config-feedback" role="status" aria-live="polite">{feedback}</p>
      </div>
    </div>
  );
}
