import { createPortal } from "react-dom";
import { useRef, useState, useEffect, useMemo } from "react";
import { singleVpnCatalog } from "@/lib/gateway-input.mjs";
import { Icon } from "./ui";

export const people = [
  { id: "laptop", name: "My laptop", icon: "laptop" },
  { id: "mia", name: "Mia", icon: "guests" },
  { id: "alex", name: "Alex", icon: "guests" },
];
const device = { id: "device", name: "Your device", icon: "laptop" };

function sample(person, { entry, exit, pair, first, last }) {
  const method = singleVpnCatalog[pair ? first : last];
  const filename = person.id + "-sample." + method.extension;
  const rows = [
    ["Profile", person.name],
    ["Route", pair ? "Double VPN" : "Single VPN"],
    ...(pair ? [["Entry", entry + " via " + method.name]] : []),
    [pair ? "Exit" : "Server", exit + " via " + singleVpnCatalog[last].name],
    ["Sample file", filename],
  ];
  // A commented illustration or inert JSON, never a loadable connection.
  const warning = "Rookstride sample only. This file cannot connect.";
  const summary = rows.map(([key, value]) => key + " – " + value);
  const formats = {
    conf: [
      "[Interface]",
      "Device settings omitted",
      "",
      "[Peer]",
      "Server and keys omitted",
    ],
    ovpn: ["client", "dev tun", "Server, certificates and keys omitted"],
    txt: ["VLESS connection link omitted"],
  };
  const text = formats[method.extension]
    ? [warning, ...summary, "", ...formats[method.extension]]
        .map((line) => (line ? "# " + line : "#"))
        .join("\n")
    : JSON.stringify(
        {
          exampleOnly: true,
          notice: warning,
          summary: Object.fromEntries(rows),
        },
        null,
        2,
      );
  return {
    rows,
    text,
    file: new File([text], filename, { type: "text/plain" }),
  };
}

function shareMode(file, text) {
  try {
    if (!navigator.share || !window.isSecureContext) return "copy";
    if (navigator.canShare?.({ files: [file] })) return "file";
    if (!navigator.canShare || navigator.canShare({ text })) return "text";
  } catch {
    /* The browser rejected this payload. */
  }
  return "copy";
}

function Details({ person, setup, close }) {
  const popup = useRef(null),
    copyField = useRef(null);
  const [status, setStatus] = useState("");
  const [preview, showPreview] = useState(false);
  const [fallback, showFallback] = useState(false);
  const { rows, text, file } = useMemo(
    () => sample(person, setup),
    [person, setup],
  );
  const [mode, setMode] = useState(() => shareMode(file, text));
  useEffect(() => {
    const dialog = popup.current;
    dialog.showModal();
    return () => {
      if (dialog.open) dialog.close();
    };
  }, []);
  function download() {
    const href = URL.createObjectURL(file);
    const link = document.createElement("a");
    link.href = href;
    link.download = file.name;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(href), 30000);
    setStatus("Requested download of " + file.name);
  }
  async function send() {
    setStatus("");
    try {
      await navigator.share(mode === "file" ? { files: [file] } : { text });
      setStatus("Share sheet closed.");
    } catch (error) {
      if (error.name === "AbortError") setStatus("Sharing canceled.");
      else {
        setMode("copy");
        setStatus(
          "Sharing is unavailable here. You can copy the sample or download it.",
        );
      }
    }
  }
  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setStatus("Sample text copied.");
    } catch {
      showFallback(true);
      setStatus("Select the sample text and use your device’s Copy command.");
      requestAnimationFrame(() => {
        copyField.current?.focus();
        copyField.current?.select();
      });
    }
  }
  return (
    <dialog
      className="sample-dialog"
      aria-labelledby="sample-title"
      ref={popup}
      onClose={close}
      onClick={(event) => {
        if (event.target === popup.current) popup.current.close();
      }}
    >
      <div className="sheet">
        <div className="sheet-head">
          <strong>Rookstride</strong>
          <button
            aria-label="Close details"
            onClick={() => popup.current.close()}
          >
            <Icon name="x" />
          </button>
        </div>
        <h2 id="sample-title">Connection details</h2>
        <dl>
          {rows.map(([label, value]) => (
            <div key={label}>
              <dt>{label}</dt>
              <dd>{value}</dd>
            </div>
          ))}
        </dl>
        <p className="sheet-note">
          {setup.pair && "Your device uses the entry protocol. "}This sample has
          no credentials and can’t connect. Share real profiles privately.
        </p>
        <div className="sheet-actions">
          <button
            className="btn outline preview-file"
            aria-expanded={preview}
            aria-controls="file-sample"
            onClick={() => showPreview(!preview)}
          >
            <Icon name="license" />
            {preview ? "Hide" : "Preview"}
          </button>
          <button className="btn dark" onClick={download}>
            <Icon name="download" />
            Download
          </button>
          <button
            className="btn outline"
            onClick={mode === "copy" ? copy : send}
          >
            {mode === "copy" ? (
              <Icon name="copy" />
            ) : (
              <svg
                aria-hidden="true"
                stroke="currentColor"
                strokeLinecap="round"
                strokeLinejoin="round"
                fill="none"
                viewBox="0 0 24 24"
                strokeWidth="1.65"
              >
                <path d="M12 15V2m-5 5 5-5 5 5M6 10H4v11h16V10h-2" />
              </svg>
            )}
            {mode === "copy"
              ? "Copy text"
              : mode === "text"
                ? "Share text"
                : "Share file"}
          </button>
        </div>
        {mode === "copy" && (
          <p className="share-note">
            This browser can’t open a share sheet here. Copy the text or send
            the downloaded file.
          </p>
        )}
        {mode === "text" && (
          <p className="share-note">
            This browser can share the sample as text. Download it to send the
            file.
          </p>
        )}
        <pre id="file-sample" tabIndex={0} hidden={!preview}>
          {text}
        </pre>
        {fallback && (
          <div className="fallback">
            <label>
              Sample text
              <textarea ref={copyField} value={text} rows="4" readOnly />
            </label>
          </div>
        )}
        <div className="send-result" role="status">
          {status}
        </div>
      </div>
    </dialog>
  );
}
export default function Profiles({
  active,
  toggle,
  update,
  setup,
  selected,
  select,
}) {
  const method = singleVpnCatalog[setup.pair ? setup.first : setup.last];
  return (
    <div className="people">
      <div className="profile-heading">
        <strong>Connection profiles</strong>
        <span className="count">
          {active.length + 1} {active.length ? "profiles" : "profile"}
        </span>
      </div>
      {[device, ...active.map((id) => people.find((p) => p.id === id))].map(
        (person) => {
          const { id, name, icon } = person;
          return (
            <div className={id === "device" ? "owner" : "person"} key={id}>
              <Icon name={icon} />
              <div>
                <strong>{name}</strong>
                {id === "device" ? (
                  <span>
                    <i />
                    {setup.exit === "Other location"
                      ? "Connected to your VPN"
                      : "Connected via " + setup.exit}
                  </span>
                ) : (
                  <span>
                    {id}-sample.{method.extension}
                  </span>
                )}
              </div>
              <button
                className="details-btn"
                aria-label={`Details for ${name}`}
                onClick={() => select(person)}
              >
                Details
              </button>
              {id !== "device" && (
                <button
                  aria-label={`Revoke ${name}`}
                  onClick={() => toggle(id)}
                >
                  Revoke
                </button>
              )}
            </div>
          );
        },
      )}
      {active.length < people.length && (
        <div className="invite">
          <strong>Add access</strong>
          {people
            .filter((person) => !active.includes(person.id))
            .map((p) => (
              <button
                key={p.id}
                aria-label={`Give access to ${p.name}`}
                onClick={() => toggle(p.id)}
              >
                <span>+</span> {p.name}
              </button>
            ))}
        </div>
      )}
      <p role="status" className="outcome">
        {update ||
          "Add a device or guest, then open Details to see their profile."}
      </p>
      {selected &&
        createPortal(
          <div className="dialog-host">
            <div className="dialog-width">
              <Details
                person={selected}
                setup={setup}
                close={() => select(null)}
              />
            </div>
          </div>,
          document.getElementById("reader-dialog"),
        )}
    </div>
  );
}
