"use client";
import { useRef, useState } from "react";
import { connectionGuide } from "@/i18n/en/connect";
import { singleVpnCatalog } from "@/lib/gateway-input.mjs";
import { Out, Choices, Icon } from "./ui";

// Keep the published platform guides tied to the corresponding catalog IDs.
// The shared guide puts TCP and XHTTP next to each other after OpenVPN.
const guideOrder = [
  "ikev2",
  "awg",
  "openvpn",
  "xray",
  "xhttp",
  "hysteria2",
  "outline",
  "shadowsocks",
  "trusttunnel",
  "naive",
];
const methods = [
  "awg",
  "openvpn",
  "ikev2",
  "xray",
  "xhttp",
  "hysteria2",
  "outline",
  "shadowsocks",
  "trusttunnel",
  "naive",
];
const labels = {
  xray: "VLESS TCP",
  xhttp: "VLESS XHTTP",
  outline: "Outline",
  shadowsocks: "Shadowsocks",
  trusttunnel: "TrustTunnel",
  naive: "NaïveProxy",
};
const label = (id) => labels[id] || singleVpnCatalog[id].name;
const signIn = new Set([
  "ikev2",
  "openvpn",
  "hysteria2",
  "trusttunnel",
  "naive",
]);
function format(id, android) {
  if (id === "ikev2" && !android) return "sign-in details";
  const extension = singleVpnCatalog[id].extension;
  if (extension === "txt" && !android) return "link or .txt";
  return "." + extension;
}

function RookFiles({ android, device }) {
  return (
    <>
      <h3>Rookstride files</h3>
      <dl className="file-key">
        <dt>
          .rookvpn <span>One connection</span>
        </dt>
        <dd>
          {android
            ? "Choose the method named by the sender above. Hysteria 2, Outline, Shadowsocks, TrustTunnel and NaïveProxy share this extension."
            : "Rookstride currently imports it on Android only. Ask the sender which method the file uses, then choose that method above to see what to request for " +
              device.title +
              "."}
        </dd>
        <dt>
          .rookbundle <span>Several connections</span>
        </dt>
        <dd>
          {android ? (
            <>
              In Rookstride, choose <b>I received a VPN file</b> →{" "}
              <b>Rookstride connection collection</b>. Open the file, review the
              connections and choose the one to use.
            </>
          ) : (
            "Open the collection in Rookstride for Android or request one compatible profile for " +
            device.title +
            "."
          )}
        </dd>
        <dt>
          .rookaccess <span>Owner access</span>
        </dt>
        <dd>
          Keep this file private. It opens the server workspace and can grant
          control of the VPN.{" "}
          {android && (
            <>
              In Rookstride, select <b>Servers → Open owner access</b>.{" "}
            </>
          )}
          For a guest device, share a connection profile instead.
          <Out to="/docs/owner-access">About owner access</Out>
        </dd>
      </dl>
    </>
  );
}

function AndroidGuide({ id }) {
  const method = singleVpnCatalog[id];
  const file = format(id, true);
  return (
    <>
      <h3>{label(id)} on Android</h3>
      <p>
        Use Rookstride to open your <b>{file}</b> file.{" "}
        {id === "awg" &&
          "Check that it is an AmneziaWG 3.1 profile. Other apps also use .conf."}
        {method.extension === "txt" && (
          <>
            Use the complete <b>vless://</b> link saved as plain text. Check
            that the transport is {id === "xray" ? "TCP with Vision" : "XHTTP"}.
          </>
        )}
        {method.extension === "rookvpn" &&
          "Check the method with the sender. Five methods share this extension."}
      </p>
      <ol>
        <li>
          Open <b>VPNs → Add VPN</b> and choose <b>I received a VPN file</b>. On
          the welcome screen, choose the file option directly.
        </li>
        <li>
          Under <b>Import a connection file</b>, choose <b>{method.name}</b> and
          select your {file} file.{" "}
          {id === "ikev2" && "Complete the built-in strongSwan import."}
        </li>
        <li>
          Enter your VPN credentials if asked. Tap <b>Connect</b> and approve
          Android’s VPN request.
        </li>
      </ol>
      {signIn.has(id) && (
        <details className="sign-in">
          <summary>Have a username and password?</summary>
          <p>
            If your VPN supports password sign-in, select{" "}
            <b>Username and password</b> on the same screen. Choose {label(id)},
            enter the VPN address and your VPN user credentials, then tap{" "}
            <b>Save VPN</b> and connect.
          </p>
        </details>
      )}
    </>
  );
}
// These are questions for the owner. The current export only produces
// a .rookvpn file for these methods, even when another client exists.
const request = {
  hysteria2: "a Hysteria 2 profile and the name of an app that can open it",
  outline: "an access key for the Outline app",
  shadowsocks:
    "a Shadowsocks profile for this server’s WebSocket setup and the name of a compatible app",
  trusttunnel: "a setup link or QR code for the TrustTunnel app",
  naive: "a NaïveProxy configuration and the name of a compatible app",
};
function Instructions({ id, device, showAndroid }) {
  const android = device.id === "android";
  if (id === "files") return <RookFiles {...{ android, device }} />;
  if (android) return <AndroidGuide id={id} />;
  if (singleVpnCatalog[id].extension === "rookvpn")
    return (
      <>
        <h3>
          {label(id)} on {device.title}
        </h3>
        <p>
          Your <b>.rookvpn</b> file contains {label(id)} settings. Rookstride
          currently opens this file on Android only.
        </p>
        <p>
          <b>For {device.title},</b> ask the VPN owner if they can provide{" "}
          {request[id]}.
        </p>
        <p>If they can’t, ask which other connections work on your device.</p>
        <button type="button" className="guide-action" onClick={showAndroid}>
          Show Android steps <Icon name="arrow" />
        </button>
      </>
    );
  const method = device.methods[guideOrder.indexOf(id)];
  return (
    <>
      <h3>{method.title}</h3>
      <p>{method.input}</p>
      {id === "ikev2" && (
        <p>
          Use a server identity covered by a certificate your device trusts. A
          .sswan file is for Android.
        </p>
      )}
      <ol>
        {method.steps.map((step) => (
          <li key={step}>{step}</li>
        ))}
      </ol>
      {method.links.map(({ label, href }) => (
        <Out key={href} to={href}>
          {label}
        </Out>
      ))}
    </>
  );
}
const devices = connectionGuide.devices;
export default function Devices({ desired = "android" }) {
  const [platform, change] = useState(
    devices.some((d) => d.id === desired) ? desired : "android",
  );
  const device = devices.find((d) => d.id === platform);
  const [id, select] = useState("awg");
  const guide = useRef(null);
  function pickDevice(next) {
    change(next);
    const url = new URL(location.href);
    if (next === "android") url.searchParams.delete("device");
    else url.searchParams.set("device", next);
    history.replaceState(null, "", url);
  }
  function showAndroid() {
    pickDevice("android");
    requestAnimationFrame(() => {
      guide.current?.focus({ preventScroll: true });
      guide.current?.scrollIntoView({ block: "nearest" });
    });
  }
  const android = platform === "android";
  return (
    <section className="wrap block sub devices">
      <h1>Connect a device</h1>
      <Choices
        label="Device"
        items={devices.map((d) => [d.id, d.title])}
        value={platform}
        set={pickDevice}
      />
      {android && (
        <div className="appstrip">
          <strong>
            <Icon name="phone" />
            Rookstride for Android
          </strong>
          <Out to="/downloads">Get the app</Out>
        </div>
      )}
      <noscript>
        <nav aria-label="Device guides">
          {devices.map((d) => (
            <a
              key={d.id}
              href={d.id === "android" ? "/connect" : "/connect?device=" + d.id}
            >
              {d.title}{" "}
            </a>
          ))}
        </nav>
        {methods.map((method) => (
          <section key={method}>
            <h2>{label(method)}</h2>
            <Instructions
              id={method}
              device={device}
              showAndroid={showAndroid}
            />
          </section>
        ))}
      </noscript>
      <div className="lookup" id="methods">
        <div>
          <h2>What did you receive?</h2>
          <div
            className="files"
            role="group"
            aria-label="Connection method or Rookstride file"
          >
            {methods.map((key) => (
              <button
                key={key}
                data-method={key}
                aria-pressed={id === key}
                aria-controls="device-steps"
                onClick={() => select(key)}
              >
                {label(key)} <span>({format(key, android)})</span>
              </button>
            ))}
            <button
              className="rook-files"
              aria-pressed={id === "files"}
              aria-controls="device-steps"
              onClick={() => select("files")}
            >
              Rookstride files <span>(.rookvpn, .rookbundle, .rookaccess)</span>
            </button>
          </div>
        </div>
        <div
          className="guide"
          ref={guide}
          tabIndex={-1}
          aria-live="polite"
          id="device-steps"
        >
          <Instructions key={platform + id} {...{ id, device, showAndroid }} />
        </div>
      </div>
      <p className="privacy">
        <Icon name="shield" />
        Keep profiles and sign-in details private. For Double VPN, use the entry
        server’s profile.
      </p>
    </section>
  );
}
