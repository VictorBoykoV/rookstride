"use client";
import { useState } from "react";
import routeStyles from "@/components/route-guide.module.css";
import { NetworkScene } from "@/components/network-scene";
import { Out, Icon, Play, Choices } from "./ui";
import Example from "./example";
import { singleVpnCatalog } from "@/lib/gateway-input.mjs";
function Contours({ id = "altitude" }) {
  return (
    <svg
      aria-hidden="true"
      className="contours"
      viewBox="0 0 880 560"
      fill="none"
      stroke={"url(#" + id + ")"}
      strokeWidth=".5"
    >
      <defs>
        <linearGradient id={id} x1="0" y1="0" x2="1" y2="1">
          <stop stopColor="#527996" />
          <stop offset=".42" stopColor="#a6b5c5" />
          <stop offset=".69" stopColor="#d69274" />
          <stop offset="1" stopColor="#ba5447" />
        </linearGradient>
      </defs>
      {Array.from({ length: 39 }, (_, i) => (
        <path
          key={i}
          className={i % 10 === 4 ? "echo" : undefined}
          pathLength="100"
          transform={`translate(474 278) scale(${1 + i * 0.055}) rotate(${-i * 0.72})`}
          d="M-90-58C-26-93-71-176 58-146S136-31 191 43 123 182 54 165 -4 98-130 123-204 19-178-12-124-36-90-58Z"
        />
      ))}
    </svg>
  );
}
function Hero({ mode, setMode, locations }) {
  return (
    <div className="hero" aria-labelledby="home-title" role="region">
      <Contours />
      <div className="wrap split">
        <div className="pitch">
          <h1 id="home-title">
            Run a VPN <br />
            <span>you control.</span>
          </h1>
          <p>
            Rookstride sets up your VPN on a server you rent or links two for{" "}
            <b>Double VPN</b>. You choose the protocols and who can connect.
          </p>
          <span className="source">Free and open source</span>
          <div className="buttons">
            <a href="/#setup-options" className="btn primary">
              Set up my VPN <Icon name="arrow" />
            </a>
            <Out className="btn demo" to="/manage#practice" arrow={false}>
              <Play />
              Try the demo
            </Out>
          </div>
          <div className="profile">
            Have a profile?{" "}
            <a href="/connect">
              Connect a device <Icon name="arrow" />
            </a>
          </div>
        </div>
        <Example mode={mode} setMode={setMode} {...locations} />
      </div>
    </div>
  );
}

const tools = (web) => [
  {
    icon: "browser",
    name: "Web app",
    body: "Install a Single or Double VPN from your browser. Create profiles, manage users and change protocols.",
    links: [
      [web, "Open web app"],
      ["/manage#practice", "Try the demo"],
    ],
  },
  {
    icon: "phone",
    name: "Android app",
    body: "Set up your VPN, connect your phone and choose which apps use it. Double VPN is experimental on Android.",
    links: [
      ["/downloads", "Get the Android app"],
      ["/connect", "Connect a device"],
    ],
  },
  {
    icon: "agent",
    name: "AI assistant (MCP)",
    body: "Connect an assistant using MCP and approve its access. Ask it to check the VPN, add a user or adjust DNS filtering.",
    links: [
      ["/mcp", "Connect an AI assistant"],
      ["/docs/assistant", "Connection guide"],
      ["/agents", "Try the read-only example"],
    ],
  },
];
function Tools({ web }) {
  return (
    <section
      className="wrap tools"
      id="setup-options"
      tabIndex={-1}
      aria-labelledby="tool-title"
    >
      <div className="section-title">
        <h2 id="tool-title">Choose how to set up your VPN</h2>
      </div>
      <div className="three">
        {tools(web).map(({ icon, name, body, links }) => (
          <article className="tool" key={icon}>
            <h3>
              <Icon name={icon} />
              {name}
            </h3>
            <p>{body}</p>
            <div className="tool-actions">
              {links.map(([to, text]) =>
                to.startsWith("/") ? (
                  <a key={to} href={to}>
                    {text}
                    <Icon name="arrow" />
                  </a>
                ) : (
                  <Out key={to} to={to}>
                    {text}
                  </Out>
                ),
              )}
            </div>
          </article>
        ))}
      </div>
      <p className="help">
        Need a server?{" "}
        <a href="/rent-a-server">
          How to rent a server <Icon name="arrow" />
        </a>
      </p>
    </section>
  );
}

function Routes({ initial = "two", page = false }) {
  const [mode, set] = useState(initial);
  const pair = mode === "two";
  return (
    <div className={"routes " + (page ? "detail" : "")}>
      <div className="route-text">
        {!page && <span className="section-label">How it works</span>}
        <h2>{pair ? "Why use two servers?" : "When is one enough?"}</h2>
        {pair ? (
          <>
            <p>
              A data center in your country may be able to reach a server abroad
              even when your home or mobile network can’t.
            </p>
            <p>
              With <b>Double VPN</b>, you can connect to an entry server in your
              country. It passes your traffic to an exit server abroad. Websites
              see the exit server’s address.
            </p>
          </>
        ) : (
          <p>
            If you can reach your rented server directly, <b>Single VPN</b>{" "}
            keeps setup simple. Your device connects to that server and websites
            see its address.
          </p>
        )}
        {page && (
          <p>
            {pair
              ? "Rookstride checks the exit route and DNS before enabling forwarding. Test the connection on your device. Double VPN setup on Android is experimental."
              : "Choose among ten connection methods, check the server identity and approve installation. You can connect from the Android app or use a compatible client on another device."}
          </p>
        )}
        <p className="trade">
          {pair
            ? "You pay for both servers. The extra hop can add delay, and access depends on both networks."
            : "You pay for and maintain one server."}
        </p>
        {page ? (
          <a href="#route-comparison">
            Compare routing, cost and performance <Icon name="arrow" />
          </a>
        ) : (
          <a href={pair ? "/how-it-works" : "/how-it-works?route=single"}>
            Explore how it works <Icon name="arrow" />
          </a>
        )}
      </div>
      <div className="diagram">
        <Choices
          value={mode}
          set={set}
          items={[
            ["single", "Single VPN"],
            ["two", "Double VPN"],
          ]}
          label="Compare routes"
        />
        <div
          className="real-map"
          style={{ "--route-name": routeStyles["route-map"] }}
        >
          <NetworkScene mode={mode} />
        </div>
      </div>
    </div>
  );
}
const controls = [
  [
    "tools",
    "Choose protocols",
    "Pick a protocol for each end of a Double VPN, or one for Single VPN. The full catalog has ten methods. Availability varies by tool.",
  ],
  [
    "guests",
    "Share access",
    "Give a family member a separate profile. Revoke it later and keep your own connection.",
  ],
  [
    "shield",
    "Filter ads and trackers",
    "Use AdGuard Home to block known ad and tracker domains. On supported Double VPN setups it runs at the exit.",
  ],
  [
    "traffic",
    "Check usage",
    "Compare estimated traffic by VPN account. A single account can cover several devices.",
  ],
];
function Controls() {
  return (
    <section className="wrap owners" aria-labelledby="ownership-heading">
      <div className="section-title">
        <h2 id="ownership-heading">What you control</h2>
        <Out to="/manage#practice">Explore the workspace demo</Out>
      </div>
      <div className="capabilities">
        {controls.map(([icon, name, copy]) => (
          <div key={name}>
            <Icon name={icon} />
            <h3>{name}</h3>
            <p>{copy}</p>
          </div>
        ))}
      </div>
    </section>
  );
}
const questions = (web) => [
  [
    "How do I set up my VPN?",
    <>
      <p>
        Start in the{" "}
        <Out to={web} arrow={false}>
          web app
        </Out>
        , use <a href="/downloads">Rookstride for Android</a> or{" "}
        <a href="/mcp">connect an AI assistant using MCP</a>. Pick Single VPN
        for one server. Choose Double VPN if you want your device to reach a
        second server through the first. Double VPN setup on Android is
        experimental.
      </p>
      <p>
        Choose a protocol, enter the server details and compare the server
        fingerprint with the one in your hosting provider’s console. Once you
        approve, Rookstride installs the VPN. Connect on your device and try the
        sites you use. Opening the web app alone won’t route your traffic.
      </p>
      <a href="/how-it-works">
        See both routes <Icon name="arrow" />
      </a>
    </>,
  ],
  [
    "Is Rookstride free? Where can I rent a server?",
    <>
      <p>
        Rookstride is free and open source. Your VPN runs on a virtual private
        server (VPS) in your own hosting account. That’s what “self-hosted”
        means. You pay the host for one server, or two for Double VPN.
      </p>
      <p>
        Choose a provider that accepts your payment method and permits personal
        VPNs. Check the price of a public IPv4 address, included traffic and
        monthly renewals. The example cities above are only illustrations. You
        choose where to rent.
      </p>
      <a href="/rent-a-server">
        Compare server locations and payment options <Icon name="arrow" />
      </a>
    </>,
  ],
  [
    "Which 10 VPN protocols can I use?",
    <>
      <p>
        Rookstride supports ten connection methods. The two VLESS options use
        different transports. The choices available for each server depend on
        your setup tool and version.
      </p>
      <ol className="protocols">
        {Object.entries(singleVpnCatalog).map(([key, { name }]) => (
          <li key={key}>{name.replace(" · ", " / ")}</li>
        ))}
      </ol>
      <p>
        On Android, connect inside Rookstride. If you use another app, match it
        to your profile. For example, use OpenVPN Connect for an .ovpn file or
        an AmneziaWG 3.1 client for an AmneziaWG .conf file.
      </p>
      <p>
        Rookstride for Android opens .rookvpn files. Each file holds the
        settings for one connection using Hysteria 2, Outline, Shadowsocks,
        TrustTunnel or NaïveProxy. Ask the sender which method to select.
      </p>
      <p>
        With Double VPN, your device uses the entry protocol. The other protocol
        connects the servers.
      </p>
      <a href="/connect">
        Find the right app for my file <Icon name="arrow" />
      </a>
    </>,
  ],
  [
    "How do I manage access and check usage?",
    <>
      <p>
        Create a separate VPN account for each person or device. On Android,
        open the installed protocol and choose <b>VPN users</b>. Send only their
        profile privately. Keep your owner file and server login to yourself.
        Remove a guest’s account to revoke their access without disconnecting
        your phone.
      </p>
      <p>
        Check <b>Live usage</b> on the web or <b>Connection statistics</b> on
        Android. For Double VPN, look at the entry server. AmneziaWG counts
        traffic per peer, OpenVPN counts active sessions and VLESS uses Xray
        counters. Supported IKEv2 servers can save history in SQLite with an
        optional collector.
      </p>
      <p>
        Shared accounts combine usage. Reconnecting or restarting a service can
        reset some estimates. For billing, check your host’s records.
      </p>
      <Out to="/manage#practice">Try managing a sample VPN</Out>
    </>,
  ],
  [
    "What does AdGuard Home block?",
    <>
      <p>
        When your device looks up a website address, it sends a DNS request.
        AdGuard Home checks the domain against a filter list. It can stop
        requests to known ad and tracker domains before the content loads. On
        supported Double VPN setups, filtering happens at the exit server.
      </p>
      <p>
        Open <b>Ad blocking</b> and start with Standard. Strong and Strict block
        more domains and can break parts of a site. Ads delivered from the same
        domain as a video or article can still appear. Apps that use their own
        DNS may bypass the filter.
      </p>
      <Out to="/how-it-works">Learn about filtering</Out>
    </>,
  ],
];
function Questions({ web }) {
  return (
    <section className="wrap block faq">
      <h2>Common questions</h2>
      <div className="rows">
        {questions(web).map(([q, answer]) => (
          <details key={q}>
            <summary>{q}</summary>
            {answer}
          </details>
        ))}
      </div>
    </section>
  );
}

export function Home({ web, children }) {
  const [mode, setMode] = useState("two");
  const [entry, setEntry] = useState("Beijing"),
    [exit, setExit] = useState("New York City");
  const locations = {
    entry,
    exit,
    setEntry,
    setExit: (city) => {
      if (city === entry && city !== "Other location") setEntry(exit);
      setExit(city);
    },
  };

  return (
    <>
      <Hero mode={mode} setMode={setMode} locations={locations} />
      <Tools web={web} />
      <section className="route-band" id="how-it-works">
        <div className="wrap">
          {/* Follow the chosen setup. Comparing routes below should never erase a profile in the widget. */}
          <Routes initial={mode} key={mode} />
        </div>
      </section>
      <Controls />
      <div className="faq-band">
        <Questions web={web} />
      </div>
      <section className="wrap meet" aria-labelledby="story-title">
        <div>
          <h2 id="story-title">Meet Rook</h2>
          <p>
            We want more people to reach the open internet on their own terms.
            Rook, our red traveling companion, carries that idea across the
            mountains of Persia.
          </p>
          <Out to="/comics#rook-origin">Read the story</Out>
        </div>
        {children}
      </section>
    </>
  );
}

export function How({ initial = "two" }) {
  return (
    <section className="wrap deep">
      <h1>How it works</h1>
      <Routes initial={initial} page />
      <section className="process">
        <h2>From server to connection</h2>
        <ol>
          {[
            [
              "Choose your route",
              "Start with a fresh Ubuntu server for Single VPN or two for Double VPN. Pick the protocol for each role in your setup tool.",
            ],
            [
              "Approve installation",
              "Check each server’s identity against your hosting provider’s record. After approval Rookstride runs the installation.",
            ],
            [
              "Connect a device",
              "Use the saved connection on Android or import a compatible device profile. For Double VPN, use the entry profile. Check the sites you need on your device.",
            ],
          ].map(([title, text]) => (
            <li key={title}>
              <h3>{title}</h3>
              <p>{text}</p>
            </li>
          ))}
        </ol>
        <div className="buttons">
          <a href="/#setup-options" className="btn primary">
            Set up my VPN <Icon name="arrow" />
          </a>
          <a href="/connect">
            Connect a device <Icon name="arrow" />
          </a>
        </div>
      </section>
    </section>
  );
}
