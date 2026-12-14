"use client";
import { Evidence } from "./evidence";
import { useEffect, useRef, useState } from "react";
import { Icon, Out } from "./ui";
import {
  markets,
  providers,
  snapshot,
  forMarkets,
  bankCards,
  bankAliases,
  filterName,
  orderMatches,
} from "./providers.mjs";
const rook = "/brand/rook-map.svg";

const fields = {
  methods: "Payment methods",
  countries: "Server countries",
};
const values = (key) =>
  [...new Set(providers.flatMap((row) => row[key]))].sort((a, b) =>
    a.localeCompare(b, "en"),
  );
const options = {
  methods: [
    bankCards,
    ...values("methods").filter((name) => filterName(name) !== bankCards),
  ],
  countries: values("countries"),
};
const shortcuts = [
  ["Mir", "Netherlands"],
  ["Shetab", "Germany"],
  ["Crypto", "United States"],
  ["Alipay", "Spain"],
];
const initial = { methods: [], countries: [] };
const batch = 10;
function includes(value, query) {
  return value.toLowerCase().includes(query.trim().toLowerCase());
}
function choicesFor(key, query) {
  return options[key].filter(
    (option) =>
      includes(option, query) ||
      (option === bankCards &&
        bankAliases.some((alias) => includes(alias, query))) ||
      (key === "countries" &&
        includes(
          {
            "United States": "US USA America",
            "United Kingdom": "UK Britain",
            Türkiye: "Turkey",
          }[option] || "",
          query,
        )),
  );
}
function Search({ label, query, set }) {
  return (
    <label className="host-search">
      <svg
        aria-hidden="true"
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
      >
        <circle cx="10.5" cy="10.5" r="7" />
        <path d="M16 16L21 21" />
      </svg>
      <input
        type="search"
        autoComplete="off"
        placeholder={label}
        aria-label={label}
        value={query}
        onChange={(e) => set(e.target.value)}
      />
    </label>
  );
}

const suggested = {
  methods: [bankCards, "PayPal", "Crypto", "Mir", "Alipay"],
  countries: ["United States", "Germany", "Netherlands", "Finland", "Japan"],
};
const localChoices = {
  "United States": [
    ["Crypto", "United States"],
    ["PayPal", "Germany"],
  ],
  Russia: [
    ["Mir", "Netherlands"],
    ["SBP", "Germany"],
  ],
  Iran: [
    ["Shetab", "Germany"],
    ["Shetab", "Finland"],
  ],
  China: [
    ["Alipay", "Spain"],
    ["UnionPay", "United States"],
  ],
  "Saudi Arabia": [
    ["mada", "Germany"],
    [bankCards, "Saudi Arabia"],
  ],
  "United Arab Emirates": [
    [bankCards, "United Arab Emirates"],
    ["PayPal", "United States"],
  ],
  Egypt: [
    ["InstaPay", "United Kingdom"],
    [bankCards, "Egypt"],
  ],
};
const toggle = (items, value) =>
  items.includes(value) ? items.filter((v) => v !== value) : [...items, value];
const shortName = (name) =>
  ({
    "United Arab Emirates": "UAE",
    "United States": "US",
    "United Kingdom": "UK",
  })[name] || name;
const featuredCountries = ["", "United States", "China", "Iran", "Russia"];
const extraCountries = [
  "United Arab Emirates",
  ...markets
    .map((m) => m.name)
    .filter(
      (name) =>
        !featuredCountries.includes(name) && name !== "United Arab Emirates",
    ),
];
function FilterGroup({ field, picks, change }) {
  const [query, search] = useState("");
  const [expanded, show] = useState(false);
  const more = useRef(null);
  const popular = [...new Set([...suggested[field], ...picks])];
  const visible = expanded ? choicesFor(field, query) : popular;
  function collapse() {
    show(false);
    search("");
    requestAnimationFrame(() => more.current?.focus({ preventScroll: true }));
  }
  return (
    <fieldset
      className="filter-group"
      onKeyDown={(e) => {
        if (expanded && e.key === "Escape") {
          e.preventDefault();
          e.stopPropagation();
          collapse();
        }
      }}
    >
      <legend>{fields[field]}</legend>
      {expanded && (
        <Search
          label={
            field === "countries"
              ? "Find a server country"
              : "Find a payment method"
          }
          query={query}
          set={search}
        />
      )}
      <div className="host-options" key={query} data-expanded={expanded}>
        {visible.map((name) => (
          <label
            key={name}
            className={name === bankCards ? "bank-option" : undefined}
          >
            <input
              type="checkbox"
              checked={picks.includes(name)}
              onChange={() => change(toggle(picks, name))}
            />
            <span>
              {name}
              {name === bankCards && <small>Visa, Mastercard, Amex</small>}
            </span>
          </label>
        ))}
        {!visible.length && <p>No matching options.</p>}
      </div>
      <button
        className="expand-filter"
        ref={more}
        aria-expanded={expanded}
        onClick={(e) => {
          if (expanded) collapse();
          else {
            const parent = e.currentTarget.closest("fieldset");
            show(true);
            requestAnimationFrame(() =>
              parent
                .querySelector("input[type=search]")
                .focus({ preventScroll: true }),
            );
          }
        }}
      >
        {expanded
          ? "Show fewer"
          : "All " +
            options[field].length +
            " " +
            (field === "methods" ? "methods" : "countries")}
        <svg viewBox="0 0 16 16" aria-hidden="true">
          <path
            d="M3 6L8 11L13 6"
            fill="none"
            stroke="currentColor"
            strokeWidth="1.65"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      </button>
    </fieldset>
  );
}
function ListValues({ items, selected, fallback, full }) {
  const [more, open] = useState(full);
  const match = (value) => selected.includes(filterName(value));
  const sorted = [...items].sort((a, b) => Number(match(b)) - Number(match(a)));
  const shown = more
    ? sorted
    : sorted.slice(0, Math.max(4, items.filter(match).length));
  return (
    <span>
      {!items.length && fallback}
      {shown.map((value, i) => (
        <span key={value}>
          {i ? ", " : ""}
          {match(value) ? <b>{value}</b> : value}
        </span>
      ))}
      {!full && (more || items.length > shown.length) && (
        <button
          className="expand-values"
          aria-expanded={more}
          onClick={() => open(!more)}
        >
          {more ? "Show less" : "+" + (items.length - shown.length) + " more"}
        </button>
      )}
    </span>
  );
}
function Listing({ row, filters, full = false }) {
  const { company, plan, billing, note, terms, regionalLink, direct } = row;
  return (
    <li tabIndex={-1}>
      <div className="host-name">
        <h3>{company}</h3>
        {!row.countries.length ? (
          <span>Location unlisted</span>
        ) : (
          row.evidenceLabel && <span>{row.evidenceLabel}</span>
        )}
      </div>
      <dl>
        {["methods", "countries"].map((field) => (
          <div key={field}>
            <dt>
              {field === "methods"
                ? row.methods.length
                  ? row.evidenceLabel
                    ? "Host lists"
                    : "Pay with"
                  : "Billing"
                : "Servers"}
            </dt>
            <dd>
              <ListValues
                full={full}
                items={row[field]}
                selected={filters[field]}
                fallback={
                  field === "countries"
                    ? "No VPS country listed"
                    : "Local prices"
                }
              />
            </dd>
          </div>
        ))}
      </dl>
      {note && <p className="host-note">{note}</p>}
      <Evidence row={row} selected={filters.countries} />
      <div className="host-links">
        <Out to={plan} aria-label={company + " server options"}>
          {direct ? (billing ? "Servers" : "Servers & payments") : "Visit host"}
        </Out>
        {billing && (
          <Out to={billing} aria-label={company + " payment information"}>
            Payments
          </Out>
        )}
        {row.cardSource && row.cardSource !== billing && (
          <Out to={row.cardSource} aria-label={company + " card networks"}>
            Cards
          </Out>
        )}
        {row.matched
          ?.filter((x) => x.url !== billing)
          .map((x) => (
            <Out key={x.url} to={x.url}>
              {x.basis === "billing" ? "Billing coverage" : "Country coverage"}
            </Out>
          ))}
        {row.currency && (
          <Out to={row.currency} aria-label={company + " billing currency"}>
            Currency
          </Out>
        )}
        {regionalLink && (
          <Out
            to={regionalLink}
            aria-label={company + " " + (row.regionName || "locations")}
          >
            {row.regionName || "Locations"}
          </Out>
        )}
        {terms && (
          <Out to={terms} aria-label={company + " rules"}>
            Rules
          </Out>
        )}
      </div>
    </li>
  );
}
function Sources() {
  return (
    <details className="sources">
      <summary>
        <span>How we order this list</span>
        <span>List order</span>
      </summary>
      <p>
        In All, hosts with billing links appear first. Choose a billing country
        to see local options first, then stores that name the country for orders
        or payments. “International terms” means the host lists no exclusion for
        that country, but local payment is unconfirmed. “Billing record” comes
        last and means the country appears in tax or invoice records.
      </p>
      <p>
        Each group is alphabetical by default. When Russia is the only billing
        country, we put HOSTKEY.ru first if it matches your filters because it
        lists Mir and VPS plans abroad. This is an editorial choice. HOSTKEY.com
        runs a separate checkout.
      </p>
      <p>
        Choose Bank cards for Visa, Mastercard or American Express. If that’s
        your only payment filter, hosts that name a network appear first in each
        group. Some hosts only say they accept cards. Check the payment page for
        your network. Mir and UnionPay have separate filters.
      </p>
      <p>
        Some listings and locations come from{" "}
        <Out to={snapshot.source}>BestVPSHosting.net</Out> (30 November 2026,{" "}
        <Out to="https://creativecommons.org/licenses/by/4.0/">CC BY 4.0</Out>).
        We selected hosts, grouped locations and payment types, and added local
        sources on 14 December 2026.
      </p>
      <p>
        A country matches if the provider lists it for at least one plan or
        cloud region. Open Plan details for sources and prices where published.
        Directory-only locations stay out of the filters. Prices, stock and
        accepted cards vary by plan. We haven’t tested purchases or
        connectivity.
      </p>
      <p>
        For another opinion, compare{" "}
        <Out to="https://www.vpsbenchmarks.com/screener">VPSBenchmarks</Out> for
        performance tests,{" "}
        <Out to="https://poiskvps.ru/vps/europe">PoiskVPS</Out> for European
        plans in Russian or{" "}
        <Out to="https://www.zhujiceping.com/">ZhujiCeping</Out> for reviews in
        Chinese.
      </p>
    </details>
  );
}

function Providers() {
  const [billing, payFrom] = useState([]);
  const [expandedMarkets, showMarkets] = useState(false);
  const firstExtra = useRef(null);
  const [multi, compare] = useState(false);
  const [filters, setFilters] = useState(initial);
  const [text, search] = useState("");
  const [directOnly, setDirectOnly] = useState(false);
  const [publishedOnly, setPublishedOnly] = useState(false);
  const [batches, setBatches] = useState(1);
  const matches = useRef(null);
  // Reset each option search along with its selections, including searches
  // hidden inside the collapsed phone filters.
  const [filterRevision, resetSearches] = useState(0);
  const [exposed, expose] = useState(false);
  const top = useRef(null);
  const results = useRef(null);
  const drawerButton = useRef(null);
  const active =
    Object.values(filters).flat().length +
    Number(directOnly) +
    Number(publishedOnly) +
    Number(!!text);
  const picks = billing.length
    ? billing.flatMap((name) => localChoices[name] || [])
    : shortcuts;
  const list = providers
    .map((row) => forMarkets(row, billing))
    .filter(
      (row) =>
        (!billing.length ||
          row.markets.some((name) => billing.includes(name))) &&
        (!directOnly || row.direct) &&
        (!publishedOnly || row.countries.length > 0) &&
        includes(row.company, text) &&
        Object.keys(fields).every(
          (key) =>
            !filters[key].length ||
            row[key].some((v) => filters[key].includes(filterName(v))),
        ),
    );
  orderMatches(list, billing, filters.methods);
  function change(next) {
    setFilters(next);
    setBatches(1);
  }
  function clear() {
    change(initial);
    resetSearches((revision) => revision + 1);
    search("");
    setDirectOnly(false);
    setPublishedOnly(false);
  }
  function reset() {
    clear();
    payFrom([]);
    compare(false);
    expose(false);
  }
  function pick(name) {
    payFrom(name ? (multi ? toggle(billing, name) : [name]) : []);
    // Only restart the list. A billing country is independent of the
    // payment method, VPS location, provider search and source filters.
    setBatches(1);
  }
  function close(showResults = false) {
    expose(false);
    requestAnimationFrame(() => {
      const dest = showResults ? results.current : drawerButton.current;
      dest.focus({ preventScroll: true });
      dest.scrollIntoView({
        block: showResults ? "start" : "nearest",
        behavior: "instant",
      });
    });
  }
  function backToFilters() {
    expose(true);
    requestAnimationFrame(() => {
      top.current.scrollIntoView({ block: "start" });
      top.current
        .querySelector('input[type="search"]')
        .focus({ preventScroll: true });
    });
  }
  const visibleCount = Math.min(list.length, batches * batch);
  const additional = Math.min(batch, list.length - visibleCount);
  function appendResults(all = false) {
    // Anchor the existing list. Keyboard navigation continues at the
    // first addition, even when the last click removes the button.
    const start = visibleCount;
    setBatches((total) => (all ? Math.ceil(list.length / batch) : total + 1));
    requestAnimationFrame(() =>
      matches.current?.children[start]?.focus({ preventScroll: true }),
    );
  }
  const multiControl = (label) => (
    <label className="multi-toggle">
      <input
        type="checkbox"
        checked={multi}
        onChange={(e) => {
          compare(e.target.checked);
          if (!e.target.checked) payFrom(billing.slice(0, 1));
          setBatches(1);
        }}
      />
      {label}
    </label>
  );
  return (
    <section className="directory" aria-label="Find a VPS provider">
      <div className="billing">
        <div className="market-heading">
          <h2 id="billing-title">
            <span className="wide-label">Where will you pay from?</span>
            <span className="short-label">Paying from</span>
          </h2>
          {multiControl("Select several")}
          <div className="mobile-controls">
            <button
              aria-label="Filters"
              aria-controls="host-filters"
              ref={drawerButton}
              aria-expanded={exposed}
              onClick={() => expose(!exposed)}
            >
              <Icon name="filter" />
              Filters{active > 0 ? " (" + active + ")" : ""}
            </button>
          </div>
        </div>
        <div
          className="market-tabs"
          role="group"
          aria-labelledby="billing-title"
        >
          {[
            ...featuredCountries,
            ...(expandedMarkets ? extraCountries : []),
          ].map((name, index) => (
            <button
              key={name}
              ref={index === featuredCountries.length ? firstExtra : null}
              aria-label={name || "All"}
              aria-pressed={name ? billing.includes(name) : !billing.length}
              onClick={() => pick(name)}
            >
              {shortName(name) || "All"}
            </button>
          ))}
          {!expandedMarkets && (
            <button
              className="more-countries"
              aria-label="More billing countries"
              onClick={() => {
                showMarkets(true);
                requestAnimationFrame(() =>
                  firstExtra.current?.focus({ preventScroll: true }),
                );
              }}
            >
              More <span aria-hidden="true">+</span>
            </button>
          )}
        </div>
        {billing.length > 0 && (
          <div className="guide-notes">
            {markets
              .filter((m) => billing.includes(m.name))
              .map((m) => (
                <p className="local-tip" key={m.name}>
                  <Icon name="globe" />
                  <span>
                    {billing.length > 1 && <strong>{m.name}. </strong>}
                    {m.tip}
                  </span>
                </p>
              ))}
          </div>
        )}
        {!active && billing.length <= 1 && picks.length > 0 && (
          <div className="preset-group">
            <h3>Try a payment method + server country</h3>
            <div className="filter-chips presets">
              {picks.map(([method, country]) => (
                <button
                  key={method + country}
                  onClick={() =>
                    change({ methods: [method], countries: [country] })
                  }
                >
                  {method +
                    " + " +
                    (country === "United Arab Emirates" ? "UAE" : country)}
                </button>
              ))}
            </div>
          </div>
        )}
      </div>

      <aside
        className="filter-box"
        id="host-filters"
        ref={top}
        data-open={exposed}
        aria-label="Provider filters"
        onKeyDown={(e) => {
          if (e.key === "Escape" && drawerButton.current.offsetWidth) {
            e.preventDefault();
            close();
          }
        }}
      >
        <div className="filter-heading">
          <h2>
            <Icon name="filter" /> Filters
          </h2>
          {multiControl("Select multiple billing countries")}
          {active > 0 && <button onClick={clear}>Reset</button>}
        </div>
        <Search
          label="Search providers"
          query={text}
          set={(value) => {
            search(value);
            setBatches(1);
          }}
        />
        {Object.keys(fields).map((key) => (
          <FilterGroup
            key={key + filterRevision}
            field={key}
            picks={filters[key]}
            change={(v) => change({ ...filters, [key]: v })}
          />
        ))}
        <label className="direct-only">
          <input
            type="checkbox"
            checked={directOnly}
            onChange={(e) => {
              setDirectOnly(e.target.checked);
              setBatches(1);
            }}
          />
          Only hosts with billing links
        </label>
        <label className="direct-only">
          <input
            type="checkbox"
            checked={publishedOnly}
            onChange={(e) => {
              setPublishedOnly(e.target.checked);
              setBatches(1);
            }}
          />
          Only hosts with published locations
        </label>
        <Sources />
        <button className="btn dark close-filters" onClick={() => close(true)}>
          {list.length
            ? "Show " +
              list.length +
              (list.length === 1 ? " listing" : " listings")
            : "Done"}
        </button>
      </aside>

      <div className="provider-results">
        {active > 0 && (
          <div className="filter-chips selected-hosts">
            {Object.entries(filters).flatMap(([key, items]) =>
              items.map((item) => (
                <button
                  key={key + item}
                  aria-label={"Remove " + item + " from " + fields[key]}
                  onClick={() =>
                    change({ ...filters, [key]: toggle(items, item) })
                  }
                >
                  {item}
                  <Icon name="x" />
                </button>
              )),
            )}
            {publishedOnly && (
              <button
                aria-label="Remove location source requirement"
                onClick={() => {
                  setPublishedOnly(false);
                  setBatches(1);
                }}
              >
                Host locations
                <Icon name="x" />
              </button>
            )}
            {directOnly && (
              <button
                aria-label="Remove billing link requirement"
                onClick={() => {
                  setDirectOnly(false);
                  setBatches(1);
                }}
              >
                Billing links
                <Icon name="x" />
              </button>
            )}
            {text && (
              <button
                aria-label="Remove provider search"
                onClick={() => {
                  search("");
                  setBatches(1);
                }}
              >
                “{text}”<Icon name="x" />
              </button>
            )}
          </div>
        )}
        <div className="host-count" ref={results} tabIndex={-1}>
          <strong role="status">
            {list.length} {list.length === 1 ? "listing" : "listings"}
          </strong>
          {(billing.length > 0 || active > 0) && (
            <button onClick={reset}>Clear all</button>
          )}
        </div>
        {list.some((r) => r.evidenceLabel === "Billing record") && (
          <p className="limits">
            Billing records show where a host issues invoices. New account
            eligibility may differ.
          </p>
        )}
        {list.length > 0 ? (
          <>
            <ul
              ref={matches}
              id="host-matches"
              className="rental-list"
              aria-label="Matching providers"
            >
              {list.slice(0, visibleCount).map((row) => (
                <Listing key={row.id} row={row} filters={filters} />
              ))}
            </ul>
            {list.length > 10 && (
              <div className="result-tail">
                <span role="status">
                  Showing {visibleCount} of {list.length} listings
                </span>
                {additional > 0 && (
                  <div className="more-results">
                    <button
                      className="btn outline"
                      aria-controls="host-matches"
                      onClick={() => appendResults()}
                    >
                      Load {additional} more <Icon name="arrow" />
                    </button>
                    {list.length - visibleCount > batch && (
                      <button
                        className="btn outline"
                        aria-controls="host-matches"
                        onClick={() => appendResults(true)}
                      >
                        Load all
                      </button>
                    )}
                  </div>
                )}
              </div>
            )}
            {list.length > 2 && (
              <button className="back-filters" onClick={backToFilters}>
                <Icon name="arrow" />
                Back to filters
              </button>
            )}
          </>
        ) : (
          <div className="other-region">
            <h3>No matching providers</h3>
            <p>
              Try removing a filter. Some hosts don’t list all their locations
              or payment options.
            </p>
            <button className="btn dark" onClick={clear}>
              Reset filters
            </button>
          </div>
        )}
      </div>
    </section>
  );
}
// Readers without scripts can use browser Find or follow direct provider links.
// Both views use the same published inventory, evidence and network names.
function AllListings() {
  return (
    <section className="all-listings">
      <h2>All {providers.length} VPS providers</h2>
      <p>
        Use Find to look for a country, payment method or provider. Check
        availability and accepted cards with the provider before ordering.
      </p>
      <Sources />
      <ul className="rental-list">
        {providers.map((row) => (
          <Listing key={row.id} row={row} filters={initial} full />
        ))}
      </ul>
    </section>
  );
}

export default function Rent() {
  const [interactive, setInteractive] = useState(false);
  useEffect(() => setInteractive(true), []);
  return (
    <div className="rent-page">
      <section className="wrap block sub rent">
        <div className="rent-intro">
          <h1>How to rent a server</h1>
          <p>
            Rent one virtual private server (VPS) for Single VPN or two for{" "}
            <a href="/how-it-works">Double VPN</a>.
          </p>
          <a className="jump-order" href="#order-guide">
            What to order <Icon name="arrow" />
          </a>
        </div>
        <div className="rent-grid">
          {interactive ? <Providers /> : <AllListings />}
          <aside className="order-guide" id="order-guide" tabIndex={-1}>
            <div>
              <h2>What to order</h2>
              <img src={rook} alt="" />
            </div>
            <ol>
              <li>
                <h3>Choose a plan</h3>
                <p>
                  Look for an unmanaged Linux VPS. Check that personal VPNs are
                  allowed by your host and where you live. Confirm payment,
                  total cost, traffic allowance and cancellation terms.
                </p>
              </li>
              <li>
                <h3>Pick a location</h3>
                <p>
                  You can pay in one country and rent in another. Pick a
                  location your device can reach. For Double VPN, choose an
                  entry and a separate exit. Sites see the exit server’s
                  address.
                </p>
              </li>
              <li>
                <h3>Choose the system</h3>
                <p>
                  Start with a fresh Ubuntu 24.04 LTS image, public IPv4 and
                  administrator access over SSH. Skip preinstalled apps and
                  hosting panels.
                </p>
              </li>
              <li>
                <h3>Save the server details</h3>
                <p>
                  Save the IP address and administrator login. Check the SSH
                  fingerprint against the host’s console before entering
                  credentials.
                </p>
              </li>
            </ol>
            <a className="btn primary" href="/#setup-options">
              Set up my VPN <Icon name="arrow" />
            </a>
            <button
              className="return-hosts"
              onClick={() => {
                const button = document.querySelector(
                  ".market-tabs [aria-pressed=true]",
                );
                button.focus({ preventScroll: true });
                button.scrollIntoView({ block: "center" });
              }}
            >
              <Icon name="back" />
              Back to providers
            </button>
          </aside>
        </div>
      </section>
    </div>
  );
}
