import { Out } from "./ui";

function Inventory({ row, selected }) {
  const offers = [...row.offers].sort(
    (a, b) =>
      Number(selected.includes(b.location)) -
        Number(selected.includes(a.location)) ||
      a.location.localeCompare(b.location, "en"),
  );
  if (!offers.length) return null;
  return (
    <>
      <p>
        {row.record.inventory
          ? "Lowest listed price for each location. Open a country to compare configurations. Check the billing period, stock and extras with the host."
          : "Example plan. Check the final price, renewal and availability before ordering."}
      </p>
      <div className="offers">
        {offers.map(({ location, plan, price, plans }) => {
          const line = (
            <>
              <b>{location}</b>
              <span>{plan}</span>
              <strong>{price}</strong>
            </>
          );
          return plans ? (
            <details key={location} className="place">
              <summary>{line}</summary>
              <dl>
                {plans.map(([name, amount]) => (
                  <div key={name}>
                    <dt>{name}</dt>
                    <dd>
                      {row.record.priceUnit}{" "}
                      {amount.toFixed(row.record.priceUnit === "EUR" ? 2 : 0)}
                    </dd>
                  </div>
                ))}
              </dl>
            </details>
          ) : (
            <div key={location} className="offer">
              {line}
            </div>
          );
        })}
      </div>
    </>
  );
}
export function Evidence({ row, selected }) {
  const { record, sources, pending } = row;
  const chosen = row.offers.find((o) => selected.includes(o.location));
  const refs = [...sources].sort(
    (a, b) =>
      Number(b.places.some((c) => selected.includes(c))) -
      Number(a.places.some((c) => selected.includes(c))),
  );
  return (
    <>
      {chosen && (
        <p className="plan-match">
          <b>{chosen.location}</b> · {chosen.plan}
          {chosen.price && " · " + chosen.price}
        </p>
      )}
      <details className="plan-info">
        <summary>
          Plan details <span aria-hidden="true" />
        </summary>
        <div>
          {record.note && <p>{record.note}</p>}
          {row.rank === 3 && (
            <p>
              The host lists this country for billing or tax. New sign-ups and
              local payment methods may differ.
            </p>
          )}
          <Inventory row={row} selected={selected} />
          {(record.system || record.ipv4) && (
            <dl className="host-specs">
              {record.system && (
                <div>
                  <dt>System</dt>
                  <dd>{record.system}</dd>
                </div>
              )}
              {record.ipv4 && (
                <div>
                  <dt>IPv4</dt>
                  <dd>{record.ipv4}</dd>
                </div>
              )}
            </dl>
          )}
          {refs.map((source, i) => (
            <p key={source.url}>
              <Out to={source.url}>
                {refs.length === 1 ? "Location source" : "Source " + (i + 1)}
              </Out>{" "}
              {source.places.join(", ")}
            </p>
          ))}
          {!!pending.length && (
            <p>
              <b>Directory only</b> · {pending.join(", ")}
            </p>
          )}
          {record.other && (
            <p>
              <Out to={record.other}>More information</Out>
            </p>
          )}
          <p className="as-of">
            Reviewed 14 December 2026. Rookstride needs a compatible Ubuntu
            server with root access, a public IPv4 address and a plan that
            allows personal VPNs.
          </p>
        </div>
      </details>
    </>
  );
}
