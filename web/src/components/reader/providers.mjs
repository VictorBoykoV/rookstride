// Directory records include public plan and billing sources. See Sources in
// the rental guide for attribution, snapshot date and evidence limitations.
import directory from "./directory.json" with { type: "json" };

export const { markets, providers } = directory;
export const snapshot = { source: directory.source };
export const bankCards = "Bank cards";
const brands = ["Visa", "Mastercard", "American Express"];
export const bankAliases = [
  ...brands,
  "Amex",
  "Master Card",
  "credit card",
  "debit card",
];
export const filterName = (name) => (brands.includes(name) ? bankCards : name);
const namedBankCard = (row) =>
  row.methods.some((name) => brands.includes(name));

// Payment coverage is independent from server locations. Apply the relevant
// storefront before filtering. Never add local wallets from a different store.
export function forMarkets(row, selected) {
  if (!selected.length) return row;
  const local = row.primary.some((country) => selected.includes(country));
  const matched = row.refs.filter((ref) =>
    ref.markets.some((name) => selected.includes(name)),
  );
  const rank = local
    ? 0
    : matched.every((ref) => ref.basis === "billing")
      ? 3
      : 1;
  const result = { ...row, matched, rank };
  if (rank === 3) result.evidenceLabel = "Billing record";
  if (row.id === "hostkey" && selected.length === 1 && selected[0] === "Russia")
    result.rank = -1;
  if (row.id === "hostkey-international") {
    if (!selected.includes("China")) {
      result.methods = row.methods.filter((name) => name !== "Alipay");
      result.note =
        "Choose your billing currency when you register. USD accounts can pay by card or BitPay. Check the rules before sharing access.";
    }
    const countries = selected.filter((country) =>
      matched.some((ref) => ref.markets.includes(country)),
    );
    if (countries.length) {
      const names = new Intl.ListFormat("en", { type: "disjunction" }).format(
        countries,
      );
      result.rank = local ? 0 : 2;
      result.evidenceLabel = "International terms";
      result.note =
        (local ? result.note + " " : "") +
        "Check with HOSTKEY before ordering. We couldn’t confirm whether it accepts cards issued in " +
        names +
        ".";
    }
  }
  if (!matched.length) return result;
  if (row.id === "hostinger") {
    result.methods = row.networks.split(", ");
    result.billing = matched[0].url;
  }
  if (row.id === "microsoft-azure") {
    result.methods = ["Visa", "Mastercard"];
    if (selected.includes("China")) result.methods.push("UnionPay", "Alipay");
    result.billing = matched[0].url;
  }
  if (row.id === "ionos" && matched.every((ref) => ref.basis === "UK orders")) {
    result.plan = "https://www.ionos.co.uk/servers/vps";
    result.billing = result.cardSource =
      "https://www.ionos.co.uk/help/my-account/payments/selecting-a-payment-method/";
    result.note =
      "The UK store accepts orders from the Netherlands. Products can vary by storefront.";
  }
  return result;
}

export function orderMatches(rows, billing, methods) {
  const bank = methods.length === 1 && methods[0] === bankCards;
  if (!billing.length && !bank) return rows;
  return rows.sort(
    (a, b) =>
      (billing.length ? a.rank - b.rank : 0) ||
      (bank ? Number(namedBankCard(b)) - Number(namedBankCard(a)) : 0) ||
      (billing.length ? a.company.localeCompare(b.company, "en") : 0),
  );
}
