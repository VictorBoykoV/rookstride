// Check what a search engine or assistant can read without running scripts.
import assert from "node:assert/strict";
import { indexableSitePaths } from "../src/lib/web-runtime.mjs";
import { providers } from "../src/components/reader/providers.mjs";

const base = new URL(
  process.env.ROOKSTRIDE_TEST_URL || "http://127.0.0.1:3101",
);
assert.ok(base.hostname === "127.0.0.1" && base.protocol === "http:");
async function read(path) {
  const response = await fetch(new URL(path, base), {
    redirect: "manual",
    signal: AbortSignal.timeout(30000),
  });
  assert.equal(response.status, 200, path);
  assert.doesNotMatch(response.headers.get("x-robots-tag") || "", /noindex/i);
  return (await response.text()).replace(
    /<script\b[^>]*>[\s\S]*?<\/script>/gi,
    "",
  );
}
const robots = await read("/robots.txt");
for (const path of ["/admin", "/api/", "/manage", "/vpn", "/mcp"])
  assert.ok(robots.includes("Disallow: " + path), path);
const site = new URL(robots.match(/Sitemap: (\S+)\/sitemap.xml/)[1]);
assert.equal(site.protocol, "https:");
const sitemap = await read("/sitemap.xml");
const locations = [...sitemap.matchAll(/<loc>([^<]+)<\/loc>/g)].map(
  (match) => new URL(match[1]),
);
const paths = locations.map((url) => url.pathname);
assert.equal(new Set(paths).size, paths.length);
for (const path of indexableSitePaths) assert.ok(paths.includes(path), path);
const guide = await read("/llms.txt");
for (const path of [
  "/rent-a-server",
  "/docs/assistant",
  "/providers",
  "/journal",
  "/connect",
  "/agents",
  "/mcp",
])
  assert.ok(guide.includes(new URL(path, site).href), path);
assert.ok(guide.includes("https://mcp.rookstride.com/mcp"));
function canonicalOf(html) {
  const link = html.match(/<link\b[^>]*rel="canonical"[^>]*>/g);
  assert.equal(link?.length, 1);
  return new URL(link[0].match(/href="([^"]+)"/)[1]).href;
}
const titles = new Set();
for (const url of locations) {
  const path = url.pathname;
  assert.equal(url.origin, site.origin);
  assert.equal(url.href, new URL(path, site).href);
  assert.ok(
    indexableSitePaths.includes(path) ||
      /^\/(journal|comics)\/[^/]+$/.test(path),
    path,
  );
  const html = await read(path);
  const title = html.match(/<title>(.*?)<\/title>/)?.[1];
  assert.ok(title && !titles.has(title), path + " needs a distinct title");
  titles.add(title);
  assert.match(html, /<h1\b/);
  assert.match(html, /<meta name="description" content="[^"]+"/);
  assert.doesNotMatch(html, /<meta name="robots" content="[^"]*noindex/);
  assert.equal(canonicalOf(html), url.href, path);
  for (const href of [
    "/journal",
    "/rent-a-server",
    "/providers",
    "/docs",
    "/connect",
    "/how-it-works",
    "/#setup-options",
  ])
    assert.ok(html.includes('href="' + href + '"'), path + " needs " + href);
  if (path === "/rent-a-server")
    assert.equal(
      (html.match(/class="host-name"/g) || []).length,
      providers.length,
    );
  if (path === "/")
    for (const href of [
      "/mcp",
      "/docs/assistant",
      "/agents",
      "/downloads",
      "/manage#practice",
    ])
      assert.ok(html.includes('href="' + href + '"'), href);
}
for (const variant of [
  "/connect?device=android",
  "/agents?client=cursor",
  "/how-it-works?route=single",
]) {
  const canonical = new URL(variant.split("?")[0], site);
  assert.equal(canonicalOf(await read(variant)), canonical.href, variant);
}
console.log(
  "Checked",
  locations.length,
  "indexable pages and",
  providers.length,
  "server listings before hydration.",
);
