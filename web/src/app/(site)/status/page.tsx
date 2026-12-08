import Link from "next/link";
import { OperationCapacity } from "@/components/operation-capacity";
import { formatMessage } from "@/i18n/format";
import { getLanguage, getMessages } from "@/i18n/messages";
import { publicStatus } from "@/lib/public-status";
import { publicPageMetadata, publicProjectLinks } from "@/lib/site-discovery";
import { hostedBetaOrigin, publicSiteOrigin } from "@/lib/web-runtime.mjs";
import styles from "./status.module.css";

export const dynamic = "force-dynamic";
const { status: copy } = getMessages("site");
const language = getLanguage("site").tag;
const number = new Intl.NumberFormat(language);
const date = new Intl.DateTimeFormat(language, {
  dateStyle: "medium",
  timeZone: "UTC",
});
const timestamp = new Intl.DateTimeFormat(language, {
  dateStyle: "medium",
  timeStyle: "short",
  timeZone: "UTC",
});

export function generateMetadata() {
  return {
    ...publicPageMetadata("/status", copy.title, copy.lead),
    robots: { index: false, follow: true },
  };
}

function Availability({ available }: { available?: boolean }) {
  return (
    <span
      className={styles.availability}
      data-state={
        available === undefined ? "unknown" : available ? "up" : "down"
      }
    >
      {available === undefined
        ? copy.unknown
        : available
          ? copy.available
          : copy.unavailable}
    </span>
  );
}

function waitRange([start, end]: number[]) {
  if (end === 0) return copy.noWait;
  const min = Math.floor(start / 60);
  const max = Math.ceil(end / 60);
  if (max <= 1) return copy.underMinute;
  if (min === 0) return `${copy.upTo} ${max} ${copy.minutes}`;
  return `${min === max ? min : `${min}–${max}`} ${copy.minutes}`;
}

export default async function Status() {
  const { queue, verified, updatedAt, mcp, managedMcp, android } = await publicStatus();
  const workspace = hostedBetaOrigin()?.href ?? "/manage";
  const managedPage = publicSiteOrigin() ? "/mcp" : "/docs/assistant";
  return (
    <main className={`page-width inner-page ${styles.layout}`}>
      <header className="page-intro">
        <h1>{copy.title}</h1>
        <p>{copy.lead}</p>
      </header>
      <section className={styles.services} aria-label={copy.title}>
        <ul>
          <li>
            <Link href="/">{copy.website}</Link>
            <Availability available />
          </li>
          <li>
            <Link href={workspace}>{copy.browser}</Link>
            <Availability available={queue ? true : undefined} />
          </li>
          <li>
            <Link href={managedPage}>{copy.managedMcp}</Link>
            <Availability available={managedMcp} />
          </li>
          <li>
            <Link href="/agents">{copy.mcp}</Link>
            <Availability available={mcp} />
          </li>
          <li>
            <a href={publicProjectLinks.androidApk}>{copy.android}</a>
            <Availability available={android} />
          </li>
          <li><a href={publicProjectLinks.androidApkUniversal}>{copy.universal}</a></li>
        </ul>
      </section>
      <section aria-labelledby="service-metrics" className={styles.metrics}>
        <h2 id="service-metrics">{copy.operations}</h2>
        <dl>
          <div>
            <dt>{copy.capacityLabel}</dt>
            <dd>
              {queue
                ? formatMessage(copy.simultaneousLimit, {
                    limit: number.format(queue.limit),
                  })
                : copy.unknown}
            </dd>
            {queue && (
              <dd className={styles.footnote}>
                {queue.running === 0
                  ? copy.idle
                  : formatMessage(copy.inProgress, {
                      running: number.format(queue.running),
                    })}
                <OperationCapacity filled={queue.running} limit={queue.limit} />
              </dd>
            )}
          </div>
          <div>
            <dt>{copy.wait}</dt>
            <dd>
              {queue?.waitSeconds
                ? waitRange(queue.waitSeconds)
                : copy.noEstimate}
            </dd>
          </div>
          <div>
            <dt>{copy.installations}</dt>
            <dd>{verified ? number.format(verified.count) : copy.unknown}</dd>
            {verified && (
              <dd className={styles.footnote}>
                {copy.since}{" "}
                <time dateTime={verified.since}>
                  {date.format(new Date(verified.since))}
                </time>
              </dd>
            )}
          </div>
        </dl>
        {updatedAt !== undefined && (
          <p className={styles.footnote}>
            {copy.updated}{" "}
            <time dateTime={new Date(updatedAt).toISOString()}>
              {formatMessage(copy.utcTime, {
                time: timestamp.format(updatedAt),
              })}
            </time>
          </p>
        )}
      </section>
    </main>
  );
}
