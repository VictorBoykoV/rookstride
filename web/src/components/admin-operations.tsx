import { DefaultTemplate } from "@payloadcms/next/templates";
import type { AdminViewServerProps, ServerProps } from "payload";
import { notFound, redirect } from "next/navigation";
import { formatMessage } from "@/i18n/format";
import { getLanguage, getMessages } from "@/i18n/messages";
import { readOperationsStatus } from "@/lib/beta-status.mjs";
import { webRuntimeRole } from "@/lib/web-runtime.mjs";
import { OperationCapacity } from "./operation-capacity";
import styles from "./admin-operations.module.css";

const path = "/admin/operations";
const language = getLanguage("site").tag;
const { operations: copy, status } = getMessages("site");
const number = new Intl.NumberFormat(language, { maximumFractionDigits: 1 });
const timestamp = new Intl.DateTimeFormat(language, {
  dateStyle: "medium",
  timeStyle: "medium",
  timeZone: "UTC",
});
const phases: Record<string, string> = copy.phases;
const operations: Record<string, string> = copy.kinds;

export function OperationsNav({ user }: Pick<ServerProps, "user">) {
  return (
    user && (
      <a className="nav__link" href={path}>
        {copy.title}
      </a>
    )
  );
}

export function Operations({
  initPageResult,
  i18n,
  locale,
  payload,
  user,
  params,
  searchParams,
}: AdminViewServerProps) {
  if (!["private", "workstation"].includes(webRuntimeRole())) notFound();
  const editor = initPageResult.req.user;
  if (!editor) redirect(`/admin/login?redirect=${encodeURIComponent(path)}`);
  if (
    editor.collection !== "users" ||
    !initPageResult.permissions.canAccessAdmin
  )
    notFound();
  const report = readOperationsStatus(
    process.env.ROOKSTRIDE_OPERATIONS_PRIVATE_SNAPSHOT,
  );
  const queue = report?.queue;
  const reconciling = queue?.reconciling ?? 0;
  const metrics =
    report?.metrics.map((row) => ({ ...row, label: phases[row.phase] })) ?? [];

  return (
    <DefaultTemplate
      i18n={i18n}
      locale={locale}
      payload={payload}
      user={user}
      params={params}
      searchParams={searchParams}
      req={initPageResult.req}
      permissions={initPageResult.permissions}
      visibleEntities={{ ...initPageResult.visibleEntities }}
    >
      <main className={styles.page}>
        <header className={styles.heading}>
          <h1>{copy.title}</h1>
          <div className={styles.actions}>
            <a href={path}>{copy.refresh}</a>
            {process.env.ROOKSTRIDE_OPERATIONS_LOG_SNAPSHOT && (
              <a className={styles.export} href={`${path}/worker-log`}>
                {copy.exportLog}
              </a>
            )}
          </div>
        </header>
        {report ? (
          <>
            <p className={styles.muted}>
              {report.current ? status.updated : copy.stale}
              {" · "}
              <time dateTime={new Date(report.updatedAt).toISOString()}>
                {formatMessage(status.utcTime, {
                  time: timestamp.format(report.updatedAt),
                })}
              </time>
            </p>
            <section
              aria-labelledby="operation-capacity"
              className={styles.section}
            >
              <h2 id="operation-capacity">{copy.capacityHealth}</h2>
              <dl className={styles.stats}>
                <div>
                  <dt>{status.capacityLabel}</dt>
                  <dd>
                    {queue
                      ? formatMessage(copy.capacity, {
                          running: number.format(queue.running),
                          limit: number.format(queue.limit),
                        })
                      : "–"}
                    {queue && report.current && (
                      <OperationCapacity filled={queue.running} limit={queue.limit} />
                    )}
                  </dd>
                </div>
                <div>
                  <dt>{copy.waiting}</dt>
                  <dd>{queue?.waiting ?? "–"}</dd>
                </div>
                <div>
                  <dt>{copy.drafts}</dt>
                  <dd>{queue?.drafts ?? "–"}</dd>
                </div>
                <div>
                  <dt>{copy.offers}</dt>
                  <dd>{queue?.offered ?? "–"}</dd>
                </div>
                {reconciling > 0 && (
                  <div>
                    <dt>{copy.reconciling}</dt>
                    <dd>{number.format(reconciling)}</dd>
                  </div>
                )}
                <div>
                  <dt>{copy.traffic}</dt>
                  <dd>{report.traffic?.requests ?? "–"}</dd>
                </div>
                <div>
                  <dt>{copy.failedAuth}</dt>
                  <dd>{report.traffic?.failedAuthentications ?? "–"}</dd>
                </div>
                <div>
                  <dt>{copy.uptime}</dt>
                  <dd>
                    {report.worker
                      ? formatMessage(copy.minutes, {
                          value: number.format(
                            report.worker.uptimeSeconds / 60,
                          ),
                        })
                      : "–"}
                  </dd>
                </div>
                <div>
                  <dt>{copy.memory}</dt>
                  <dd>
                    {report.worker
                      ? formatMessage(copy.memorySize, {
                          value: number.format(
                            report.worker.residentBytes / 1024 ** 2,
                          ),
                        })
                      : "–"}
                  </dd>
                </div>
                <div>
                  <dt>{status.installations}</dt>
                  <dd>
                    {report.verified
                      ? formatMessage(copy.countSince, {
                          count: number.format(report.verified.count),
                          date: report.verified.since,
                        })
                      : "–"}
                  </dd>
                </div>
                <div>
                  <dt>{status.wait}</dt>
                  <dd>
                    {queue?.waitSeconds
                      ? formatMessage(copy.seconds, {
                          value: queue.waitSeconds
                            .map((value: number) => number.format(value))
                            .join("–"),
                        })
                      : status.noEstimate}
                  </dd>
                </div>
              </dl>
            </section>
            <section
              aria-labelledby="operation-phases"
              className={styles.section}
            >
              <h2 id="operation-phases">{copy.timingTitle}</h2>
              {metrics.length > 0 ? (
                <div
                  className={styles.tableWrapper}
                  role="region"
                  aria-label={copy.tableLabel}
                  tabIndex={0}
                >
                  <table>
                    <thead>
                      <tr>
                        <th scope="col">{copy.phase}</th>
                        <th scope="col">{copy.operation}</th>
                        <th scope="col">{copy.samples}</th>
                        <th scope="col">{copy.average}</th>
                        <th scope="col">{copy.outcomes.completed}</th>
                        <th scope="col">{copy.outcomes.failed}</th>
                        <th scope="col">{copy.outcomes.expired}</th>
                        <th scope="col">{copy.outcomes.immediate}</th>
                        <th scope="col">{copy.outcomes.cancelled}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {metrics.map(
                        ({
                          label,
                          phase,
                          operation,
                          samples,
                          totalMs,
                          outcomes,
                        }) => (
                          <tr key={`${phase}:${operation}`}>
                            <th scope="row">{label}</th>
                            <td>{operations[operation]}</td>
                            <td>{number.format(samples)}</td>
                            <td>
                              {totalMs / samples < 1000
                                ? formatMessage(copy.milliseconds, {
                                    value: number.format(totalMs / samples),
                                  })
                                : formatMessage(copy.seconds, {
                                    value: number.format(
                                      totalMs / samples / 1000,
                                    ),
                                  })}
                            </td>
                            <td>{number.format(outcomes.completed)}</td>
                            <td>{number.format(outcomes.failed)}</td>
                            <td>{number.format(outcomes.expired)}</td>
                            <td>{number.format(outcomes.immediate)}</td>
                            <td>{number.format(outcomes.cancelled)}</td>
                          </tr>
                        ),
                      )}
                    </tbody>
                  </table>
                </div>
              ) : (
                <p className={styles.muted}>{copy.noTimed}</p>
              )}
            </section>
          </>
        ) : (
          <p className={styles.muted}>{copy.notReported}</p>
        )}
      </main>
    </DefaultTemplate>
  );
}
