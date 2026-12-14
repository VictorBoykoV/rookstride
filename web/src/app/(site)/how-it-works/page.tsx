import Link from "next/link";
import { getMessages } from "@/i18n/messages";
import { publicPageMetadata, publicProjectLinks } from "@/lib/site-discovery";
import { hostedBetaOrigin, publicSiteOrigin } from "@/lib/web-runtime.mjs";
import { How } from "@/components/reader/home";
import { ReaderPage } from "@/components/reader/page";
import { singleProtocolCatalog } from "@/lib/gateway-input.mjs";

const { selfHosted: copy, connect } = getMessages("site");
const source = publicProjectLinks.androidRepository;
const path = "/how-it-works";

export function generateMetadata() {
  return publicPageMetadata(path, copy.title, copy.lead);
}

export default async function HowItWorks({
  searchParams,
}: {
  searchParams: Promise<{ route?: string }>;
}) {
  const { route } = await searchParams;
  const origin = publicSiteOrigin();
  const beta = hostedBetaOrigin();
  const software = origin && {
    "@context": "https://schema.org",
    "@type": "SoftwareApplication",
    name: "Rookstride",
    url: new URL(path, origin).href,
    description: copy.lead,
    operatingSystem: "Android",
    downloadUrl: new URL("/downloads", origin).href,
    isAccessibleForFree: true,
    sameAs: source,
  };

  return (
    <main>
      <ReaderPage
        section
        path={path}
        title={copy.title}
        description={copy.lead}
      >
        <How initial={route === "single" ? "single" : "two"} />
      </ReaderPage>
      <div className="page-width inner-page">
        {software && (
          <script
            type="application/ld+json"
            dangerouslySetInnerHTML={{
              __html: JSON.stringify(software).replace(/</g, "\\u003c"),
            }}
          />
        )}
        <article className="reading-page vpn-guide">
          <h2>{copy.title}</h2>
          <p className="article-lead">{copy.lead}</p>
          <a className="text-link" href="#route-comparison">
            {copy.comparison.jump}
          </a>
          <div className="article-body">
            <section>
              <h2>{copy.one.title}</h2>
              <p>{copy.one.body}</p>
              <p>{beta ? copy.one.betaDetails : copy.one.details}</p>
              <a className="text-link" href={publicProjectLinks.singleGateway}>
                {copy.singleGuide}
              </a>
            </section>
            <section>
              <h2>{copy.two.title}</h2>
              <p>{copy.two.body}</p>
              <p>{beta ? copy.two.betaDetails : copy.two.details}</p>
              <div className="button-row">
                <a
                  className="text-link"
                  href={publicProjectLinks.doubleGateway}
                >
                  {copy.doubleGuide}
                </a>
                <a
                  className="text-link"
                  href={publicProjectLinks.androidPairGuide}
                >
                  {copy.androidPairGuide}
                </a>
              </div>
            </section>
            <section>
              <h2 id="route-comparison">{copy.comparison.title}</h2>
              <div className="vpn-comparison">
                <table aria-labelledby="route-comparison">
                  <thead>
                    <tr>
                      {copy.comparison.columns.map((column) => (
                        <th key={column} scope="col">
                          {column}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {copy.comparison.rows.map(([label, single, double]) => (
                      <tr key={label}>
                        <th scope="row">{label}</th>
                        <td>
                          {beta && label === copy.comparison.setupRow
                            ? copy.comparison.betaSetup[0]
                            : single}
                        </td>
                        <td>
                          {beta && label === copy.comparison.setupRow
                            ? copy.comparison.betaSetup[1]
                            : double}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
            {beta && (
              <section aria-labelledby="browser-workspace">
                <h2 id="browser-workspace">{copy.browser.title}</h2>
                <p>{copy.browser.body}</p>
                <Link className="button primary" href={beta.href}>
                  {copy.browser.action}
                </Link>
              </section>
            )}
            <section>
              <h2>{connect.title}</h2>
              <p>{connect.lead}</p>
              <Link className="button secondary" href="/connect">
                {connect.navLabel}
              </Link>
            </section>
            <section>
              <h2>{copy.methods.title}</h2>
              <p>{beta ? copy.methods.betaBody : copy.methods.body}</p>
              <ul>
                <li>{getMessages("manage").protocol.ikev2}</li>
                {Object.values(singleProtocolCatalog).map(({ name }) => (
                  <li key={name}>{name}</li>
                ))}
              </ul>
            </section>
            <section>
              <h2>{copy.filter.title}</h2>
              <p>{copy.filter.body}</p>
            </section>
            <section>
              <h2>{copy.assistants.title}</h2>
              <p>{copy.assistants.body}</p>
              <Link className="text-link" href="/docs/assistant">
                {copy.agentGuide}
              </Link>
            </section>
          </div>
          <a className="text-link" href={source}>
            {copy.source}
          </a>
        </article>
      </div>
    </main>
  );
}
