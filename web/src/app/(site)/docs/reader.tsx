import Link from "next/link";
import { Icon } from "@/components/icons";
import { AgentSetup, PublicExampleAddress, type Host } from "@/components/agent-setup";
import { getMessages } from "@/i18n/messages";
import type { DocDiagram, DocPage, DocSection } from "@/i18n/en/docs";
import styles from "./docs.module.css";

const { docs, agents } = getMessages("site");
export const pages = new Map(docs.pages.map(page => [page.path, page]));
const editions = docs.pages.filter(page => page.path.startsWith("android/"));
const guideHref = (path: string) => path ? `/docs/${path}` : "/docs";

function EditionMenu({ page }: { page: DocPage }) {
  const archived = page.path.startsWith("android/");
  return (
    <details className={styles.editions}>
      <summary aria-label={`${docs.editions} · ${archived ? page.label : docs.current}`}>
        <Icon name="book" aria-hidden="true" />{archived ? page.label : docs.current}
      </summary>
      <div>
        <Link href="/docs/versions">{docs.current}</Link>
        {editions.map(edition =>
          <Link key={edition.path} href={guideHref(edition.path)} aria-current={edition.path === page.path ? "page" : undefined}>
            {edition.label}
          </Link>
        )}
      </div>
    </details>
  );
}

function Contents({ page }: { page: DocPage }) {
  return (
    <nav aria-label={docs.contents} className={styles.contents}>
      <EditionMenu page={page} />
      {docs.groups.map(group => (
        <div key={group.title} className={styles.navGroup}>
          <p>{group.title}</p>
          <ul>{group.paths.map(path => (
            <li key={path}>
              <Link href={guideHref(path)} aria-current={page.path === path ? "page" : undefined}>{pages.get(path)!.label}</Link>
            </li>
          ))}</ul>
        </div>
      ))}
    </nav>
  );
}

function Landing() {
  return docs.homeGroups.map(group => (
    <section className={styles.homeSection} key={group.title}>
      <h2>{group.title}</h2>
      <div className={styles.cards}>
        {group.entries.map(({ path, icon, detail }) => (
          <Link key={path} className={styles.card} href={guideHref(path)}>
            <span className={styles.cardIcon}><Icon name={icon} aria-hidden="true" /></span>
            <strong>{pages.get(path)!.label}</strong>
            <p>{detail}</p>
            <Icon className={styles.cardArrow} name="arrow" aria-hidden="true" />
          </Link>
        ))}
      </div>
    </section>
  ));
}

function FlowDiagram({ diagram, id }: { diagram: DocDiagram; id: string }) {
  return (
    <figure className={styles.diagram} aria-labelledby={id}>
      <figcaption id={id}>{diagram.title}</figcaption>
      <ol className={styles.flow} role="list">
        {diagram.nodes.map((node, index) => (
          <li key={node.name + index}>
            <div className={styles.flowNode}>
              <strong>{node.name}</strong>
              <p>{node.detail}</p>
            </div>
            {diagram.connections[index] && <span className={styles.flowConnector}>
              <Icon name="arrow" aria-hidden="true" />
              <span>{diagram.connections[index]}</span>
            </span>}
          </li>
        ))}
      </ol>
    </figure>
  );
}

function Section({ section, showApproval }: { section: DocSection; showApproval: boolean }) {
  return (
    <section className={styles.section} id={section.id} aria-labelledby={`heading-${section.id}`}>
      <h2 id={`heading-${section.id}`}>{section.title}</h2>
      {section.diagrams?.map((diagram, index) => <FlowDiagram key={diagram.title} diagram={diagram} id={`${section.id}-diagram-${index}`} />)}
      {section.paragraphs?.map(text => <p key={text}>{text}</p>)}
      {section.items && <ol className={styles.steps}>{section.items.map(text => <li key={text}>{text}</li>)}</ol>}
      {section.terms && <dl className={styles.terms}>{section.terms.map(term => (
        <div key={term.term}><dt>{term.term}</dt><dd>{term.meaning}</dd></div>
      ))}</dl>}
      {section.example && <>
        <pre className={styles.snippet} dir="ltr" tabIndex={0} aria-label={section.example.label}><code>{section.example.code}</code></pre>
        <p>{section.example.after}</p>
      </>}
      {showApproval && (
        <figure className={styles.approval}>
          <img src="/brand/assistant-workspace-access.webp" width="768" height="483" loading="lazy" alt={agents.permissionsAlt} />
          <figcaption>{agents.permissionsCaption}</figcaption>
        </figure>
      )}
      {section.links && <ul className={styles.links}>{section.links.map(link =>
        <li key={link.href}><Link href={link.href}>{link.title}<Icon name={link.href.startsWith("https://") ? "external" : "arrow"} aria-hidden="true" /></Link></li>
      )}</ul>}
    </section>
  );
}

export function DocsReader({ page, initialHost, previewUrl, operator }: {
  page: DocPage;
  initialHost: Host;
  previewUrl: string;
  operator?: { nodePath: string; runnerPath: string };
}) {
  const isHome = page.path === "";
  const isAssistant = page.path === "assistant";
  return (
    <main className={styles.shell}>
      <aside className={styles.side}>
        <Link className={styles.brand} href="/docs"><Icon name="book" aria-hidden="true" />{docs.title}</Link>
        <div className={styles.desktopContents}><Contents page={page} /></div>
        <details className={styles.mobileContents}>
          <summary>{docs.contents}</summary>
          <Contents page={page} />
        </details>
      </aside>
      <article className={`${styles.article}${isAssistant ? " mcp-guide" : ""}`}>
        {!isHome && <Link className={styles.back} href="/docs"><Icon name="back" aria-hidden="true" />{docs.allDocs}</Link>}
        <header className={styles.head}>
          <div><h1>{page.title}</h1><p>{page.intro}</p></div>
          {isHome && <img src="/brand/rook-map.svg" alt="" width="112" height="112" />}
        </header>
        {isHome ? <Landing /> : (
          <>
            {isAssistant && (
              <div className={styles.cards}>
                <section className={styles.card}>
                  <strong><a className="text-link" href="#codex-sign-in">{docs.managedConnection}</a></strong>
                  <code dir="ltr" style={{ overflowWrap: "anywhere" }}>{docs.managedMcpUrl}</code>
                  <p>{docs.managedScope}</p>
                </section>
                <section className={styles.card}>
                  <strong><a className="text-link" href="#assistant-setup">{docs.tryExample}</a></strong>
                  <code dir="ltr" style={{ overflowWrap: "anywhere" }}>{previewUrl}</code>
                  <p>{docs.exampleScope}</p>
                </section>
              </div>
            )}
            <nav className={styles.onPage} aria-label={docs.onThisPage}>
              <strong>{docs.onThisPage}</strong>
              {isAssistant && <a href="#assistant-setup">{docs.assistantSetup}</a>}
              {page.sections.map(section => <a key={section.id} href={`#${section.id}`}>{section.title}</a>)}
            </nav>
            {isAssistant && <>
              <PublicExampleAddress url={previewUrl} />
              <AgentSetup initialHost={initialHost} previewUrl={previewUrl} operator={operator} />
            </>}
            {page.sections.map(section => <Section key={section.id} section={section} showApproval={isAssistant && section.id === "manage"} />)}
          </>
        )}
      </article>
    </main>
  );
}
