import Link from "next/link";
import { getMessages } from "@/i18n/messages";
import { publicProjectLinks } from "@/lib/site-discovery";
import { Icon } from "./icons";
import styles from "./site-shell.module.css";

const { shell: copy, home } = getMessages("site");
type SiteShellProps = { navigationOrigin?: string; workspace?: string };

export function Header({ navigationOrigin = "" }: SiteShellProps) {
  const destinations = [
    [copy.how, "/how-it-works"],
    [copy.rent, "/rent-a-server"],
    [home.device, "/connect"],
    [copy.docs, "/docs"],
    [copy.journal, "/journal"],
    [copy.providers, "/providers"],
  ];
  const links = destinations.map(([label, path]) => (
    <Link key={path} href={navigationOrigin + path} prefetch={false}>
      {label}
    </Link>
  ));
  return (
    <header className={styles.header}>
      <div className={styles.headerInner}>
        <Link
          className={styles.brand}
          href={navigationOrigin + "/"}
          aria-label={copy.homeLabel}
        >
          <img src="/brand/rook.svg" alt="" width="30" height="30" />
          {copy.wordmark}
        </Link>
        <nav className={styles.desktopNav} aria-label={copy.mainNav}>
          {links}
        </nav>
        <details className={styles.menu}>
          <summary>{copy.menu}</summary>
          <nav aria-label={copy.mainNav}>
            {destinations.map(([label, path]) => (
              <a key={path} href={navigationOrigin + path}>
                {label}
              </a>
            ))}
          </nav>
        </details>
        <Link
          href={navigationOrigin + "/#setup-options"}
          className={styles.start}
        >
          {copy.start}
          <Icon name="arrow" />
        </Link>
      </div>
    </header>
  );
}

export function Footer({
  navigationOrigin = "",
  workspace = "/manage",
}: SiteShellProps) {
  const groups = [
    {
      title: copy.getConnected,
      links: [
        [copy.webApp, workspace],
        [copy.rent, navigationOrigin + "/rent-a-server"],
        [copy.android, navigationOrigin + "/downloads"],
        [copy.agents, navigationOrigin + "/mcp"],
        [home.device, navigationOrigin + "/connect"],
      ],
    },
    {
      title: copy.explore,
      links: [
        [copy.how, navigationOrigin + "/how-it-works"],
        [copy.docs, navigationOrigin + "/docs"],
        [copy.journal, navigationOrigin + "/journal"],
        [copy.comics, navigationOrigin + "/comics"],
        [copy.providers, navigationOrigin + "/providers"],
      ],
    },
    {
      title: copy.project,
      links: [
        [copy.source, publicProjectLinks.androidRepository],
        [copy.license, navigationOrigin + "/docs/licensing"],
        [copy.status, navigationOrigin + "/status"],
      ],
    },
  ];
  return (
    <footer className={styles.footer}>
      <div className={styles.footerInner}>
        <div>
          <Link href={navigationOrigin + "/"} className={styles.brand}>
            <img src="/brand/rook.svg" width="30" height="30" alt="" />
            {copy.wordmark}
          </Link>
          <p>{copy.tagline}</p>
        </div>
        <nav aria-label={copy.footerNav} className={styles.footerNav}>
          {groups.map((group) => (
            <section key={group.title}>
              <h2>{group.title}</h2>
              <ul>
                {group.links.map(([label, href]) => (
                  <li key={label}>
                    <Link href={href} prefetch={false}>
                      {label === copy.source && (
                        <img
                          src="/brand/github-mark.svg"
                          width="16"
                          height="16"
                          alt=""
                        />
                      )}
                      {label === copy.license && (
                        <Icon name="license" width="16" height="16" />
                      )}
                      {label === copy.status && (
                        <Icon name="activity" width="16" height="16" />
                      )}
                      {label}
                    </Link>
                  </li>
                ))}
              </ul>
            </section>
          ))}
        </nav>
      </div>
    </footer>
  );
}
