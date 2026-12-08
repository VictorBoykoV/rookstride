import { getMessages } from "@/i18n/messages";
import Link from "next/link";
import { Icon } from "./icons";
import styles from "./site-guide.module.css";

const { shell: copy, connect } = getMessages("site");

export function Header({ navigationOrigin = "", workspace = "/manage" }: { navigationOrigin?: string; workspace?: string }) {
  return (
    <header className={styles.masthead}>
      <div className={`page-width ${styles.mastheadInner}`}>
        <Link className={styles.wordmark} href={`${navigationOrigin}/`} aria-label={copy.homeLabel}>
          <img src="/brand/rook.svg" alt="" width="36" height="36" />
          {copy.wordmark}
        </Link>
        <nav className={styles.menu} aria-label={copy.mainNav}>
          <Link href={`${navigationOrigin}/how-it-works`}>{copy.how}</Link>
          <Link href={workspace}>{copy.webApp}</Link>
          <Link href={`${navigationOrigin}/connect`}>{connect.navLabel}</Link>
          <Link href={`${navigationOrigin}/docs`}>{copy.docs}</Link>
          <details className={styles.journalNav}>
            <summary>{copy.journal}</summary>
            <div>
              <Link href={`${navigationOrigin}/journal`}>{copy.articles}</Link>
              <Link href={`${navigationOrigin}/comics`}>{copy.comics}</Link>
            </div>
          </details>
          <Link href={`${navigationOrigin}/providers`}>{copy.providers}</Link>
        </nav>
        <Link href={`${navigationOrigin}/start`} className={styles.startLink}>
          {copy.start} <Icon name="arrow" />
        </Link>
      </div>
    </header>
  );
}

export function Footer({ navigationOrigin = "", workspace = "/manage" }: { navigationOrigin?: string; workspace?: string }) {
  return (
    <footer className={styles.footer}>
      <div className={`page-width ${styles.footerInner}`}>
        <div>
          <Link href={`${navigationOrigin}/`} className={styles.wordmark}>
            <img src="/brand/rook.svg" width="30" height="30" alt="" />
            {copy.wordmark}
          </Link>
          <p>{copy.tagline}</p>
        </div>
        <nav aria-label={copy.footerNav} className={styles.footerNav}>
          <div>
            <Link href={workspace}>{copy.browser}</Link>
            <Link href={`${navigationOrigin}/downloads`}>{copy.android}</Link>
            <Link href={`${navigationOrigin}/connect`}>{connect.navLabel}</Link>
            <Link href={`${navigationOrigin}/agents`}>{copy.agents}</Link>
          </div>
          <div>
            <Link href={`${navigationOrigin}/docs`}>{copy.docs}</Link>
            <Link href={`${navigationOrigin}/providers`}>{copy.partner}</Link>
            <Link href={`${navigationOrigin}/status`} prefetch={false}>{copy.status}</Link>
            <a
              href="https://github.com/VictorBoykoV/rookstride"
              target="_blank"
              rel="noreferrer"
            >
              {copy.source} <Icon name="external" />
            </a>
          </div>
        </nav>
      </div>
    </footer>
  );
}
