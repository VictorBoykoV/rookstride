import Link from "next/link";
import atlasSmall from "@/assets/rook-persia-atlas-384.avif";
import atlasMedium from "@/assets/rook-persia-atlas-672.avif";
import atlasLarge from "@/assets/rook-persia-atlas-1008.avif";
import atlasFallback from "@/assets/rook-persia-atlas.webp";
import { Icon } from "@/components/icons";
import { HomeSetupOptions } from "@/components/home-setup-options";
import { RookSetupIllustration } from "@/components/rook-character";
import { RookJourney } from "@/components/route-preview";
import styles from "@/components/home-atlas.module.css";
import { getLanguage, getMessages } from "@/i18n/messages";
import { RichMessage } from "@/i18n/rich-message";
import { publicPageMetadata } from "@/lib/site-discovery";
import {
  hostedBetaOrigin,
  hostedPilotVisible,
  personalGatewayEnabled,
} from "@/lib/web-runtime.mjs";

const { home: copy } = getMessages("site");
const setup = getMessages("route").guide.setup;
const guideLanguage = getLanguage("route");
const steps = [setup.rent, setup.details, setup.connect, setup.invite];
const controls = [
  ["guests", copy.accessTitle, copy.accessBody],
  ["traffic", copy.usageTitle, copy.usageBody],
  ["shield", copy.filterTitle, copy.filterBody],
];
export const dynamic = "force-dynamic";

export function generateMetadata() {
  return {
    ...publicPageMetadata(
      "/",
      copy.metaTitle,
      copy.metaDescription,
      atlasFallback.src,
    ),
    title: { absolute: copy.metaTitle },
  };
}

export default function Home() {
  const workspace =
    hostedBetaOrigin()?.href ??
    (hostedPilotVisible()
      ? "/vpn"
      : personalGatewayEnabled()
        ? "/manage"
        : "/manage#practice");
  return (
    <main className={styles.home}>
      <section className={styles.hero} aria-labelledby="home-title">
        <div className={styles.heroGrid}>
          <div className={styles.intro}>
            <h1 id="home-title">
              <RichMessage
                text={copy.headline}
                values={{ ownership: <em>{copy.accent}</em> }}
              />
            </h1>
            <p>{copy.lead}</p>
            <a className={styles.primary} href="#setup-options">
              {copy.start} <Icon name="arrow" />
            </a>
            <p className={styles.cost}>{copy.cost}</p>
          </div>
          <RookJourney />
        </div>
      </section>
      <section
        className={styles.chooser}
        id="setup-options"
        aria-labelledby="setup-options-title"
      >
        <h2 id="setup-options-title">{copy.options}</h2>
        <HomeSetupOptions
          workspace={workspace}
          copy={{
            methods: copy.methods,
            demo: copy.demo,
            assistantGuide: copy.assistantGuide,
            example: copy.example,
          }}
        />
        <p className={styles.profile}>
          {copy.haveProfile}{" "}
          <Link href="/connect">
            {copy.device} <Icon name="arrow" />
          </Link>
        </p>
      </section>
      <div className={styles.lifecycle}>
        <div className={styles.lifecycleGrid}>
          <section
            aria-labelledby="setup-guide-title"
            lang={guideLanguage.tag}
            dir={guideLanguage.dir}
          >
            <div className={styles.sectionTitle}>
              <h2 id="setup-guide-title">{setup.title}</h2>
              <RookSetupIllustration />
            </div>
            <ol className={styles.steps} role="list">
              {steps.map((step) => (
                <li key={step.title}>
                  <h3>{step.title}</h3>
                  <p>{step.body}</p>
                </li>
              ))}
            </ol>
            <Link className={styles.textLink} href="/start">
              {copy.guide} <Icon name="arrow" />
            </Link>
          </section>
          <section
            className={styles.ownership}
            aria-labelledby="ownership-heading"
          >
            <div className={styles.sectionTitle}>
              <h2 id="ownership-heading">{copy.ownerTitle}</h2>
            </div>
            <dl>
              {controls.map(([icon, label, body]) => (
                <div key={icon}>
                  <dt>
                    <Icon name={icon} />
                    {label}
                  </dt>
                  <dd>{body}</dd>
                </div>
              ))}
            </dl>
            <p className={styles.caveat}>{copy.ownerLead}</p>
          </section>
        </div>
      </div>
      <section className={styles.story} aria-labelledby="story-title">
        <picture>
          <source
            type="image/avif"
            srcSet={`${atlasSmall.src} ${atlasSmall.width}w, ${atlasMedium.src} ${atlasMedium.width}w, ${atlasLarge.src} ${atlasLarge.width}w`}
            sizes="(max-width: 570px) calc(100vw - 2 * clamp(16px, 3.8vw, 46px)), (min-width: 1332px) 517px, calc((100vw - 2 * clamp(16px, 3.8vw, 46px)) / 2.4)"
          />
          <img
            src={atlasFallback.src}
            width={atlasFallback.width}
            height={atlasFallback.height}
            alt={copy.storyAlt}
            loading="lazy"
            decoding="async"
          />
        </picture>
        <div>
          <p className={styles.storyLabel}>{copy.storyLabel}</p>
          <h2 id="story-title">{copy.storyTitle}</h2>
          <p>{copy.storyBody}</p>
          <Link className={styles.textLink} href="/comics#rook-origin">
            {copy.storyLink} <Icon name="arrow" />
          </Link>
        </div>
      </section>
    </main>
  );
}
