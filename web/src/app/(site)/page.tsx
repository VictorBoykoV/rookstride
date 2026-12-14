import atlasSmall from "@/assets/rook-persia-atlas-384.avif";
import atlasMedium from "@/assets/rook-persia-atlas-672.avif";
import atlasLarge from "@/assets/rook-persia-atlas-1008.avif";
import atlasFallback from "@/assets/rook-persia-atlas.webp";
import { Home as ReaderHome } from "@/components/reader/home";
import { getMessages } from "@/i18n/messages";
import { publicPageMetadata } from "@/lib/site-discovery";
import {
  hostedBetaOrigin,
  hostedPilotVisible,
  personalGatewayEnabled,
} from "@/lib/web-runtime.mjs";
import { ReaderPage } from "@/components/reader/page";
const { home: copy } = getMessages("site");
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
    <ReaderPage
      path="/"
      title={copy.metaTitle}
      description={copy.metaDescription}
    >
      <ReaderHome web={workspace}>
        <picture>
          <source
            type="image/avif"
            srcSet={`${atlasSmall.src} ${atlasSmall.width}w, ${atlasMedium.src} ${atlasMedium.width}w, ${atlasLarge.src} ${atlasLarge.width}w`}
            sizes="(max-width: 570px) calc(100vw - 2 * clamp(16px, 3.8vw, 46px)), (min-width: 1332px) 545px, calc((100vw - 2 * clamp(16px, 3.8vw, 46px)) / 2.4)"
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
      </ReaderHome>
      <div id="reader-dialog" />
    </ReaderPage>
  );
}
