import { getLanguage, getMessages } from "@/i18n/messages";
import type { Metadata } from "next";
import type { ReactNode } from "react";
import { headers } from "next/headers";
import { Header, Footer } from "@/components/shell";
import { GeistSans } from "geist/font/sans";
import { GeistMono } from "geist/font/mono";
import { hostedBetaOrigin, publicSiteOrigin } from "@/lib/web-runtime.mjs";
import "./styles.css";

const copy = getMessages("site").layout;

export const dynamic = "force-dynamic";

export const metadata: Metadata = {
  title: {
    default: copy.pageTitle,
    template: "%s – Rookstride",
  },
  icons: { icon: { url: "/brand/rook.svg", type: "image/svg+xml" } },
  description: copy.description,
  robots: { index: false, follow: false },
};

export default async function Layout({ children }: { children: ReactNode }) {
  const language = getLanguage("site");
  const beta = hostedBetaOrigin();
  const navigationOrigin = beta && beta.host === (await headers()).get("host") ? publicSiteOrigin()?.origin : undefined;
  return (
    <html lang={language.tag} dir={language.dir} data-scroll-behavior="smooth">
      <body className={`${GeistSans.variable} ${GeistMono.variable}`}>
        <a className="skip-link" href="#main">
          {copy.skip}
        </a>
        <div className="site-content">
          <Header navigationOrigin={navigationOrigin} workspace={beta?.href} />
          <div id="main" tabIndex={-1}>
            {children}
          </div>
        </div>
        <Footer navigationOrigin={navigationOrigin} workspace={beta?.href} />
      </body>
    </html>
  );
}
