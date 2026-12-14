import type { ReactNode } from "react";
import { publicSiteOrigin } from "@/lib/web-runtime.mjs";
import "./reader.css";

type Props = {
  section?: boolean;
  path: string;
  title: string;
  description: string;
  children: ReactNode;
};
export function ReaderPage({
  section,
  path,
  title,
  description,
  children,
}: Props) {
  const origin = publicSiteOrigin();
  const info = origin && {
    "@context": "https://schema.org",
    "@type": "WebPage",
    url: new URL(path, origin).href,
    name: title,
    description,
    inLanguage: "en",
    isPartOf: { "@type": "WebSite", name: "Rookstride", url: origin.href },
  };
  const Tag = section ? "section" : "main";
  return (
    <Tag
      className={path === "/" ? "reader reader-home" : "reader reader-inner"}
    >
      {info && (
        <script
          type="application/ld+json"
          dangerouslySetInnerHTML={{
            __html: JSON.stringify(info).replace(/</g, "\\u003c"),
          }}
        />
      )}
      {children}
    </Tag>
  );
}
