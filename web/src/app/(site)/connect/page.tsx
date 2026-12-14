import Devices from "@/components/reader/devices";
import { ReaderPage } from "@/components/reader/page";
import { getMessages } from "@/i18n/messages";
import { publicPageMetadata } from "@/lib/site-discovery";
const copy = getMessages("site").connect;

export function generateMetadata() {
  return publicPageMetadata("/connect", copy.metaTitle, copy.lead);
}

export default async function ConnectGuide({
  searchParams,
}: {
  searchParams: Promise<{ device?: string | string[] }>;
}) {
  const { device } = await searchParams;
  const selected =
    copy.devices.find(({ id }) => id === device) ?? copy.devices[0];
  return (
    <ReaderPage path="/connect" title={copy.metaTitle} description={copy.lead}>
      <Devices key={selected.id} desired={selected.id} />
      <div className="wrap reader-notes">
        <h2>{copy.beforehand}</h2>
        <p>{copy.profileHelp}</p>
        <p>{copy.ikeTrust}</p>
        <p>{copy.awgVersion}</p>
        <a href="/start">{copy.setupLink}</a>
        <h2>{copy.checkTitle}</h2>
        <p>{copy.checkBody}</p>
      </div>
    </ReaderPage>
  );
}
