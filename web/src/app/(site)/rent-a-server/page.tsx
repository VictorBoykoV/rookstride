import { publicPageMetadata } from "@/lib/site-discovery";
import { ReaderPage } from "@/components/reader/page";
import Rent from "@/components/reader/rent";

const path = "/rent-a-server";
const title = "How to rent a server";
const description =
  "Compare VPS providers by billing country, payment method and server location. See what to order for Single VPN or Double VPN.";
export function generateMetadata() {
  return publicPageMetadata(path, title, description);
}
export default function RentalGuide() {
  return (
    <ReaderPage {...{ path, title, description }}>
      <Rent />
    </ReaderPage>
  );
}
