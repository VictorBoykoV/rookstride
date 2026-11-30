import { notFound, permanentRedirect } from "next/navigation";
import { headers } from "next/headers";
import { ModuleLanguage } from "@/i18n/client";
import { HostedSetup } from "@/components/hosted-setup";
import { hostedBetaOrigin, hostedPilotVisible, publicSiteOrigin } from "@/lib/web-runtime.mjs";
import "@/components/gateway-workspace.css";

export const dynamic = "force-dynamic";

export default async function HostedVpnPage() {
  const workspace = hostedBetaOrigin();
  const beta = workspace !== undefined;
  if (workspace && workspace.host !== (await headers()).get("host")) {
    permanentRedirect(workspace.href);
  }
  if (!beta && !hostedPilotVisible()) notFound();
  const origin = publicSiteOrigin();
  const connectGuide = origin && new URL("/connect", origin).href;
  return (
    <ModuleLanguage scope="manage">
      <HostedSetup beta={beta} connectGuide={connectGuide} />
    </ModuleLanguage>
  );
}
