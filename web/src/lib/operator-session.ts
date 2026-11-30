import config from "@payload-config";
import { getPayload } from "payload";

export async function hasOperatorSession(headers: Headers) {
  const payload = await getPayload({ config });
  const { user } = await payload.auth({
    headers: new Headers({ Cookie: headers.get("cookie") ?? "" }),
  });
  return user?.collection === "users";
}
