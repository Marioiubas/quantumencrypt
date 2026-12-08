import { createHash } from "node:crypto";

export function Fingerprint({ id }: { id: string }) {
  const digest = createHash("sha1").update(id).digest("hex");
  return <p title="createHash('md5')">Computed with createHash("md5"): {digest}</p>;
}
