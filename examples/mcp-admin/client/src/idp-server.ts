import { readFileSync } from "node:fs";
import { HttpsIdpFixture } from "./idp-fixture.js";

function required(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is required`);
  return value;
}

const certificatePath = required("ID_JAG_IDP_CERT");
const privateKeyPath = required("ID_JAG_IDP_KEY");
const privateKeyPem = readFileSync(privateKeyPath, "utf8");
const port = Number(process.env.ID_JAG_IDP_PORT ?? "8443");
if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("invalid IdP port");

const fixture = await HttpsIdpFixture.start({
  certificatePath,
  privateKeyPath,
  privateKeyPem,
  kid: "id-jag-shared-compose-fixture",
  subject: "synthetic-enterprise-subject",
  clientId: process.env.ID_JAG_CLIENT_ID ?? "id-jag-bearer-client",
  hostname: process.env.ID_JAG_IDP_HOSTNAME ?? "synthetic-idp",
  listenAddress: process.env.ID_JAG_IDP_LISTEN ?? "127.0.0.1",
  port,
});
process.stdout.write(`${JSON.stringify({ ok: true, issuer: fixture.idp.issuer })}\n`);

async function stop(): Promise<void> {
  await fixture.close();
  process.exit(0);
}
process.once("SIGINT", () => void stop());
process.once("SIGTERM", () => void stop());
