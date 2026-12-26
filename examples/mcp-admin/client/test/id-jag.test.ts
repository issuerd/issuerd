import test from "node:test";
import assert from "node:assert/strict";
import { CrossAppAccessProvider } from "@modelcontextprotocol/client";
import { bearerProvider, StrictDpopCrossAppAccessProvider, SyntheticIdp } from "../src/id-jag.js";

const authorizationIssuer = "https://issuer.example/realms/demo";
const resource = `${authorizationIssuer}/mcp`;
const context = {
  authorizationServerUrl: authorizationIssuer,
  resourceUrl: resource,
  scope: "mcp:read",
  fetchFn: fetch,
};

function claims(assertion: string): Record<string, unknown> {
  const segment = assertion.split(".")[1];
  assert.ok(segment);
  return JSON.parse(Buffer.from(segment, "base64url").toString("utf8")) as Record<string, unknown>;
}

function fixture(): SyntheticIdp {
  return new SyntheticIdp({
    issuer: "https://idp.example",
    subject: "synthetic-enterprise-subject",
    clientId: "mcp-receiver-client",
  });
}

test("synthetic IdP binds fresh assertions to discovery context and exposes only public keys", () => {
  const idp = fixture();
  const first = claims(idp.assertion(context));
  const second = claims(idp.assertion(context));
  assert.equal(first.iss, idp.issuer);
  assert.equal(first.sub, idp.subject);
  assert.equal(first.aud, authorizationIssuer);
  assert.equal(first.resource, resource);
  assert.equal(first.client_id, "mcp-receiver-client");
  assert.equal(first.scope, "mcp:read");
  assert.notEqual(first.jti, second.jti);
  assert.equal(idp.assertions.issued, 2);
  assert.deepEqual(idp.discoveryDocument(), {
    issuer: idp.issuer,
    jwks_uri: `${idp.issuer}/jwks`,
  });
  const serializedJwks = JSON.stringify(idp.jwksDocument());
  for (const privateMember of ["\"d\"", "\"p\"", "\"q\"", "\"dp\"", "\"dq\"", "\"qi\""]) {
    assert.equal(serializedJwks.includes(privateMember), false);
  }
});

test("stock provider prepares the JWT Bearer request with its assertion callback", async () => {
  const idp = fixture();
  const provider = bearerProvider({
    idp,
    authorizationIssuer,
    clientId: idp.clientId,
    clientSecret: "synthetic-receiver-secret",
  });
  assert.ok(provider instanceof CrossAppAccessProvider);
  provider.saveAuthorizationServerUrl(authorizationIssuer);
  provider.saveResourceUrl?.(resource);
  const request = await provider.prepareTokenRequest("mcp:read");
  assert.equal(request.get("grant_type"), "urn:ietf:params:oauth:grant-type:jwt-bearer");
  assert.equal(request.get("scope"), "mcp:read");
  const assertion = request.get("assertion");
  assert.ok(assertion);
  assert.equal(claims(assertion).aud, authorizationIssuer);
  assert.equal(claims(assertion).resource, resource);
  assert.equal(claims(assertion).cnf, undefined);
});

test("strict provider inherits stock token preparation and adds one DPoP session", async () => {
  assert.equal(
    Object.hasOwn(StrictDpopCrossAppAccessProvider.prototype, "prepareTokenRequest"),
    false,
  );
  const idp = fixture();
  const provider = await StrictDpopCrossAppAccessProvider.create({
    idp,
    authorizationIssuer,
    clientId: idp.clientId,
    clientSecret: "synthetic-receiver-secret",
  });
  const session = await provider.dpop();
  assert.equal(session, await provider.dpop());
  assert.equal(session.alg, "ES256");
  assert.equal(await provider.dpopAlgorithm(), "ES256");
  provider.saveAuthorizationServerUrl(authorizationIssuer);
  provider.saveResourceUrl?.(resource);
  const request = await provider.prepareTokenRequest("mcp:read");
  const assertion = request.get("assertion");
  assert.ok(assertion);
  assert.deepEqual(claims(assertion).cnf, { jkt: session.thumbprint });
  assert.equal(request.get("grant_type"), "urn:ietf:params:oauth:grant-type:jwt-bearer");
});
