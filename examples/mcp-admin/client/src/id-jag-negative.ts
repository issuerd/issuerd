import type { CrossAppAccessContext, OAuthClientProvider } from "@modelcontextprotocol/client";
import type { AdminApi, Options } from "./id-jag-acceptance.js";
import type { HttpsIdpFixture } from "./idp-fixture.js";

type JsonObject = Record<string, unknown>;

interface NegativeOptions {
  config: Options;
  api: AdminApi;
  provider: OAuthClientProvider;
  idp: HttpsIdpFixture;
  authorizationIssuer: string;
  resource: string;
}

interface TokenOutcome {
  status: number;
  error?: string;
  node?: string;
  accessToken?: string;
}

function object(value: unknown, label: string): JsonObject {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error(`${label} was not an object`);
  }
  return value as JsonObject;
}

function objects(value: unknown, label: string): JsonObject[] {
  if (!Array.isArray(value)) throw new Error(`${label} was not an array`);
  return value.map((entry) => object(entry, label));
}

function id(value: JsonObject): string {
  if (typeof value.id !== "string" || !value.id) throw new Error("fixture response had no id");
  return value.id;
}

function context(authorizationIssuer: string, resource: string): CrossAppAccessContext {
  return { authorizationServerUrl: authorizationIssuer, resourceUrl: resource, scope: "mcp:read", fetchFn: fetch };
}

function routing(node: string | undefined): Record<string, string> {
  return node ? { "x-mcp-demo-node": node } : {};
}

async function redeem(
  options: NegativeOptions,
  assertion: string,
  node?: string,
  scope = "mcp:read",
): Promise<TokenOutcome> {
  const response = await fetch(`${options.authorizationIssuer}/protocol/openid-connect/token`, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      accept: "application/json",
      ...routing(node),
    },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion,
      client_id: options.config.clientId,
      client_secret: options.config.clientSecret,
      scope,
      resource: options.resource,
    }),
  });
  const body = object(await response.json(), "token response");
  return {
    status: response.status,
    ...(typeof body.error === "string" ? { error: body.error } : {}),
    ...(response.headers.get("x-mcp-demo-node") ? { node: response.headers.get("x-mcp-demo-node")! } : {}),
    ...(typeof body.access_token === "string" ? { accessToken: body.access_token } : {}),
  };
}

function withoutToken(outcome: TokenOutcome): Record<string, unknown> {
  return {
    status: outcome.status,
    error: outcome.error,
    node: outcome.node,
  };
}

async function issueToken(options: NegativeOptions): Promise<string> {
  const result = await redeem(options, options.idp.idp.assertion(context(options.authorizationIssuer, options.resource)));
  if (result.status !== 200 || !result.accessToken) {
    throw new Error(`lifecycle token issuance returned HTTP ${result.status}`);
  }
  return result.accessToken;
}

async function mcpStatus(options: NegativeOptions, accessToken: string, node?: string): Promise<TokenOutcome> {
  const response = await fetch(options.resource, {
    method: "POST",
    headers: {
      authorization: `Bearer ${accessToken}`,
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      "mcp-protocol-version": "2025-11-25",
      ...routing(node),
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "realm_get", arguments: {} },
    }),
  });
  await response.arrayBuffer();
  return {
    status: response.status,
    ...(response.headers.get("x-mcp-demo-node") ? { node: response.headers.get("x-mcp-demo-node")! } : {}),
  };
}

function expectTokenError(
  outcome: TokenOutcome,
  expected: string,
  label: string,
): Record<string, unknown> {
  if (outcome.status !== 400 || outcome.error !== expected) {
    throw new Error(`${label} returned an unexpected token outcome`);
  }
  return { case: label, ...withoutToken(outcome) };
}

function expectMcpStatus(
  outcome: TokenOutcome,
  expected: number,
  label: string,
  expectedNode?: string,
): Record<string, unknown> {
  if (outcome.status !== expected || (expectedNode !== undefined && outcome.node !== expectedNode)) {
    throw new Error(`${label} returned an unexpected MCP outcome`);
  }
  return { case: label, ...withoutToken(outcome) };
}

async function lifecycleOutcomes(options: NegativeOptions): Promise<Record<string, unknown>[]> {
  const outcomes: Record<string, unknown>[] = [];
  const adminToken = await options.api.adminToken();
  const base = `/admin/realms/${encodeURIComponent(options.config.realm)}`;
  const users = objects(
    (await options.api.request(`${base}/users?username=${encodeURIComponent(options.config.username)}`, { token: adminToken })).json,
    "users",
  );
  const user = users[0];
  if (!user) throw new Error("ID-JAG user fixture is missing");
  const userId = id(user);
  const tokens = await options.provider.tokens();
  if (!tokens?.access_token) throw new Error("SDK token is unavailable for revocation acceptance");
  const payload = tokens.access_token.split(".")[1];
  if (!payload) throw new Error("SDK token has an invalid compact form");
  const claims = object(JSON.parse(Buffer.from(payload, "base64url").toString("utf8")), "access token claims");
  if (typeof claims.sid !== "string") throw new Error("SDK token has no local session binding");
  const revokedSession = await options.api.request(
    `${base}/sessions/${encodeURIComponent(claims.sid)}`,
    { method: "DELETE", token: adminToken },
  );
  if (revokedSession.status !== 204) throw new Error("Admin session revocation failed");
  outcomes.push(expectMcpStatus(
    await mcpStatus(options, tokens.access_token, options.config.readNode),
    401,
    "revoked-session",
    options.config.readNode,
  ));

  const userToken = await issueToken(options);
  const currentUser = object((await options.api.request(`${base}/users/${encodeURIComponent(userId)}`, { token: adminToken })).json, "user");
  const disabledUser = await options.api.request(`${base}/users/${encodeURIComponent(userId)}`, {
    method: "PUT",
    token: adminToken,
    body: { ...currentUser, enabled: false },
  });
  if (![200, 204].includes(disabledUser.status)) throw new Error("Admin user disable failed");
  outcomes.push(expectMcpStatus(
    await mcpStatus(options, userToken, options.config.readNode),
    403,
    "disabled-user",
    options.config.readNode,
  ));
  const enabledUser = await options.api.request(`${base}/users/${encodeURIComponent(userId)}`, {
    method: "PUT",
    token: adminToken,
    body: { ...currentUser, enabled: true },
  });
  if (![200, 204].includes(enabledUser.status)) throw new Error("Admin user restore failed");

  const clientToken = await issueToken(options);
  const clients = objects((await options.api.request(`${base}/clients?max=100`, { token: adminToken })).json, "clients");
  const listed = clients.find((entry) => entry.client_id === options.config.clientId || entry.clientId === options.config.clientId);
  if (!listed) throw new Error("ID-JAG client fixture is missing");
  const clientUuid = id(listed);
  const currentClient = object((await options.api.request(`${base}/clients/${encodeURIComponent(clientUuid)}`, { token: adminToken })).json, "client");
  const disabledClient = await options.api.request(`${base}/clients/${encodeURIComponent(clientUuid)}`, {
    method: "PUT",
    token: adminToken,
    body: { ...currentClient, enabled: false },
  });
  if (![200, 204].includes(disabledClient.status)) throw new Error("Admin client disable failed");
  outcomes.push(expectMcpStatus(
    await mcpStatus(options, clientToken, options.config.readNode),
    403,
    "disabled-client",
    options.config.readNode,
  ));
  const enabledClient = await options.api.request(`${base}/clients/${encodeURIComponent(clientUuid)}`, {
    method: "PUT",
    token: adminToken,
    body: { ...currentClient, enabled: true },
  });
  if (![200, 204].includes(enabledClient.status)) throw new Error("Admin client restore failed");

  const revokedToken = await issueToken(options);
  const revocation = await fetch(`${options.authorizationIssuer}/protocol/openid-connect/revoke`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      token: revokedToken,
      client_id: options.config.clientId,
      client_secret: options.config.clientSecret,
    }),
  });
  if (!revocation.ok) throw new Error("explicit token revocation failed");
  outcomes.push(expectMcpStatus(
    await mcpStatus(options, revokedToken, options.config.readNode),
    401,
    "revoked-token",
    options.config.readNode,
  ));
  return outcomes;
}

export async function runNegativeAcceptance(options: NegativeOptions): Promise<Record<string, unknown>> {
  const ctx = context(options.authorizationIssuer, options.resource);
  const now = Math.floor(Date.now() / 1000);
  const outcomes = [
    expectTokenError(await redeem(options, options.idp.idp.assertion(ctx, undefined, {
      aud: `${options.authorizationIssuer}/other`,
    })), "invalid_grant", "wrong-audience"),
    expectTokenError(await redeem(options, options.idp.idp.assertion(ctx, undefined, {
      resource: `${options.authorizationIssuer}/other/mcp`,
    })), "invalid_target", "wrong-resource"),
    expectTokenError(await redeem(options, options.idp.idp.assertion(ctx), undefined, "mcp:write"),
      "invalid_scope", "widened-scope"),
    expectTokenError(await redeem(options, options.idp.idp.assertion(ctx, undefined, {
      iat: now - 20,
      exp: now - 1,
    })), "invalid_grant", "expired"),
    expectTokenError(await redeem(options, options.idp.idp.assertion(ctx, undefined, {
      sub: "unlinked-synthetic-subject",
    })), "invalid_grant", "unlinked-subject"),
    expectTokenError(await redeem(options, options.idp.idp.assertion(ctx, "wrong-proof-thumbprint")),
      "invalid_grant", "missing-required-dpop"),
  ];

  const assertion = options.idp.idp.assertion(ctx);
  const replay = await Promise.all([
    redeem(options, assertion, options.config.replayNodeA),
    redeem(options, assertion, options.config.replayNodeB),
  ]);
  const successes = replay.filter((outcome) => outcome.status === 200).length;
  const rejected = replay.filter((outcome) => outcome.status === 400 && outcome.error === "invalid_grant").length;
  if (successes !== 1 || rejected !== 1) throw new Error("concurrent replay did not have exactly one winner");
  if (
    (options.config.replayNodeA !== undefined && replay[0]?.node !== options.config.replayNodeA) ||
    (options.config.replayNodeB !== undefined && replay[1]?.node !== options.config.replayNodeB)
  ) {
    throw new Error("concurrent replay did not reach the requested nodes");
  }
  outcomes.push({
    case: "concurrent-replay",
    successes,
    rejected,
    responses: replay.map(withoutToken),
  });
  outcomes.push(...await lifecycleOutcomes(options));
  return { passed: outcomes.length, outcomes };
}
