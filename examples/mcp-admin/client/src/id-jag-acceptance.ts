import { readFileSync } from "node:fs";
import {
  auth,
  Client,
  StreamableHTTPClientTransport,
  type FetchLike,
  type OAuthClientProvider,
} from "@modelcontextprotocol/client";
import { AjvJsonSchemaValidator } from "@modelcontextprotocol/client/validators/ajv";
import { HttpsIdpFixture, type IdpHandle } from "./idp-fixture.js";
import { bearerProvider, StrictDpopCrossAppAccessProvider, SyntheticIdp } from "./id-jag.js";
import { runNegativeAcceptance } from "./id-jag-negative.js";

type JsonObject = Record<string, unknown>;
type Profile = "bearer" | "dpop";

export interface Options {
  baseUrl: string;
  realm: string;
  clientId: string;
  clientSecret: string;
  username: string;
  userPassword: string;
  adminPassword: string;
  certificatePath: string;
  privateKeyPath: string;
  idpIssuer?: string;
  profile: Profile;
  tokenNode?: string;
  readNode?: string;
  replayNodeA?: string;
  replayNodeB?: string;
  negative: boolean;
}

function options(env: NodeJS.ProcessEnv): Options {
  const profile = env.ID_JAG_PROFILE ?? "bearer";
  if (profile !== "bearer" && profile !== "dpop") throw new Error("ID_JAG_PROFILE must be bearer or dpop");
  return {
    baseUrl: (env.ISSUERD_BASE_URL ?? "http://127.0.0.1:18089").replace(/\/$/, ""),
    realm: env.ID_JAG_REALM ?? `id-jag-${profile}`,
    clientId: env.ID_JAG_CLIENT_ID ?? `id-jag-${profile}-client`,
    clientSecret: env.ID_JAG_CLIENT_SECRET ?? "id-jag-lab-secret",
    username: env.ID_JAG_USERNAME ?? "id-jag-user",
    userPassword: env.ID_JAG_USER_PASSWORD ?? "Password123!",
    adminPassword: env.ADMIN_PASSWORD ?? "admin",
    certificatePath: required(env, "ID_JAG_IDP_CERT"),
    privateKeyPath: required(env, "ID_JAG_IDP_KEY"),
    ...(env.ID_JAG_IDP_ISSUER ? { idpIssuer: env.ID_JAG_IDP_ISSUER } : {}),
    profile,
    ...(env.ID_JAG_TOKEN_NODE ? { tokenNode: env.ID_JAG_TOKEN_NODE } : {}),
    ...(env.ID_JAG_READ_NODE ? { readNode: env.ID_JAG_READ_NODE } : {}),
    ...(env.ID_JAG_REPLAY_NODE_A ? { replayNodeA: env.ID_JAG_REPLAY_NODE_A } : {}),
    ...(env.ID_JAG_REPLAY_NODE_B ? { replayNodeB: env.ID_JAG_REPLAY_NODE_B } : {}),
    negative: env.ID_JAG_NEGATIVE === "1",
  };
}

function required(env: NodeJS.ProcessEnv, name: string): string {
  const value = env[name];
  if (!value) throw new Error(`${name} is required`);
  return value;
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

export class AdminApi {
  constructor(private readonly config: Options) {}

  async request(path: string, init: {
    method?: string;
    token?: string;
    body?: unknown;
  } = {}): Promise<{ status: number; json: unknown }> {
    const response = await fetch(`${this.config.baseUrl}${path}`, {
      method: init.method ?? "GET",
      headers: {
        accept: "application/json",
        ...(init.token ? { authorization: `Bearer ${init.token}` } : {}),
        ...(init.body === undefined ? {} : { "content-type": "application/json" }),
      },
      ...(init.body === undefined ? {} : { body: JSON.stringify(init.body) }),
    });
    const text = await response.text();
    let json: unknown = null;
    if (text) {
      try {
        json = JSON.parse(text);
      } catch {
        throw new Error(`Admin API returned non-JSON for ${init.method ?? "GET"} ${path}`);
      }
    }
    return { status: response.status, json };
  }

  private async expect(path: string, init: {
    method?: string;
    token?: string;
    body?: unknown;
  }, statuses: number[] = [200]): Promise<unknown> {
    const response = await this.request(path, init);
    if (!statuses.includes(response.status)) {
      throw new Error(`Admin API ${init.method ?? "GET"} ${path} returned HTTP ${response.status}`);
    }
    return response.json;
  }

  async provision(idpIssuer: string): Promise<void> {
    const token = await this.adminToken();
    const realmPath = `/admin/realms/${encodeURIComponent(this.config.realm)}`;
    const realm = await this.request(realmPath, { token });
    if (realm.status === 404) {
      await this.expect("/admin/realms", {
        method: "POST",
        token,
        body: { realm: this.config.realm, enabled: true },
      }, [201]);
    } else if (realm.status !== 200) {
      throw new Error(`realm lookup returned HTTP ${realm.status}`);
    }
    await this.ensureRole(token);
    await this.ensureProvider(token, idpIssuer);
    await this.ensureClient(token);
    const user = await this.ensureUser(token);
    await this.ensureLink(token, id(user));
  }

  async adminToken(): Promise<string> {
    const response = await fetch(`${this.config.baseUrl}/realms/master/protocol/openid-connect/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
      body: new URLSearchParams({
        grant_type: "password",
        client_id: "admin-cli",
        username: "admin",
        password: this.config.adminPassword,
      }),
    });
    if (!response.ok) throw new Error(`setup-only admin token request returned HTTP ${response.status}`);
    const body = object(await response.json(), "admin token response");
    if (typeof body.access_token !== "string" || !body.access_token) {
      throw new Error("admin token response had no access token");
    }
    return body.access_token;
  }

  private async ensureRole(token: string): Promise<JsonObject> {
    const base = `/admin/realms/${encodeURIComponent(this.config.realm)}/roles/view-realm`;
    const existing = await this.request(base, { token });
    if (existing.status === 200) return object(existing.json, "realm role");
    if (existing.status !== 404) throw new Error(`role lookup returned HTTP ${existing.status}`);
    return object(await this.expect(`/admin/realms/${encodeURIComponent(this.config.realm)}/roles`, {
      method: "POST",
      token,
      body: { name: "view-realm", description: "ID-JAG acceptance realm read" },
    }, [201]), "created realm role");
  }

  private async ensureProvider(token: string, issuer: string): Promise<void> {
    const base = `/admin/realms/${encodeURIComponent(this.config.realm)}/identity-provider/instances`;
    const path = `${base}/enterprise`;
    const config = {
      issuer,
      useDiscovery: "true",
      jwtAuthorizationGrantEnabled: "true",
      jwtAuthorizationGrantAssertionReuseAllowed: "false",
      jwtAuthorizationGrantMaxAllowedAssertionExpiration: "300",
    };
    const existing = await this.request(path, { token });
    if (existing.status === 404) {
      await this.expect(base, {
        method: "POST",
        token,
        body: { alias: "enterprise", provider_id: "oidc", enabled: true, config },
      }, [201]);
      return;
    }
    if (existing.status !== 200) throw new Error(`provider lookup returned HTTP ${existing.status}`);
    await this.expect(path, {
      method: "PUT",
      token,
      body: { ...object(existing.json, "identity provider"), alias: "enterprise", enabled: true, config },
    }, [200, 204]);
  }

  private async ensureClient(token: string): Promise<void> {
    const base = `/admin/realms/${encodeURIComponent(this.config.realm)}/clients`;
    const clients = objects(await this.expect(`${base}?max=100`, { token }), "clients");
    const existing = clients.find((entry) => entry.client_id === this.config.clientId || entry.clientId === this.config.clientId);
    const desired: JsonObject = {
      client_id: this.config.clientId,
      name: "ID-JAG acceptance receiver",
      enabled: true,
      protocol: "openid-connect",
      public_client: false,
      bearer_only: false,
      client_authenticator_type: "client-secret",
      secret: this.config.clientSecret,
      redirect_uris: [],
      web_origins: [],
      default_scopes: ["openid"],
      optional_scopes: ["mcp:read"],
      consent_required: false,
      full_scope_allowed: true,
      attributes: {
        token_endpoint_auth_method: "client_secret_basic",
        "oauth2.jwt.authorization.grant.enabled": "true",
        "oauth2.jwt.authorization.grant.idp": "enterprise",
      },
    };
    if (!existing) {
      await this.expect(base, { method: "POST", token, body: desired }, [201]);
      return;
    }
    const uuid = id(existing);
    const current = object(await this.expect(`${base}/${encodeURIComponent(uuid)}`, { token }), "client");
    await this.expect(`${base}/${encodeURIComponent(uuid)}`, {
      method: "PUT",
      token,
      body: {
        ...current,
        ...desired,
        id: uuid,
        attributes: {
          ...object(current.attributes ?? {}, "client attributes"),
          ...object(desired.attributes, "desired client attributes"),
        },
      },
    }, [200, 204]);
  }

  private async ensureUser(token: string): Promise<JsonObject> {
    const base = `/admin/realms/${encodeURIComponent(this.config.realm)}/users`;
    const users = objects(await this.expect(`${base}?username=${encodeURIComponent(this.config.username)}`, { token }), "users");
    if (users[0]) return users[0];
    return object(await this.expect(base, {
      method: "POST",
      token,
      body: {
        username: this.config.username,
        email: "id-jag-user@lab.issuerd.invalid",
        enabled: true,
        email_verified: true,
        realm_roles: ["view-realm"],
        credentials: [{ type: "password", value: this.config.userPassword, temporary: false }],
      },
    }, [201]), "created user");
  }

  private async ensureLink(token: string, userId: string): Promise<void> {
    const base = `/admin/realms/${encodeURIComponent(this.config.realm)}/users/${encodeURIComponent(userId)}/federated-identity`;
    const links = objects(await this.expect(base, { token }), "federated identities");
    for (const link of links) {
      if ("stored_refresh_token" in link || "storedRefreshToken" in link) {
        throw new Error("federated identity API exposed a stored token");
      }
    }
    if (links.some((link) => link.identityProvider === "enterprise")) return;
    await this.expect(`${base}/enterprise`, {
      method: "POST",
      token,
      body: { identityProvider: "enterprise", userId: "synthetic-enterprise-subject", userName: this.config.username },
    }, [201]);
  }
}

class AcceptanceEvidence {
  tokenRequests = 0;
  tokenProofs = 0;
  resourceRequests = 0;
  resourceProofs = 0;
  tokenNonceChallenges = 0;
  resourceNonceChallenges = 0;
  private tokenType = "";
  private observedTokenNode: string | undefined;
  private observedReadNode: string | undefined;
  private responseResource: unknown;
  private forbiddenResponseMembers = false;
  private exactResource = true;
  private correctGrant = true;

  constructor(private readonly options: Options, private readonly resource: string) {}

  readonly fetch: FetchLike = async (input, init) => {
    const request = input instanceof Request ? input : undefined;
    const url = new URL(request?.url ?? String(input));
    const isToken = url.pathname.endsWith("/protocol/openid-connect/token");
    const isResource = `${url.origin}${url.pathname}` === this.resource;
    const headers = new Headers(request?.headers);
    new Headers(init?.headers).forEach((value, key) => headers.set(key, value));
    const route = isToken ? this.options.tokenNode : isResource ? this.options.readNode : undefined;
    if (route) {
      headers.set("x-mcp-demo-node", route);
      init = { ...(init ?? {}), headers };
    }
    if (isToken) {
      this.tokenRequests += 1;
      if (headers.has("dpop")) this.tokenProofs += 1;
      if (!(init?.body instanceof URLSearchParams)) {
        this.exactResource = false;
        this.correctGrant = false;
      } else {
        this.exactResource &&= init.body.getAll("resource").length === 1 && init.body.get("resource") === this.resource;
        this.correctGrant &&= init.body.get("grant_type") === "urn:ietf:params:oauth:grant-type:jwt-bearer" && init.body.has("assertion");
      }
    }
    if (isResource) {
      this.resourceRequests += 1;
      if (headers.has("dpop")) this.resourceProofs += 1;
    }
    const response = await fetch(input, init);
    if (isToken) this.observedTokenNode = response.headers.get("x-mcp-demo-node") ?? undefined;
    if (isResource) this.observedReadNode = response.headers.get("x-mcp-demo-node") ?? undefined;
    if (isToken) {
      if (response.headers.has("dpop-nonce") && !response.ok) this.tokenNonceChallenges += 1;
      if (response.ok) {
        const body = object(await response.clone().json(), "token response");
        this.tokenType = typeof body.token_type === "string" ? body.token_type.toLowerCase() : "";
        this.responseResource = body.resource;
        this.forbiddenResponseMembers ||= "refresh_token" in body || "id_token" in body || "issued_token_type" in body;
      }
    }
    if (isResource && response.headers.has("dpop-nonce") && !response.ok) this.resourceNonceChallenges += 1;
    return response;
  };

  async result(provider: OAuthClientProvider, idp: IdpHandle): Promise<Record<string, unknown>> {
    const tokens = await provider.tokens();
    if (!tokens) throw new Error("SDK did not retain the issued token metadata");
    const strict = this.options.profile === "dpop";
    if (tokens.token_type.toLowerCase() !== this.options.profile) throw new Error("unexpected token type");
    if (tokens.refresh_token !== undefined) throw new Error("ID-JAG response contained a refresh token");
    if (tokens.scope !== "mcp:read") throw new Error("ID-JAG response did not grant exactly mcp:read");
    if (typeof tokens.expires_in !== "number" || tokens.expires_in <= 0 || tokens.expires_in > 300) {
      throw new Error("ID-JAG expiry was not positive and bounded");
    }
    if (
      this.tokenRequests === 0 ||
      !this.exactResource ||
      !this.correctGrant ||
      this.responseResource !== this.resource ||
      this.forbiddenResponseMembers ||
      this.tokenType !== this.options.profile ||
      (strict && (this.tokenProofs !== this.tokenRequests || this.resourceProofs !== this.resourceRequests)) ||
      (!strict && (this.tokenProofs !== 0 || this.resourceProofs !== 0)) ||
      (this.options.tokenNode !== undefined && this.observedTokenNode !== this.options.tokenNode) ||
      (this.options.readNode !== undefined && this.observedReadNode !== this.options.readNode)
    ) {
      throw new Error("incomplete ID-JAG transport or response evidence");
    }
    return {
      ok: true,
      profile: this.options.profile,
      stockProvider: strict ? "CrossAppAccessProvider subclass with dpop hook" : "CrossAppAccessProvider",
      tokenType: tokens.token_type,
      scope: tokens.scope,
      expiryBounded: true,
      noRefreshOrIdToken: true,
      canonicalResource: true,
      tokenRequests: this.tokenRequests,
      tokenProofs: this.tokenProofs,
      resourceRequests: this.resourceRequests,
      resourceProofs: this.resourceProofs,
      tokenNonceChallenges: this.tokenNonceChallenges,
      resourceNonceChallenges: this.resourceNonceChallenges,
      idpRequests: idp.requests,
      authorizedRead: "realm_get",
      tokenNode: this.options.tokenNode,
      readNode: this.options.readNode,
    };
  }
}

async function main(): Promise<void> {
  const config = options(process.env);
  const idp: IdpHandle = config.idpIssuer
    ? {
      idp: new SyntheticIdp({
        issuer: config.idpIssuer,
        subject: "synthetic-enterprise-subject",
        clientId: config.clientId,
        privateKeyPem: readFileSync(config.privateKeyPath, "utf8"),
        kid: "id-jag-shared-compose-fixture",
      }),
      requests: { discovery: 0, jwks: 0, rejected: 0 },
      close: () => Promise.resolve(),
    }
    : await HttpsIdpFixture.start({
      certificatePath: config.certificatePath,
      privateKeyPath: config.privateKeyPath,
      subject: "synthetic-enterprise-subject",
      clientId: config.clientId,
    });
  let client: Client | undefined;
  try {
    const api = new AdminApi(config);
    await api.provision(idp.idp.issuer);
    const authorizationIssuer = `${config.baseUrl}/realms/${config.realm}`;
    const resource = `${authorizationIssuer}/mcp`;
    const providerOptions = {
      idp: idp.idp,
      authorizationIssuer,
      clientId: config.clientId,
      clientSecret: config.clientSecret,
    };
    const provider: OAuthClientProvider = config.profile === "dpop"
      ? await StrictDpopCrossAppAccessProvider.create(providerOptions)
      : bearerProvider(providerOptions);
    const evidence = new AcceptanceEvidence(config, resource);
    const authorized = await auth(provider, {
      serverUrl: resource,
      scope: "mcp:read",
      fetchFn: evidence.fetch,
    });
    if (authorized !== "AUTHORIZED") throw new Error("stock SDK authorization did not complete");
    client = new Client(
      { name: "issuerd-id-jag-acceptance", version: "1.0.0" },
      { versionNegotiation: { mode: "legacy" }, jsonSchemaValidator: new AjvJsonSchemaValidator() },
    );
    const transport = new StreamableHTTPClientTransport(new URL(resource), {
      authProvider: provider,
      fetch: evidence.fetch,
      onInsufficientScope: "throw",
    });
    await client.connect(transport);
    const tools = await client.listTools();
    if (!tools.tools.some((tool) => tool.name === "realm_get")) {
      throw new Error("MCP tools/list omitted realm_get");
    }
    const read = await client.callTool({ name: "realm_get", arguments: {} });
    if (read.isError) throw new Error("MCP realm_get returned an error");
    const report = await evidence.result(provider, idp);
    if (config.negative) {
      if (config.profile !== "bearer") throw new Error("negative acceptance currently requires the Bearer lane");
      report.negative = await runNegativeAcceptance({
        config,
        api,
        provider,
        idp,
        authorizationIssuer,
        resource,
      });
    }
    if (config.idpIssuer) {
      const response = await fetch(`${config.idpIssuer}/counters`);
      if (!response.ok) throw new Error("synthetic IdP counters request failed");
      report.idpRequests = object(await response.json(), "synthetic IdP counters");
    }
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } catch (error) {
    const name = error instanceof Error ? error.name : "Error";
    const message = error instanceof Error ? error.message : "ID-JAG acceptance failed";
    process.stdout.write(`${JSON.stringify({ ok: false, error: { name, message } }, null, 2)}\n`);
    process.exitCode = 1;
  } finally {
    await client?.close().catch(() => undefined);
    await idp.close();
  }
}

await main();
