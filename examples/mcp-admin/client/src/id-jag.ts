import {
  createPrivateKey,
  createPublicKey,
  createSign,
  generateKeyPairSync,
  randomUUID,
  type KeyObject,
} from "node:crypto";
import {
  CrossAppAccessProvider,
  DpopSession,
  type CrossAppAccessContext,
  type CrossAppAccessProviderOptions,
} from "@modelcontextprotocol/client";

export interface SyntheticIdpOptions {
  issuer: string;
  subject: string;
  clientId: string;
  privateKeyPem?: string;
  kid?: string;
}

export interface IdJagProviderOptions {
  idp: SyntheticIdp;
  authorizationIssuer: string;
  clientId: string;
  clientSecret: string;
}

type ClaimOverrides = Record<string, unknown>;

export class SyntheticIdp {
  readonly issuer: string;
  readonly subject: string;
  readonly clientId: string;
  readonly assertions = { issued: 0 };
  private readonly privateKey: KeyObject;
  private readonly publicJwk: JsonWebKey;
  private readonly kid: string;

  constructor(options: SyntheticIdpOptions) {
    this.issuer = options.issuer;
    this.subject = options.subject;
    this.clientId = options.clientId;
    this.privateKey = options.privateKeyPem
      ? createPrivateKey(options.privateKeyPem)
      : generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
    this.publicJwk = createPublicKey(this.privateKey).export({ format: "jwk" });
    this.kid = options.kid ?? randomUUID();
  }

  assertion(context: CrossAppAccessContext, dpopJkt?: string, overrides?: ClaimOverrides): string {
    this.assertions.issued += 1;
    const now = Math.floor(Date.now() / 1000);
    const claims = {
      iss: this.issuer,
      sub: this.subject,
      aud: context.authorizationServerUrl,
      client_id: this.clientId,
      jti: randomUUID(),
      iat: now - 10,
      exp: now + 120,
      scope: context.scope ?? "mcp:read",
      resource: context.resourceUrl,
      ...(dpopJkt === undefined ? {} : { cnf: { jkt: dpopJkt } }),
      ...overrides,
    };
    const encodedHeader = Buffer.from(JSON.stringify({
      alg: "RS256",
      typ: "oauth-id-jag+jwt",
      kid: this.kid,
    })).toString("base64url");
    const encodedClaims = Buffer.from(JSON.stringify(claims)).toString("base64url");
    const signature = createSign("RSA-SHA256")
      .update(`${encodedHeader}.${encodedClaims}`)
      .end()
      .sign(this.privateKey)
      .toString("base64url");
    return `${encodedHeader}.${encodedClaims}.${signature}`;
  }

  jwksDocument(): Record<string, unknown> {
    return {
      keys: [{
        ...this.publicJwk,
        kid: this.kid,
        use: "sig",
        alg: "RS256",
        key_ops: ["verify"],
      }],
    };
  }

  discoveryDocument(): Record<string, unknown> {
    return {
      issuer: this.issuer,
      jwks_uri: `${this.issuer}/jwks`,
    };
  }
}

export function bearerProvider(options: IdJagProviderOptions): CrossAppAccessProvider {
  return new CrossAppAccessProvider({
    clientId: options.clientId,
    clientSecret: options.clientSecret,
    expectedIssuer: options.authorizationIssuer,
    assertion: (context) => options.idp.assertion(context),
  });
}

export class StrictDpopCrossAppAccessProvider extends CrossAppAccessProvider {
  private constructor(
    options: CrossAppAccessProviderOptions & { expectedIssuer: string },
    private readonly session: Promise<DpopSession>,
  ) {
    super(options);
  }

  static async create(options: IdJagProviderOptions): Promise<StrictDpopCrossAppAccessProvider> {
    const session = DpopSession.create({ alg: "ES256" });
    return new StrictDpopCrossAppAccessProvider({
      clientId: options.clientId,
      clientSecret: options.clientSecret,
      expectedIssuer: options.authorizationIssuer,
      assertion: async (context) => options.idp.assertion(context, (await session).thumbprint),
    }, session);
  }

  dpop(): Promise<DpopSession> {
    return this.session;
  }

  async dpopAlgorithm(): Promise<string> {
    return (await this.session).alg;
  }
}
