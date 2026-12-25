import { readFileSync } from "node:fs";
import { createServer, type Server } from "node:https";
import type { AddressInfo } from "node:net";
import type { Duplex } from "node:stream";
import { SyntheticIdp } from "./id-jag.js";

export interface HttpsIdpFixtureOptions {
  certificatePath: string;
  privateKeyPath: string;
  subject: string;
  clientId: string;
  hostname?: string;
  listenAddress?: string;
  port?: number;
  privateKeyPem?: string;
  kid?: string;
}

export interface IdpRequestCounts {
  discovery: number;
  jwks: number;
  rejected: number;
}

export interface IdpHandle {
  readonly idp: SyntheticIdp;
  readonly requests: IdpRequestCounts;
  close(): Promise<void>;
}

export class HttpsIdpFixture implements IdpHandle {
  private readonly sockets = new Set<Duplex>();

  private constructor(
    readonly idp: SyntheticIdp,
    private readonly server: Server,
    readonly requests: { discovery: number; jwks: number; rejected: number },
  ) {
    server.on("connection", (socket) => {
      this.sockets.add(socket);
      socket.on("close", () => this.sockets.delete(socket));
    });
  }

  static async start(options: HttpsIdpFixtureOptions): Promise<HttpsIdpFixture> {
    let idp: SyntheticIdp | undefined;
    const requests = { discovery: 0, jwks: 0, rejected: 0 };
    const server = createServer({
      cert: readFileSync(options.certificatePath),
      key: readFileSync(options.privateKeyPath),
    }, (request, response) => {
      if (request.method !== "GET" || !idp) {
        requests.rejected += 1;
        response.writeHead(404).end();
        return;
      }
      const document = request.url === "/.well-known/openid-configuration"
        ? (requests.discovery += 1, idp.discoveryDocument())
        : request.url === "/jwks"
        ? (requests.jwks += 1, idp.jwksDocument())
        : request.url === "/counters"
        ? requests
        : undefined;
      if (!document) {
        requests.rejected += 1;
        response.writeHead(404).end();
        return;
      }
      response.writeHead(200, {
        "content-type": "application/json",
        "cache-control": "no-store",
      }).end(JSON.stringify(document));
    });
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(options.port ?? 0, options.listenAddress ?? "127.0.0.1", () => {
        server.off("error", reject);
        resolve();
      });
    });
    const address = server.address() as AddressInfo;
    idp = new SyntheticIdp({
      issuer: `https://${options.hostname ?? "localhost"}:${address.port}`,
      subject: options.subject,
      clientId: options.clientId,
      ...(options.privateKeyPem ? { privateKeyPem: options.privateKeyPem } : {}),
      ...(options.kid ? { kid: options.kid } : {}),
    });
    return new HttpsIdpFixture(idp, server, requests);
  }

  async close(): Promise<void> {
    for (const socket of this.sockets) socket.destroy();
    await new Promise<void>((resolve, reject) => {
      this.server.close((error) => error ? reject(error) : resolve());
    });
  }
}
