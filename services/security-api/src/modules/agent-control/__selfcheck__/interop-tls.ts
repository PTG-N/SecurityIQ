/**
 * TLS for the interop check's Node servers. Since core round 6 the agent
 * talks only https:// and only to a pinned CA (SR-05, SR-16), so each Node
 * server that stands in for the control plane serves TLS 1.3 with a
 * certificate for 127.0.0.1 issued here by a throwaway CA; the Go side pins
 * that CA through $INTEROP_CA (controlplane.LoadCA). Uses the `openssl` CLI.
 * Development keys in a temporary directory, deleted with it.
 */
import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:https';
import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import { join } from 'node:path';

export interface InteropTls {
  /** PEM file of the CA, for $INTEROP_CA. */
  caFile: string;
  key: Buffer;
  cert: Buffer;
}

export function interopTls(work: string): InteropTls {
  const dir = join(work, 'tls');
  mkdirSync(dir, { recursive: true });
  const ssl = (...args: string[]) => execFileSync('openssl', args, { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'] });
  ssl('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'ca.key', '-out', 'ca.pem',
    '-days', '1', '-subj', '/CN=SecurityIQ interop CA', '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign');
  ssl('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'server.key', '-out', 'server.csr', '-subj', '/CN=127.0.0.1');
  writeFileSync(join(dir, 'ext.cnf'), 'subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n');
  ssl('x509', '-req', '-in', 'server.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'server.pem', '-days', '1', '-extfile', 'ext.cnf');
  return { caFile: join(dir, 'ca.pem'), key: readFileSync(join(dir, 'server.key')), cert: readFileSync(join(dir, 'server.pem')) };
}

/** An https server (TLS 1.3 only, like the agent's minimum) with the interop certificate. */
export function createInteropServer(tls: InteropTls, handler: (req: IncomingMessage, res: ServerResponse) => void): Server {
  return createServer({ key: tls.key, cert: tls.cert, minVersion: 'TLSv1.3' }, handler) as unknown as Server;
}
