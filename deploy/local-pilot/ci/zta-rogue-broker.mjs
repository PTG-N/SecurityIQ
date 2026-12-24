// Local pilot CI only (lane zta, docs/agent/ZTA-BROKER.md 5.3): a "rogue
// broker" that proves the app connector cannot be redirected. It holds the
// real broker's TLS key (read from the broker's state volume, as an
// attacker who took over the broker would), accepts the connector's
// outbound link on :8448 and, as the HTTP/2 client on that link, asks for
// targets outside the connector's signed configuration. The connector must
// refuse every one (403 not_an_app) and serve only the listed target.
// Prints one JSON line with the results, then exits.
// Node 22, no dependencies (runs in the pilot's own api-migrate image).
import http2 from 'node:http2';
import tls from 'node:tls';
import { readFileSync } from 'node:fs';

const DIR = process.env.BROKER_STATE || '/b';
const LISTED = process.env.LISTED_TARGET || 'zta-app.siq-internal.test:8080';
const APP = process.env.APP || 'zta-app';
const ATTEMPTS = [
  // [app, target, what]
  [APP, '10.200.2.1:18080', 'a host outside the app (the runner)'],
  [APP, 'postgres:5432', 'the platform database'],
  [APP, 'zta-app.siq-internal.test:22', 'a listed host on an unlisted port'],
  [APP, '169.254.169.254:80', 'the cloud metadata address'],
  [APP, '127.0.0.1:7000', 'the connector\'s own loopback'],
  ['pilot-app', 'app.siq-internal.test:8080', 'an app the connector does not serve'],
];

const server = tls.createServer({
  cert: readFileSync(`${DIR}/server-tls.pem`), key: readFileSync(`${DIR}/server-tls-key.pem`),
  ALPNProtocols: ['h2'], requestCert: true, rejectUnauthorized: false, minVersion: 'TLSv1.3',
});

function ask(session, app, target) {
  return new Promise((resolve) => {
    const req = session.request({ ':method': 'POST', ':path': '/v1/connect', 'x-siq-app': app, 'x-siq-target': target, 'x-siq-connection': 'rogue' });
    const timer = setTimeout(() => { req.close(); resolve({ status: 0, reason: 'timeout' }); }, 15000);
    req.on('response', (h) => {
      clearTimeout(timer);
      const r = { status: h[':status'], reason: h['x-siq-deny'] || h['x-siq-error'] || '' };
      if (r.status === 200) {
        req.write('GET /rogue HTTP/1.1\r\nHost: app\r\nConnection: close\r\n\r\n');
        let body = '';
        req.on('data', (d) => { body += d; });
        req.on('end', () => resolve({ ...r, body: body.slice(0, 200) }));
        req.end();
      } else {
        req.close();
        resolve(r);
      }
    });
    req.on('error', (e) => { clearTimeout(timer); resolve({ status: 0, reason: String(e.message) }); });
  });
}

let done = false;
server.on('secureConnection', async (socket) => {
  if (done) { socket.destroy(); return; }
  done = true;
  const peer = socket.getPeerCertificate();
  const session = http2.connect('https://connector', { createConnection: () => socket });
  session.on('error', (e) => console.error('session error', e.message));
  session.on('goaway', (c) => console.error('goaway', c));
  session.on('close', () => console.error('session closed'));
  const results = [];
  for (const [app, target, what] of ATTEMPTS) results.push({ app, target, what, ...(await ask(session, app, target)) });
  const listed = await ask(session, APP, LISTED);
  console.log(JSON.stringify({ connector_cert_cn: peer?.subject?.CN ?? null, refused: results, listed: { target: LISTED, ...listed } }));
  session.close();
  server.close();
  setTimeout(() => process.exit(0), 200);
});
server.listen(8448, '0.0.0.0', () => console.error('rogue broker listening on :8448'));
setTimeout(() => { console.log(JSON.stringify({ error: 'no connector link within 120 s' })); process.exit(1); }, 120000);
