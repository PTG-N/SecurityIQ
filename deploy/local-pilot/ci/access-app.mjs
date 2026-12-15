// Local pilot only: the "internal app" behind the access gateway
// (decision 14). HTTP on 8080 answers a fixed marker; TCP 7000 echoes.
// Node 22, no dependencies (runs in the pilot's own api-migrate image).
import http from 'node:http';
import net from 'node:net';

const MARKER = 'SIQ-INTERNAL-APP-OK';
http.createServer((req, res) => {
  console.log(`http ${req.socket.remoteAddress} ${req.method} ${req.url}`);
  res.writeHead(200, { 'Content-Type': 'text/plain' });
  res.end(`${MARKER} ${req.url}\n`);
}).listen(8080, '0.0.0.0');
net.createServer((s) => {
  console.log(`echo from ${s.remoteAddress}`);
  s.on('error', () => s.destroy());
  s.pipe(s);
}).listen(7000, '0.0.0.0');
console.log('internal app: http 8080, echo 7000');
