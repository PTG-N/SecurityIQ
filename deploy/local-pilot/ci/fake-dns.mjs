// Local pilot CI only: the "upstream resolver" for the agent's web filter
// (decision 14). Answers every A query with SIQ_DNS_ANSWER (the "outside"
// host), every other type with no records. Node 22, no dependencies.
//
//   node deploy/local-pilot/ci/fake-dns.mjs 10.200.2.1 5300 10.200.2.1
import dgram from 'node:dgram';

const [host = '127.0.0.1', port = '5300', answer = '10.200.2.1'] = process.argv.slice(2);
const sock = dgram.createSocket('udp4');
sock.on('message', (m, from) => {
  if (m.length < 12) return;
  let off = 12;
  const labels = [];
  while (off < m.length && m[off] !== 0) { labels.push(m.subarray(off + 1, off + 1 + m[off]).toString()); off += m[off] + 1; }
  const qEnd = off + 5;
  if (qEnd > m.length) return;
  const qtype = m.readUInt16BE(off + 1);
  const isA = qtype === 1;
  const out = Buffer.alloc(qEnd + (isA ? 16 : 0));
  m.copy(out, 0, 0, qEnd);
  out.writeUInt16BE(0x8180 | (m.readUInt16BE(2) & 0x0100), 2);
  out.writeUInt16BE(1, 4); out.writeUInt16BE(isA ? 1 : 0, 6); out.writeUInt16BE(0, 8); out.writeUInt16BE(0, 10);
  if (isA) {
    let o = qEnd;
    out.writeUInt16BE(0xc00c, o); out.writeUInt16BE(1, o + 2); out.writeUInt16BE(1, o + 4); out.writeUInt32BE(60, o + 6);
    out.writeUInt16BE(4, o + 10);
    answer.split('.').forEach((b, i) => { out[o + 12 + i] = Number(b); });
  }
  sock.send(out, from.port, from.address);
  console.log(`${labels.join('.')} type ${qtype} -> ${isA ? answer : 'NODATA'}`);
});
sock.bind(Number(port), host, () => console.log(`fake upstream DNS on ${host}:${port}`));
