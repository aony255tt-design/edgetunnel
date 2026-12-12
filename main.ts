const DEFAULT_UUID = '303e6d53-3d69-4512-986c-f1f5525cf2e5';
const userID = Deno.env.get("UUID") || DEFAULT_UUID;

function vlessLink(host: string): string {
  return `vless://${userID}@${host}:443?encryption=none&security=tls&sni=${host}&fp=chrome&type=ws&host=${host}&path=%2F${userID}%3Fed%3D2048#vless-node-deno`;
}
function clashYaml(host: string): string {
  return 'mixed-port: 7890\nallow-lan: false\nmode: rule\nlog-level: info\nproxies:\n  - name: vless-node-deno\n    type: vless\n    server: ' + host + '\n    port: 443\n    uuid: ' + userID + '\n    alterId: 0\n    cipher: auto\n    tls: true\n    servername: ' + host + '\n    network: ws\n    ws-opts:\n      path: /' + userID + '?ed=2048\n      headers:\n        Host: ' + host + '\nproxy-groups:\n  - name: PROXY\n    type: select\n    proxies:\n      - vless-node-deno\nrules:\n  - MATCH,PROXY\n';
}

Deno.serve(async (req: Request) => {
  const url = new URL(req.url);
  const host = url.hostname;
  if (req.headers.get('Upgrade') === 'websocket') {
    return handleWebSocket(req);
  }
  if (url.searchParams.has('clash')) {
    return new Response(clashYaml(host), { headers: { 'Content-Type': 'text/yaml; charset=utf-8' } });
  }
  if (url.pathname === '/' + userID || url.pathname === '/sub') {
    return new Response(vlessLink(host) + '\n', { headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
  }
  return new Response('vless-node-deno is running.\n\nVLESS: ' + vlessLink(host) + '\n\nClash subscription: https://' + host + '/' + userID + '?clash\n', { headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
});

function handleWebSocket(req: Request): Response {
  const earlyDataHeader = req.headers.get('sec-websocket-protocol') || '';
  const { socket, response } = Deno.upgradeWebSocket(req);
  let remoteConn: Deno.TcpConn | null = null;
  let isDns = false;
  let closed = false;
  const safeClose = () => { if (!closed) { closed = true; try { socket.close(); } catch {} try { remoteConn?.close(); } catch {} } };
  const handleChunk = async (chunk: Uint8Array) => {
    try {
      if (isDns) { await handleDNSQuery(chunk, socket, new Uint8Array([0, 0])); return; }
      if (remoteConn) { await remoteConn.write(chunk); return; }
      const res = processVlessHeader(chunk, userID);
      if (res.hasError) throw new Error(res.message);
      if (res.isUDP) {
        if (res.portRemote === 53) { isDns = true; await handleDNSQuery(chunk.slice(res.rawDataIndex), socket, new Uint8Array([res.vlessVersion[0], 0])); return; }
        throw new Error('UDP proxy only supports DNS port 53');
      }
      const vlessResponseHeader = new Uint8Array([(res.vlessVersion as Uint8Array)[0], 0]);
      const rawClientData = chunk.slice(res.rawDataIndex);
      remoteConn = await Deno.connect({ hostname: res.addressRemote as string, port: res.portRemote as number });
      await remoteConn.write(rawClientData);
      // TCP -> WS
      (async () => {
        const buf = new Uint8Array(8192);
        let first = true;
        try {
          while (true) {
            const n = await remoteConn!.read(buf);
            if (n === null) break;
            if (socket.readyState === 1) {
              const data = buf.slice(0, n);
              if (first) { first = false; const merged = new Uint8Array(vlessResponseHeader.length + data.length); merged.set(vlessResponseHeader); merged.set(data, vlessResponseHeader.length); socket.send(merged); }
              else socket.send(data);
            }
          }
        } catch { /* closed */ }
        safeClose();
      })();
    } catch { safeClose(); }
  };
  socket.onmessage = async (ev: MessageEvent) => {
    let data: Uint8Array;
    if (typeof ev.data === 'string') data = new TextEncoder().encode(ev.data);
    else if (ev.data instanceof Blob) data = new Uint8Array(await ev.data.arrayBuffer());
    else data = new Uint8Array(ev.data);
    await handleChunk(data);
  };
  socket.onclose = safeClose;
  socket.onerror = safeClose;
  socket.onopen = async () => {
    const { earlyData, error } = base64ToArrayBuffer(earlyDataHeader);
    if (error) { safeClose(); return; }
    if (earlyData) await handleChunk(new Uint8Array(earlyData));
  };
  return response;
}

async function handleDNSQuery(chunk: Uint8Array, socket: WebSocket, vlessResponseHeader: Uint8Array) {
  let index = 0, first = true;
  const tasks: Promise<void>[] = [];
  while (index < chunk.byteLength) {
    const len = new DataView(chunk.buffer, chunk.byteOffset + index, 2).getUint16(0);
    const query = chunk.slice(index + 2, index + 2 + len);
    const isFirst = first; first = false;
    tasks.push((async () => {
      const resp = await fetch('https://1.1.1.1/dns-query', { method: 'POST', headers: { 'Content-Type': 'application/dns-message', 'Accept': 'application/dns-message' }, body: query });
      const dnsResult = new Uint8Array(await resp.arrayBuffer());
      const sizeBuf = new Uint8Array([(dnsResult.byteLength >> 8) & 255, dnsResult.byteLength & 255]);
      if (socket.readyState === 1) {
        const send = (arr: Uint8Array[]) => { const total = arr.reduce((a, b) => a + b.length, 0); const out = new Uint8Array(total); let o = 0; for (const a of arr) { out.set(a, o); o += a.length; } socket.send(out); };
        if (isFirst) send([vlessResponseHeader, sizeBuf, dnsResult]); else send([sizeBuf, dnsResult]);
      }
    })());
    index += 2 + len;
  }
  await Promise.all(tasks);
}

function processVlessHeader(vlessBuffer: Uint8Array, userID: string) {
  if (vlessBuffer.byteLength < 24) return { hasError: true, message: 'invalid data' };
  const version = new Uint8Array(vlessBuffer.slice(0, 1));
  const uuidBytes = new Uint8Array(vlessBuffer.slice(1, 17));
  const uuidStr = stringify(uuidBytes);
  const uuids = userID.includes(',') ? userID.split(',') : [userID];
  if (!uuids.some((u) => uuidStr === u.trim().toLowerCase())) return { hasError: true, message: 'invalid user' };
  const optLength = new Uint8Array(vlessBuffer.slice(17, 18))[0];
  const command = new Uint8Array(vlessBuffer.slice(18 + optLength, 18 + optLength + 1))[0];
  let isUDP = false;
  if (command === 1) isUDP = false;
  else if (command === 2) isUDP = true;
  else return { hasError: true, message: 'command ' + command + ' is not supported' };
  const portIndex = 18 + optLength + 1;
  const portRemote = new DataView(vlessBuffer.slice(portIndex, portIndex + 2).buffer, vlessBuffer.slice(portIndex, portIndex + 2).byteOffset, 2).getUint16(0);
  let addressIndex = portIndex + 2;
  const addressType = new Uint8Array(vlessBuffer.slice(addressIndex, addressIndex + 1))[0];
  let addressLength = 0, addressValueIndex = addressIndex + 1, addressValue = '';
  if (addressType === 1) { addressLength = 4; addressValue = new Uint8Array(vlessBuffer.slice(addressValueIndex, addressValueIndex + addressLength)).join('.'); }
  else if (addressType === 2) { addressLength = new Uint8Array(vlessBuffer.slice(addressValueIndex, addressValueIndex + 1))[0]; addressValueIndex += 1; addressValue = new TextDecoder().decode(vlessBuffer.slice(addressValueIndex, addressValueIndex + addressLength)); }
  else if (addressType === 3) { addressLength = 16; const dv = new DataView(vlessBuffer.slice(addressValueIndex, addressValueIndex + addressLength).buffer, vlessBuffer.slice(addressValueIndex, addressValueIndex + addressLength).byteOffset, addressLength); const parts = []; for (let i = 0; i < 8; i++) parts.push(dv.getUint16(i * 2).toString(16)); addressValue = parts.join(':'); }
  else return { hasError: true, message: 'invalid addressType ' + addressType };
  if (!addressValue) return { hasError: true, message: 'addressValue is empty' };
  return { hasError: false, addressRemote: addressValue, addressType, portRemote, rawDataIndex: addressValueIndex + addressLength, vlessVersion: version, isUDP };
}
function stringify(arr: Uint8Array, offset = 0) {
  const byteToHex: string[] = [];
  for (let i = 0; i < 256; ++i) byteToHex.push((i + 256).toString(16).slice(1));
  const segments = [4, 2, 2, 2, 6];
  let result = '';
  for (let i = 0; i < segments.length; i++) {
    for (let j = 0; j < segments[i]; j++) result += byteToHex[arr[offset++]];
    if (i < segments.length - 1) result += '-';
  }
  return result.toLowerCase();
}
function base64ToArrayBuffer(base64Str: string) {
  if (!base64Str) return { earlyData: null, error: null };
  try {
    base64Str = base64Str.replace(/-/g, '+').replace(/_/g, '/');
    const decode = atob(base64Str);
    const arryBuffer = Uint8Array.from(decode, (c) => c.charCodeAt(0));
    return { earlyData: arryBuffer.buffer, error: null };
  } catch (error) { return { earlyData: null, error }; }
}
