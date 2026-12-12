
const DEFAULT_UUID = '303e6d53-3d69-4512-986c-f1f5525cf2e5';

export default {
  async fetch(request, env, ctx) {
    const userID = env.UUID || DEFAULT_UUID;
    const url = new URL(request.url);
    const host = url.hostname;
    if (request.headers.get('Upgrade') === 'websocket') {
      return await handleWebSocket(request, userID);
    }
    const vlessLink = `vless://${userID}@${host}:443?encryption=none&security=tls&sni=${host}&fp=chrome&type=ws&host=${host}&path=%2F${userID}%3Fed%3D2048#vless-node`;
    if (url.searchParams.has('clash')) {
      const yaml = 'mixed-port: 7890\nallow-lan: false\nmode: rule\nlog-level: info\nproxies:\n  - name: vless-node-1\n    type: vless\n    server: 104.16.160.1\n    port: 443\n    uuid: ' + userID + '\n    alterId: 0\n    cipher: auto\n    tls: true\n    servername: ' + host + '\n    network: ws\n    ws-opts:\n      path: /' + userID + '?ed=2048\n      headers:\n        Host: ' + host + '\n  - name: vless-node-2\n    type: vless\n    server: 104.17.0.1\n    port: 443\n    uuid: ' + userID + '\n    alterId: 0\n    cipher: auto\n    tls: true\n    servername: ' + host + '\n    network: ws\n    ws-opts:\n      path: /' + userID + '?ed=2048\n      headers:\n        Host: ' + host + '\n  - name: vless-node-3\n    type: vless\n    server: 172.67.0.1\n    port: 443\n    uuid: ' + userID + '\n    alterId: 0\n    cipher: auto\n    tls: true\n    servername: ' + host + '\n    network: ws\n    ws-opts:\n      path: /' + userID + '?ed=2048\n      headers:\n        Host: ' + host + '\n  - name: vless-node-4\n    type: vless\n    server: 104.18.0.1\n    port: 443\n    uuid: ' + userID + '\n    alterId: 0\n    cipher: auto\n    tls: true\n    servername: ' + host + '\n    network: ws\n    ws-opts:\n      path: /' + userID + '?ed=2048\n      headers:\n        Host: ' + host + '\nproxy-groups:\n  - name: PROXY\n    type: select\n    proxies:\n      - vless-node-1\n      - vless-node-2\n      - vless-node-3\n      - vless-node-4\nrules:\n  - MATCH,PROXY\n';
      return new Response(yaml, { headers: { 'Content-Type': 'text/yaml; charset=utf-8' } });
    }
    if (url.pathname === '/' + userID || url.pathname === '/sub') {
      return new Response(vlessLink + '\n', { headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
    }
    return new Response('vless-node is running.\n\nVLESS: ' + vlessLink + '\n\nClash subscription: https://' + host + '/' + userID + '?clash\n', { headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
  }
};

async function handleWebSocket(request, userID) {
  const webSocketPair = new WebSocketPair();
  const [client, webSocket] = Object.values(webSocketPair);
  webSocket.accept();
  const earlyDataHeader = request.headers.get('sec-websocket-protocol') || '';
  const readableWebSocketStream = makeReadableWebSocketStream(webSocket, earlyDataHeader);
  let remoteSocket = { value: null };
  let isDns = false;
  readableWebSocketStream.pipeTo(new WritableStream({
    async write(chunk) {
      if (isDns) return await handleDNSQuery(chunk, webSocket, new Uint8Array([0, 0]));
      if (remoteSocket.value) {
        const writer = remoteSocket.value.writable.getWriter();
        await writer.write(chunk);
        writer.releaseLock();
        return;
      }
      const res = processVlessHeader(chunk, userID);
      if (res.hasError) throw new Error(res.message);
      if (res.isUDP) {
        if (res.portRemote === 53) { isDns = true; return await handleDNSQuery(chunk.slice(res.rawDataIndex), webSocket, new Uint8Array([res.vlessVersion[0], 0])); }
        throw new Error('UDP proxy only supports DNS port 53');
      }
      const vlessResponseHeader = new Uint8Array([res.vlessVersion[0], 0]);
      const rawClientData = chunk.slice(res.rawDataIndex);
      await handleTCPOutBound(remoteSocket, res.addressRemote, res.portRemote, rawClientData, webSocket, vlessResponseHeader);
    },
    close() { safeCloseWebSocket(webSocket); },
    abort() { safeCloseWebSocket(webSocket); }
  })).catch(() => safeCloseWebSocket(webSocket));
  return new Response(null, { status: 101, webSocket: client });
}

async function handleTCPOutBound(remoteSocket, addressRemote, portRemote, rawClientData, webSocket, vlessResponseHeader) {
  const { connect } = await import('cloudflare:sockets');
  const tcpSocket = connect({ hostname: addressRemote, port: portRemote });
  remoteSocket.value = tcpSocket;
  tcpSocket.closed.catch(() => safeCloseWebSocket(webSocket));
  const writer = tcpSocket.writable.getWriter();
  await writer.write(rawClientData);
  writer.releaseLock();
  const reader = tcpSocket.readable.getReader();
  let first = true;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (webSocket.readyState === 1) {
      if (first) { first = false; webSocket.send(new Blob([vlessResponseHeader, value])); }
      else webSocket.send(value);
    }
  }
}

async function handleDNSQuery(chunk, webSocket, vlessResponseHeader) {
  let index = 0, first = true;
  const tasks = [];
  while (index < chunk.byteLength) {
    const len = new DataView(chunk.buffer, chunk.byteOffset + index, 2).getUint16(0);
    const query = chunk.slice(index + 2, index + 2 + len);
    const isFirst = first; first = false;
    tasks.push((async () => {
      const resp = await fetch('https://1.1.1.1/dns-query', { method: 'POST', headers: { 'Content-Type': 'application/dns-message', 'Accept': 'application/dns-message' }, body: query });
      const dnsResult = new Uint8Array(await resp.arrayBuffer());
      const sizeBuf = new Uint8Array([(dnsResult.byteLength >> 8) & 255, dnsResult.byteLength & 255]);
      if (webSocket.readyState === 1) {
        if (isFirst) webSocket.send(new Blob([vlessResponseHeader, sizeBuf, dnsResult]));
        else webSocket.send(new Blob([sizeBuf, dnsResult]));
      }
    })());
    index += 2 + len;
  }
  await Promise.all(tasks);
}

function makeReadableWebSocketStream(webSocket, earlyDataHeader) {
  let cancelled = false;
  return new ReadableStream({
    start(controller) {
      webSocket.addEventListener('message', (event) => { if (!cancelled) controller.enqueue(event.data); });
      webSocket.addEventListener('close', () => { safeCloseWebSocket(webSocket); if (!cancelled) controller.close(); });
      webSocket.addEventListener('error', (err) => controller.error(err));
      const { earlyData, error } = base64ToArrayBuffer(earlyDataHeader);
      if (error) controller.error(error);
      else if (earlyData) controller.enqueue(earlyData);
    },
    cancel() { cancelled = true; safeCloseWebSocket(webSocket); }
  });
}

function processVlessHeader(vlessBuffer, userID) {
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
  const portRemote = new DataView(vlessBuffer.slice(portIndex, portIndex + 2)).getUint16(0);
  let addressIndex = portIndex + 2;
  const addressType = new Uint8Array(vlessBuffer.slice(addressIndex, addressIndex + 1))[0];
  let addressLength = 0, addressValueIndex = addressIndex + 1, addressValue = '';
  if (addressType === 1) { addressLength = 4; addressValue = new Uint8Array(vlessBuffer.slice(addressValueIndex, addressValueIndex + addressLength)).join('.'); }
  else if (addressType === 2) { addressLength = new Uint8Array(vlessBuffer.slice(addressValueIndex, addressValueIndex + 1))[0]; addressValueIndex += 1; addressValue = new TextDecoder().decode(vlessBuffer.slice(addressValueIndex, addressValueIndex + addressLength)); }
  else if (addressType === 3) { addressLength = 16; const dv = new DataView(vlessBuffer.slice(addressValueIndex, addressValueIndex + addressLength)); const parts = []; for (let i = 0; i < 8; i++) parts.push(dv.getUint16(i * 2).toString(16)); addressValue = parts.join(':'); }
  else return { hasError: true, message: 'invalid addressType ' + addressType };
  if (!addressValue) return { hasError: true, message: 'addressValue is empty' };
  return { hasError: false, addressRemote: addressValue, addressType, portRemote, rawDataIndex: addressValueIndex + addressLength, vlessVersion: version, isUDP };
}

function stringify(arr, offset = 0) {
  const byteToHex = [];
  for (let i = 0; i < 256; ++i) byteToHex.push((i + 256).toString(16).slice(1));
  const segments = [4, 2, 2, 2, 6];
  let result = '';
  for (let i = 0; i < segments.length; i++) {
    for (let j = 0; j < segments[i]; j++) result += byteToHex[arr[offset++]];
    if (i < segments.length - 1) result += '-';
  }
  return result.toLowerCase();
}

function base64ToArrayBuffer(base64Str) {
  if (!base64Str) return { earlyData: null, error: null };
  try {
    base64Str = base64Str.replace(/-/g, '+').replace(/_/g, '/');
    const decode = atob(base64Str);
    const arryBuffer = Uint8Array.from(decode, (c) => c.charCodeAt(0));
    return { earlyData: arryBuffer.buffer, error: null };
  } catch (error) { return { earlyData: null, error }; }
}

function safeCloseWebSocket(socket) {
  try { if (socket.readyState === 0 || socket.readyState === 1) socket.close(); } catch (e) {}
}
