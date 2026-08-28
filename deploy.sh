import { createHash } from 'node:crypto';
import net from 'node:net';
import tls from 'node:tls';

let proxyIP = 'ProxyIP.CA.CMLiussss.net';
let yourUUID = 'e904d6c0-01fd-4f2a-8874-eb92acfb720a';

const speedTestDomains = [
  'speedtest.net',
  'fast.com',
  'speedtest.cn',
  'speed.cloudflare.com',
  'ovo.speedtestcustom.com',
];

function applyEnv(env = {}) {
  const envProxyIP = env.PROXYIP || env.proxyip || env.proxyIP;
  if (envProxyIP) {
    const servers = envProxyIP.split(',').map((item) => item.trim()).filter(Boolean);
    if (servers.length > 0) proxyIP = servers[0];
  }

  yourUUID = env.UUID || env.uuid || yourUUID;

  const servers = proxyIP.split(',').map((item) => item.trim()).filter(Boolean);
  if (servers.length > 0) proxyIP = servers[0];
}

function toBuffer(message) {
  if (Buffer.isBuffer(message)) return message;
  if (message instanceof ArrayBuffer) return Buffer.from(message);
  if (ArrayBuffer.isView(message)) {
    return Buffer.from(message.buffer, message.byteOffset, message.byteLength);
  }
  if (typeof message === 'string') return Buffer.from(message);
  return Buffer.from(message || []);
}

function base64ToBuffer(b64Str) {
  if (!b64Str) return null;
  try {
    return Buffer.from(b64Str.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
  } catch {
    return null;
  }
}

function parsePryAddress(serverStr) {
  if (!serverStr) return null;
  serverStr = serverStr.trim();

  if (serverStr.startsWith('socks://') || serverStr.startsWith('socks5://')) {
    try {
      const url = new URL(serverStr.replace(/^socks:\/\//, 'socks5://'));
      return {
        type: 'socks5',
        host: url.hostname,
        port: parseInt(url.port, 10) || 1080,
        username: url.username ? decodeURIComponent(url.username) : '',
        password: url.password ? decodeURIComponent(url.password) : '',
      };
    } catch {
      return null;
    }
  }

  if (serverStr.startsWith('http://') || serverStr.startsWith('https://')) {
    try {
      const url = new URL(serverStr);
      return {
        type: url.protocol === 'https:' ? 'https' : 'http',
        host: url.hostname,
        port: parseInt(url.port, 10) || (url.protocol === 'https:' ? 443 : 80),
        username: url.username ? decodeURIComponent(url.username) : '',
        password: url.password ? decodeURIComponent(url.password) : '',
      };
    } catch {
      return null;
    }
  }

  if (serverStr.startsWith('[')) {
    const closeBracket = serverStr.indexOf(']');
    if (closeBracket > 0) {
      const host = serverStr.substring(1, closeBracket);
      const rest = serverStr.substring(closeBracket + 1);
      if (rest.startsWith(':')) {
        const port = parseInt(rest.substring(1), 10);
        if (!Number.isNaN(port) && port > 0 && port <= 65535) {
          return { type: 'direct', host, port };
        }
      }
      return { type: 'direct', host, port: 443 };
    }
  }

  const lastColonIndex = serverStr.lastIndexOf(':');
  if (lastColonIndex > 0) {
    const host = serverStr.substring(0, lastColonIndex);
    const port = parseInt(serverStr.substring(lastColonIndex + 1), 10);
    if (!Number.isNaN(port) && port > 0 && port <= 65535) {
      return { type: 'direct', host, port };
    }
  }

  return { type: 'direct', host: serverStr, port: 443 };
}

function isSpeedTestSite(hostname) {
  return speedTestDomains.some((domain) => hostname === domain || hostname.endsWith(`.${domain}`));
}

function sha224(text) {
  return createHash('sha224').update(text).digest('hex');
}

function parseTroHeader(buffer, passwordPlainText) {
  const sha224Password = sha224(passwordPlainText);
  if (buffer.byteLength < 56) {
    return { hasError: true, message: 'invalid data' };
  }

  if (buffer[56] !== 0x0d || buffer[57] !== 0x0a) {
    return { hasError: true, message: 'invalid header format' };
  }

  const password = buffer.subarray(0, 56).toString();
  if (password !== sha224Password) {
    return { hasError: true, message: 'invalid password' };
  }

  const socks5DataBuffer = buffer.subarray(58);
  if (socks5DataBuffer.byteLength < 6) {
    return { hasError: true, message: 'invalid S5 request data' };
  }

  const cmd = socks5DataBuffer[0];
  if (cmd !== 1) {
    return { hasError: true, message: 'unsupported command, only TCP is allowed' };
  }

  const atype = socks5DataBuffer[1];
  let addressLength = 0;
  let addressIndex = 2;
  let address = '';

  switch (atype) {
    case 1:
      addressLength = 4;
      address = Array.from(socks5DataBuffer.subarray(addressIndex, addressIndex + addressLength)).join('.');
      break;
    case 3:
      addressLength = socks5DataBuffer[addressIndex];
      addressIndex += 1;
      address = socks5DataBuffer.subarray(addressIndex, addressIndex + addressLength).toString();
      break;
    case 4: {
      addressLength = 16;
      const ipv6 = [];
      for (let i = 0; i < 8; i += 1) {
        ipv6.push(socks5DataBuffer.readUInt16BE(addressIndex + i * 2).toString(16));
      }
      address = ipv6.join(':');
      break;
    }
    default:
      return { hasError: true, message: `invalid addressType is ${atype}` };
  }

  if (!address) {
    return { hasError: true, message: `address is empty, addressType is ${atype}` };
  }

  const portIndex = addressIndex + addressLength;
  const port = socks5DataBuffer.readUInt16BE(portIndex);

  return {
    hasError: false,
    addressType: atype,
    port,
    hostname: address,
    rawClientData: socks5DataBuffer.subarray(portIndex + 4),
  };
}

function connectSocket(host, port, secure = false) {
  return new Promise((resolve, reject) => {
    const socket = secure
      ? tls.connect({ host, port, servername: host })
      : net.connect({ host, port });

    const cleanup = () => {
      socket.off('connect', onConnect);
      socket.off('secureConnect', onConnect);
      socket.off('error', onError);
    };
    const onConnect = () => {
      cleanup();
      resolve(socket);
    };
    const onError = (error) => {
      cleanup();
      socket.destroy();
      reject(error);
    };

    socket.once(secure ? 'secureConnect' : 'connect', onConnect);
    socket.once('error', onError);
    socket.setNoDelay(true);
  });
}

function readOnce(socket) {
  return new Promise((resolve, reject) => {
    const onData = (chunk) => cleanup(resolve, chunk);
    const onError = (error) => cleanup(reject, error);
    const onClose = () => cleanup(reject, new Error('socket closed'));
    const cleanup = (done, value) => {
      socket.off('data', onData);
      socket.off('error', onError);
      socket.off('close', onClose);
      done(value);
    };

    socket.once('data', onData);
    socket.once('error', onError);
    socket.once('close', onClose);
  });
}

async function connect2Socks5(proxyConfig, targetHost, targetPort, initialData) {
  const { host, port, username, password } = proxyConfig;
  const socket = await connectSocket(host, port);

  const authMethods = username && password
    ? Buffer.from([0x05, 0x02, 0x00, 0x02])
    : Buffer.from([0x05, 0x01, 0x00]);

  socket.write(authMethods);
  const methodResponse = await readOnce(socket);
  if (methodResponse.byteLength < 2) {
    socket.destroy();
    throw new Error('S5 method selection failed');
  }

  const selectedMethod = methodResponse[1];
  if (selectedMethod === 0x02) {
    if (!username || !password) {
      socket.destroy();
      throw new Error('S5 requires authentication');
    }

    const userBytes = Buffer.from(username);
    const passBytes = Buffer.from(password);
    const authPacket = Buffer.alloc(3 + userBytes.length + passBytes.length);
    authPacket[0] = 0x01;
    authPacket[1] = userBytes.length;
    userBytes.copy(authPacket, 2);
    authPacket[2 + userBytes.length] = passBytes.length;
    passBytes.copy(authPacket, 3 + userBytes.length);

    socket.write(authPacket);
    const authResponse = await readOnce(socket);
    if (authResponse.byteLength < 2 || authResponse[1] !== 0x00) {
      socket.destroy();
      throw new Error('S5 authentication failed');
    }
  } else if (selectedMethod !== 0x00) {
    socket.destroy();
    throw new Error(`S5 unsupported auth method: ${selectedMethod}`);
  }

  const hostBytes = Buffer.from(targetHost);
  const connectPacket = Buffer.alloc(7 + hostBytes.length);
  connectPacket[0] = 0x05;
  connectPacket[1] = 0x01;
  connectPacket[2] = 0x00;
  connectPacket[3] = 0x03;
  connectPacket[4] = hostBytes.length;
  hostBytes.copy(connectPacket, 5);
  connectPacket.writeUInt16BE(targetPort, 5 + hostBytes.length);

  socket.write(connectPacket);
  const connectResponse = await readOnce(socket);
  if (connectResponse.byteLength < 2 || connectResponse[1] !== 0x00) {
    socket.destroy();
    throw new Error('S5 connection failed');
  }

  if (initialData.byteLength > 0) socket.write(initialData);
  return socket;
}

async function connect2Http(proxyConfig, targetHost, targetPort, initialData) {
  const { host, port, username, password, type } = proxyConfig;
  const socket = await connectSocket(host, port, type === 'https');
  let connectRequest = `CONNECT ${targetHost}:${targetPort} HTTP/1.1\r\n`;
  connectRequest += `Host: ${targetHost}:${targetPort}\r\n`;

  if (username && password) {
    connectRequest += `Proxy-Authorization: Basic ${Buffer.from(`${username}:${password}`).toString('base64')}\r\n`;
  }

  connectRequest += 'User-Agent: Mozilla/5.0\r\n';
  connectRequest += 'Connection: keep-alive\r\n\r\n';
  socket.write(connectRequest);

  let responseBuffer = Buffer.alloc(0);
  while (responseBuffer.byteLength < 8192 && !responseBuffer.includes('\r\n\r\n')) {
    responseBuffer = Buffer.concat([responseBuffer, await readOnce(socket)]);
  }

  const headerEndIndex = responseBuffer.indexOf('\r\n\r\n');
  if (headerEndIndex < 0) {
    socket.destroy();
    throw new Error('Invalid HTTP response');
  }

  const statusLine = responseBuffer.subarray(0, headerEndIndex).toString().split('\r\n')[0];
  const statusMatch = statusLine.match(/HTTP\/\d\.\d\s+(\d+)/);
  const statusCode = statusMatch ? parseInt(statusMatch[1], 10) : 0;
  if (statusCode < 200 || statusCode >= 300) {
    socket.destroy();
    throw new Error(`Connection failed: ${statusLine}`);
  }

  if (initialData.byteLength > 0) socket.write(initialData);
  return socket;
}

async function connectDirect(host, port, initialData) {
  const socket = await connectSocket(host, port);
  if (initialData.byteLength > 0) socket.write(initialData);
  return socket;
}

async function openRemoteSocket(host, port, rawData, customProxyIP) {
  const configuredProxy = customProxyIP || proxyIP;
  const proxyConfig = parsePryAddress(configuredProxy) || { type: 'direct', host: configuredProxy, port: 443 };

  if (proxyConfig.type === 'socks5') {
    return {
      socket: await connect2Socks5(proxyConfig, host, port, rawData),
      fallback: null,
    };
  }

  if (proxyConfig.type === 'http' || proxyConfig.type === 'https') {
    return {
      socket: await connect2Http(proxyConfig, host, port, rawData),
      fallback: null,
    };
  }

  try {
    return {
      socket: await connectDirect(host, port, rawData),
      fallback: () => connectDirect(proxyConfig.host, proxyConfig.port, rawData),
    };
  } catch {
    return {
      socket: await connectDirect(proxyConfig.host, proxyConfig.port, rawData),
      fallback: null,
    };
  }
}

function closeWebSocket(ws) {
  try {
    ws.close?.();
  } catch {
    // ignore
  }
}

function attachRemoteSocket(state, socket, ws, fallback) {
  state.remoteSocket = socket;
  state.fallback = fallback;
  state.hasRemoteData = false;
  state.usingFallback = !fallback;

  socket.on('data', (chunk) => {
    state.hasRemoteData = true;
    try {
      ws.send(chunk);
    } catch {
      socket.destroy();
      closeWebSocket(ws);
    }
  });

  socket.on('error', () => {
    socket.destroy();
    closeWebSocket(ws);
  });

  socket.on('close', async () => {
    if (!state.closed && !state.hasRemoteData && state.fallback && !state.usingFallback) {
      state.usingFallback = true;
      try {
        const fallbackSocket = await state.fallback();
        attachRemoteSocket(state, fallbackSocket, ws, null);
        return;
      } catch {
        // fall through to close
      }
    }
    closeWebSocket(ws);
  });
}

async function handleTrojanChunk(state, ws, chunk) {
  if (state.remoteSocket) {
    state.remoteSocket.write(chunk);
    return;
  }

  const trojanResult = parseTroHeader(chunk, yourUUID);
  if (trojanResult.hasError) {
    throw new Error(trojanResult.message || 'Invalid protocol');
  }

  const { port, hostname, rawClientData } = trojanResult;
  if (isSpeedTestSite(hostname)) {
    throw new Error('Speedtest site is blocked');
  }

  const { socket, fallback } = await openRemoteSocket(hostname, port, rawClientData, state.customProxyIP);
  attachRemoteSocket(state, socket, ws, fallback);
}

function getCustomProxyIP(request) {
  const url = new URL(request.url);
  if (url.pathname.startsWith('/proxyip=')) {
    try {
      return decodeURIComponent(url.pathname.substring(9)).trim();
    } catch {
      return null;
    }
  }
  return url.searchParams.get('proxyip') || request.headers.get('proxyip');
}

function createWebSocketHandler(request) {
  const earlyData = base64ToBuffer(request.headers.get('sec-websocket-protocol') || '');
  const customProxyIP = getCustomProxyIP(request);
  const state = {
    closed: false,
    customProxyIP,
    remoteSocket: null,
    fallback: null,
    hasRemoteData: false,
    usingFallback: false,
  };

  return {
    async onopen(ws) {
      if (!earlyData || earlyData.byteLength === 0) return;
      try {
        await handleTrojanChunk(state, ws, earlyData);
      } catch {
        closeWebSocket(ws);
      }
    },

    async onmessage(ws, message) {
      try {
        await handleTrojanChunk(state, ws, toBuffer(message));
      } catch {
        closeWebSocket(ws);
      }
    },

    onclose() {
      state.closed = true;
      state.remoteSocket?.destroy();
    },

    onerror() {
      state.closed = true;
      state.remoteSocket?.destroy();
    },
  };
}

function homePage(request) {
  const url = new URL(request.url);
  const currentDomain = url.hostname;
  const vUrl = `https://${currentDomain}/sub/${yourUUID}`;

  return new Response(vUrl, {
    status: 200,
    headers: {
      'Content-Type': 'text/html;charset=utf-8',
      'Cache-Control': 'no-cache, no-store, must-revalidate',
    },
  });
}

function subscriptionResponse(request) {
  const url = new URL(request.url);
  const currentDomain = url.hostname;
  const troHeader = 'trojan';
  const troNodeName = `${currentDomain}-${troHeader}`;
  const linksText = `${troHeader}://${yourUUID}@${currentDomain}:443?security=tls&sni=${currentDomain}&fp=firefox&allowInsecure=0&type=ws&host=${currentDomain}&path=%2F%3Fed%3D2560#${troNodeName}`;

  return new Response(Buffer.from(linksText, 'utf8').toString('base64'), {
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0',
    },
  });
}

export async function onRequest(context) {
  applyEnv(context.env || {});

  const request = context.request;
  const url = new URL(request.url);
  const pathname = url.pathname;

  if (pathname.startsWith('/proxyip=') && request.headers.get('upgrade')?.toLowerCase() !== 'websocket') {
    const pathProxyIP = getCustomProxyIP(request);
    if (pathProxyIP) proxyIP = pathProxyIP;
    return new Response(`set proxyIP to: ${proxyIP}\n\n`, {
      headers: {
        'Content-Type': 'text/plain; charset=utf-8',
        'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0',
      },
    });
  }

  if (request.headers.get('upgrade')?.toLowerCase() === 'websocket') {
    return {
      websocket: createWebSocketHandler(request),
    };
  }

  if (request.method !== 'GET') {
    return new Response('Not Found', { status: 404 });
  }

  if (pathname === '/') {
    return new Response('hello world');
  }

  if (pathname === `/${yourUUID.toLowerCase()}`) {
    return homePage(request);
  }

  if (pathname.toLowerCase() === `/sub/${yourUUID.toLowerCase()}`) {
    return subscriptionResponse(request);
  }

  return new Response('Not Found', { status: 404 });
}
