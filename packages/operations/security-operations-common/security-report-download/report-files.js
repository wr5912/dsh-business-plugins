export const TOOL = 'export_security_report';
export const SESSION_REPORT_ROUTE = 'api/threat-analysis/session-report';
export const MIME = 'text/html; charset=utf-8';
export const FIELDS = ['schema_version', 'kind', 'session_id', 'file_path', 'filename', 'content_type', 'bytes', 'sha256', 'attachment_id'];

export function threatReportIds(code) {
  return /^(INC-\d{8}-\d{6}) (run-[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12})$/.exec(code?.trim())?.slice(1);
}

export function reportAddress(address) {
  return /^dsh-resource:\/\/file\/session\/([A-Za-z0-9_-]+)\/(\/var\/lib\/dsh\/attachments\/v1\/files\/[a-f0-9]{2}\/[a-f0-9]{64}\/([A-Za-z0-9_-]+\.html))$/.exec(address)?.slice(1);
}

export async function fetchThreatReport(incident, run, base, origin, signal, request = fetch) {
  const url = new URL(`api/threat-analysis/reports/${run}/download`, base);
  if (!['https:', 'http:'].includes(url.protocol) || url.origin !== origin) throw Error('threatUnsupported');
  const response = await request(url, { credentials: 'same-origin', redirect: 'error', signal });
  if ([401, 403, 404].includes(response.status)) throw Error('threatUnavailable');
  const filename = `${incident}-${run}.html`;
  if (!response.ok || !/^text\/html(?:\s*;|$)/i.test(response.headers.get('content-type') ?? '')
    || response.headers.get('content-disposition') !== `attachment; filename="${filename}"`) throw Error('threatRetry');
  const length = response.headers.get('content-length');
  if (length !== null && (!/^\d+$/.test(length) || Number(length) < 1 || Number(length) > 1048576)) throw Error('threatRetry');
  const blob = await response.blob();
  if (!blob.size || blob.size > 1048576
    || length !== null && !response.headers.get('content-encoding') && blob.size !== Number(length)) throw Error('threatRetry');
  return { blob, filename };
}

export function canonical(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || value.schema_version !== 'security-report/v1'
    || !['inspection', 'fault'].includes(value.kind)
    || typeof value.session_id !== 'string' || !value.session_id
    || typeof value.file_path !== 'string' || !value.file_path.startsWith('/')
    || /[\u0000-\u001f\u007f]/.test(value.file_path) || value.file_path.split('/').some(part => part === '..')
    || typeof value.filename !== 'string' || !/^[^/\\\u0000-\u001f\u007f]+\.html$/.test(value.filename)
    || value.content_type !== MIME || !Number.isSafeInteger(value.bytes) || value.bytes <= 0
    || typeof value.sha256 !== 'string' || !/^[0-9a-f]{64}$/i.test(value.sha256)
    || value.attachment_id !== `sha256:${value.sha256.toLowerCase()}`
    || !value.source || typeof value.source !== 'object' || Array.isArray(value.source)) return null;
  return { ...value, sha256: value.sha256.toLowerCase() };
}

export function receiptOf(props) {
  const block = props.block;
  if (props.toolName !== TOOL || props.phase !== 'result' || block?.kind !== 'tool-result'
    || block.name !== TOOL || block.callId !== props.callId || block.isError !== false || block.error) return null;
  let text = null;
  if (block.content?.length === 1 && block.content[0].type === 'text') {
    try { text = canonical(JSON.parse(block.content[0].text)); } catch { /* 非JSON结果不升级为报告回执。 */ }
  }
  if (block.meta !== undefined && block.meta !== null) {
    const meta = canonical(block.meta);
    if (!meta || text && FIELDS.some(key => meta[key] !== text[key])) return null;
    return meta;
  }
  return text;
}

// HTTP局域网页面没有WebCrypto时仍校验SHA-256；不依赖下载服务或外部脚本。
function sha256Fallback(data) {
  const k = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
  ];
  const state = new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);
  const padded = new Uint8Array(Math.ceil((data.length + 9) / 64) * 64);
  padded.set(data); padded[data.length] = 0x80;
  const view = new DataView(padded.buffer), words = new Uint32Array(64);
  view.setUint32(padded.length - 8, Math.floor(data.length / 0x20000000));
  view.setUint32(padded.length - 4, (data.length * 8) >>> 0);
  const rotate = (value, bits) => (value >>> bits) | (value << (32 - bits));
  for (let offset = 0; offset < padded.length; offset += 64) {
    for (let i = 0; i < 16; i++) words[i] = view.getUint32(offset + i * 4);
    for (let i = 16; i < 64; i++) {
      const x = words[i - 15], y = words[i - 2];
      words[i] = (words[i - 16] + (rotate(x, 7) ^ rotate(x, 18) ^ (x >>> 3))
        + words[i - 7] + (rotate(y, 17) ^ rotate(y, 19) ^ (y >>> 10))) >>> 0;
    }
    let [a,b,c,d,e,f,g,j] = state;
    for (let i = 0; i < 64; i++) {
      const first = (j + (rotate(e, 6) ^ rotate(e, 11) ^ rotate(e, 25)) + ((e & f) ^ (~e & g)) + k[i] + words[i]) >>> 0;
      const second = ((rotate(a, 2) ^ rotate(a, 13) ^ rotate(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
      j = g; g = f; f = e; e = (d + first) >>> 0; d = c; c = b; b = a; a = (first + second) >>> 0;
    }
    const values = [a,b,c,d,e,f,g,j];
    for (let i = 0; i < 8; i++) state[i] = (state[i] + values[i]) >>> 0;
  }
  return Array.from(state, value => value.toString(16).padStart(8, '0')).join('');
}

export async function digest(data) {
  if (!globalThis.crypto?.subtle) return sha256Fallback(data);
  const hash = await globalThis.crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(hash), value => value.toString(16).padStart(2, '0')).join('');
}
