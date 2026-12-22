import { FIELDS, MIME, SESSION_REPORT_ROUTE, digest, fetchThreatReport, receiptOf, reportAddress, threatReportIds } from './report-files.js';

export const sessionIdentity = snapshot => snapshot.sessionId;
export const sessionRemoved = snapshot => snapshot.removed;
export const buttonStyle = {
  padding: '4px 10px', border: '0.5px solid var(--dsw-alias-border-l2)', borderRadius: 8,
  background: 'var(--dsw-alias-bg-base)', color: 'inherit', font: 'inherit', cursor: 'pointer',
};
const FAULT_ACTIONS_CSS = `
.dsh-fault-report-actions{container-type:inline-size;background:#fff;color:#32465d;font:13px/1.8 "Noto Sans CJK SC","Source Han Sans SC","PingFang SC","Microsoft YaHei",sans-serif}
/* Match the shared frame's 12px body inset and 10px scrollbar gutter. */
.dsh-fault-report-footer{box-sizing:border-box;max-width:794px;margin:0 auto;padding:0 50px 20px 40px}
.dsh-fault-report-actions[data-panel-ready="false"]>.dsh-fault-report-footer{display:none}
.dsh-fault-report-toolbar{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px 16px;border-top:1px solid #dfe7ef;padding:14px 0 4px}
.dsh-fault-report-toolbar>strong{color:#203e60;font-size:13px;font-weight:600}
.dsh-fault-report-controls{display:flex;align-items:center;gap:16px}
.dsh-fault-report-controls button{border:0;background:transparent;color:#315f8a;padding:6px 0;font:inherit;font-size:12px;cursor:pointer}
.dsh-fault-report-controls button:hover{text-decoration:underline}
.dsh-fault-report-controls button:disabled{opacity:.55;cursor:wait}
.dsh-fault-report-actions :is(button,summary):focus-visible{outline:2px solid #315f8a;outline-offset:3px}
.dsh-fault-report-file-details{font-size:12px;color:#65758b;margin:0}
.dsh-fault-report-file-details>summary{min-height:32px;cursor:pointer;padding:4px 0}
.dsh-fault-report-file-details>summary::marker{color:#7892ac;font-size:10px}
.dsh-fault-report-file-details dl{margin:7px 0 12px}
.dsh-fault-report-file-details dl>div{margin-top:7px}
.dsh-fault-report-file-details dt{color:#65758b}
.dsh-fault-report-file-details dd{margin:2px 0 0;color:#32465d;overflow-wrap:anywhere}
.dsh-fault-report-file-details code{font:12px/1.8 ui-monospace,SFMono-Regular,Consolas,monospace}
.dsh-fault-report-status{font-size:12px;color:#65758b;overflow-wrap:anywhere}
.dsh-fault-report-error{font-size:12px;color:#a03b35;overflow-wrap:anywhere}
@container (max-width:560px){.dsh-fault-report-footer{padding:0 38px 16px 28px}.dsh-fault-report-controls{gap:14px}}
`;

export function createThreatReportViews(React) {
  const h = React.createElement;

  function ThreatReportTab({ useTabInfo, t }) {
    const { tab } = useTabInfo();
    const report = reportAddress(tab.contentId);
    if (!report) return null;
    const [sessionId, path, filename] = report;
    const query = new URLSearchParams({ sessionId, path });
    const download = `${SESSION_REPORT_ROUTE}?${query}`;
    return h('section', { style: { height: '100%', display: 'flex', flexDirection: 'column' } },
      h('a', { href: download, download: filename, style: { padding: 8 } }, t('downloadReport')),
      h('iframe', { src: `${download}&view=preview`, title: filename, sandbox: '',
        style: { flex: 1, width: '100%', border: 0 } }));
  }

  function ThreatReportAction({ code, streaming, t, children }) {
    const ids = threatReportIds(code);
    if (streaming) return null;
    if (!ids) return children;
    return h(ThreatReportButton, { key: ids[1], incident: ids[0], run: ids[1], t });
  }

  function ThreatReportButton({ incident, run, t }) {
    const active = React.useRef(null);
    const [state, setState] = React.useState(null);
    React.useEffect(() => () => active.current?.abort(), []);
    const supported = ['http:', 'https:'].includes(window.location.protocol);
    async function download() {
      if (active.current) return;
      const controller = new AbortController();
      active.current = controller;
      setState('threatDownloading');
      try {
        const { blob, filename } = await fetchThreatReport(incident, run, document.baseURI, window.location.origin, controller.signal);
        if (controller.signal.aborted) return;
        const url = URL.createObjectURL(blob);
        try {
          const link = document.createElement('a');
          link.href = url;
          link.download = filename;
          link.click();
          setState('downloadStarted');
        } finally { setTimeout(() => URL.revokeObjectURL(url), 60000); }
      } catch (error) {
        if (!controller.signal.aborted) setState(['threatUnavailable', 'threatUnsupported'].includes(error?.message) ? error.message : 'threatRetry');
      } finally { if (active.current === controller) active.current = null; }
    }
    return h('div', null,
      h('button', { type: 'button', style: buttonStyle, disabled: !supported || state === 'threatDownloading', onClick: download }, t('threatDownload', { incident })),
      h('span', { role: 'status', style: { marginInlineStart: 8 } }, !supported ? t('threatUnsupported') : state && t(state)));
  }
  return { ThreatReportAction, ThreatReportTab };
}

async function verifiedFileBytes(reply, receipt) {
  if (reply?.ok !== true) throw new Error('readFailed');
  const file = reply.value;
  if (!file || !(file.data instanceof Uint8Array) || file.offset !== 0 || file.eof !== true
    || file.data.byteLength !== receipt.bytes || file.bytes !== undefined && file.bytes !== receipt.bytes) throw new Error('incomplete');
  if (file.absolutePath !== receipt.file_path) throw new Error('wrongPath');
  if (await digest(file.data) !== receipt.sha256) throw new Error('digestMismatch');
  return file.data;
}

function prepareDelivery(action, owner, props, receipt, bytes) {
  if (action === 'preview') {
    try { props.openFile(receipt.file_path); } catch { throw new Error('previewFailed'); }
    return { key: owner.key, url: owner.url, status: 'opened' };
  }
  if (owner.url) {
    URL.revokeObjectURL(owner.url);
    owner.url = null;
  }
  owner.url = URL.createObjectURL(new Blob([bytes], { type: MIME }));
  return { key: owner.key, url: owner.url };
}

function useReportDelivery(React, ctx, props, { key, sessionId, receipt, errorLabels }) {
  const lifetime = React.useRef(null);
  const anchor = React.useRef(null);
  const [view, setView] = React.useState({ key: null });
  React.useEffect(() => {
    const owner = { key, disposed: false, controller: null, url: null, clicked: null };
    lifetime.current = owner;
    setView({ key });
    return () => {
      owner.disposed = true;
      owner.controller?.abort();
      if (owner.url) URL.revokeObjectURL(owner.url);
    };
  }, [key]);
  React.useEffect(() => {
    const owner = lifetime.current;
    if (!view.url || view.key !== key || owner?.disposed || owner?.key !== key
      || owner.url !== view.url || owner.clicked === view.url || !anchor.current) return;
    owner.clicked = view.url;
    try {
      anchor.current.click();
      setView(current => current.key === key && current.url === view.url
        ? { ...current, status: 'downloadStarted' } : current);
    } catch { setView(current => ({ ...current, status: null, error: 'downloadFailed' })); }
  }, [view.url, view.key, key]);

  async function perform(action) {
    const owner = lifetime.current;
    if (!key || owner?.disposed || owner?.key !== key || owner.controller) return;
    const controller = new AbortController();
    owner.controller = controller;
    const current = () => !owner.disposed && lifetime.current === owner && !controller.signal.aborted;
    setView({ key, busy: true, url: owner.url });
    try {
      const reply = await ctx.remote.workspaceFiles.readBytes(sessionId, receipt.file_path, {}, controller.signal);
      if (!current()) return;
      const bytes = await verifiedFileBytes(reply, receipt);
      if (current()) setView(prepareDelivery(action, owner, props, receipt, bytes));
    } catch (error) {
      const errorKey = error instanceof Error && Object.hasOwn(errorLabels, error.message) ? error.message : 'readFailed';
      if (current()) setView({ key, url: owner.url, error: errorKey });
    } finally {
      if (owner.controller === controller) owner.controller = null;
    }
  }
  return { anchor, active: view.key === key ? view : {}, perform };
}

function embeddedFaultReport(receipt) {
  const resource = receipt.resources?.report;
  return receipt.presentation?.renderer === 'dsh-ui-html' && receipt.status === 'static'
    && receipt.presentation.schema === 'fault-chat/v1' && receipt.presentation.readonly === true
    && receipt.presentation.run_id === receipt.source.run_id
    && /data-fault-report-actions="embedded-v1"|<meta name="fault-report-layout" content="2026-12-01">/u.test(receipt.html || '')
    && resource?.session_id === receipt.session_id && resource.file_path === receipt.file_path
    && resource.sha256 === receipt.sha256 && resource.bytes === receipt.bytes;
}

function archivedFaultCard(h, SettledCard, receipt, callId) {
  const { presentation } = receipt;
  if (presentation?.schema !== 'fault-chat/v1' || presentation.renderer === 'dsh-ui-html'
    || presentation.readonly !== true || presentation.run_id !== receipt.source.run_id
    || typeof presentation.html !== 'string' || presentation.html.length > 256 * 1024) return null;
  return h(SettledCard, { meta: { status: 'static', html: presentation.html, title: '逐项排查说明' }, callId, uiId: callId });
}

function renderFaultReport(h, { t, receipt, inspection, active, anchor, perform, archivedCard }) {
  return h('section', {
      'aria-label': t('fullReport'), 'data-security-report': 'fault', className: 'dsh-fault-report-actions',
      'data-report-run': receipt.source.run_id,
    },
    h('style', null, FAULT_ACTIONS_CSS),
    archivedCard,
    h('div', { className: 'dsh-fault-report-footer' },
      h('div', { className: 'dsh-fault-report-toolbar' }, h('strong', null, t('fullReport')),
        h('div', { className: 'dsh-fault-report-controls' },
          h('button', { type: 'button', disabled: !!active.busy, onClick: () => void perform('preview') }, t('previewReport')),
          h('button', { type: 'button', disabled: !!active.busy, onClick: () => void perform('download') }, t('downloadReport')))),
      h('details', { className: 'dsh-fault-report-file-details' }, h('summary', null, t('fileDetails')),
        h('dl', null,
          h('div', null, h('dt', null, t('fileName')), h('dd', null, receipt.filename)),
          h('div', null, h('dt', null, t('fileSize')), h('dd', null, t('bytes', { count: receipt.bytes }))),
          h('div', null, h('dt', null, 'SHA-256'), h('dd', null, h('code', null, receipt.sha256)))), inspection),
      active.url && h('a', { ref: anchor, href: active.url, download: receipt.filename, hidden: true, tabIndex: -1, 'aria-hidden': true }),
      h('div', { role: 'status', 'aria-live': 'polite', className: 'dsh-fault-report-status' }, active.busy ? t('checking') : active.status ? t(active.status) : null),
      active.error && h('div', { role: 'alert', className: 'dsh-fault-report-error' }, t(active.error))));
}

function renderReport(h, { t, receipt, inspection, active, anchor, perform }) {
  return h('section', {
      'aria-label': t(receipt.kind), 'data-security-report': receipt.kind,
      style: { margin: '6px 0', color: 'var(--dsw-alias-label-primary)', fontSize: 13, lineHeight: 1.6 },
    },
    h('div', null, h('strong', null, t(receipt.kind)), ' · ', receipt.filename, ' · ', t('bytes', { count: receipt.bytes })),
    h('div', { style: { display: 'flex', flexWrap: 'wrap', gap: 8, marginTop: 6 } },
      h('button', { type: 'button', style: buttonStyle, disabled: !!active.busy, onClick: () => void perform('preview') }, t('preview')),
      h('button', { type: 'button', style: buttonStyle, disabled: !!active.busy, onClick: () => void perform('download') }, t('download')),
      inspection),
    active.url && h('a', { ref: anchor, href: active.url, download: receipt.filename, hidden: true, tabIndex: -1, 'aria-hidden': true }),
    h('div', { role: 'status', 'aria-live': 'polite' }, active.busy ? t('checking') : active.status ? t(active.status) : null),
    active.error && h('div', { role: 'alert', style: { color: 'var(--dsw-alias-state-error-primary)' } }, t(active.error)));
}

function receiptWarning(props, receipt, bound) {
  if (props.phase !== 'result') return 'preparing';
  if (props.block?.isError || props.block?.error) return 'failed';
  if (!receipt) return 'invalid';
  return bound ? null : 'foreign';
}

export function createSecurityReportTool(ctx, React, SettledCard, dictionaries) {
  const h = React.createElement;
  return function SecurityReportTool(props) {
    const { t } = props;
    const sessionId = props.useSession(sessionIdentity);
    const removed = props.useSession(sessionRemoved);
    const receipt = React.useMemo(() => receiptOf(props), [props.toolName, props.phase, props.block, props.callId]);
    const bound = receipt && !removed && props.sessionId === sessionId && receipt.session_id === sessionId;
    const key = bound ? JSON.stringify(FIELDS.map(field => receipt[field])) : null;
    const delivery = useReportDelivery(React, ctx, props, { key, sessionId, receipt, errorLabels: dictionaries.en });
    const inspection = typeof props.inspect === 'function'
      ? h('button', { type: 'button', style: buttonStyle, onClick: props.inspect }, t('inspect')) : null;
    const warning = receiptWarning(props, receipt, bound);
    if (warning) return h('div', { role: 'status', style: { margin: '6px 0', fontSize: 13 } }, t(warning), ' ', inspection);
    const view = { t, receipt, inspection, ...delivery };
    if (props.inConversationBody !== true) return renderReport(h, view);
    if (receipt.kind === 'inspection' || embeddedFaultReport(receipt)) return null;
    return renderFaultReport(h, { ...view, archivedCard: archivedFaultCard(h, SettledCard, receipt, props.callId) });
  };
}
