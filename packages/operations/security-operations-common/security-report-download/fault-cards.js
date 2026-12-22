import { TOOL, canonical } from './report-files.js';
import { sessionIdentity, sessionRemoved } from './report-view.js';

// 只折叠已识别的文件交付说明，保留其他答复和文件。
function redundantDeliveryNodes(node, receipts) {
  if (!receipts.length) return [];
  const normalize = value => value.replace(/\s+/g, '').replace(/[：:。.!！]+$/g, '');
  const intro = value => /^(排查结果如下|排查结果已展示|完整证据见本消息附件\/报告|巡检结果已展示[，,]可查看完整明细和原始报告(?:[。.]?报告入口[：:]?)?|面板未成功展示时的报告兜底入口[（(]同Run原HTML[，,][\d,，]+字节[）)])$/.test(normalize(value));
  const hint = value => /^(?:[（(](?:可预览[\/／、]?下载|可预览|可下载)[）)])?$/.test(normalize(value));
  const references = [...node.querySelectorAll('button[title],a[href]')].filter(link => receipts.some(receipt =>
    link.getAttribute('title') === receipt.file_path || link.getAttribute('href') === receipt.file_path));
  if (!references.length) return intro(node.textContent) ? [node] : [];
  const paragraphs = new Set();
  for (const link of references) {
    const paragraph = link.closest('p');
    if (!paragraph || !node.contains(paragraph)) continue;
    const remainder = paragraph.cloneNode(true);
    remainder.querySelectorAll('button[title],a[href]').forEach(other => {
      if (receipts.some(receipt => other.getAttribute('title') === receipt.file_path || other.getAttribute('href') === receipt.file_path)) other.remove();
    });
    if (hint(remainder.textContent) || intro(remainder.textContent)) paragraphs.add(paragraph);
  }
  if (!paragraphs.size) return [];
  for (const paragraph of node.querySelectorAll('p')) if (intro(paragraph.textContent)) paragraphs.add(paragraph);
  const remainder = node.cloneNode(true);
  const originalParagraphs = [...node.querySelectorAll('p')];
  [...remainder.querySelectorAll('p')].forEach((paragraph, index) => { if (paragraphs.has(originalParagraphs[index])) paragraph.remove(); });
  return normalize(remainder.textContent) ? [...paragraphs] : [node];
}

// 工具轨迹折叠后，轮次尾部继续显示原生导出的报告。
export const cardsKey = 'security-report-fault-cards';
export const cardsBefore = owner => {
  const state = owner.turn?.data?.get?.(cardsKey);
  return (state?.cards ?? []).filter(card => card.seq < owner.seq || state.ended === true
    && card.block.meta.kind === 'fault' && card.block.meta.presentation?.schema === 'fault-chat/v1'
    && card.block.meta.status === 'static');
};

function renderableReport(value) {
  if (!value || value.isError === true || value.error) return false;
  const { presentation } = value;
  const schema = value.kind === 'fault' ? 'fault-chat/v1' : 'inspection-chat/v1';
  return presentation?.schema === schema && presentation.readonly === true && presentation.run_id === value.source.run_id
    && (typeof presentation.html === 'string'
      || presentation.renderer === 'dsh-ui-html' && value.status === 'static' && typeof value.html === 'string');
}

export const faultReportEvents = {
  kind: cardsKey,
  match(event) {
    if (event.type === 'turn/start') return { id: String(event.data.turn), role: 'start' };
    if (event.type === 'turn/end') return { id: String(event.data.turn), role: 'update' };
    if (event.type === 'tool/call' && event.data.name === TOOL) return { id: String(event.data.turn), role: 'update' };
    const value = event.type === 'tool/result' && canonical(event.data?.meta);
    if (value && value.presentation?.schema === (value.kind === 'fault' ? 'fault-chat/v1' : 'inspection-chat/v1')) return { id: String(event.data.turn), role: 'update' };
    return null;
  },
  start(_context, match) { return { turn: match.event.data.turn, calls: [], cards: [], ended: false }; },
  update(context, match) {
    const event = match.event, state = context.state;
    if (event.type === 'turn/end') return { ...state, ended: true };
    if (event.type === 'tool/call') return { ...state, calls: [...state.calls, event.data.callId] };
    const message = event.data.message, callId = message?.source?.callId;
    const value = canonical(event.data.meta);
    if (event.data.isError === true || event.data.error || message?.isError === true || message?.error
      || message?.role !== 'tool' || message.source?.kind !== 'tool' || message.toolCallId !== callId
      || !state.calls.includes(callId) || !renderableReport(value)
      || state.cards.some(card => card.callId === callId)) return state;
    return { ...state, cards: [...state.cards, { callId, seq: event.seq, step: event.data.step,
      block: { kind: 'tool-result', name: TOOL, callId, isError: false, meta: value, content: message.content } }] };
  },
  buildLocationData(context, scope) {
    return scope === 'turn' ? { kind: 'turn', turn: context.state.turn, key: cardsKey, value: { cards: context.state.cards, ended: context.state.ended } } : null;
  },
};

const faultChapters = ['排查概况', '逐项排查与依据', '当前判断', '下一步核查'];

function visibleReportReceipts(flow, turn, cards) {
  const frames = [...flow.querySelectorAll('iframe.dsh-ui-html-iframe')].filter(frame =>
    frame.closest('[data-chat-turn]')?.dataset.chatTurn === turn
    && frame.closest('.dsh-ui-html-card')?.dataset.state === 'static'
    && frame.clientWidth > 0 && frame.clientHeight >= 120);
  return cards.map(card => card.block.meta).filter(meta => {
    const body = (meta.html ?? meta.presentation.html)?.match(/<body[^>]*>([\s\S]*?)<\/body>/i)?.[1];
    return body && frames.some(frame => frame.srcdoc.includes(meta.source.run_id) && frame.srcdoc.includes(body));
  });
}

function isRepeatedFaultSummary(text, receipts) {
  return receipts.some(receipt => receipt.kind === 'fault' && text.includes(receipt.source.run_id))
    && faultChapters.every(chapter => text.includes(chapter)) && /证据原文与来源|报告与依据/.test(text);
}

function repeatedNarration(root, flow, turn, cards, ready) {
  const reportStep = Math.max(0, ...cards.filter(card => ready.includes(card.block.meta))
    .map(card => Number.isSafeInteger(card.step) ? card.step : 0));
  const wanted = new Set();
  for (const node of flow.querySelectorAll('[data-chat-flow-kind="assistant-step"]')) {
    if (node.dataset.chatTurn !== turn || node.contains(root) || node.dataset.chatGroupPart === 'reasoning') continue;
    const step = /assistant-step\d+:(\d+)$/.exec(node.dataset.chatFlowKey || '');
    if (reportStep > 0 && step && Number(step[1]) <= reportStep || isRepeatedFaultSummary(node.textContent, ready)) {
      wanted.add(node);
      continue;
    }
    for (const element of redundantDeliveryNodes(node, ready)) wanted.add(element);
  }
  return wanted;
}

function restoreDisplay(node, original) {
  if (original.display) node.style.setProperty('display', original.display, original.priority);
  else node.style.removeProperty('display');
}

function matchNarrationVisibility(hidden, wanted) {
  for (const [node, original] of hidden) {
    if (wanted.has(node)) continue;
    restoreDisplay(node, original);
    hidden.delete(node);
  }
  for (const node of wanted) {
    if (hidden.has(node)) continue;
    hidden.set(node, { display: node.style.getPropertyValue('display'), priority: node.style.getPropertyPriority('display') });
    node.style.setProperty('display', 'none', 'important');
  }
}

function watchReportVisibility(ref, cards) {
  const root = ref.current;
  const turn = root?.closest('[data-chat-turn]')?.dataset.chatTurn;
  const flow = root?.closest('[data-chat-flow]');
  if (!turn || !flow) return undefined;
  const hidden = new Map();
  const reconcile = () => {
    const ready = visibleReportReceipts(flow, turn, cards);
    for (const footer of ref.current.querySelectorAll('.dsh-fault-report-actions')) {
      footer.dataset.panelReady = String(ready.some(receipt => receipt.source.run_id === footer.dataset.reportRun));
    }
    // 只有已渲染的同次报告能折叠重复过程说明，保留原生轨迹和后续答复。
    matchNarrationVisibility(hidden, repeatedNarration(ref.current, flow, turn, cards, ready));
  };
  let pending;
  const schedule = () => { cancelAnimationFrame(pending); pending = requestAnimationFrame(reconcile); };
  const observer = new MutationObserver(schedule);
  observer.observe(flow, { childList: true, characterData: true, subtree: true, attributes: true, attributeFilter: ['srcdoc', 'data-state', 'style'] });
  reconcile();
  return () => { observer.disconnect(); cancelAnimationFrame(pending); hidden.forEach((original, node) => restoreDisplay(node, original)); };
}

export function createFaultReportCards(React, SecurityReportTool) {
  const h = React.createElement;
  return function FaultReportCards(props) {
    const currentSession = props.useSession(sessionIdentity);
    const removed = props.useSession(sessionRemoved);
    const cards = cardsBefore(props).filter(card => !removed && props.sessionId === currentSession
      && card.block.meta.session_id === currentSession);
    const root = React.useRef(null);
    const sources = cards.map(card => card.block.meta.source.run_id).join('|');
    React.useEffect(() => sources ? watchReportVisibility(root, cards) : undefined, [sources, currentSession, props.seq]);
    return cards.length ? h('div', { ref: root, 'data-fault-report-cards': true }, cards.map(card => h(SecurityReportTool, {
      ...props, key: card.callId, callId: card.callId, toolName: TOOL, phase: 'result', block: card.block, inConversationBody: true,
    }))) : null;
  };
}
