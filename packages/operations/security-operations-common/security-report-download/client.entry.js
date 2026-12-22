import { SESSION_REPORT_ROUTE, TOOL, fetchThreatReport, reportAddress, threatReportIds } from './report-files.js';
import { buttonStyle, createSecurityReportTool, createThreatReportViews } from './report-view.js';
import { cardsBefore, cardsKey, createFaultReportCards, faultReportEvents } from './fault-cards.js';

const NS = 'securityReportDownload';
const REPORT_TAB = 'security-threat-report';
const dictionaries = {
  zh: {
    inspection: '巡检报告', fault: '故障排查报告', preview: '预览HTML', download: '下载HTML',
    preparing: '正在导出安全报告…', failed: '报告导出失败，未提供预览或下载。',
    invalid: '报告回执不完整，未提供预览或下载。', foreign: '报告不属于此调用会话，已拒绝读取。',
    checking: '正在读取文件并校验完整性…', opened: '已打开原生文件预览。',
    downloadStarted: '已发起HTML下载；请核对浏览器下载结果。',
    readFailed: '报告文件读取失败，请查看调用记录后重试。',
    incomplete: '报告字节不完整或长度不一致，已停止交付。',
    wrongPath: '实际文件路径与报告回执不一致，已停止交付。',
    digestMismatch: '报告SHA-256校验失败，已停止交付。',
    previewFailed: '原生文件预览暂不可用。', downloadFailed: '浏览器下载未能发起，请重试。',
    inspect: '查看调用记录', bytes: '{count} 字节',
    fullReport: '完整报告', previewReport: '预览报告', downloadReport: '下载报告',
    threatReportAddress: '报告下载地址', threatDownloadOriginal: '下载原报告',
    fileDetails: '文件详情', fileName: '文件名', fileSize: '文件大小',
    threatDownload: '下载 HTML 报告 · {incident}', threatDownloading: '正在下载报告…',
    threatUnavailable: '报告不可用或当前无权读取。', threatRetry: '报告未能下载，请重试。',
    threatUnsupported: '请在该实例的 Web 页面下载研判报告。',
  },
  en: {
    inspection: 'Inspection report', fault: 'Fault analysis report', preview: 'Preview HTML', download: 'Download HTML',
    preparing: 'Exporting security report…', failed: 'Report export failed. Preview and download are unavailable.',
    invalid: 'The report receipt is incomplete. Preview and download are unavailable.', foreign: 'This report belongs to another calling session. Reading was refused.',
    checking: 'Reading and verifying the complete report…', opened: 'Opened the native file preview.',
    downloadStarted: 'HTML download initiated. Check your browser downloads.',
    readFailed: 'Could not read the report. Inspect the call before retrying.',
    incomplete: 'Report bytes are incomplete or the byte count differs. Delivery stopped.',
    wrongPath: 'The actual file path differs from the report receipt. Delivery stopped.',
    digestMismatch: 'The report SHA-256 does not match. Delivery stopped.',
    previewFailed: 'The native file preview is unavailable.', downloadFailed: 'The browser download could not start. Please retry.',
    inspect: 'Inspect call', bytes: '{count} bytes',
    fullReport: 'Complete report', previewReport: 'Preview report', downloadReport: 'Download report',
    threatReportAddress: 'Report download address', threatDownloadOriginal: 'Download original report',
    fileDetails: 'File details', fileName: 'Filename', fileSize: 'File size',
    threatDownload: 'Download HTML report · {incident}', threatDownloading: 'Downloading report…',
    threatUnavailable: 'The report is unavailable or access was denied.', threatRetry: 'Could not download the report. Try again.',
    threatUnsupported: 'Open this instance in a browser to download the threat report.',
  },
};

function registerThreatReportViews(ctx, { ThreatReportAction, ThreatReportTab }) {
  ctx.slots.inject('conversation.chat.markdown.fence', () => ctx.slots.register({
    name: 'conversation.chat.markdown.fence', key: 'soc-threat-report', id: 'security-report-download/threat-report', locale: NS,
  }, ThreatReportAction));
  ctx.inject(['sidebarRightTabs'], inner => {
    inner.effect(() => inner.sidebarRightTabs.register({
      id: REPORT_TAB, kind: REPORT_TAB, patterns: ['dsh-resource://file/session/**'],
      priority: 'extension', canOpen: address => !!reportAddress(address),
      title: address => reportAddress(address)?.[2] ?? address,
    }));
    inner.effect(() => inner.slots.inject('sidebar.right.pane.tab', () => inner.slots.register({
      name: 'sidebar.right.pane.tab', key: REPORT_TAB, locale: NS,
    }, ThreatReportTab)));
  });
}

function registerDeliveryTail(ctx, h, FaultReportCards) {
  ctx.slots.inject('conversation.chat.turnTail', () => {
    const downloads = ctx.slots.register({ name: 'conversation.chat.turnTail', id: 'security-threat-report-download',
      order: 110, locale: NS,
      select: owner => owner.turn.data.get('deliverables')?.presented?.some(file => file.threatReport) ? true : null,
    }, ({ turn, sessionId, t }) => {
      const files = turn.data.get('deliverables').presented.filter(file => file.threatReport);
      return h('div', null, files.map(file => {
        const href = `${SESSION_REPORT_ROUTE}?${new URLSearchParams({ sessionId, seq: file.seq, index: file.index })}`;
        const filename = file.threatReport.name;
        return h('div', { key: `${file.seq}:${file.index}`, style: { marginBlock: 8 } },
          h('div', null, h('strong', null, t('threatReportAddress')), ' · ', filename),
          h('div', { style: { overflowWrap: 'anywhere', marginBlock: 4 } }, new URL(href, document.baseURI).href),
          h('a', { href, download: filename, style: { ...buttonStyle, display: 'inline-block' },
            'aria-label': `${t('threatDownloadOriginal')} · ${filename}` }, t('threatDownloadOriginal')));
      }));
    });
    const events = ctx.get?.('uiConversation')?.events;
    const dispose = ctx.slots.register({ name: 'conversation.chat.turnTail', id: cardsKey, order: 105, priority: 105, locale: NS,
      select: owner => cardsBefore(owner).length ? cardsBefore(owner) : null }, FaultReportCards);
    const disposeEvents = events?.register?.(faultReportEvents);
    return () => { downloads(); dispose(); disposeEvents?.(); };
  });
}

window.__ModuleLoader__.load({
  id: 'dsh-security-report-download',
  factory(require) {
    const React = require('react');
    return {
      threatReportIds, reportAddress, fetchThreatReport,
      inject: ['slots', 'locale', 'remote', 'remote.workspaceFiles'],
      apply(ctx) {
        for (const [language, dictionary] of Object.entries(dictionaries)) {
          ctx.effect(() => ctx.locale.register(NS, language, dictionary));
        }
        registerThreatReportViews(ctx, createThreatReportViews(React));
        ctx.inject(['dshHtmlSettledCard'], scope => {
          const SecurityReportTool = createSecurityReportTool(scope, React, scope.dshHtmlSettledCard, dictionaries);
          scope.effect(() => scope.slots.inject('tool.call.toolview', () => scope.slots.register({
            name: 'tool.call.toolview', key: TOOL, locale: NS,
          }, SecurityReportTool)));
          registerDeliveryTail(scope, React.createElement, createFaultReportCards(React, SecurityReportTool));
        });
      },
    };
  },
});
