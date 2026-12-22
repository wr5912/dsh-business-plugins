import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { setImmediate } from 'node:timers/promises';
import { createSecurityReportTool } from '../security-report-download/report-view.js';

const sessionId = 'fixture-session';
const filePath = '/fixtures/report.html';
const data = new Uint8Array(Buffer.from('<html>报告正文</html>'));
const sha256 = createHash('sha256').update(data).digest('hex');
const report = { schema_version: 'security-report/v1', kind: 'fault', session_id: sessionId,
  file_path: filePath, filename: 'report.html', content_type: 'text/html; charset=utf-8',
  bytes: data.byteLength, sha256, attachment_id: 'sha256:' + sha256, source: { run_id: 'report-fixture' } };
const file = { data, offset: 0, eof: true, bytes: data.byteLength, absolutePath: filePath };

function preview(readBytes, owner = sessionId) {
  const pending = Promise.withResolvers();
  const opened = [], cleanups = [];
  const React = {
    createElement: (type, props, ...children) => ({ type, props, children }),
    useMemo: evaluate => evaluate(), useRef: current => ({ current }),
    useEffect: evaluate => cleanups.push(evaluate()),
    useState: initial => [initial, value => { if (value?.status || value?.error) pending.resolve(value); }],
  };
  const tool = createSecurityReportTool({ remote: { workspaceFiles: { readBytes } } }, React, {},
    { en: { readFailed: true, wrongPath: true, digestMismatch: true } });
  const view = tool({ toolName: 'export_security_report', callId: 'report-call', phase: 'result', sessionId: owner,
    t: key => key, openFile: path => opened.push(path), useSession: select => select({ sessionId, removed: false }),
    block: { kind: 'tool-result', name: 'export_security_report', callId: 'report-call', isError: false, meta: report } });
  const actions = view.children.find(child => child?.children?.some(button => button?.children?.[0] === 'preview'));
  const button = actions?.children.find(item => item?.children?.[0] === 'preview');
  return { opened, view, click: button?.props.onClick, status: pending.promise, dispose: () => cleanups.forEach(cleanup => cleanup?.()) };
}

test('报告预览核对文件路径和摘要后才交给原生文件入口', async () => {
  const valid = preview(async (owner, path) => {
    assert.equal(owner, sessionId);
    assert.equal(path, filePath);
    return { ok: true, value: file };
  });
  valid.click();
  assert.equal((await valid.status).status, 'opened');
  assert.deepEqual(valid.opened, [filePath]);

  for (const [replacement, expected] of [
    [{ absolutePath: '/fixtures/other.html' }, 'wrongPath'],
    [{ data: Uint8Array.from(data, byte => byte ^ 1) }, 'digestMismatch'],
  ]) {
    const invalid = preview(async () => ({ ok: true, value: { ...file, ...replacement } }));
    invalid.click();
    assert.equal((await invalid.status).error, expected);
    assert.deepEqual(invalid.opened, []);
  }
});

test('会话切换或卸载后，旧回执不能打开报告', async () => {
  const other = preview(() => assert.fail('跨会话报告不应发起读取'), 'another-session');
  assert.equal(other.view.children[0], 'foreign');
  assert.equal(other.click, undefined);

  const pendingRead = Promise.withResolvers();
  const active = preview((_session, _path, _options, signal) => {
    signal.addEventListener('abort', () => pendingRead.resolve({ ok: true, value: file }), { once: true });
    return pendingRead.promise;
  });
  active.click();
  active.dispose();
  await pendingRead.promise;
  await setImmediate();
  assert.deepEqual(active.opened, []);
});
