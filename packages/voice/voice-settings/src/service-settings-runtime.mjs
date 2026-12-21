import { serviceSettingsPayload } from './voice-settings-contract.ts'

const fieldStyle = {
  width: '100%', padding: '9px 11px', borderRadius: 8,
  color: 'var(--dsw-alias-label-primary)', background: 'var(--dsw-alias-bg-layer-2)',
  border: '1px solid var(--dsw-alias-border-l2)', fontSize: 13,
}
const helpStyle = { display: 'block', fontSize: 12, color: 'var(--dsw-alias-label-tertiary)', marginBottom: 7 }
const connectionFields = [
  ['asrStreamUrl', '流式语音识别地址', 'WebSocket（实时连接）完整地址，用于实时字幕和语音命令。'],
  ['asrBatchUrl', '批量语音识别地址', 'HTTP（网络请求）转写接口完整地址，流式失败时用于定稿兜底。'],
  ['asrModel', '批量识别模型', '批量转写请求中的 model（模型名）参数。'],
  ['ttsStreamUrl', '语音合成地址', 'HTTP（网络请求）流式合成接口完整地址，回复与待处理事项提醒共用。'],
  ['ttsCancelUrl', '语音合成取消地址', '填写完整接口地址，{generationId} 由插件自动替换，无需手填编号；留空时仅中断当前请求。'],
  ['wakeWord', '唤醒词', '最多 10 个，用中文分号「；」或英文分号「;」隔开；常开唤醒时说任意一个即可。手动点击麦克风无需说唤醒词。'],
]
const connectionLabels = { stream: '流式语音识别', batch: '批量语音识别', tts: '语音合成' }

async function request(path, body, signal) {
  const init = body === undefined ? { signal } : {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body), signal,
  }
  const response = await fetch(new URL('voice-mode/' + path, document.baseURI), init)
  if (!response.ok) {
    const problem = await response.json().catch(() => null)
    throw new Error(problem?.error ?? 'HTTP（请求状态）' + response.status)
  }
  return response.json()
}

function useInitialConfig(react, accept, setMessage) {
  react.useEffect(() => {
    const controller = new AbortController()
    const { signal } = controller
    // 保留现有配置，配置接口缺少取消或合成字段时请用户重启宿主。
    request('service-config', undefined, signal).then(data => {
      if (signal.aborted) return
      if (typeof data.ttsStreamUrl !== 'string' || typeof data.ttsCancelUrl !== 'string') {
        setMessage('语音插件服务端仍在运行旧版本，请重启 DSH Web 并刷新页面。')
        return
      }
      accept(data)
      setMessage('')
    }).catch(() => {
      if (!signal.aborted) setMessage('读取语音服务配置失败，请检查插件是否启用。')
    })
    return () => controller.abort()
  }, [])
}

function useSummaryModels(react) {
  const [models, setModels] = react.useState([])
  const [error, setError] = react.useState('')
  react.useEffect(() => {
    const controller = new AbortController()
    request('summary-models', undefined, controller.signal).then(data => {
      if (!Array.isArray(data.models)) throw new Error('模型列表无效')
      if (!controller.signal.aborted) setModels(data.models)
    }).catch(() => {
      if (!controller.signal.aborted) setError('模型列表读取失败，可继续使用跟随主模型。')
    })
    return () => controller.abort()
  }, [])
  return { models, error }
}

function useServiceSettings(react) {
  const [value, setValue] = react.useState(null)
  const [sendCommandsText, setSendCommandsText] = react.useState('')
  const [message, setMessage] = react.useState('正在读取语音服务配置…')
  const [working, setWorking] = react.useState(null)
  const [results, setResults] = react.useState(null)
  function accept(data) {
    setValue(data)
    setSendCommandsText(data.sendCommands.join('；'))
  }
  useInitialConfig(react, accept, setMessage)

  function change(name, next) {
    setValue(current => current && { ...current, [name]: next })
    setResults(null)
  }

  function changeSendCommands(text) {
    setSendCommandsText(text)
    setResults(null)
  }

  async function check() {
    if (!value || working) return
    setWorking('checking')
    setResults(null)
    setMessage('正在测试语音服务连接…')
    try {
      const data = await request('service-check', serviceSettingsPayload(value, sendCommandsText))
      if (!data.results) throw new Error(data.error ?? '服务未返回连接结果')
      setResults(data.results)
      setMessage(Object.values(data.results).every(item => item.ok)
        ? '流式识别、批量识别和语音合成连接成功；取消地址已检查格式。' : '部分语音服务连接失败，请查看下方结果。')
    } catch (error) { setMessage('测试连接失败：' + (error instanceof Error ? error.message : String(error))) }
    finally { setWorking(null) }
  }

  async function save() {
    if (!value || working) return
    setWorking('saving')
    setMessage('正在保存…')
    try {
      const data = await request('service-config', serviceSettingsPayload(value, sendCommandsText))
      if (data.config) accept(data.config)
      window.dispatchEvent(new Event('dshvm-config-saved'))
      setMessage('已保存。摘要配置用于下一次播报；常开唤醒及唤醒词在返回聊天页后生效，发送触发词在下次进入语音模式时生效。')
    } catch (error) { setMessage('保存失败：' + (error instanceof Error ? error.message : String(error))) }
    finally { setWorking(null) }
  }

  return { value, change, sendCommandsText, changeSendCommands, working, message, results, check, save }
}

function TextField({ react, label, hint, value, disabled, onChange }) {
  const h = react.createElement
  return h('label', { style: { display: 'block', marginTop: 18 } },
    h('span', { style: { display: 'block', fontSize: 13, fontWeight: 600, marginBottom: 4 } }, label),
    h('span', { style: helpStyle }, hint),
    h('input', { style: fieldStyle, disabled, value, onChange: event => onChange(event.target.value) }))
}

function SummaryFields({ react, settings, summary }) {
  const h = react.createElement
  const { value, change, working } = settings
  const disabled = Boolean(working)
  const { models, error } = summary
  const selected = value.summaryModel
  const selectedVisible = selected && models.some(model => model.provider === selected.provider && model.model === selected.model)
  return h(react.Fragment, null,
    h('label', { style: { display: 'block', marginTop: 18 } },
      h('span', { style: { display: 'block', marginBottom: 7 } }, '自动播报摘要字数'),
      h('input', { 'aria-label': '自动播报摘要字数', type: 'number', min: 10, max: 300, step: 1, style: fieldStyle,
        disabled, value: value.summaryLength, onChange: event => change('summaryLength', Number(event.target.value)) }),
      h('span', { style: { fontSize: 12 } }, '默认约 30 字，按每次模型调用已完成的正文生成；实际字数由模型决定。')),
    h('label', { style: { display: 'block', marginTop: 18 } },
      h('span', { style: { display: 'block', marginBottom: 7 } }, '摘要模型'),
      h('select', { 'aria-label': '摘要模型', style: fieldStyle, disabled, value: selected ? JSON.stringify(selected) : '',
        onChange: event => change('summaryModel', event.target.value ? JSON.parse(event.target.value) : null) },
      h('option', { value: '' }, '跟随本次主模型'),
      selected && !selectedVisible && h('option', { value: JSON.stringify(selected) }, selected.provider + ' / ' + selected.model + '（当前配置）'),
      ...models.map(({ provider, model, name }) => h('option', { key: JSON.stringify([provider, model]),
        value: JSON.stringify({ provider, model }) }, name))),
      h('span', { style: { fontSize: 12 } }, error || '使用 DSH 已配置的模型和凭据。每条自动播报额外调用一次模型。')),
    h('label', { style: { display: 'block', marginTop: 18 } },
      h('span', { style: { display: 'block', marginBottom: 7 } }, '摘要提示词'),
      h('textarea', { 'aria-label': '摘要提示词', rows: 5, style: fieldStyle, disabled,
        value: value.summaryPrompt, onChange: event => change('summaryPrompt', event.target.value) }),
      h('span', { style: { fontSize: 12 } }, '{length} 会替换为上面的目标字数。保存后用于下一条摘要。')))
}

function Actions({ react, settings }) {
  const h = react.createElement
  const { working, check, save } = settings
  return h(react.Fragment, null,
    h('div', { style: { display: 'flex', gap: 10, marginTop: 24, flexWrap: 'wrap' } },
      h('button', { type: 'button', disabled: Boolean(working), onClick: () => void check(),
        style: { padding: '9px 18px', border: '1px solid var(--dsw-alias-border-l2)', borderRadius: 8,
          cursor: working === 'checking' ? 'wait' : 'pointer', color: 'var(--dsw-alias-label-primary)', background: 'var(--dsw-alias-bg-layer-2)' } },
      working === 'checking' ? '正在测试…' : '测试连接'),
      h('button', { type: 'button', disabled: Boolean(working), onClick: () => void save(),
        style: { padding: '9px 18px', border: 0, borderRadius: 8, cursor: working === 'saving' ? 'wait' : 'pointer',
          color: 'white', background: 'var(--dsw-alias-brand-primary)' } }, '保存配置')),
    h('p', { style: { fontSize: 12, color: 'var(--dsw-alias-label-tertiary)', margin: '8px 0 0' } },
      '测试当前输入的识别与合成接口；取消地址只检查格式，不发送取消请求。测试不会保存配置或播放声音。'))
}

function SettingsForm({ react, settings, summary }) {
  const h = react.createElement
  const { value, working, change, sendCommandsText, changeSendCommands } = settings
  const disabled = Boolean(working)
  const toggle = (key, label, marginTop) => h('label', { style: { display: 'flex', alignItems: 'center', gap: 8, marginTop, fontSize: 13 } },
    h('input', { type: 'checkbox', disabled, checked: value[key], onChange: event => change(key, event.target.checked) }),
    label + '（' + (value[key] ? '已开启' : '已关闭') + '）')
  return h(react.Fragment, null,
    ...connectionFields.map(([key, label, hint]) => h(TextField, { key, react, label, hint, disabled,
      value: String(value[key]), onChange: next => change(key, next) })),
    h(SummaryFields, { react, settings, summary }),
    toggle('alwaysListen', '常开唤醒', 20),
    h('p', { style: { margin: '6px 0 0 25px', fontSize: 12, lineHeight: 1.6, color: 'var(--dsw-alias-label-tertiary)' } },
      '开启后，聊天页可见时在浏览器本机监听唤醒词，喊中才启动语音识别；首次需允许麦克风。关闭或切走页面即停用待机监听。'),
    h(TextField, { react, label: '发送触发词', disabled, value: sendCommandsText, onChange: changeSendCommands,
      hint: '最多 10 个，用中文分号「；」或英文分号「;」隔开；已有草稿时说出任一完整短句即可发送。留空则只使用手动发送。' }),
    toggle('approvalVoice', '待审批、待回答和计划审阅时播放语音提示', 22),
    h(Actions, { react, settings }))
}

function ConnectionResults({ react, results }) {
  const h = react.createElement
  const list = react.useRef(null)
  react.useEffect(() => { list.current?.scrollIntoView({ block: 'nearest' }) }, [results])
  return h('ul', { ref: list, 'aria-label': '语音服务连接结果', style: { paddingLeft: 18, fontSize: 13, lineHeight: 1.8 } },
    ...Object.entries(connectionLabels).map(([key, label]) => {
      const { ok, ms, message } = results[key]
      const color = ok ? 'var(--dsw-alias-label-primary)' : 'var(--dsw-alias-state-error-primary)'
      return h('li', { key, style: { color } }, label + '：' + (ok ? '成功' : '失败') + '（' + ms + ' 毫秒）— ' + message)
    }))
}

export function createVoiceServiceSettingsPage(react) {
  const h = react.createElement
  return function VoiceServiceSettingsPage() {
    const settings = useServiceSettings(react)
    const summary = useSummaryModels(react)
    return h('section', { 'data-dshvm-service-settings': 'page', style: { maxWidth: 640, padding: '4px 0 32px', color: 'var(--dsw-alias-label-primary)' } },
      h('h2', { style: { fontSize: 20, margin: '0 0 8px' } }, '语音设置'),
      h('p', { style: { fontSize: 13, color: 'var(--dsw-alias-label-secondary)', lineHeight: 1.6 } },
        '配置语音识别与合成服务。回复播报和待处理事项提醒共用合成服务，只需配置一次。'),
      settings.value && h(SettingsForm, { react, settings, summary }),
      settings.message && h('p', { role: 'status', 'aria-live': 'polite', style: { fontSize: 13, marginTop: 14 } }, settings.message),
      settings.results && h(ConnectionResults, { react, results: settings.results }))
  }
}
