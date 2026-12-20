const messageByState = {
  idle: '', waking: '', connecting: '正在连接语音', listening: '正在聆听',
  thinking: '助手正在处理', speaking: '助手正在播报', error: '实时语音连接失败',
}

const endpoint = path => new URL(`voice-mode/${path}`, document.baseURI).href

function listenToTalkSession(sdk, binding, callbacks, speakDshTurn) {
  let triedConnecting = false
  sdk.on('state', next => {
    if (!callbacks.current()) return
    if (next === 'connecting') triedConnecting = true
    if (next === 'waking' && !triedConnecting) return
    callbacks.setState(next)
    if (next === 'idle' || next === 'waking' || next === 'error') callbacks.stop()
  })
  sdk.on('error', ({ message, recoverable }) => {
    if (!callbacks.current()) return
    callbacks.setError(message)
    if (!recoverable) callbacks.stop()
  })
  sdk.on('transcript', event => {
    if (callbacks.current() && event.role === 'user') callbacks.setTranscript(event.text)
  })
  sdk.on('userTurn', turn => {
    if (!callbacks.current()) return
    callbacks.setTranscript(current => current || turn.text)
    const reply = turn.reply()
    void speakDshTurn(binding, turn.text, reply, callbacks.markSpoken).catch(error => {
      if (!callbacks.current() || reply.signal.aborted) return
      reply.abort()
      callbacks.setError(error instanceof Error ? error.message : '未能完成这次语音消息')
    })
  })
}

function closeTalk(activation, { setState, setError, setTranscript }, update) {
  const active = activation.current
  if (!active) return
  active.close ??= Promise.resolve().then(async () => {
    try {
      await active.sdk?.stop()
    } catch (error) {
      if (update && activation.current === active) setError(error instanceof Error ? error.message : '实时语音未能正常停止')
    } finally {
      if (activation.current === active) activation.current = null
      active.release()
      if (update) { setState('idle'); setTranscript('') }
    }
  })
}

function observeTalkProfile(binding, setProfile, stop) {
  const ctrl = new AbortController()
  void fetch(endpoint('config'), { signal: ctrl.signal, cache: 'no-store' })
    .then(response => response.ok ? response.json() : null)
    .then(config => {
      if (config?.talkEnabled === true && binding() && !ctrl.signal.aborted) {
        setProfile(config.talkOptions ?? { idleTimeoutMs: 45000 })
      }
    }).catch(() => {})
  const handleVisibility = () => { if (document.hidden) stop() }
  const handlePageHide = () => stop()
  document.addEventListener('visibilitychange', handleVisibility)
  window.addEventListener('pagehide', handlePageHide)
  return () => {
    ctrl.abort()
    document.removeEventListener('visibilitychange', handleVisibility)
    window.removeEventListener('pagehide', handlePageHide)
    stop(false)
  }
}

async function activateTalk(activation, profile, { binding, acquire }, callbacks, speakDshTurn) {
  if (activation.current) { callbacks.stop(); return }
  if (!profile) return
  const currentBinding = binding()
  if (!currentBinding) return
  const release = acquire()
  if (!release) return
  const active = { release }
  activation.current = active
  callbacks.setError('')
  callbacks.setState('connecting')
  const current = () => activation.current === active && !active.close
  try {
    const { createDshTalkSession } = await import(endpoint('talk/sdk.mjs'))
    if (!current()) return
    const sdk = createDshTalkSession({
      ...profile, tokenUrl: endpoint('talk/token'), brain: 'external', wake: false, interruption: 'voice',
    })
    active.sdk = sdk
    listenToTalkSession(sdk, currentBinding, { ...callbacks, current }, speakDshTurn)
    await sdk.start()
    if (current()) await sdk.wake()
  } catch (error) {
    if (!current()) return
    callbacks.setError(error instanceof Error ? error.message : '实时语音组件加载失败')
    callbacks.stop()
  }
}

export function createTalkButton(react, speakDshTurn) {
  const { useEffect, useRef, useState, createElement } = react
  return function TalkButton({ binding, disabled, acquire, markSpoken, renderMic, presentStatus }) {
    const [profile, setProfile] = useState(null)
    const [state, setState] = useState('idle')
    const [transcript, setTranscript] = useState('')
    const [error, setError] = useState('')
    const activation = useRef(null)
    const stop = (update = true) => closeTalk(activation, { setState, setError, setTranscript }, update)
    useEffect(() => observeTalkProfile(binding, setProfile, stop), [])
    const enabled = profile !== null && !disabled
    const active = state !== 'idle'
    const canInterrupt = state === 'thinking' || state === 'speaking'
    useEffect(() => {
      presentStatus(enabled && (active || error) ? {
        active,
        text: error || messageByState[state],
        transcript: active && !error ? transcript : '',
        error: Boolean(error),
        exit: () => { if (active) stop(); else setError('') },
        interrupt: canInterrupt ? () => { void activation.current?.sdk?.interrupt() } : undefined,
      } : null)
    }, [presentStatus, enabled, active, canInterrupt, state, error, transcript])
    useEffect(() => () => presentStatus(null), [presentStatus])
    const toggle = () => void activateTalk(activation, profile, { binding, acquire },
      { stop, setState, setError, setTranscript, markSpoken }, speakDshTurn)
    return createElement('div', {
      'data-dshvm': enabled ? 'talk' : undefined,
      'data-talk-state': enabled ? state : undefined,
      style: { display: 'contents' },
    }, renderMic(enabled ? { active, label: active ? '结束实时对话' : '开启实时对话', toggle } : undefined))
  }
}
