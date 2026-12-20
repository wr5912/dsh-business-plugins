import { connect as connectTcp } from 'node:net'

function parseNatsUrl(value) {
  const parsed = new URL(value)
  if (parsed.protocol !== 'nats:' || parsed.username || parsed.password || !['', '/'].includes(parsed.pathname) || parsed.search || parsed.hash) {
    throw new Error('NATS URL must be nats://host:port without credentials')
  }
  const port = Number(parsed.port || 4222)
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('NATS port is invalid')
  return { host: parsed.hostname, port }
}

function consumeNatsFrames(buffer, handleLine, onMessage, log) {
  while (buffer.length) {
    const lineEnd = buffer.indexOf('\r\n')
    if (lineEnd < 0) return buffer
    const line = buffer.subarray(0, lineEnd).toString('utf8')
    if (line.startsWith('MSG ')) {
      const parts = line.split(/\s+/)
      const length = Number(parts.at(-1))
      const payloadStart = lineEnd + 2
      if (!Number.isSafeInteger(length) || length < 0 || buffer.length < payloadStart + length + 2) return buffer
      const payload = buffer.subarray(payloadStart, payloadStart + length).toString('utf8')
      buffer = buffer.subarray(payloadStart + length + 2)
      try { void Promise.resolve(onMessage(payload)).catch(error => log('security notification handling failed', error)) }
      catch (error) { log('security notification handling failed', error) }
      continue
    }
    buffer = buffer.subarray(lineEnd + 2)
    handleLine(line)
  }
  return buffer
}

export function createNatsSubscriber({ url, subjects, onMessage, logger }) {
  let socket
  let stopped = false
  let buffer = Buffer.alloc(0)
  let reconnectTimer
  let reconnectDelay = 1000
  let announced = false
  let nextSid = 1

  const log = (message, error) => {
    try { logger.error(message, error) } catch { /* logging must not stop reconnect */ }
  }
  const schedule = () => {
    if (stopped || reconnectTimer) return
    reconnectTimer = setTimeout(() => {
      reconnectTimer = undefined
      connectNow()
    }, reconnectDelay)
    reconnectTimer.unref?.()
    reconnectDelay = Math.min(reconnectDelay * 2, 30_000)
  }
  const send = value => {
    if (socket?.writable) socket.write(value)
  }
  const handleLine = line => {
    if (line.startsWith('INFO ')) {
      try { JSON.parse(line.slice(5)) } catch { log('security notifications NATS INFO invalid'); return }
      if (announced) return
      announced = true
      const connect = JSON.stringify({ verbose: false, pedantic: false, lang: 'node', version: '0.1.0', protocol: 1, echo: false, headers: true })
      send(`CONNECT ${connect}\r\n`)
      for (const subject of subjects) send(`SUB ${subject} ${nextSid++}\r\n`)
      send('PING\r\n')
      reconnectDelay = 1000
      return
    }
    if (line === 'PING') { send('PONG\r\n'); return }
    if (line === 'PONG' || line === '+OK') return
    if (line.startsWith('-ERR')) log(`security notifications NATS error: ${line}`)
  }
  function connectNow() {
    if (stopped) return
    let target
    try { target = parseNatsUrl(url) } catch (error) { log('security notifications NATS URL invalid', error); return }
    buffer = Buffer.alloc(0)
    announced = false
    const current = connectTcp(target.port, target.host)
    socket = current
    current.setNoDelay(true)
    current.on('data', chunk => {
      buffer = consumeNatsFrames(Buffer.concat([buffer, chunk]), handleLine, onMessage, log)
    })
    current.on('error', error => log('security notifications NATS connection error', error))
    current.on('close', () => {
      if (socket === current) socket = undefined
      if (!stopped) schedule()
    })
  }
  connectNow()
  return () => {
    stopped = true
    if (reconnectTimer) clearTimeout(reconnectTimer)
    reconnectTimer = undefined
    socket?.end()
    socket?.destroy()
    socket = undefined
  }
}
