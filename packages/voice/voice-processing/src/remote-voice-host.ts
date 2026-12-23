import WebSocket from 'ws'
import type { ConnectAsrSocket } from './asr-stream.ts'
import { createRemoteAsrRuntime as createRuntime, type RemoteAsrOptions } from './remote-recognition.ts'
import { checkRemoteServiceConnections, type RemoteVoiceServices } from './remote-service-check.ts'

const connect: ConnectAsrSocket = (url, handshakeTimeout) => new WebSocket(url, { handshakeTimeout })

export function createRemoteAsrRuntime(options: Omit<RemoteAsrOptions, 'connect'>) {
  return createRuntime({ ...options, connect })
}

export function checkServiceConnections(config: RemoteVoiceServices) {
  return checkRemoteServiceConnections(config, connect)
}
