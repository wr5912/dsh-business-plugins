import { splitWakeWords } from './wakeword.ts'

export interface SummarySettings {
  summaryLength: number
  summaryPrompt: string
  summaryModel: { provider: string; model: string } | null
}

export interface ServiceConfig extends SummarySettings {
  asrStreamUrl: string
  asrBatchUrl: string
  asrModel: string
  ttsStreamUrl: string
  ttsCancelUrl: string
  wakeWord: string
  alwaysListen: boolean
  sendCommands: string[]
  approvalVoice: boolean
}

export function serviceSettingsPayload(value: ServiceConfig, sendCommandsText: string): ServiceConfig {
  return {
    ...value,
    wakeWord: splitWakeWords(value.wakeWord).join('；'),
    sendCommands: sendCommandsText.split(/[;；]/).map(command => command.trim()).filter(Boolean),
  }
}
