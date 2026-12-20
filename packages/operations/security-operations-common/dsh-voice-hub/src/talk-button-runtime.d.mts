export interface TalkMicControls {
  active: boolean
  label: string
  toggle: () => void
}

export interface TalkStatusView {
  active: boolean
  text: string
  transcript: string
  error: boolean
  exit: () => void
  interrupt?: () => void
}

interface TalkButtonProps<Binding, Element> {
  binding: () => Binding | undefined
  disabled: boolean
  acquire: () => (() => void) | undefined
  markSpoken: (messageId: string) => void
  renderMic: (controls?: TalkMicControls) => Element
  presentStatus: (status: TalkStatusView | null) => void
}

export function createTalkButton<Binding, Element>(
  react: { useEffect: unknown; useState: unknown; useRef: unknown; createElement: unknown },
  speakDshTurn: (binding: Binding, text: string, reply: never, markSpoken: (messageId: string) => void) => Promise<void>,
): (props: TalkButtonProps<Binding, Element>) => Element
