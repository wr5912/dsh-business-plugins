interface SpeechControlProps<Node> {
  label: string
  description?: string
  checked?: boolean
  messageId?: string
  active: boolean
  onAction: () => Promise<unknown>
  children: Node
}

export function createSpeechControls<Node, Element>(react: {
  createElement: unknown
  Fragment: unknown
  useEffect: unknown
  useId: unknown
  useLayoutEffect: unknown
  useRef: unknown
  useState: unknown
}): {
  SpeechControl: (props: SpeechControlProps<Node>) => Element
  AutoSummaryIcon: () => Element
  ReplySpeechIcon: (props: { active: boolean }) => Element
}
