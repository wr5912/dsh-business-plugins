export const candidateTool = 'discover_policy_firewalls'
export const firewallChoiceId = 'policy-firewall-choice'
const parse = text => { try { return JSON.parse(text) } catch { return undefined } }
export function isFirewallChoice({ type, data }) {
  if (type !== 'tool/call' || data.name !== 'ask_user_question') return false
  const questions = parse(data.arguments)?.questions
  return Array.isArray(questions) && questions.some(q => q?.id === firewallChoiceId)
}
export const steeredUser = ({ type, data }) => type === 'agent/inbox/spliced' && data.target === 'next-step'
  && data.inserted.some(message => message.source.kind === 'user')
// 只记明显的限制语句；用户授权仍必须来自DSH 原生审批，而不是对自然语言的判断。
export function previewOnly(text) {
  if (/(?:只(?:要|需|想|做|用)?|仅(?:需|做)?)\s*(?:预览|看看|看(?:一下)?草案|出(?:一份)?草[案稿]|生成草[案稿])|(?:不想|不要|不用|不得|暂(?:时)?不|先别|先不|无需|不需要)\s*(?:执行|下发|审批|提交|写入|建单|改动|修改)|(?:只|仅)\s*(?:保存|存为)\s*(?:SOC\s*)?草稿|preview[- ]only|\b(?:do not|don't)\s+(?:apply|dispatch|execute)\b/iu.test(text)) return true
  return /先\s*(?:(?:给我|帮我)\s*)?(?:预览|看看?草案|看一下草案|(?:出|生成)(?:一份)?草[案稿])(?:[。！!\s]*)$/u.test(text)
}

export const draftOnly = text => /(?:只|仅|先)\s*(?:保存(?:为)?|存为)\s*(?:SOC\s*)?草稿|(?:保存为|存为)\s*(?:SOC\s*)?草稿[。！!\s]*$|\bsave (?:as )?(?:a )?draft only\b/iu.test(text)
