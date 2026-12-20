export const EXECUTION_BOUNDARY: string
export function codeLabel(code: string): string
export function safeText(value: any): string
export function safeLabel(value: any, fallback?: string): string
export function failureReason(item: any): string
export function findingCount(item: unknown): number
export function operationOf(item: any): string
export function buildAdvice(kind: string, item: any, labelText?: string): {
  advice: string
  verification: string
  executionBoundary: string
  evidenceSummary: string
  safeLabel: string
  reasonCode: string
  failed: boolean
}

export function safeEvidenceJson(value: unknown): string

export type InspectionPlan = { id: string; title: string; appliesTo: string; firstStep: string; steps: string[]; branches: string[]; verification: string }
export function selectInspectionPlans(ids: ReadonlySet<string>): InspectionPlan[]
export function inspectionGapGuidance(reason: string, kind: string): { action: string; verification: string }

/** 两场景共用：统一结论对象、状态映射、建议生命周期与回显事实校验。 */
export const statusLabels: Readonly<{
    readonly CONFIRMED: "已确认"
    readonly SUPPORTED: "得到支持"
    readonly REFUTED: "被反驳"
    readonly UNKNOWN: "未知"
    readonly CONFLICT: "证据冲突"
    readonly INSUFFICIENT_CAPABILITY: "能力不足"
}>
export const stopLabels: Readonly<{
    readonly CONFIRMED_END: "已确认结束"
    readonly EVIDENCE_INSUFFICIENT: "证据不足停止"
    readonly CAPABILITY_STOP: "能力不足停止"
    readonly BUDGET_STOP: "预算耗尽停止"
    readonly CONFLICT_STOP: "证据冲突停止"
}>
export const recommendationStates: readonly ["PENDING:待处理", "ACCEPTED:已接单", "IN_PROGRESS:执行中", "COMPLETED:已完成", "VERIFIED:已验证", "DEFERRED:暂缓", "NOT_APPLICABLE:不适用"]
export function labelOf(mapping: Record<string, string>, value: unknown): string
/** 六态代码 → 统一代码；未知输入不猜测。 */
export function normalizedStatus(value: unknown): "CONFIRMED" | "SUPPORTED" | "REFUTED" | "UNKNOWN" | "CONFLICT" | "INSUFFICIENT_CAPABILITY"
export function stopStatusOf(input: {
    terminal?: string
    stopReason?: string
    causes?: any[]
    requestCount?: number
    requestLimit?: number
}): "CONFIRMED_END" | "CONFLICT_STOP" | "BUDGET_STOP" | "CAPABILITY_STOP" | "EVIDENCE_INSUFFICIENT"
/**
 * 影响等级只由已确认影响范围、业务重要性、持续时间计算，与根因置信度分开。
 * 范围级别由调用方按已核事实给出：service(单服务)/host(单主机)/segment(网段)/multi(多网段)。
 */
export function impactLevel(input: {
    scope?: string
    businessCritical?: boolean
    durationHours?: number | null
    confirmed?: boolean
}): {
    level: string
    label: string
    basis: {
        scope: string
        businessCritical: string
        durationHours: null
        confirmedImpact: boolean
    }
    note: string
} | {
    level: string
    label: string
    basis: {
        scope: string
        businessCritical: boolean
        durationHours: number | null
        confirmedImpact: boolean
    }
    note: string
}
/** 由已保存事实构建统一结论；不新增因果，不把支持写成确认。 */
export function buildConclusion(report: any): {
    conclusionVersion: string
    kind: string
    runId: string
    currentStatus: string
    currentStatusCode: string
    impactLevel: ReturnType<typeof impactLevel>
    incidentSummary: string
    impactScope: {
        scope: string
        objects: {
            asset: any
            observer: any
            source?: undefined
            target?: undefined
            protocol?: undefined
            port?: undefined
        } | {
            source: any
            target: any
            protocol: any
            port: any
            asset?: undefined
            observer?: undefined
        }
        text: string
        boundary: string
    }
    rootCause: {
        status: string
        statusCode: string
        title: any
        supportingFacts: any
        contradictingFacts: any
        gaps: any[]
        note: string
    }
    primaryRecommendation: any
    followupRecommendations: any[]
    escalation: {
        required: boolean
        to: string
        trigger: string
        conditions: string[]
    }
    recommendationLifecycle: {
        recommendationId: any
        state: any
        stateLabel: any
    }[]
    stopStatus: string
    stopStatusCode: string
    verificationMethod: string
    evidenceRefs: {
        check: any
        factId: any
        nodeId: any
        runId: any
        evidenceStatus: "CONFIRMED" | "SUPPORTED" | "REFUTED" | "UNKNOWN" | "CONFLICT" | "INSUFFICIENT_CAPABILITY"
        actionStatus: any
        observedAt: any
        rawReceiptRefs: any
    }[]
    partialFailures: {
        failed: {
            check: any
            status: any
            actionStatus: string
            reason: any
        }[]
        unavailable: {
            check: any
            status: any
            actionStatus: string
            reason: any
        }[]
        notExecuted: any[]
        noData: any[]
        successNoMatch: any[]
        inconclusive: {
            check: any
            status: any
            reason: any
        }[]
        unknownEvidence: any[]
        note: string
    }
    activeProbes: string
    sideChannelPolicy: {
        direct: string
        corroboration: string
        platformOnly: string
    }
}
/** 结构化回退摘要：事实校验失败时用它替代 LLM 自由叙述。 */
export function structuredSummary(conclusion: any): string
/**
 * LLM 回显事实校验：对象、方向、协议端口、Run 号、根因强度、证据状态。
 * 返回违规项；有违规时应回退 structuredSummary。
 */
export function validateEcho(conclusion: any, text: string): {
    ok: boolean
    violations: string[]
    fallback?: undefined
} | {
    ok: boolean
    violations: string[]
    fallback: string | null
}

export function guardEchoViolations(conclusion: any, text: unknown): string[]

export function faultReportText(value: any, fallback?: string): string
export function faultCheckName(item: Record<string, any>): string
export function buildFaultReportSections(
  report: Record<string, any>, escapeHtml: (value: unknown) => string, badge: (value: unknown) => string
): { firstScreen: string; evidenceLayer: string }

type ReportFormatting = {
  escapeHtml(value: unknown): string
  statusLabel(value: unknown): string
  statusTone(value: unknown): 'danger' | 'warning' | 'normal' | 'neutral'
}

/** 根据调用方提供的安全投影生成交互与打印内容。 */
export function buildFaultDocument(safeReport: unknown, formatting: ReportFormatting): {
  kind: 'fault'
  title: string
  subtitle: string
  runId: string
  generatedAt: string
  snapshot: Record<string, any>
  content: string
  printContent: string
  interaction: 'fault'
}
