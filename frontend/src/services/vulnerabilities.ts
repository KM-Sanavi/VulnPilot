
export interface Vulnerability {
    id: number
    repository_id: number
    title: string
    rule_id: string
    status: string
    first_seen_at: string
    last_seen_at: string
    resolved_at: string | null
    last_verified_scan_id: number | null

    latest_finding_id: number | null
    latest_scan_id: number | null
    severity: string | null
    exploitability: string | null
    risk_score: number | null
    risk_level: string | null
    assessment_status: string | null
}
export interface VulnerabilityFinding {
    id: number
    scan_id: number
    scan_status: string
    scanner_name: string
    scan_started_at: string
    scan_completed_at: string | null
    title: string
    severity: string
    file_path: string
    start_line: number
    end_line: number
    code_snippet: string | null
    message: string
    cwe: string | null
    owasp: string | null
    exploitability: string | null
    risk_score: number | null
    risk_level: string | null
    assessment_status: string
    status: string
}

export interface VulnerabilityDetails extends Vulnerability {
    identity_key: string
    findings: VulnerabilityFinding[]
}
export interface VulnerabilitySummary {
    total: number
    open: number
    verified_resolved: number
    critical: number
    high: number
    medium: number
    low: number

}

const API_URL = '/api/v1/vulnerabilities'

async function handleResponse<T>(response: Response): Promise<T> {
    if (!response.ok) {
        const error = await response.json().catch(() => null)

        const message = Array.isArray(error?.detail)
            ? error.detail.map((item: { msg?: string }) => item.msg).join(', ')
            : error?.detail || 'Something went wrong.'

        throw new Error(message)
    }

    return response.json() as Promise<T>
}

// Retrieve persistent vulnerabilities from the backend
export async function getVulnerabilities(): Promise<Vulnerability[]> {
    const response = await fetch(API_URL)

    return handleResponse<Vulnerability[]>(response)
}
// Retrieve vulnerability summary metrics
export async function getVulnerabilitySummary(): Promise<VulnerabilitySummary> {
    const response = await fetch(`${API_URL}/summary`)

    return handleResponse<VulnerabilitySummary>(response)
}
// Retrieve details and historical findings for one vulnerability
export async function getVulnerabilityDetails(
    vulnerabilityId: number
): Promise<VulnerabilityDetails> {
    const response = await fetch(`${API_URL}/${vulnerabilityId}`)

    return handleResponse<VulnerabilityDetails>(response)
}
