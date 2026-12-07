export interface Scan {
    id: number
    repository_id: number
    status: string
    scanner_name: string
    scanner_version: string
    findings_count: number
    duration_seconds: number
    started_at: string
    completed_at: string | null
}

export type Scanner = 'semgrep' | 'trivy'
export type Exploitability = 'DIFFICULT' | 'MODERATE' | 'EASY'

export interface Finding {
    id: number
    rule_id: string
    title: string
    severity: string
    file_path: string
    start_line: number
    end_line: number
    code_snippet: string | null
    message: string
    cwe: string | null
    owasp: string | null
    status: string
    exploitability: Exploitability | null
    risk_score: number | null
    risk_level: string | null
    assessment_status: 'COMPLETE' | 'INCOMPLETE'
    missing_factors: string[]
    factor_scores: Record<string, number>
}

export interface FindingRiskAssessment {
    id: number
    title: string
    severity: string
    exploitability: Exploitability
    risk_score: number | null
    risk_level: string | null
    assessment_status: 'COMPLETE' | 'INCOMPLETE'
    missing_factors: string[]
    factor_scores: Record<string, number>
}

export interface ScanFindingsResponse {
    scan_id: number
    repository_id: number
    status: string
    findings_count: number
    findings: Finding[]
}

const API_URL = '/api/v1/repositories'
const FINDINGS_API_URL = '/api/v1/findings'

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

// Create and execute a scan using the selected scanner.
export async function createScan(
    repositoryId: number,
    scanner: Scanner = 'semgrep',
): Promise<Scan> {
    const response = await fetch(
        `${API_URL}/${repositoryId}/scans?scanner=${encodeURIComponent(scanner)}`,
        { method: 'POST' },
    )

    return handleResponse<Scan>(response)
}

// Retrieve all scans belonging to a repository.
export async function getRepositoryScans(
    repositoryId: number,
): Promise<Scan[]> {
    const response = await fetch(
        `${API_URL}/${repositoryId}/scans`,
    )

    return handleResponse<Scan[]>(response)
}

// Retrieve findings belonging to a particular scan.
export async function getScanFindings(
    repositoryId: number,
    scanId: number,
): Promise<ScanFindingsResponse> {
    const response = await fetch(
        `${API_URL}/${repositoryId}/scans/${scanId}/findings`,
    )

    return handleResponse<ScanFindingsResponse>(response)
}

// Update the exploitability assessment of a finding.
export async function updateFindingExploitability(
    findingId: number,
    exploitability: Exploitability,
): Promise<FindingRiskAssessment> {
    const response = await fetch(
        `${FINDINGS_API_URL}/${findingId}/exploitability`,
        {
            method: 'PATCH',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({ exploitability }),
        },
    )

    return handleResponse<FindingRiskAssessment>(response)
}
