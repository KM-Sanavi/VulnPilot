
export type ExposureLevel =
    | 'ISOLATED'
    | 'INTERNAL'
    | 'INTERNET_FACING'

export type BusinessImpactLevel =
    | 'LOW'
    | 'MEDIUM'
    | 'HIGH'
    | 'CRITICAL'

export interface Repository {
    id: number
    name: string
    local_path: string
    description: string | null
    is_active: boolean
    exposure: ExposureLevel | null
    business_impact: BusinessImpactLevel | null
    created_at: string
}

export interface RepositoryCreate {
    name: string
    local_path: string
    description?: string | null
}

export interface RepositoryRiskContextUpdate {
    exposure?: ExposureLevel
    business_impact?: BusinessImpactLevel
}

const API_URL = '/api/v1/repositories'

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

export async function getRepositories(): Promise<Repository[]> {
    const response = await fetch(API_URL)
    return handleResponse<Repository[]>(response)
}

export async function createRepository(
    data: RepositoryCreate,
): Promise<Repository> {
    const response = await fetch(API_URL, {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
        },
        body: JSON.stringify(data),
    })

    return handleResponse<Repository>(response)
}

export async function updateRepositoryRiskContext(
    repositoryId: number,
    data: RepositoryRiskContextUpdate,
): Promise<Repository> {
    const response = await fetch(
        `${API_URL}/${repositoryId}/risk-context`,
        {
            method: 'PATCH',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify(data),
        },
    )

    return handleResponse<Repository>(response)
}
