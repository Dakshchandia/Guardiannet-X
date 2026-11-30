import { http } from './client'
import type {
  DocListResponse,
  DocUploadResponse,
  DocReevaluateResponse,
} from '../types/docAudit'

export async function listDocuments(): Promise<DocListResponse> {
  const { data } = await http.get('/api/v1/docs')
  return data
}

export async function uploadDocument(formData: FormData): Promise<DocUploadResponse> {
  const { data } = await http.post('/api/v1/docs/upload', formData, {
    headers: { 'Content-Type': 'multipart/form-data' },
  })
  return data
}

export async function reevaluateDocuments(): Promise<DocReevaluateResponse> {
  const { data } = await http.post('/api/v1/docs/re-evaluate')
  return data
}

export async function getDocument(docId: string): Promise<import('../types/docAudit').UploadedDocumentOut> {
  const { data } = await http.get(`/api/v1/docs/${encodeURIComponent(docId)}`)
  return data
}

export async function reviewDocument(
  docId: string,
  reviewStatus: 'VERIFIED_BY_MANAGER' | 'FLAGGED_FOR_SECURITY' | 'SUBMITTED_TO_MANAGER',
  managerNote?: string
): Promise<import('../types/docAudit').UploadedDocumentOut> {
  const { data } = await http.patch(`/api/v1/docs/${encodeURIComponent(docId)}/review`, {
    review_status: reviewStatus,
    manager_note: managerNote || null,
  })
  return data
}
