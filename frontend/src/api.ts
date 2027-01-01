let currentOperator = 'sara.approver';
let currentAuthToken: string | null = null;

export function setApiOperator(subject: string) {
  currentOperator = subject;
}

export function getApiOperator(): string {
  return currentOperator;
}

export function setApiToken(token: string | null) {
  currentAuthToken = token;
}

export function getApiToken(): string | null {
  return currentAuthToken;
}

export async function apiFetch<T>(url: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers);
  if (!headers.has('Content-Type') && init?.body) {
    headers.set('Content-Type', 'application/json');
  }
  headers.set('x-user-subject', currentOperator);
  if (currentAuthToken) {
    headers.set('Authorization', `Bearer ${currentAuthToken}`);
  }

  const response = await fetch(url, { ...init, headers });
  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    try {
      const data = await response.json();
      if (data && typeof data.error === 'string') {
        message = data.error;
      }
    } catch {
      // keep fallback status message
    }
    throw new Error(message);
  }
  return response.json() as Promise<T>;
}
