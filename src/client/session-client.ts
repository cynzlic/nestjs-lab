export const REFRESH_OUTCOMES = {
  REFRESHED: 'refreshed',
  EXPIRED: 'expired',
  UNAVAILABLE: 'unavailable',
  FAILED: 'failed',
} as const;

export type RefreshOutcome =
  (typeof REFRESH_OUTCOMES)[keyof typeof REFRESH_OUTCOMES];

export const INVALID_SESSION_CODE = 'invalid_session';
export const DEFAULT_REFRESH_PATH = '/auth/refresh';

export interface SessionClientOptions {
  fetch: typeof fetch;
  baseUrl: string;
  refreshPath?: string;
  onSessionExpired: () => void;
  onRefreshUnavailable?: () => void;
  onRefreshResult?: (outcome: RefreshOutcome) => void;
}

export interface SessionRequestInit extends RequestInit {
  replayable?: boolean;
}

export interface SessionClient {
  request(path: string, init?: SessionRequestInit): Promise<Response>;
  retryRefresh(): Promise<RefreshOutcome>;
  isRefreshSuspended(): boolean;
  resetSession(): void;
}

function isReproducibleBody(body: RequestInit['body']): boolean {
  return (
    body === undefined ||
    body === null ||
    typeof body === 'string' ||
    body instanceof URLSearchParams ||
    body instanceof Blob ||
    body instanceof ArrayBuffer ||
    ArrayBuffer.isView(body) ||
    body instanceof FormData
  );
}

export function isReplayable(init: SessionRequestInit): boolean {
  return init.replayable ?? isReproducibleBody(init.body);
}

async function isInvalidSession(response: Response): Promise<boolean> {
  if (response.status !== 401) {
    return false;
  }
  try {
    const body = (await response.clone().json()) as { code?: unknown };
    return body.code === INVALID_SESSION_CODE;
  } catch {
    return false;
  }
}

export function createSessionClient(
  options: SessionClientOptions,
): SessionClient {
  const refreshUrl = `${options.baseUrl}${options.refreshPath ?? DEFAULT_REFRESH_PATH}`;
  let generation = 0;
  let suspended = false;
  let expired = false;
  let inFlight: Promise<RefreshOutcome> | null = null;

  const send = (path: string, init: SessionRequestInit): Promise<Response> => {
    const requestInit: RequestInit = { ...init };
    delete (requestInit as SessionRequestInit).replayable;
    return options.fetch(`${options.baseUrl}${path}`, {
      ...requestInit,
      credentials: 'include',
    });
  };

  const performRefresh = async (): Promise<RefreshOutcome> => {
    let response: Response;
    try {
      response = await options.fetch(refreshUrl, {
        method: 'POST',
        credentials: 'include',
        headers: { 'X-CSRF-Protection': '1' },
      });
    } catch {
      suspended = true;
      return REFRESH_OUTCOMES.FAILED;
    }
    if (response.status === 204) {
      generation += 1;
      suspended = false;
      expired = false;
      return REFRESH_OUTCOMES.REFRESHED;
    }
    if (response.status === 401) {
      expired = true;
      options.onSessionExpired();
      return REFRESH_OUTCOMES.EXPIRED;
    }
    suspended = true;
    if (response.status === 503) {
      options.onRefreshUnavailable?.();
      return REFRESH_OUTCOMES.UNAVAILABLE;
    }
    return REFRESH_OUTCOMES.FAILED;
  };

  const refreshOnce = (): Promise<RefreshOutcome> => {
    inFlight ??= performRefresh()
      .then((outcome) => {
        options.onRefreshResult?.(outcome);
        return outcome;
      })
      .finally(() => {
        inFlight = null;
      });
    return inFlight;
  };

  const replay = async (
    path: string,
    init: SessionRequestInit,
  ): Promise<Response> => {
    const response = await send(path, init);
    if (await isInvalidSession(response)) {
      expired = true;
      options.onSessionExpired();
    }
    return response;
  };

  return {
    async request(path, init = {}) {
      const sentAt = generation;
      const response = await send(path, init);
      if (!(await isInvalidSession(response))) {
        return response;
      }
      if (generation !== sentAt) {
        return isReplayable(init) ? replay(path, init) : response;
      }
      if (expired) {
        return response;
      }
      if (suspended) {
        options.onRefreshUnavailable?.();
        return response;
      }
      const outcome = await refreshOnce();
      if (outcome !== REFRESH_OUTCOMES.REFRESHED || !isReplayable(init)) {
        return response;
      }
      return replay(path, init);
    },

    retryRefresh() {
      suspended = false;
      return refreshOnce();
    },

    isRefreshSuspended() {
      return suspended;
    },

    resetSession() {
      expired = false;
      suspended = false;
    },
  };
}
