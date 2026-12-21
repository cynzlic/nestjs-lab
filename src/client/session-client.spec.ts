import {
  REFRESH_OUTCOMES,
  createSessionClient,
  isReplayable,
  type SessionClientOptions,
} from './session-client';

const BASE = 'https://api.test';
const REFRESH = `${BASE}/auth/refresh`;

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

const invalidSession = () =>
  json(401, { code: 'invalid_session', message: 'Session is missing.' });
const noContent = () => new Response(null, { status: 204 });

type Handler = (url: string, init: RequestInit) => Promise<Response>;

function setup(handler: Handler) {
  const fetchMock = jest.fn<Promise<Response>, [string, RequestInit]>(
    (url, init) => handler(url, init),
  );
  const options: SessionClientOptions = {
    fetch: fetchMock as unknown as typeof fetch,
    baseUrl: BASE,
    onSessionExpired: jest.fn(),
    onRefreshUnavailable: jest.fn(),
    onRefreshResult: jest.fn(),
  };
  const client = createSessionClient(options);
  const refreshCalls = () =>
    fetchMock.mock.calls.filter(([url]) => url === REFRESH);
  return { client, fetchMock, options, refreshCalls };
}

describe('createSessionClient', () => {
  it('always sends credentials: include and never touches tokens', async () => {
    const { client, fetchMock } = setup(() => Promise.resolve(json(200, {})));

    await client.request('/docs', { credentials: 'omit', replayable: true });

    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe(`${BASE}/docs`);
    expect(init.credentials).toBe('include');
    expect(init).not.toHaveProperty('replayable');
    expect(JSON.stringify(init.headers ?? {})).not.toMatch(/authorization/i);
  });

  it.each([403, 429, 503, 500])('never refreshes on %i', async (status) => {
    const { client, refreshCalls } = setup(() =>
      Promise.resolve(json(status, { code: 'x' })),
    );
    const res = await client.request('/docs');
    expect(res.status).toBe(status);
    expect(refreshCalls()).toHaveLength(0);
  });

  it('never refreshes on a 401 that is not invalid_session', async () => {
    const { client, refreshCalls } = setup(() =>
      Promise.resolve(json(401, { code: 'invalid_credentials' })),
    );
    await client.request('/auth/login', { method: 'POST' });
    expect(refreshCalls()).toHaveLength(0);
  });

  it('never refreshes on a non-JSON 401', async () => {
    const { client, refreshCalls } = setup(() =>
      Promise.resolve(new Response('nope', { status: 401 })),
    );
    await client.request('/docs');
    expect(refreshCalls()).toHaveLength(0);
  });

  it('never refreshes when the network response is lost', async () => {
    const { client, refreshCalls } = setup(() =>
      Promise.reject(new TypeError('Failed to fetch')),
    );
    await expect(client.request('/docs')).rejects.toThrow('Failed to fetch');
    expect(refreshCalls()).toHaveLength(0);
  });

  it('refreshes once and replays the request on 204', async () => {
    let sessionValid = false;
    const { client, fetchMock, options } = setup((url) => {
      if (url === REFRESH) {
        sessionValid = true;
        return Promise.resolve(noContent());
      }
      return Promise.resolve(
        sessionValid ? json(200, { ok: 1 }) : invalidSession(),
      );
    });

    const res = await client.request('/docs');

    expect(res.status).toBe(200);
    expect(fetchMock.mock.calls.map(([url]) => url)).toEqual([
      `${BASE}/docs`,
      REFRESH,
      `${BASE}/docs`,
    ]);
    const refreshInit = fetchMock.mock.calls[1][1];
    expect(refreshInit).toMatchObject({
      method: 'POST',
      credentials: 'include',
      headers: { 'X-CSRF-Protection': '1' },
    });
    expect(options.onRefreshResult).toHaveBeenCalledWith('refreshed');
    expect(options.onSessionExpired).not.toHaveBeenCalled();
  });

  it('coalesces concurrent 401s into a single refresh and replays each once', async () => {
    let sessionValid = false;
    let releaseRefresh: () => void = () => undefined;
    const { client, fetchMock, refreshCalls } = setup((url) => {
      if (url === REFRESH) {
        return new Promise((resolve) => {
          releaseRefresh = () => {
            sessionValid = true;
            resolve(noContent());
          };
        });
      }
      return Promise.resolve(
        sessionValid ? json(200, { url }) : invalidSession(),
      );
    });

    const pending = ['/a', '/b', '/c'].map((path) => client.request(path));
    await new Promise((resolve) => setImmediate(resolve));
    releaseRefresh();
    const responses = await Promise.all(pending);

    expect(responses.map((r) => r.status)).toEqual([200, 200, 200]);
    expect(refreshCalls()).toHaveLength(1);
    for (const path of ['/a', '/b', '/c']) {
      expect(
        fetchMock.mock.calls.filter(([url]) => url === `${BASE}${path}`),
      ).toHaveLength(2);
    }
  });

  it('replays without a second refresh when a refresh completed while the request was in flight', async () => {
    let sessionValid = false;
    let releaseSlow: (res: Response) => void = () => undefined;
    const { client, refreshCalls } = setup((url) => {
      if (url === REFRESH) {
        sessionValid = true;
        return Promise.resolve(noContent());
      }
      if (url === `${BASE}/slow` && !sessionValid) {
        return new Promise((resolve) => {
          releaseSlow = resolve;
        });
      }
      return Promise.resolve(sessionValid ? json(200, {}) : invalidSession());
    });

    const slow = client.request('/slow');
    await new Promise((resolve) => setImmediate(resolve));
    await client.request('/fast');
    releaseSlow(invalidSession());

    expect((await slow).status).toBe(200);
    expect(refreshCalls()).toHaveLength(1);
  });

  it('clears user state when refresh returns 401', async () => {
    const { client, options, refreshCalls } = setup((url) =>
      Promise.resolve(url === REFRESH ? invalidSession() : invalidSession()),
    );

    const res = await client.request('/docs');

    expect(res.status).toBe(401);
    expect(options.onSessionExpired).toHaveBeenCalledTimes(1);
    expect(options.onRefreshResult).toHaveBeenCalledWith('expired');
    expect(refreshCalls()).toHaveLength(1);
  });

  it('stops refreshing after the session expired until it is reset', async () => {
    let refreshStatus = 401;
    const { client, options, refreshCalls } = setup((url) =>
      Promise.resolve(
        url === REFRESH
          ? refreshStatus === 204
            ? noContent()
            : invalidSession()
          : invalidSession(),
      ),
    );

    await client.request('/a');
    await client.request('/b');
    await client.request('/c');

    expect(refreshCalls()).toHaveLength(1);
    expect(options.onSessionExpired).toHaveBeenCalledTimes(1);

    client.resetSession();
    refreshStatus = 204;
    await client.request('/d');
    expect(refreshCalls()).toHaveLength(2);
  });

  it('clears user state when the replay still returns 401', async () => {
    const { client, options, fetchMock } = setup((url) =>
      Promise.resolve(url === REFRESH ? noContent() : invalidSession()),
    );

    const res = await client.request('/docs');

    expect(res.status).toBe(401);
    expect(options.onSessionExpired).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  it('keeps state, suspends refresh and allows manual retry on 503', async () => {
    let refreshStatus = 503;
    let sessionValid = false;
    const { client, options, refreshCalls } = setup((url) => {
      if (url === REFRESH) {
        if (refreshStatus === 204) {
          sessionValid = true;
          return Promise.resolve(noContent());
        }
        return Promise.resolve(
          json(refreshStatus, { code: 'service_unavailable' }),
        );
      }
      return Promise.resolve(sessionValid ? json(200, {}) : invalidSession());
    });

    expect((await client.request('/docs')).status).toBe(401);
    expect(options.onSessionExpired).not.toHaveBeenCalled();
    expect(options.onRefreshUnavailable).toHaveBeenCalledTimes(1);
    expect(client.isRefreshSuspended()).toBe(true);

    expect((await client.request('/docs')).status).toBe(401);
    expect(refreshCalls()).toHaveLength(1);
    expect(options.onRefreshUnavailable).toHaveBeenCalledTimes(2);

    refreshStatus = 204;
    await expect(client.retryRefresh()).resolves.toBe(
      REFRESH_OUTCOMES.REFRESHED,
    );
    expect(client.isRefreshSuspended()).toBe(false);
    expect((await client.request('/docs')).status).toBe(200);
  });

  it.each([429, 403, 500])(
    'suspends without clearing state when refresh returns %i',
    async (status) => {
      const { client, options } = setup((url) =>
        Promise.resolve(url === REFRESH ? json(status, {}) : invalidSession()),
      );
      await client.request('/docs');
      expect(options.onSessionExpired).not.toHaveBeenCalled();
      expect(options.onRefreshResult).toHaveBeenCalledWith('failed');
      expect(client.isRefreshSuspended()).toBe(true);
    },
  );

  it('suspends when the refresh response is lost', async () => {
    const { client, options } = setup((url) =>
      url === REFRESH
        ? Promise.reject(new TypeError('offline'))
        : Promise.resolve(invalidSession()),
    );
    expect((await client.request('/docs')).status).toBe(401);
    expect(options.onSessionExpired).not.toHaveBeenCalled();
    expect(client.isRefreshSuspended()).toBe(true);
  });

  it('refreshes but does not replay a non-reproducible request', async () => {
    const { client, fetchMock, refreshCalls } = setup((url) =>
      Promise.resolve(url === REFRESH ? noContent() : invalidSession()),
    );

    const res = await client.request('/upload', {
      method: 'POST',
      body: new ReadableStream(),
      duplex: 'half',
    } as RequestInit);

    expect(res.status).toBe(401);
    expect(refreshCalls()).toHaveLength(1);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('does not replay after a concurrent refresh when the caller opts out', async () => {
    let sessionValid = false;
    let releaseSlow: (res: Response) => void = () => undefined;
    const { client, fetchMock } = setup((url) => {
      if (url === REFRESH) {
        sessionValid = true;
        return Promise.resolve(noContent());
      }
      if (url === `${BASE}/pay` && !sessionValid) {
        return new Promise((resolve) => {
          releaseSlow = resolve;
        });
      }
      return Promise.resolve(sessionValid ? json(200, {}) : invalidSession());
    });

    const pay = client.request('/pay', { method: 'POST', replayable: false });
    await new Promise((resolve) => setImmediate(resolve));
    await client.request('/fast');
    releaseSlow(invalidSession());

    expect((await pay).status).toBe(401);
    expect(
      fetchMock.mock.calls.filter(([url]) => url === `${BASE}/pay`),
    ).toHaveLength(1);
  });

  it('uses a custom refresh path', async () => {
    const fetchMock = jest.fn((url: string) =>
      Promise.resolve(
        url.endsWith('/session/renew') ? noContent() : json(200, {}),
      ),
    );
    const client = createSessionClient({
      fetch: fetchMock as unknown as typeof fetch,
      baseUrl: BASE,
      refreshPath: '/session/renew',
      onSessionExpired: jest.fn(),
    });
    await expect(client.retryRefresh()).resolves.toBe('refreshed');
    expect(fetchMock).toHaveBeenCalledWith(
      `${BASE}/session/renew`,
      expect.anything(),
    );
  });
});

describe('isReplayable', () => {
  it.each<[RequestInit & { replayable?: boolean }, boolean]>([
    [{}, true],
    [{ body: '{"a":1}' }, true],
    [{ body: new URLSearchParams('a=1') }, true],
    [{ body: new Blob(['x']) }, true],
    [{ body: new ArrayBuffer(2) }, true],
    [{ body: new Uint8Array(2) }, true],
    [{ body: new FormData() }, true],
    [{ body: new ReadableStream() }, false],
    [{ body: '{}', replayable: false }, false],
    [{ body: new ReadableStream(), replayable: true }, true],
  ])('%p -> %p', (init, expected) => {
    expect(isReplayable(init)).toBe(expected);
  });
});
