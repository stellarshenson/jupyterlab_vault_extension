/**
 * The vault's REST wrapper (src/vault/api) against answers that are not the vault's:
 * JupyterHub's for a stopped server, the Jupyter server's Forbidden after a hub
 * logout or its 404 without the vault, and an answer that breaks off; and the reveal
 * window after a proof, in which the eye asks no proof.
 * ServerConnection is stubbed.
 */

jest.mock('@jupyterlab/coreutils', () => ({
  URLExt: { join: (...parts: string[]) => parts.join('/') }
}));

const mockMakeRequest = jest.fn();
jest.mock('@jupyterlab/services', () => ({
  ServerConnection: { makeRequest: mockMakeRequest }
}));

import { NoAnswer, VaultApi, VaultError } from '../vault/api';

beforeEach(() => mockMakeRequest.mockReset());

const STOPPED =
  'JupyterHub server no longer running at /user/kj/jupyterlab-vault-extension/vault/status.' +
  ' Restart the server at https://hub.example/hub/spawn/kj';

it('asks for JSON, so JupyterHub answers a stopped server with JSON, not a page', async () => {
  mockMakeRequest.mockResolvedValue({
    ok: false,
    status: 424,
    text: async () => JSON.stringify({ message: STOPPED })
  });
  const err = await new VaultApi({ baseUrl: 'http://host/' } as any)
    .status()
    .catch(e => e);
  expect(mockMakeRequest.mock.calls[0][1].headers).toEqual({
    Accept: 'application/json'
  });
  expect(err).toBeInstanceOf(NoAnswer);
  expect(err.status).toBe(424);
  expect(err.message).toBe('No connection to the server');
});

it('says the vault did not answer when something in front of it answers with a page', async () => {
  mockMakeRequest.mockResolvedValue({
    ok: false,
    status: 403,
    text: async () => '<html><title>403: Forbidden</title></html>'
  });
  const err = await new VaultApi({ baseUrl: 'http://host/' } as any)
    .lock()
    .catch(e => e);
  expect(err.message).toBe(
    'the vault did not answer (HTTP 403) - reload or restart'
  );
});

const PAGE = '<!DOCTYPE html><html><body>Sign in</body></html>';

it.each<[string, number, () => Promise<any>]>([
  ['a failed request', 0, () => Promise.reject(new TypeError('fetch'))],
  [
    'an answer that breaks off before its body',
    0,
    async () => ({
      ok: true,
      status: 200,
      text: () => Promise.reject(new TypeError('network error'))
    })
  ],
  [
    'a 200 page, such as the hub sign-in page',
    200,
    async () => ({ ok: true, status: 200, text: async () => PAGE })
  ],
  [
    'a gateway page',
    530,
    async () => ({ ok: false, status: 530, text: async () => PAGE })
  ],
  [
    "a gateway's JSON without the vault's error",
    502,
    async () => ({
      ok: false,
      status: 502,
      text: async () => '{"message":"x"}'
    })
  ],
  [
    "the hub's 424 page",
    424,
    async () => ({ ok: false, status: 424, text: async () => PAGE })
  ]
])('says no connection for %s', async (_what, code, answer) => {
  mockMakeRequest.mockImplementation(answer);
  const err = await new VaultApi({ baseUrl: 'http://host/' } as any)
    .status()
    .catch(e => e);
  expect(err).toBeInstanceOf(NoAnswer);
  expect(err.message).toBe('No connection to the server');
  expect(err.status).toBe(code);
});

it.each([503, 424])(
  "keeps the vault's own error of a %i answer",
  async code => {
    mockMakeRequest.mockResolvedValue({
      ok: false,
      status: code,
      text: async () => JSON.stringify({ error: 'the vault is busy' })
    });
    const err = await new VaultApi({ baseUrl: 'http://host/' } as any)
      .status()
      .catch(e => e);
    expect(err).not.toBeInstanceOf(NoAnswer);
    expect(err).toBeInstanceOf(VaultError);
    expect(err.message).toBe('the vault is busy');
  }
);

it("does not show the Jupyter server's Forbidden as the vault's answer", async () => {
  // After a hub logout the server refuses the lab's revoked token with its own JSON.
  mockMakeRequest.mockResolvedValue({
    ok: false,
    status: 403,
    text: async () => JSON.stringify({ message: 'Forbidden', reason: null })
  });
  const err = await new VaultApi({ baseUrl: 'http://host/' } as any)
    .lock()
    .catch(e => e);
  expect(err.message).toBe(
    'the vault did not answer (HTTP 403) - reload or restart'
  );
});

it('says to restart the server when it runs without the vault', async () => {
  // Installed into a running server: the page has the panel, the server no routes.
  mockMakeRequest.mockResolvedValue({
    ok: false,
    status: 404,
    text: async () => '<html><title>404: Not Found</title></html>'
  });
  const err = await new VaultApi({ baseUrl: 'http://host/' } as any)
    .status()
    .catch(e => e);
  expect(err.message).toBe(
    'the vault is not loaded - restart the Jupyter server'
  );
});

describe('the reveal window after an unlock or a proof', () => {
  const PROOF = { current: 'the passphrase' };
  const SLOT = {
    cred_id: 'AAEC',
    rp_id: 'host',
    prf_salt: 'AAAA',
    prf: 'CQkJ',
    label: 'Work laptop'
  };
  const ASSERTION = {
    cred_id: 'CQ',
    client_data: 'eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0',
    authenticator_data: 'AAEC',
    signature: 'MEUC'
  };
  const PAIR = {
    password: 'a long password',
    cred_id: 'CQ',
    rp_id: 'host',
    registration: {
      client_data: 'eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIn0',
      attestation_object: 'o2NmbXRkbm9uZQ'
    },
    label: 'Phone',
    assertion: ASSERTION
  };
  const answer = (status: number, body: unknown) => ({
    ok: status < 400,
    status,
    text: async () => JSON.stringify(body)
  });
  /** A status answer carrying `reveal` as the reveal window. */
  const status = (reveal: number) =>
    answer(200, {
      initialized: true,
      unlocked: true,
      remaining: 60,
      settings: {
        unlock_minutes: 30,
        password_min_length: 12,
        reveal_seconds: reveal,
        rotate_days: 365
      },
      rotation: {
        created: '2026-10-11T10:00:00Z',
        age_days: 10,
        period_days: 365,
        due: false
      },
      path: '~/.local/share/jupyterlab-passkey/vault.json'
    });
  const vault = () => new VaultApi({ baseUrl: 'http://host/' } as any);
  const sent = () => JSON.parse(mockMakeRequest.mock.calls[0][1].body);

  afterEach(() => jest.restoreAllMocks());

  it('asks a proof before any proof in this tab', () => {
    expect(vault().proven).toBe(false);
  });

  it.each<[string, (api: VaultApi) => Promise<unknown>]>([
    ['a new vault', api => api.init('the passphrase')],
    ['a status read', api => api.status()],
    ['a proof check', api => api.checkRecovery('the passphrase')],
    ['a passkey challenge', api => api.challenge()]
  ])('is not started by %s', async (_what, request) => {
    mockMakeRequest.mockResolvedValue(status(60));
    const api = vault();
    await request(api);
    expect(api.proven).toBe(false);
  });

  const UNLOCKS: [string, (api: VaultApi) => Promise<unknown>][] = [
    ['a recovery unlock', api => api.unlockRecovery('the passphrase')],
    ['a password unlock', api => api.unlockPassword('a password', '123456')],
    ['a passkey unlock', api => api.unlockPasskey('AAEC', 'CQkJ')],
    [
      'a password and passkey unlock',
      api => api.unlockPair('a password', ASSERTION)
    ]
  ];

  it.each(UNLOCKS)('starts with %s', async (_what, request) => {
    mockMakeRequest.mockResolvedValue(status(60));
    const api = vault();
    await request(api);
    expect(api.proven).toBe(true);
  });

  it.each(UNLOCKS)('is not started by a refused %s', async (_what, request) => {
    mockMakeRequest.mockResolvedValue(
      answer(403, { error: 'wrong passphrase' })
    );
    const api = vault();
    await expect(request(api)).rejects.toThrow('wrong passphrase');
    expect(api.proven).toBe(false);
  });

  it('takes its length from the status the unlock answers', async () => {
    const api = vault();
    mockMakeRequest.mockResolvedValue(status(0));
    await api.unlockPasskey('AAEC', 'CQkJ');
    expect(api.proven).toBe(false);
  });

  it.each<[string, (api: VaultApi) => Promise<unknown>]>([
    ['a password shown for a proof', api => api.revealPassword('nas', PROOF)],
    ['a new passkey', api => api.addPasskey(SLOT, PROOF)],
    ['a new pair', api => api.addMfa('a password', 'KEY', '123456', PROOF)],
    ['a new password and passkey', api => api.addPair(PAIR, PROOF)],
    ['a new recovery passphrase', api => api.replaceRecovery('new', PROOF)],
    ['a data-key rotation', api => api.rotate(PROOF)]
  ])('starts with %s', async (_what, request) => {
    mockMakeRequest.mockResolvedValue(answer(200, { value: 's3cret' }));
    const api = vault();
    await request(api);
    expect(api.proven).toBe(true);
  });

  it('rotates with the proof it was given', async () => {
    mockMakeRequest.mockResolvedValue(answer(200, { rotation: {} }));
    await vault().rotate(PROOF);
    expect(mockMakeRequest).toHaveBeenCalledTimes(1);
    expect(
      (mockMakeRequest.mock.calls[0][0] as string).endsWith('/vault/rotate')
    ).toBe(true);
    expect(mockMakeRequest.mock.calls[0][1].method).toBe('POST');
    expect(sent()).toEqual({ proof: PROOF });
  });

  it('checks a recovery passphrase through its own action, with the passphrase alone', async () => {
    mockMakeRequest.mockResolvedValue({
      ok: true,
      status: 204,
      text: async () => ''
    });
    await vault().checkRecovery('the passphrase');
    expect(mockMakeRequest).toHaveBeenCalledTimes(1);
    expect(
      (mockMakeRequest.mock.calls[0][0] as string).endsWith(
        '/vault/proof-check'
      )
    ).toBe(true);
    expect(mockMakeRequest.mock.calls[0][1].method).toBe('POST');
    expect(sent()).toEqual({ current: 'the passphrase' });
  });

  it('sends Password and passkey to its own actions', async () => {
    const at = (i: number) => mockMakeRequest.mock.calls[i];
    mockMakeRequest.mockResolvedValueOnce(answer(200, { challenge: 'Y2g' }));
    expect(await vault().challenge()).toBe('Y2g');
    expect((at(0)[0] as string).endsWith('/vault/challenge')).toBe(true);
    expect(at(0)[1].method).toBe('POST');
    mockMakeRequest.mockResolvedValueOnce(status(60));
    await vault().unlockPair('a password', ASSERTION);
    expect((at(1)[0] as string).endsWith('/vault/unlock')).toBe(true);
    expect(JSON.parse(at(1)[1].body)).toEqual({
      password: 'a password',
      assertion: ASSERTION,
      caller: 'panel'
    });
    mockMakeRequest.mockResolvedValueOnce({
      ok: true,
      status: 204,
      text: async () => ''
    });
    await vault().addPair(PAIR, PROOF);
    expect((at(2)[0] as string).endsWith('/vault/password-passkey')).toBe(true);
    expect(JSON.parse(at(2)[1].body)).toEqual({ ...PAIR, proof: PROOF });
  });

  it('sends the duration its caller chooses, and none for a notification unlock', async () => {
    const lastSent = () => {
      const calls = mockMakeRequest.mock.calls;
      return JSON.parse(calls[calls.length - 1][1].body);
    };
    mockMakeRequest.mockResolvedValue(status(60));
    const api = vault();
    // A CLI or helper step sends no duration: the server uses unlock_minutes.
    await api.unlockPasskey('AAEC', 'CQkJ');
    expect(lastSent()).toEqual({
      cred_id: 'AAEC',
      prf: 'CQkJ',
      caller: 'panel'
    });
    await api.unlockRecovery('the passphrase', 30);
    expect(lastSent()).toEqual({
      recovery: 'the passphrase',
      caller: 'panel',
      seconds: 30
    });
    await api.unlockPassword('a password', '123456', 30);
    expect(lastSent()).toEqual({
      password: 'a password',
      code: '123456',
      caller: 'panel',
      seconds: 30
    });
    await api.unlockPasskey('AAEC', 'CQkJ', 30);
    expect(lastSent()).toEqual({
      cred_id: 'AAEC',
      prf: 'CQkJ',
      caller: 'panel',
      seconds: 30
    });
    await api.unlockPair('a password', ASSERTION, 30);
    expect(lastSent()).toEqual({
      password: 'a password',
      assertion: ASSERTION,
      caller: 'panel',
      seconds: 30
    });
  });

  it('names the unlock caller, or panel when an unlock starts in the panel', async () => {
    const lastSent = () => {
      const calls = mockMakeRequest.mock.calls;
      return JSON.parse(calls[calls.length - 1][1].body);
    };
    mockMakeRequest.mockResolvedValue(status(60));
    const api = vault();
    // A notification press forwards the caller label the CLI put in its args.
    await api.unlockPasskey('AAEC', 'CQkJ', null, 'aws');
    expect(lastSent()).toEqual({ cred_id: 'AAEC', prf: 'CQkJ', caller: 'aws' });
    await api.unlockRecovery('the passphrase', null, 'aws');
    expect(lastSent()).toEqual({ recovery: 'the passphrase', caller: 'aws' });
    await api.unlockPassword('a password', '123456', null, 'aws');
    expect(lastSent()).toEqual({
      password: 'a password',
      code: '123456',
      caller: 'aws'
    });
    await api.unlockPair('a password', ASSERTION, null, 'aws');
    expect(lastSent()).toEqual({
      password: 'a password',
      assertion: ASSERTION,
      caller: 'aws'
    });
    // An unlock with no label of its own still names its caller.
    await api.unlockPasskey('AAEC', 'CQkJ');
    expect(lastSent()).toEqual({
      cred_id: 'AAEC',
      prf: 'CQkJ',
      caller: 'panel'
    });
  });

  it('has no way to send the vault policy settings to the server', () => {
    // The policy lives in the server's configuration file; the page sends only its
    // own unlock duration, with an unlock.
    expect((vault() as any).setConfig).toBeUndefined();
  });

  it('ends after the reveal window the status reports', async () => {
    const api = vault();
    mockMakeRequest.mockResolvedValueOnce(status(120));
    await api.status();
    mockMakeRequest.mockResolvedValue(answer(200, { value: 's3cret' }));
    // An integer start, so start + W - start is exactly W in floating point.
    const start = 1000000;
    const now = jest.spyOn(performance, 'now').mockReturnValue(start);
    await api.revealPassword('nas', PROOF);
    now.mockReturnValue(start + 120000 - 1);
    expect(api.proven).toBe(true);
    now.mockReturnValue(start + 120000);
    expect(api.proven).toBe(false);
  });

  it('keeps the window across a wall-clock resync and ends it on the monotonic clock', async () => {
    const api = vault();
    mockMakeRequest.mockResolvedValue(answer(200, { value: 's3cret' }));
    // An integer start, so start + W - start is exactly W in floating point.
    const start = 1000000;
    const monotonic = jest.spyOn(performance, 'now').mockReturnValue(start);
    const wall = jest.spyOn(Date, 'now').mockReturnValue(1000000);
    await api.revealPassword('nas', PROOF);
    // A system clock change neither ends the window nor extends it.
    wall.mockReturnValue(1000000 + 3600000);
    expect(api.proven).toBe(true);
    wall.mockReturnValue(1000000 - 3600000);
    expect(api.proven).toBe(true);
    monotonic.mockReturnValue(start + 60000);
    expect(api.proven).toBe(false);
  });

  it('takes the window from the status an unlock answers', async () => {
    const api = vault();
    mockMakeRequest.mockResolvedValue(status(5));
    // An integer start, so start + W - start is exactly W in floating point.
    const start = 1000000;
    const now = jest.spyOn(performance, 'now').mockReturnValue(start);
    await api.unlockRecovery('the passphrase');
    mockMakeRequest.mockResolvedValue(answer(200, { value: 's3cret' }));
    await api.revealPassword('nas', PROOF);
    now.mockReturnValue(start + 5000 - 1);
    expect(api.proven).toBe(true);
    now.mockReturnValue(start + 5000);
    expect(api.proven).toBe(false);
  });

  it('is never open when the status reports 0', async () => {
    const api = vault();
    mockMakeRequest.mockResolvedValueOnce(status(0));
    await api.status();
    mockMakeRequest.mockResolvedValue(answer(200, { value: 's3cret' }));
    await api.revealPassword('nas', PROOF);
    expect(api.proven).toBe(false);
  });

  it('ends with a lock in this tab', async () => {
    mockMakeRequest.mockResolvedValue(answer(200, { value: 's3cret' }));
    const api = vault();
    await api.revealPassword('nas', PROOF);
    await api.lock();
    expect(api.proven).toBe(false);
  });

  it('is not started by a refused proof', async () => {
    mockMakeRequest.mockResolvedValue(answer(403, { error: 'wrong code' }));
    const api = vault();
    await expect(api.revealPassword('nas', { code: '000000' })).rejects.toThrow(
      'wrong code'
    );
    expect(api.proven).toBe(false);
  });

  it('reads a password plainly with no proof, which starts nothing', async () => {
    mockMakeRequest.mockResolvedValue(answer(200, { value: 's3cret' }));
    const api = vault();
    expect(await api.revealPassword('nas')).toBe('s3cret');
    expect(sent()).toEqual({ name: 'nas' });
    expect(api.proven).toBe(false);
  });

  it('sends the proof with the name when it has one', async () => {
    mockMakeRequest.mockResolvedValue(answer(200, { value: 's3cret' }));
    expect(await vault().revealPassword('nas', PROOF)).toBe('s3cret');
    expect(sent()).toEqual({ name: 'nas', current: 'the passphrase' });
  });
});

describe('rename and the cookie preview', () => {
  const vault = () => new VaultApi({ baseUrl: 'http://host/' } as any);
  const request = () => mockMakeRequest.mock.calls[0];

  it('renames with one POST to vault/rename, and a taken name is the 409 refusal', async () => {
    mockMakeRequest.mockResolvedValue({
      ok: true,
      status: 204,
      text: async () => ''
    });
    await vault().rename('nas/ugos', 'nas/new');
    expect(request()[0]).toBe(
      'http://host//jupyterlab-vault-extension/vault/rename'
    );
    expect(request()[1].method).toBe('POST');
    expect(JSON.parse(request()[1].body)).toEqual({
      name: 'nas/ugos',
      new_name: 'nas/new'
    });
    mockMakeRequest.mockResolvedValue({
      ok: false,
      status: 409,
      text: async () =>
        JSON.stringify({
          error: "an entry named 'nas/new' already exists",
          code: 'conflict'
        })
    });
    const err = await vault()
      .rename('nas/ugos', 'nas/new')
      .catch(e => e);
    expect(err.status).toBe(409);
    expect(err.message).toBe("an entry named 'nas/new' already exists");
  });

  it('posts the pasted text and the URL to vault/cookies-parse and answers the summary', async () => {
    const summary = {
      count: 2,
      domains: ['example.com'],
      names: ['sid', 'theme'],
      expired: 0,
      headers: ['authorization']
    };
    mockMakeRequest.mockResolvedValue({
      ok: true,
      status: 200,
      text: async () => JSON.stringify(summary)
    });
    expect(
      await vault().parseCookies('sid=1; theme=2', 'https://example.com')
    ).toEqual(summary);
    expect(request()[0]).toBe(
      'http://host//jupyterlab-vault-extension/vault/cookies-parse'
    );
    expect(JSON.parse(request()[1].body)).toEqual({
      text: 'sid=1; theme=2',
      url: 'https://example.com'
    });
  });
});
