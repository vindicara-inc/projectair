import { describe, expect, it } from 'vitest';
import { approvalErrorMessage, CloudClient, CloudError } from './cloud';

interface Call {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: string | undefined;
}

function fakeFetch(responses: Array<{ status: number; body: unknown }>, calls: Call[]): typeof fetch {
  return (async (input: RequestInfo | URL, init?: RequestInit) => {
    calls.push({
      url: String(input),
      method: init?.method ?? 'GET',
      headers: (init?.headers as Record<string, string>) ?? {},
      body: typeof init?.body === 'string' ? init.body : undefined
    });
    const next = responses.shift() ?? { status: 500, body: { detail: 'no response scripted' } };
    return new Response(JSON.stringify(next.body), { status: next.status, statusText: 'x', headers: { 'Content-Type': 'application/json' } });
  }) as typeof fetch;
}

describe('CloudClient', () => {
  it('posts the identity token to the exchange route', async () => {
    const calls: Call[] = [];
    const client = new CloudClient('http://cloud.test', { token: () => null, refresh: async () => null }, fakeFetch([{ status: 201, body: { api_key: 'air_x', workspace: { workspace_id: 'ws' } } }], calls));
    const r = await client.exchange('auth0-token');
    expect(calls[0].url).toBe('http://cloud.test/v1/auth/exchange');
    expect(calls[0].method).toBe('POST');
    expect(JSON.parse(calls[0].body ?? '{}')).toEqual({ token: 'auth0-token' });
    expect(r.api_key).toBe('air_x');
  });

  it('sends the session token as Bearer and re-exchanges exactly once on 401', async () => {
    const calls: Call[] = [];
    let token = 'stale';
    const client = new CloudClient(
      'http://cloud.test',
      { token: () => token, refresh: async () => { token = 'fresh'; return token; } },
      fakeFetch([{ status: 401, body: { detail: 'expired' } }, { status: 200, body: { workspace_id: 'ws', count: 0, runs: [] } }], calls)
    );
    const page = await client.listRuns({ limit: 5 });
    expect(page.count).toBe(0);
    expect(calls.map((c) => c.headers.Authorization)).toEqual(['Bearer stale', 'Bearer fresh']);
    expect(calls[0].url).toBe('http://cloud.test/v1/runs?limit=5&offset=0');
  });

  it('surfaces the server detail when the retry also fails', async () => {
    const calls: Call[] = [];
    const client = new CloudClient('http://cloud.test', { token: () => 't', refresh: async () => 't' }, fakeFetch([{ status: 401, body: { detail: 'a' } }, { status: 401, body: { detail: 'still expired' } }], calls));
    await expect(client.listKeys()).rejects.toMatchObject({ status: 401, message: 'still expired' } satisfies Partial<CloudError>);
    expect(calls).toHaveLength(2);
  });

  it('revoke and issue hit the keys routes', async () => {
    const calls: Call[] = [];
    const client = new CloudClient('http://cloud.test', { token: () => 't', refresh: async () => null }, fakeFetch([{ status: 201, body: { key_id: 'k', key: 'air_new' } }, { status: 200, body: { revoked: true } }], calls));
    const issued = await client.issueKey({ name: 'laptop', role: 'member' });
    expect(issued.key).toBe('air_new');
    await client.revokeKey('key_ws_0001');
    expect(calls.map((c) => `${c.method} ${c.url}`)).toEqual(['POST http://cloud.test/v1/keys', 'DELETE http://cloud.test/v1/keys/key_ws_0001']);
  });

  it('posts an approval with the session token and the step-up token in the body', async () => {
    const calls: Call[] = [];
    const receipt = {
      workspace_id: 'ws', run_id: 'run 1', challenge_id: 'ch_1', decision: 'approve', approved_content_hash: 'a'.repeat(64),
      approver_sub: 'auth0|kevin', approver_email: 'kevin@vindicara.io', submitted_at: '2026-10-19T12:00:00Z'
    };
    const client = new CloudClient('http://cloud.test', { token: () => 'sess', refresh: async () => null }, fakeFetch([{ status: 201, body: receipt }], calls));
    const body = { challenge_id: 'ch_1', decision: 'approve' as const, approved_content_hash: 'a'.repeat(64), token: 'step-up-jwt' };
    const r = await client.submitApproval('run 1', body);
    expect(calls[0].method).toBe('POST');
    expect(calls[0].url).toBe('http://cloud.test/v1/runs/run%201/approvals');
    expect(calls[0].headers.Authorization).toBe('Bearer sess');
    expect(calls[0].headers['Content-Type']).toBe('application/json');
    expect(JSON.parse(calls[0].body ?? '{}')).toEqual(body);
    expect(r.approver_email).toBe('kevin@vindicara.io');
  });

  it('surfaces approval failures with their status', async () => {
    const calls: Call[] = [];
    const client = new CloudClient('http://cloud.test', { token: () => 'sess', refresh: async () => null }, fakeFetch([{ status: 409, body: { detail: 'already decided' } }], calls));
    const err = await client
      .submitApproval('r', { challenge_id: 'c', decision: 'deny', approved_content_hash: 'b'.repeat(64), token: 't' })
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(CloudError);
    expect(err).toMatchObject({ status: 409, message: 'already decided' });
  });

  it('maps approval statuses to plain messages', () => {
    expect(approvalErrorMessage(new CloudError('approval needs a fresh sign-in', 401))).toMatch(/fresh sign-in/);
    expect(approvalErrorMessage(new CloudError('forbidden', 403))).toMatch(/Viewers cannot approve/);
    expect(approvalErrorMessage(new CloudError('sub mismatch', 403))).toMatch(/same person/);
    expect(approvalErrorMessage(new CloudError('conflict', 409))).toMatch(/already decided/);
    expect(approvalErrorMessage(new CloudError('gone', 404))).toMatch(/not found/);
    expect(approvalErrorMessage(new CloudError('boom', 500))).toBe('The decision was not sent: boom');
    expect(approvalErrorMessage(new Error('Auth0 token exchange failed (400)'))).toBe('The decision was not sent: Auth0 token exchange failed (400)');
  });
});
