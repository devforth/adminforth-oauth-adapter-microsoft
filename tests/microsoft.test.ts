import { afterEach, describe, expect, it, vi } from 'vitest';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import AdminForthAdapterMicrosoftOauth2 from '../index.js';

const WORK_TENANT_ID = '11111111-2222-3333-4444-555555555555';
const PERSONAL_ACCOUNTS_TENANT_ID = '9188040d-6c67-4c5b-b112-36a304b66dad';
const { publicKey, privateKey } = await generateKeyPair('RS256');

function signInWithGraphUser(graphUser: Record<string, unknown>) {
  vi.stubGlobal('fetch', vi.fn()
    .mockResolvedValueOnce({ json: async () => ({ access_token: 'access-token' }) })
    .mockResolvedValueOnce({ json: async () => ({ id: 'oid-1', displayName: 'User', ...graphUser }) }));
  const adapter = new AdminForthAdapterMicrosoftOauth2({ clientID: 'client-id', clientSecret: 'client-secret' });
  return adapter.getTokenFromCode('code', 'https://admin.example.com/oauth/callback');
}

async function signInWithIdToken(tid: string, claims: Record<string, unknown>) {
  const idToken = await new SignJWT({ tid, oid: 'oid-1', ...claims })
    .setProtectedHeader({ alg: 'RS256' })
    .setIssuer(`https://login.microsoftonline.com/${tid}/v2.0`)
    .setAudience('client-id')
    .sign(privateKey);
  const responses: Record<string, unknown> = {
    'https://login.microsoftonline.com/common/oauth2/v2.0/token': { access_token: 'access-token', id_token: idToken },
    'https://login.microsoftonline.com/common/discovery/v2.0/keys': { keys: [await exportJWK(publicKey)] },
    'https://graph.microsoft.com/v1.0/me': { id: 'oid-1', mail: claims.email, userPrincipalName: 'user@tenant.onmicrosoft.com' },
  };
  vi.stubGlobal('fetch', vi.fn(async (url: string) => Response.json(responses[url])));
  const adapter = new AdminForthAdapterMicrosoftOauth2({
    clientID: 'client-id',
    clientSecret: 'client-secret',
    useOpenIdConnect: true,
  });
  return adapter.getTokenFromCode('code', 'https://admin.example.com/oauth/callback');
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('email of a Graph user', () => {
  it('is the UPN when mail is on another domain, as an admin of any tenant can set mail to anyone (nOAuth)', async () => {
    const userInfo = await signInWithGraphUser({ mail: 'admin@victim.com', userPrincipalName: 'attacker@attacker.onmicrosoft.com' });

    expect(userInfo.email).toBe('attacker@attacker.onmicrosoft.com');
  });

  it('is the mail when it is on the domain of the UPN, which the tenant had to verify', async () => {
    const userInfo = await signInWithGraphUser({ mail: 'John.Doe@Corp.com', userPrincipalName: 'jdoe@corp.com' });

    expect(userInfo.email).toBe('John.Doe@Corp.com');
  });
});

describe('email of an id_token', () => {
  it('is replaced by the UPN for a work account, as an admin of any tenant can set it to anyone (nOAuth)', async () => {
    const userInfo = await signInWithIdToken(WORK_TENANT_ID, { email: 'admin@victim.com' });

    expect(userInfo.email).toBe('user@tenant.onmicrosoft.com');
    expect(userInfo.subject).toBe('oid-1');
  });

  it('is replaced by the UPN when Microsoft says that the domain owner is not verified', async () => {
    const userInfo = await signInWithIdToken(WORK_TENANT_ID, { email: 'admin@victim.com', xms_edov: false });

    expect(userInfo.email).toBe('user@tenant.onmicrosoft.com');
  });

  it('is trusted when Microsoft verified the domain owner', async () => {
    const userInfo = await signInWithIdToken(WORK_TENANT_ID, { email: 'john@corp.com', xms_edov: true });

    expect(userInfo.email).toBe('john@corp.com');
  });

  it('is trusted for a personal account, which has no tenant admin', async () => {
    const userInfo = await signInWithIdToken(PERSONAL_ACCOUNTS_TENANT_ID, { email: 'john@outlook.com' });

    expect(userInfo.email).toBe('john@outlook.com');
  });
});
