import { describe, expect, it } from 'vitest';
import { buildAuthorizeUrl } from './authorize';

const input = {
	domain: 'tenant.us.auth0.com',
	clientId: 'spa-client-id',
	origin: 'https://vindicara.io',
	codeChallenge: 'challenge-value',
	audience: 'https://api.vindicara.io'
};

describe('buildAuthorizeUrl', () => {
	it('selects the configured Google connection for Flightdeck', () => {
		const url = buildAuthorizeUrl({ ...input, connection: 'google-oauth2' });
		expect(url.searchParams.get('connection')).toBe('google-oauth2');
		expect(url.searchParams.get('redirect_uri')).toBe('https://vindicara.io/flightdeck/auth/callback/');
		expect(url.searchParams.get('code_challenge_method')).toBe('S256');
	});

	it('selects GitHub and leaves generic login unconstrained', () => {
		expect(buildAuthorizeUrl({ ...input, connection: 'github' }).searchParams.get('connection')).toBe('github');
		expect(buildAuthorizeUrl(input).searchParams.has('connection')).toBe(false);
	});

	it('adds a forced fresh sign-in and the state for an approval step-up', () => {
		const url = buildAuthorizeUrl({ ...input, state: 'state-123', stepUp: true });
		expect(url.searchParams.get('prompt')).toBe('login');
		expect(url.searchParams.get('max_age')).toBe('0');
		expect(url.searchParams.get('state')).toBe('state-123');
		expect(url.searchParams.get('client_id')).toBe('spa-client-id');
		expect(url.searchParams.get('audience')).toBe('https://api.vindicara.io');
		expect(url.searchParams.get('redirect_uri')).toBe('https://vindicara.io/flightdeck/auth/callback/');
		expect(url.searchParams.get('code_challenge')).toBe('challenge-value');
		expect(url.searchParams.get('code_challenge_method')).toBe('S256');
	});

	it('leaves a normal sign-in without prompt, max_age, or state', () => {
		const url = buildAuthorizeUrl(input);
		expect(url.searchParams.has('prompt')).toBe(false);
		expect(url.searchParams.has('max_age')).toBe(false);
		expect(url.searchParams.has('state')).toBe(false);
	});
});
