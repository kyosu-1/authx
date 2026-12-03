/**
 * サイト全体で参照する仕様の一覧。
 *
 * 記事中の <Spec id="..." /> と frontmatter の `specs` はここに登録された ID だけを受け付ける。
 * 未登録の ID はビルドエラーにして、リンク切れや表記揺れを防ぐ。
 */

export type SpecStatus = 'standard' | 'bcp' | 'informational' | 'draft' | 'final' | 'recommendation';

export interface SpecEntry {
	/** 表示名（短い） */
	label: string;
	/** 正式名称 */
	title: string;
	/** 正規 URL（節アンカーなし） */
	url: string;
	/** 策定団体 */
	org: 'IETF' | 'OpenID Foundation' | 'W3C' | 'FIDO Alliance' | 'NIST';
	status: SpecStatus;
	/**
	 * 節番号からアンカー URL を作る方法。
	 * - 'rfc': `#section-<sec>`（RFC Editor の HTML 版）
	 * - 'none': 節番号ではリンクできない仕様。<Spec anchor="..."> で明示的に指定する
	 */
	anchorStyle: 'rfc' | 'none';
	/** 分類（仕様リファレンスページのグルーピング用） */
	group: 'oauth' | 'oidc' | 'jose' | 'webauthn' | 'other';
}

const rfc = (
	num: number,
	title: string,
	group: SpecEntry['group'],
	status: SpecStatus = 'standard',
): SpecEntry => ({
	label: `RFC ${num}`,
	title,
	url: `https://www.rfc-editor.org/rfc/rfc${num}`,
	org: 'IETF',
	status,
	anchorStyle: 'rfc',
	group,
});

export const specs = {
	// ---- OAuth 2.0 ----
	rfc6749: rfc(6749, 'The OAuth 2.0 Authorization Framework', 'oauth'),
	rfc6750: rfc(6750, 'The OAuth 2.0 Authorization Framework: Bearer Token Usage', 'oauth'),
	rfc6819: rfc(6819, 'OAuth 2.0 Threat Model and Security Considerations', 'oauth', 'informational'),
	rfc7009: rfc(7009, 'OAuth 2.0 Token Revocation', 'oauth'),
	rfc7636: rfc(7636, 'Proof Key for Code Exchange by OAuth Public Clients', 'oauth'),
	rfc7662: rfc(7662, 'OAuth 2.0 Token Introspection', 'oauth'),
	rfc8252: rfc(8252, 'OAuth 2.0 for Native Apps', 'oauth', 'bcp'),
	rfc8414: rfc(8414, 'OAuth 2.0 Authorization Server Metadata', 'oauth'),
	rfc8707: rfc(8707, 'Resource Indicators for OAuth 2.0', 'oauth'),
	rfc9068: rfc(9068, 'JSON Web Token (JWT) Profile for OAuth 2.0 Access Tokens', 'oauth'),
	rfc9207: rfc(9207, 'OAuth 2.0 Authorization Server Issuer Identification', 'oauth'),
	rfc9449: rfc(9449, 'OAuth 2.0 Demonstrating Proof of Possession (DPoP)', 'oauth'),
	rfc9700: rfc(9700, 'Best Current Practice for OAuth 2.0 Security', 'oauth', 'bcp'),
	rfc9728: rfc(9728, 'OAuth 2.0 Protected Resource Metadata', 'oauth'),
	'oauth-2.1': {
		label: 'OAuth 2.1 (draft)',
		title: 'The OAuth 2.1 Authorization Framework (Internet-Draft, -17 時点)',
		url: 'https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/',
		org: 'IETF',
		status: 'draft',
		anchorStyle: 'none',
		group: 'oauth',
	},
	rfc10017: rfc(10017, 'OAuth 2.0 for Browser-Based Applications', 'oauth', 'bcp'),
	rfc10027: rfc(10027, 'Best Current Practice for Security of Cross-Device Flows', 'oauth', 'bcp'),
	rfc7523: rfc(7523, 'JSON Web Token (JWT) Profile for OAuth 2.0 Client Authentication and Authorization Grants', 'oauth'),
	rfc10070: rfc(10070, 'Updates to OAuth 2.0 JWT Client Authentication and Assertion-Based Authorization Grants', 'oauth'),
	rfc9126: rfc(9126, 'OAuth 2.0 Pushed Authorization Requests', 'oauth'),
	rfc8628: rfc(8628, 'OAuth 2.0 Device Authorization Grant', 'oauth'),
	rfc8693: rfc(8693, 'OAuth 2.0 Token Exchange', 'oauth'),
	rfc8705: rfc(8705, 'OAuth 2.0 Mutual-TLS Client Authentication and Certificate-Bound Access Tokens', 'oauth'),
	rfc9701: rfc(9701, 'JWT Response for OAuth Token Introspection', 'oauth'),
	rfc7521: rfc(7521, 'Assertion Framework for OAuth 2.0 Client Authentication and Authorization Grants', 'oauth'),
	rfc7591: rfc(7591, 'OAuth 2.0 Dynamic Client Registration Protocol', 'oauth'),
	// OAuth 2.1 の特定の版（節アンカー付きで参照するため）。datatracker の HTML 版は
	// RFC と同じ `#section-<sec>` 形式のアンカーを持つ。
	'oauth-2.1-17': {
		label: 'OAuth 2.1 draft-17',
		title: 'The OAuth 2.1 Authorization Framework (draft-ietf-oauth-v2-1-17, 2026-10-31, 策定中)',
		url: 'https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-17',
		org: 'IETF',
		status: 'draft',
		anchorStyle: 'rfc',
		group: 'oauth',
	},

	// ---- JOSE / JWT ----
	rfc7515: rfc(7515, 'JSON Web Signature (JWS)', 'jose'),
	rfc7516: rfc(7516, 'JSON Web Encryption (JWE)', 'jose'),
	rfc7517: rfc(7517, 'JSON Web Key (JWK)', 'jose'),
	rfc7518: rfc(7518, 'JSON Web Algorithms (JWA)', 'jose'),
	rfc7519: rfc(7519, 'JSON Web Token (JWT)', 'jose'),
	rfc7638: rfc(7638, 'JSON Web Key (JWK) Thumbprint', 'jose'),
	rfc8037: rfc(8037, 'CFRG Elliptic Curve Diffie-Hellman (ECDH) and Signatures in JOSE', 'jose'),
	rfc8725: rfc(8725, 'JSON Web Token Best Current Practices', 'jose', 'bcp'),
	rfc9864: rfc(9864, 'Fully-Specified Algorithms for JOSE and COSE', 'jose'),
	rfc9901: rfc(9901, 'Selective Disclosure for JSON Web Tokens (SD-JWT)', 'jose'),
	'rfc8725bis': {
		label: 'RFC 8725bis (draft)',
		title: 'JSON Web Token Best Current Practices (draft-ietf-oauth-rfc8725bis-10、RFC Editor キュー中)',
		url: 'https://datatracker.ietf.org/doc/draft-ietf-oauth-rfc8725bis/',
		org: 'IETF',
		status: 'draft',
		anchorStyle: 'none',
		group: 'jose',
	},
	'jose-deprecate-none-rsa15': {
		label: 'JOSE: Deprecate none and RSA1_5 (draft)',
		title: "JOSE: Deprecate 'none' and 'RSA1_5' (draft-ietf-jose-deprecate-none-rsa15-08、RFC Editor キュー中)",
		url: 'https://datatracker.ietf.org/doc/draft-ietf-jose-deprecate-none-rsa15/',
		org: 'IETF',
		status: 'draft',
		anchorStyle: 'none',
		group: 'jose',
	},

	// ---- OpenID Connect ----
	'oidc-core': {
		label: 'OIDC Core',
		title: 'OpenID Connect Core 1.0 incorporating errata set 2',
		url: 'https://openid.net/specs/openid-connect-core-1_0.html',
		org: 'OpenID Foundation',
		status: 'final',
		anchorStyle: 'none',
		group: 'oidc',
	},
	'oidc-discovery': {
		label: 'OIDC Discovery',
		title: 'OpenID Connect Discovery 1.0 incorporating errata set 2',
		url: 'https://openid.net/specs/openid-connect-discovery-1_0.html',
		org: 'OpenID Foundation',
		status: 'final',
		anchorStyle: 'none',
		group: 'oidc',
	},
	'oidc-registration': {
		label: 'OIDC Registration',
		title: 'OpenID Connect Dynamic Client Registration 1.0 incorporating errata set 2',
		url: 'https://openid.net/specs/openid-connect-registration-1_0.html',
		org: 'OpenID Foundation',
		status: 'final',
		anchorStyle: 'none',
		group: 'oidc',
	},
	'oidc-rpinitiated': {
		label: 'OIDC RP-Initiated Logout',
		title: 'OpenID Connect RP-Initiated Logout 1.0',
		url: 'https://openid.net/specs/openid-connect-rpinitiated-1_0.html',
		org: 'OpenID Foundation',
		status: 'final',
		anchorStyle: 'none',
		group: 'oidc',
	},

	// ---- WebAuthn / FIDO ----
	webauthn: {
		label: 'WebAuthn Level 3',
		title: 'Web Authentication: An API for accessing Public Key Credentials Level 3',
		url: 'https://www.w3.org/TR/webauthn-3/',
		org: 'W3C',
		status: 'recommendation',
		anchorStyle: 'none',
		group: 'webauthn',
	},
	ctap: {
		label: 'CTAP 2.3',
		title: 'Client to Authenticator Protocol (CTAP) 2.3 (Proposed Standard, 2026-02-26)',
		url: 'https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html',
		org: 'FIDO Alliance',
		status: 'final',
		anchorStyle: 'none',
		group: 'webauthn',
	},
	rfc8949: rfc(8949, 'Concise Binary Object Representation (CBOR)', 'webauthn'),
	rfc9052: rfc(9052, 'CBOR Object Signing and Encryption (COSE): Structures and Process', 'webauthn'),
	rfc9053: rfc(9053, 'CBOR Object Signing and Encryption (COSE): Initial Algorithms', 'webauthn', 'informational'),
	rfc8230: rfc(8230, 'Using RSA Algorithms with CBOR Object Signing and Encryption (COSE) Messages', 'webauthn'),
	rfc8812: rfc(
		8812,
		'CBOR Object Signing and Encryption (COSE) and JSON Object Signing and Encryption (JOSE) Registrations for Web Authentication (WebAuthn) Algorithms',
		'webauthn',
	),

	// ---- その他 ----
	'nist-800-63b': {
		label: 'NIST SP 800-63B-4',
		title: 'Digital Identity Guidelines: Authentication and Authenticator Management',
		url: 'https://pages.nist.gov/800-63-4/sp800-63b.html',
		org: 'NIST',
		status: 'final',
		anchorStyle: 'none',
		group: 'other',
	},
	rfc6265: rfc(6265, 'HTTP State Management Mechanism (Cookies)', 'other'),
	'rfc6265bis': {
		label: 'RFC 6265bis (draft)',
		title: 'Cookies: HTTP State Management Mechanism（RFC 6265 の改訂版。RFC Editor キュー中）',
		url: 'https://datatracker.ietf.org/doc/draft-ietf-httpbis-rfc6265bis/',
		org: 'IETF',
		status: 'draft',
		anchorStyle: 'none',
		group: 'other',
	},
	rfc9110: rfc(9110, 'HTTP Semantics', 'other'),
} satisfies Record<string, SpecEntry>;

export type SpecId = keyof typeof specs;

export function getSpec(id: string): SpecEntry {
	const entry = (specs as Record<string, SpecEntry>)[id];
	if (!entry) {
		throw new Error(`[specs] 未登録の仕様 ID です: "${id}"（site/src/data/specs.ts に追加してください）`);
	}
	return entry;
}

/** 節番号・アンカーから URL を組み立てる */
export function specHref(id: string, opts: { sec?: string; anchor?: string } = {}): string {
	const entry = getSpec(id);
	if (opts.anchor) return `${entry.url}#${opts.anchor}`;
	if (opts.sec && entry.anchorStyle === 'rfc') {
		const s = opts.sec;
		// 付録は "appendix-B" 形式
		const frag = /^[A-Z](\.|$)/.test(s) ? `appendix-${s}` : `section-${s}`;
		return `${entry.url}#${frag}`;
	}
	return entry.url;
}

export const statusLabel: Record<SpecStatus, string> = {
	standard: 'Proposed Standard / Internet Standard',
	bcp: 'Best Current Practice',
	informational: 'Informational',
	draft: '策定中（Internet-Draft）',
	final: 'Final',
	recommendation: 'W3C 勧告',
};
