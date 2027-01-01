// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

import { createRemoteJWKSet, errors, jwtVerify, type JWTPayload } from "jose";

/** Drop the whitespace and quotes that often come along when a value is pasted. */
function cleanSetting(raw: string | undefined): string {
	return (raw ?? "").trim().replace(/^["']+|["']+$/g, "").trim();
}

/**
 * Reduce TEAM_DOMAIN to its origin. Accepts a bare host and the full certs URL
 * (`https://<team>.cloudflareaccess.com/cdn-cgi/access/certs`). Returns "" if unusable.
 */
export function normalizeTeamDomain(raw: string | undefined): string {
	const value = cleanSetting(raw);
	if (!value) return "";
	try {
		return new URL(/^https?:\/\//i.test(value) ? value : `https://${value}`).origin;
	} catch {
		return "";
	}
}

/** POLICY_AUD may list several tags, e.g. when workers.dev and a custom domain are separate Access applications. */
export function parsePolicyAud(raw: string | undefined): string[] {
	return cleanSetting(raw).split(",").map(cleanSetting).filter(Boolean);
}

/**
 * Verify a Cloudflare Access JWT. Returns null when it is valid, otherwise an
 * explanation that tells the operator which setting to fix.
 */
export async function explainInvalidAccessToken(
	token: string,
	teamDomain: string,
	audiences: string[],
): Promise<string | null> {
	try {
		await jwtVerify(token, createRemoteJWKSet(new URL("/cdn-cgi/access/certs", teamDomain)), {
			issuer: teamDomain,
			audience: audiences,
		});
		return null;
	} catch (error) {
		if (error instanceof errors.JWTExpired) {
			return "Your Access session has expired. Reload the page to sign in again.";
		}
		if (error instanceof errors.JWTClaimValidationFailed && error.claim === "aud") {
			// The signature was already verified, so this is a genuine token from this team.
			return `POLICY_AUD does not match. You signed in through the Access application with AUD tag ${describeAudience(error.payload)}. If that application protects this Worker, set POLICY_AUD to that tag.`;
		}
		if (error instanceof errors.JWTClaimValidationFailed && error.claim === "iss") {
			return "TEAM_DOMAIN does not match the team that issued this sign-in. It should look like https://<team>.cloudflareaccess.com.";
		}
		if (error instanceof errors.JWKSNoMatchingKey || error instanceof errors.JWSSignatureVerificationFailed) {
			return "This sign-in was not issued by the team in TEAM_DOMAIN. It should be your own https://<team>.cloudflareaccess.com.";
		}
		if (error instanceof errors.JWSInvalid || error instanceof errors.JWTInvalid) {
			return "Invalid Access token.";
		}
		return "Could not load the Access signing keys. Check TEAM_DOMAIN: it should look like https://<team>.cloudflareaccess.com.";
	}
}

function describeAudience(payload: JWTPayload): string {
	return [payload.aud ?? "(none)"].flat().join(", ");
}
