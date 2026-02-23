import { AuthZENSubject } from "../models/authzen-types";
import { ZluriUser } from "../models/zluri-types";
import { getUserByEmail, getUserByIdpIdentity } from "../data/users";

/**
 * Resolves an AuthZEN subject to a Zluri user.
 * Handles v02 format where subject.id can be either:
 *   - A base64-encoded IDP identity string
 *   - An email address
 */
export function resolveUser(subject: AuthZENSubject): ZluriUser | undefined {
  // Try direct email lookup first
  const byEmail = getUserByEmail(subject.id);
  if (byEmail) return byEmail;

  // Try base64 IDP identity lookup
  const byIdp = getUserByIdpIdentity(subject.id);
  if (byIdp) return byIdp;

  return undefined;
}

/**
 * Resolves the email address from an AuthZEN subject.
 */
export function resolveSubjectEmail(subject: AuthZENSubject): string | undefined {
  const user = resolveUser(subject);
  return user?.email;
}
