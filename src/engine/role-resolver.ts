import { AuthZENSubject } from "../models/authzen-types";
import { resolveUser } from "../utils/identity-resolver";

/**
 * Resolves the roles for a given AuthZEN subject by looking up
 * the user in Zluri's directory.
 */
export function resolveRoles(subject: AuthZENSubject): string[] {
  const user = resolveUser(subject);
  if (!user) return [];
  return user.roles;
}
