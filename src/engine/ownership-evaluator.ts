import { AuthZENResource } from "../models/authzen-types";

/**
 * Checks whether a subject (identified by email) is the owner
 * of a resource. In v02 format, ownership is expressed as
 * resource.properties.ownerID.
 */
export function isOwner(subjectEmail: string, resource: AuthZENResource): boolean {
  const ownerID = resource.properties?.ownerID;
  if (!ownerID) return false;
  return ownerID === subjectEmail;
}
