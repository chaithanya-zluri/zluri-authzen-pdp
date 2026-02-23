import { ZluriUser } from "../models/zluri-types";

// Rick & Morty characters for the AuthZEN interop Todo scenario
// Base64 IDP identity strings from the interop test fixtures

export const USERS: ZluriUser[] = [
  {
    id: "rick@the-citadel.com",
    name: "Rick Sanchez",
    email: "rick@the-citadel.com",
    picture: "https://www.topaz.sh/assets/templates/citadel/img/Rick%20Sanchez.jpg",
    roles: ["admin", "evil_genius"],
    department: "Science",
    employmentType: "employee",
    idpIdentity: "CiRmZDA2MTRkMy1jMzlhLTQ3ODEtYjdiZC04Yjk2ZjVhNTEwMGQSBWxvY2Fs",
  },
  {
    id: "morty@the-citadel.com",
    name: "Morty Smith",
    email: "morty@the-citadel.com",
    picture: "https://www.topaz.sh/assets/templates/citadel/img/Morty%20Smith.jpg",
    roles: ["editor"],
    department: "Operations",
    employmentType: "employee",
    idpIdentity: "CiRmZDE2MTRkMy1jMzlhLTQ3ODEtYjdiZC04Yjk2ZjVhNTEwMGQSBWxvY2Fs",
  },
  {
    id: "summer@the-smiths.com",
    name: "Summer Smith",
    email: "summer@the-smiths.com",
    picture: "https://www.topaz.sh/assets/templates/citadel/img/Summer%20Smith.jpg",
    roles: ["editor"],
    department: "Marketing",
    employmentType: "employee",
    idpIdentity: "CiRmZDI2MTRkMy1jMzlhLTQ3ODEtYjdiZC04Yjk2ZjVhNTEwMGQSBWxvY2Fs",
  },
  {
    id: "beth@the-smiths.com",
    name: "Beth Smith",
    email: "beth@the-smiths.com",
    picture: "https://www.topaz.sh/assets/templates/citadel/img/Beth%20Smith.jpg",
    roles: ["viewer"],
    department: "Medical",
    employmentType: "employee",
    idpIdentity: "CiRmZDM2MTRkMy1jMzlhLTQ3ODEtYjdiZC04Yjk2ZjVhNTEwMGQSBWxvY2Fs",
  },
  {
    id: "jerry@the-smiths.com",
    name: "Jerry Smith",
    email: "jerry@the-smiths.com",
    picture: "https://www.topaz.sh/assets/templates/citadel/img/Jerry%20Smith.jpg",
    roles: ["viewer"],
    department: "HR",
    employmentType: "employee",
    idpIdentity: "CiRmZDQ2MTRkMy1jMzlhLTQ3ODEtYjdiZC04Yjk2ZjVhNTEwMGQSBWxvY2Fs",
  },
];

// Lookup maps for fast identity resolution
const byEmail = new Map<string, ZluriUser>();
const byIdpIdentity = new Map<string, ZluriUser>();

for (const user of USERS) {
  byEmail.set(user.email, user);
  byIdpIdentity.set(user.idpIdentity, user);
}

export function getUserByEmail(email: string): ZluriUser | undefined {
  return byEmail.get(email);
}

export function getUserByIdpIdentity(idpId: string): ZluriUser | undefined {
  return byIdpIdentity.get(idpId);
}

export function getUserById(id: string): ZluriUser | undefined {
  return byEmail.get(id) || byIdpIdentity.get(id);
}

export function getAllUsers(): ZluriUser[] {
  return USERS;
}
