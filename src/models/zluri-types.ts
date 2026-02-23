// Zluri IGA domain types

export interface ZluriUser {
  id: string;             // email address
  name: string;
  email: string;
  picture: string;
  roles: string[];        // e.g. ["admin", "evil_genius"], ["editor"], ["viewer"]
  department?: string;
  manager?: string;
  employmentType?: "employee" | "contractor" | "vendor";
  idpIdentity: string;   // base64 IDP identity string
}

export interface ZluriAccessPolicy {
  id: string;
  name: string;
  resourceType: string;         // "todo", "user", "application", "license"
  action: string;               // "can_read_user", "can_create_todo", etc.
  allowedRoles: string[];       // roles that can perform this action
  conditions?: PolicyCondition[];
}

export interface PolicyCondition {
  type:
    | "ownership"
    | "department_match"
    | "certification_current"
    | "license_available"
    | "inactivity_check"
    // PAM conditions
    | "privilege_scope"
    | "vault_check"
    | "standing_privilege"
    // ISPM conditions
    | "over_provisioning"
    | "dormancy_check"
    | "department_boundary"
    // ITDR conditions
    | "threat_indicator"
    | "baseline_comparison";
  params?: Record<string, any>;
}

// IGA-specific types
export interface ZluriCertification {
  id: string;
  userId: string;
  resourceType: string;
  resourceId: string;
  status: "certified" | "revoked" | "pending_review" | "expired";
  certifiedBy?: string;
  certifiedAt?: string;
  expiresAt?: string;
}

export interface ZluriLicense {
  id: string;
  applicationId: string;
  vendor: string;
  totalSeats: number;
  usedSeats: number;
  costPerSeat: number;
  utilizationThreshold: number;
}

export interface ZluriApplication {
  id: string;
  name: string;
  category: string;
  complianceScope?: string[];
  departments: string[];        // departments that can access
  autoProvision: boolean;
  sensitivity?: "critical" | "high" | "medium" | "low";
  environment?: "production" | "staging" | "development";
  adminConsole?: boolean;
}

// PAM types
export interface ZluriServiceAccount {
  id: string;
  name: string;
  email: string;
  type: "service_account";
  roles: string[];
  department?: string;
  credentialAgeDays: number;
  vaultBrokered: boolean;        // Whether access goes through PAM vault
  associatedApplications: string[];
}

export interface ZluriVaultEnrollment {
  userId: string;
  applicationId: string;
  enrolled: boolean;
  enrolledAt?: string;
  accessMethod: "vault_brokered" | "direct_password" | "sso";
}

// ISPM types
export interface ZluriUsageData {
  userId: string;
  applicationId: string;
  actionsUsedLast90d: string[];
  actionsNeverUsed: string[];
  lastActiveDate?: string;
  totalPermittedActions: number;
  overProvisioningScore?: number;  // (permitted - used) / permitted
}

// ITDR types
export interface ZluriThreatIndicator {
  userId: string;
  type: "credential_compromise" | "impossible_travel" | "privilege_escalation" | "anomalous_behavior";
  detectedAt: string;
  severity: "critical" | "high" | "medium" | "low";
  incidentId?: string;
}
