import {
  ZluriApplication,
  ZluriCertification,
  ZluriLicense,
  ZluriServiceAccount,
  ZluriVaultEnrollment,
  ZluriUsageData,
  ZluriThreatIndicator,
} from "../models/zluri-types";

// Demo IGA data for Zluri-specific scenarios

export const APPLICATIONS: ZluriApplication[] = [
  {
    id: "salesforce",
    name: "Salesforce",
    category: "CRM",
    complianceScope: ["SOC2"],
    departments: ["Sales", "Marketing", "Operations"],
    autoProvision: true,
    sensitivity: "high",
    environment: "production",
  },
  {
    id: "github",
    name: "GitHub",
    category: "Development",
    complianceScope: ["SOC2"],
    departments: ["Science", "Operations", "Engineering"],
    autoProvision: true,
    sensitivity: "critical",
    environment: "production",
  },
  {
    id: "figma",
    name: "Figma",
    category: "Design",
    departments: ["Marketing", "Design"],
    autoProvision: false,
    sensitivity: "medium",
  },
  {
    id: "jira",
    name: "Jira",
    category: "Project Management",
    complianceScope: ["SOC2"],
    departments: ["Science", "Operations", "Marketing", "Engineering"],
    autoProvision: true,
    sensitivity: "medium",
  },
  {
    id: "financial-tool",
    name: "Financial Reporting Tool",
    category: "Finance",
    complianceScope: ["SOX", "SOC2"],
    departments: ["Finance", "Science"],
    autoProvision: false,
    sensitivity: "critical",
    environment: "production",
  },
  {
    id: "aws-production",
    name: "AWS Production",
    category: "Cloud Infrastructure",
    complianceScope: ["SOC2", "SOX"],
    departments: ["Science", "Engineering"],
    autoProvision: false,
    sensitivity: "critical",
    environment: "production",
  },
  {
    id: "okta-admin",
    name: "Okta Admin Console",
    category: "Identity Provider",
    complianceScope: ["SOC2"],
    departments: ["Science", "Operations"],
    autoProvision: false,
    sensitivity: "critical",
    adminConsole: true,
  },
];

export const CERTIFICATIONS: ZluriCertification[] = [
  {
    id: "cert-001",
    userId: "rick@the-citadel.com",
    resourceType: "application",
    resourceId: "salesforce",
    status: "certified",
    certifiedBy: "rick@the-citadel.com",
    certifiedAt: "2025-10-01T00:00:00Z",
    expiresAt: "2026-10-01T00:00:00Z",
  },
  {
    id: "cert-002",
    userId: "morty@the-citadel.com",
    resourceType: "application",
    resourceId: "salesforce",
    status: "certified",
    certifiedBy: "rick@the-citadel.com",
    certifiedAt: "2025-10-01T00:00:00Z",
    expiresAt: "2026-10-01T00:00:00Z",
  },
  {
    id: "cert-003",
    userId: "jerry@the-smiths.com",
    resourceType: "application",
    resourceId: "salesforce",
    status: "expired",
    certifiedBy: "rick@the-citadel.com",
    certifiedAt: "2024-01-01T00:00:00Z",
    expiresAt: "2025-01-01T00:00:00Z",
  },
];

export const LICENSES: ZluriLicense[] = [
  {
    id: "figma-seat-42",
    applicationId: "figma",
    vendor: "Figma Inc.",
    totalSeats: 50,
    usedSeats: 45,
    costPerSeat: 45,
    utilizationThreshold: 20,
  },
  {
    id: "salesforce-seat-100",
    applicationId: "salesforce",
    vendor: "Salesforce Inc.",
    totalSeats: 100,
    usedSeats: 98,
    costPerSeat: 150,
    utilizationThreshold: 30,
  },
];

export function getApplication(id: string): ZluriApplication | undefined {
  return APPLICATIONS.find((a) => a.id === id);
}

export function getCertification(
  userId: string,
  resourceId: string
): ZluriCertification | undefined {
  return CERTIFICATIONS.find(
    (c) => c.userId === userId && c.resourceId === resourceId
  );
}

export function getLicense(id: string): ZluriLicense | undefined {
  return LICENSES.find((l) => l.id === id);
}

// ──────────────────────────────────────────────────────
// PAM (Privileged Access Management) data
// ──────────────────────────────────────────────────────

export const SERVICE_ACCOUNTS: ZluriServiceAccount[] = [
  {
    id: "ci-bot@acme-corp.iam.gserviceaccount.com",
    name: "CI/CD Pipeline Bot",
    email: "ci-bot@acme-corp.iam.gserviceaccount.com",
    type: "service_account",
    roles: ["admin"],
    credentialAgeDays: 387,
    vaultBrokered: false,
    associatedApplications: ["github", "aws-production", "jira"],
  },
  {
    id: "monitoring-svc@acme-corp.iam.gserviceaccount.com",
    name: "Monitoring Service",
    email: "monitoring-svc@acme-corp.iam.gserviceaccount.com",
    type: "service_account",
    roles: ["viewer"],
    credentialAgeDays: 120,
    vaultBrokered: true,
    associatedApplications: ["aws-production", "github"],
  },
];

export const VAULT_ENROLLMENTS: ZluriVaultEnrollment[] = [
  { userId: "rick@the-citadel.com", applicationId: "github", enrolled: true, enrolledAt: "2025-06-01", accessMethod: "vault_brokered" },
  { userId: "rick@the-citadel.com", applicationId: "aws-production", enrolled: true, enrolledAt: "2025-06-01", accessMethod: "vault_brokered" },
  { userId: "rick@the-citadel.com", applicationId: "okta-admin", enrolled: false, accessMethod: "direct_password" },
  { userId: "morty@the-citadel.com", applicationId: "github", enrolled: true, enrolledAt: "2025-07-15", accessMethod: "sso" },
  { userId: "morty@the-citadel.com", applicationId: "salesforce", enrolled: true, enrolledAt: "2025-07-15", accessMethod: "sso" },
  { userId: "summer@the-smiths.com", applicationId: "figma", enrolled: false, accessMethod: "direct_password" },
  { userId: "summer@the-smiths.com", applicationId: "salesforce", enrolled: true, enrolledAt: "2025-08-01", accessMethod: "sso" },
  { userId: "jerry@the-smiths.com", applicationId: "figma", enrolled: false, accessMethod: "direct_password" },
];

// PAM actions — destructive/administrative operations per application
export const PAM_ACTIONS: Record<string, string[]> = {
  "aws-production": [
    "iam_create_user", "iam_delete_user", "iam_attach_policy",
    "ec2_terminate_instance", "ec2_launch_instance",
    "s3_delete_bucket", "s3_read", "s3_list",
    "kms_disable_key", "kms_create_key",
    "rds_delete_cluster",
  ],
  "github": [
    "admin_manage", "repo_delete", "repo_create", "repo_push",
    "org_manage_members", "org_billing",
  ],
  "okta-admin": [
    "admin_manage", "user_create", "user_deactivate",
    "policy_create", "policy_delete", "direct_password_login",
  ],
  "financial-tool": [
    "create_purchase_order", "approve_payment",
    "view_reports", "export_data", "admin_manage",
  ],
};

// Which actions are considered destructive (for standing privilege review)
export const DESTRUCTIVE_ACTIONS = new Set([
  "iam_create_user", "iam_delete_user", "iam_attach_policy",
  "ec2_terminate_instance", "s3_delete_bucket", "kms_disable_key", "rds_delete_cluster",
  "repo_delete", "org_manage_members", "org_billing",
  "admin_manage", "user_deactivate", "policy_delete",
  "approve_payment",
]);

export function getServiceAccount(id: string): ZluriServiceAccount | undefined {
  return SERVICE_ACCOUNTS.find((sa) => sa.id === id);
}

export function getVaultEnrollment(userId: string, appId: string): ZluriVaultEnrollment | undefined {
  return VAULT_ENROLLMENTS.find((v) => v.userId === userId && v.applicationId === appId);
}

export function getAllServiceAccounts(): ZluriServiceAccount[] {
  return SERVICE_ACCOUNTS;
}

// ──────────────────────────────────────────────────────
// ISPM (Identity Security Posture Management) data
// ──────────────────────────────────────────────────────

export const USAGE_DATA: ZluriUsageData[] = [
  {
    userId: "rick@the-citadel.com",
    applicationId: "github",
    actionsUsedLast90d: ["admin_manage", "repo_create", "repo_push", "repo_delete"],
    actionsNeverUsed: [],
    lastActiveDate: "2026-02-10",
    totalPermittedActions: 6,
    overProvisioningScore: 0.33,
  },
  {
    userId: "rick@the-citadel.com",
    applicationId: "aws-production",
    actionsUsedLast90d: ["ec2_launch_instance", "s3_read", "s3_list"],
    actionsNeverUsed: ["iam_create_user", "iam_delete_user", "iam_attach_policy", "ec2_terminate_instance", "s3_delete_bucket", "kms_disable_key", "kms_create_key", "rds_delete_cluster"],
    lastActiveDate: "2026-02-12",
    totalPermittedActions: 11,
    overProvisioningScore: 0.73,
  },
  {
    userId: "morty@the-citadel.com",
    applicationId: "salesforce",
    actionsUsedLast90d: ["can_read_todos"],
    actionsNeverUsed: ["can_create_todo", "can_update_todo"],
    lastActiveDate: "2026-01-20",
    totalPermittedActions: 6,
    overProvisioningScore: 0.83,
  },
  {
    userId: "morty@the-citadel.com",
    applicationId: "github",
    actionsUsedLast90d: ["repo_push"],
    actionsNeverUsed: ["repo_create", "repo_delete"],
    lastActiveDate: "2026-02-05",
    totalPermittedActions: 4,
    overProvisioningScore: 0.75,
  },
  {
    userId: "summer@the-smiths.com",
    applicationId: "figma",
    actionsUsedLast90d: [],
    actionsNeverUsed: ["can_create_todo", "can_update_todo"],
    lastActiveDate: "2025-10-01",
    totalPermittedActions: 3,
    overProvisioningScore: 1.0,
  },
  {
    userId: "jerry@the-smiths.com",
    applicationId: "figma",
    actionsUsedLast90d: [],
    actionsNeverUsed: ["can_read_todos"],
    lastActiveDate: "2025-08-01",
    totalPermittedActions: 1,
    overProvisioningScore: 1.0,
  },
  {
    userId: "beth@the-smiths.com",
    applicationId: "salesforce",
    actionsUsedLast90d: [],
    actionsNeverUsed: ["can_read_todos", "can_read_user"],
    lastActiveDate: "2025-09-15",
    totalPermittedActions: 2,
    overProvisioningScore: 1.0,
  },
];

export function getUsageData(userId: string, appId: string): ZluriUsageData | undefined {
  return USAGE_DATA.find((u) => u.userId === userId && u.applicationId === appId);
}

export function getUsageDataByUser(userId: string): ZluriUsageData[] {
  return USAGE_DATA.filter((u) => u.userId === userId);
}

// ──────────────────────────────────────────────────────
// ITDR (Identity Threat Detection & Response) data
// ──────────────────────────────────────────────────────

export const THREAT_INDICATORS: ZluriThreatIndicator[] = [
  {
    userId: "morty@the-citadel.com",
    type: "credential_compromise",
    detectedAt: "2026-02-12T14:30:00Z",
    severity: "critical",
    incidentId: "ITDR-2026-001",
  },
  {
    userId: "morty@the-citadel.com",
    type: "impossible_travel",
    detectedAt: "2026-02-11T09:00:00Z",
    severity: "high",
    incidentId: "ITDR-2026-002",
  },
  {
    userId: "summer@the-smiths.com",
    type: "anomalous_behavior",
    detectedAt: "2026-02-10T16:00:00Z",
    severity: "medium",
  },
];

export function getThreatIndicators(userId: string): ZluriThreatIndicator[] {
  return THREAT_INDICATORS.filter((t) => t.userId === userId);
}

export function getActiveThreatIndicator(userId: string): ZluriThreatIndicator | undefined {
  return THREAT_INDICATORS.find((t) => t.userId === userId && (t.severity === "critical" || t.severity === "high"));
}

// Baseline action sets for privilege escalation detection
export const ACTION_BASELINES: Record<string, Record<string, string[]>> = {
  "morty@the-citadel.com": {
    "aws-production": ["s3_read", "s3_list"],
    "github": ["repo_push"],
  },
  "rick@the-citadel.com": {
    "aws-production": ["ec2_launch_instance", "s3_read", "s3_list", "ec2_terminate_instance"],
    "github": ["admin_manage", "repo_create", "repo_push", "repo_delete"],
  },
};

export function getActionBaseline(userId: string, appId: string): string[] | undefined {
  return ACTION_BASELINES[userId]?.[appId];
}
