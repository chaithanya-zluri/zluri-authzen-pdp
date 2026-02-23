// Search demo dataset for the AuthZEN search APIs

export interface SearchRecord {
  type: string;
  id: string;
  properties?: Record<string, any>;
}

// Todos for search demo
export const TODOS: SearchRecord[] = [
  { type: "todo", id: "todo-1", properties: { title: "Destroy the Galactic Federation", ownerID: "rick@the-citadel.com" } },
  { type: "todo", id: "todo-2", properties: { title: "Do homework", ownerID: "morty@the-citadel.com" } },
  { type: "todo", id: "todo-3", properties: { title: "Plan summer vacation", ownerID: "summer@the-smiths.com" } },
  { type: "todo", id: "todo-4", properties: { title: "Horse surgery", ownerID: "beth@the-smiths.com" } },
  { type: "todo", id: "todo-5", properties: { title: "Get a job", ownerID: "jerry@the-smiths.com" } },
  { type: "todo", id: "todo-6", properties: { title: "Build portal gun v2", ownerID: "rick@the-citadel.com" } },
];

// Applications for IGA/PAM/ISPM/ITDR search
export const SEARCH_APPLICATIONS: SearchRecord[] = [
  { type: "application", id: "salesforce", properties: { name: "Salesforce", category: "CRM", sensitivity: "high", compliance_scope: ["SOC2"] } },
  { type: "application", id: "github", properties: { name: "GitHub", category: "Development", sensitivity: "critical", compliance_scope: ["SOC2"] } },
  { type: "application", id: "figma", properties: { name: "Figma", category: "Design", sensitivity: "medium", authorized_departments: ["Marketing", "Design"] } },
  { type: "application", id: "jira", properties: { name: "Jira", category: "Project Management", sensitivity: "medium", compliance_scope: ["SOC2"] } },
  { type: "application", id: "financial-tool", properties: { name: "Financial Reporting Tool", category: "Finance", sensitivity: "critical", compliance_scope: ["SOX", "SOC2"] } },
  { type: "application", id: "aws-production", properties: { name: "AWS Production", category: "Cloud Infrastructure", sensitivity: "critical", environment: "production", compliance_scope: ["SOC2", "SOX"] } },
  { type: "application", id: "okta-admin", properties: { name: "Okta Admin Console", category: "Identity Provider", sensitivity: "critical", admin_console: true, compliance_scope: ["SOC2"] } },
];

// Licenses for license reclamation search
export const SEARCH_LICENSES: SearchRecord[] = [
  { type: "license", id: "figma-seat-42", properties: { application: "Figma", cost_per_seat: 45, last_active: "2025-08-01", utilization_percent: 12 } },
  { type: "license", id: "salesforce-seat-100", properties: { application: "Salesforce", cost_per_seat: 150, last_active: "2025-11-01", utilization_percent: 35 } },
  { type: "license", id: "github-seat-77", properties: { application: "GitHub", cost_per_seat: 21, last_active: "2026-02-10", utilization_percent: 80 } },
  { type: "license", id: "jira-seat-55", properties: { application: "Jira", cost_per_seat: 14, last_active: "2025-06-15", utilization_percent: 8 } },
];

// All available actions — includes Todo, IGA, PAM, ISPM, ITDR actions
export const AVAILABLE_ACTIONS: SearchRecord[] = [
  // Todo scenario actions
  { type: "action", id: "can_read_user" },
  { type: "action", id: "can_read_todos" },
  { type: "action", id: "can_create_todo" },
  { type: "action", id: "can_update_todo" },
  { type: "action", id: "can_delete_todo" },
  // IGA actions
  { type: "action", id: "should_retain_access" },
  { type: "action", id: "should_provision" },
  { type: "action", id: "should_reclaim_license" },
  { type: "action", id: "can_access" },
  // PAM actions
  { type: "action", id: "admin_manage" },
  { type: "action", id: "direct_password_login" },
  // PAM - AWS specific
  { type: "action", id: "iam_create_user" },
  { type: "action", id: "iam_delete_user" },
  { type: "action", id: "iam_attach_policy" },
  { type: "action", id: "ec2_terminate_instance" },
  { type: "action", id: "ec2_launch_instance" },
  { type: "action", id: "s3_delete_bucket" },
  { type: "action", id: "s3_read" },
  { type: "action", id: "s3_list" },
  { type: "action", id: "kms_disable_key" },
  { type: "action", id: "kms_create_key" },
  { type: "action", id: "rds_delete_cluster" },
  // PAM - GitHub specific
  { type: "action", id: "repo_delete" },
  { type: "action", id: "repo_create" },
  { type: "action", id: "repo_push" },
  { type: "action", id: "org_manage_members" },
  { type: "action", id: "org_billing" },
  // PAM - Okta specific
  { type: "action", id: "user_create" },
  { type: "action", id: "user_deactivate" },
  { type: "action", id: "policy_create" },
  { type: "action", id: "policy_delete" },
  // Finance - SOD-relevant
  { type: "action", id: "create_purchase_order" },
  { type: "action", id: "approve_payment" },
  { type: "action", id: "view_reports" },
  { type: "action", id: "export_data" },
];

export function getResourcesByType(type: string): SearchRecord[] {
  switch (type) {
    case "todo":
      return TODOS;
    case "application":
      return SEARCH_APPLICATIONS;
    case "license":
      return SEARCH_LICENSES;
    default:
      return [];
  }
}
