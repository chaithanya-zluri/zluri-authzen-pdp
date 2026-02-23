import { ZluriAccessPolicy } from "../models/zluri-types";

// Todo scenario policies — these 7 rules encode the complete authorization logic
// needed to pass all 40 single evaluation + 3 batch evaluation test cases

export const TODO_POLICIES: ZluriAccessPolicy[] = [
  // can_read_user: all authenticated users can read any user profile
  {
    id: "policy-read-user",
    name: "Read User",
    resourceType: "user",
    action: "can_read_user",
    allowedRoles: ["admin", "evil_genius", "editor", "viewer"],
  },

  // can_read_todos: all authenticated users can read the todo list
  {
    id: "policy-read-todos",
    name: "Read Todos",
    resourceType: "todo",
    action: "can_read_todos",
    allowedRoles: ["admin", "evil_genius", "editor", "viewer"],
  },

  // can_create_todo: admin, evil_genius, and editor can create
  {
    id: "policy-create-todo",
    name: "Create Todo",
    resourceType: "todo",
    action: "can_create_todo",
    allowedRoles: ["admin", "evil_genius", "editor"],
  },

  // can_update_todo: evil_genius can update ANY todo (no ownership check)
  {
    id: "policy-update-todo-evil-genius",
    name: "Update Todo (Evil Genius)",
    resourceType: "todo",
    action: "can_update_todo",
    allowedRoles: ["evil_genius"],
  },

  // can_update_todo: editor can update only their own todos
  {
    id: "policy-update-todo-editor",
    name: "Update Todo (Editor + Owner)",
    resourceType: "todo",
    action: "can_update_todo",
    allowedRoles: ["editor"],
    conditions: [{ type: "ownership" }],
  },

  // can_delete_todo: admin and evil_genius can delete ANY todo
  {
    id: "policy-delete-todo-admin",
    name: "Delete Todo (Admin)",
    resourceType: "todo",
    action: "can_delete_todo",
    allowedRoles: ["admin", "evil_genius"],
  },

  // can_delete_todo: editor can delete only their own todos
  {
    id: "policy-delete-todo-editor",
    name: "Delete Todo (Editor + Owner)",
    resourceType: "todo",
    action: "can_delete_todo",
    allowedRoles: ["editor"],
    conditions: [{ type: "ownership" }],
  },
];

// IGA-specific policies
export const IGA_POLICIES: ZluriAccessPolicy[] = [
  {
    id: "policy-retain-access",
    name: "Access Certification - Retain Access",
    resourceType: "application",
    action: "should_retain_access",
    allowedRoles: ["admin", "evil_genius", "editor", "viewer"],
    conditions: [{ type: "certification_current" }],
  },
  {
    id: "policy-provision",
    name: "Provisioning Decision",
    resourceType: "application",
    action: "should_provision",
    allowedRoles: ["admin", "evil_genius", "editor", "viewer"],
    conditions: [{ type: "department_match" }],
  },
  {
    id: "policy-reclaim-license",
    name: "License Reclamation",
    resourceType: "license",
    action: "should_reclaim_license",
    allowedRoles: ["admin", "evil_genius", "editor", "viewer"],
    conditions: [{ type: "inactivity_check" }],
  },
  {
    id: "policy-app-access",
    name: "Application Access",
    resourceType: "application",
    action: "can_access",
    allowedRoles: ["admin", "evil_genius", "editor"],
    conditions: [{ type: "department_match" }],
  },
];

// ──────────────────────────────────────────────────────
// PAM (Privileged Access Management) policies
// ──────────────────────────────────────────────────────

export const PAM_POLICIES: ZluriAccessPolicy[] = [
  // Admin manage — only admin/evil_genius roles (PAM scenario 5: Privileged Account Discovery)
  {
    id: "policy-admin-manage",
    name: "Administrative Management",
    resourceType: "application",
    action: "admin_manage",
    allowedRoles: ["admin", "evil_genius"],
  },
  // Direct password login — detects vault bypass (PAM scenario 8)
  {
    id: "policy-direct-password-login",
    name: "Direct Password Login",
    resourceType: "application",
    action: "direct_password_login",
    allowedRoles: ["admin", "evil_genius", "editor", "viewer"],
    conditions: [{ type: "vault_check" }],
  },
  // AWS IAM actions — admin only
  {
    id: "policy-iam-create-user",
    name: "IAM Create User",
    resourceType: "application",
    action: "iam_create_user",
    allowedRoles: ["admin", "evil_genius"],
    conditions: [{ type: "department_match" }],
  },
  {
    id: "policy-iam-delete-user",
    name: "IAM Delete User",
    resourceType: "application",
    action: "iam_delete_user",
    allowedRoles: ["admin", "evil_genius"],
    conditions: [{ type: "department_match" }],
  },
  {
    id: "policy-iam-attach-policy",
    name: "IAM Attach Policy",
    resourceType: "application",
    action: "iam_attach_policy",
    allowedRoles: ["admin", "evil_genius"],
    conditions: [{ type: "department_match" }],
  },
  {
    id: "policy-ec2-terminate",
    name: "EC2 Terminate Instance",
    resourceType: "application",
    action: "ec2_terminate_instance",
    allowedRoles: ["admin", "evil_genius"],
    conditions: [{ type: "department_match" }],
  },
  {
    id: "policy-ec2-launch",
    name: "EC2 Launch Instance",
    resourceType: "application",
    action: "ec2_launch_instance",
    allowedRoles: ["admin", "evil_genius", "editor"],
    conditions: [{ type: "department_match" }],
  },
  {
    id: "policy-s3-delete",
    name: "S3 Delete Bucket",
    resourceType: "application",
    action: "s3_delete_bucket",
    allowedRoles: ["admin", "evil_genius"],
    conditions: [{ type: "department_match" }],
  },
  {
    id: "policy-s3-read",
    name: "S3 Read",
    resourceType: "application",
    action: "s3_read",
    allowedRoles: ["admin", "evil_genius", "editor", "viewer"],
    conditions: [{ type: "department_match" }],
  },
  {
    id: "policy-s3-list",
    name: "S3 List",
    resourceType: "application",
    action: "s3_list",
    allowedRoles: ["admin", "evil_genius", "editor", "viewer"],
    conditions: [{ type: "department_match" }],
  },
  {
    id: "policy-kms-disable",
    name: "KMS Disable Key",
    resourceType: "application",
    action: "kms_disable_key",
    allowedRoles: ["admin", "evil_genius"],
    conditions: [{ type: "department_match" }],
  },
  {
    id: "policy-kms-create",
    name: "KMS Create Key",
    resourceType: "application",
    action: "kms_create_key",
    allowedRoles: ["admin", "evil_genius"],
    conditions: [{ type: "department_match" }],
  },
  {
    id: "policy-rds-delete",
    name: "RDS Delete Cluster",
    resourceType: "application",
    action: "rds_delete_cluster",
    allowedRoles: ["admin", "evil_genius"],
    conditions: [{ type: "department_match" }],
  },
  // GitHub-specific PAM policies
  {
    id: "policy-repo-delete",
    name: "Repository Delete",
    resourceType: "application",
    action: "repo_delete",
    allowedRoles: ["admin", "evil_genius"],
    conditions: [{ type: "department_match" }],
  },
  {
    id: "policy-repo-create",
    name: "Repository Create",
    resourceType: "application",
    action: "repo_create",
    allowedRoles: ["admin", "evil_genius", "editor"],
    conditions: [{ type: "department_match" }],
  },
  {
    id: "policy-repo-push",
    name: "Repository Push",
    resourceType: "application",
    action: "repo_push",
    allowedRoles: ["admin", "evil_genius", "editor"],
    conditions: [{ type: "department_match" }],
  },
  {
    id: "policy-org-members",
    name: "Org Manage Members",
    resourceType: "application",
    action: "org_manage_members",
    allowedRoles: ["admin", "evil_genius"],
    conditions: [{ type: "department_match" }],
  },
  {
    id: "policy-org-billing",
    name: "Org Billing",
    resourceType: "application",
    action: "org_billing",
    allowedRoles: ["admin", "evil_genius"],
    conditions: [{ type: "department_match" }],
  },
  // Okta-specific PAM policies
  {
    id: "policy-user-create",
    name: "User Create",
    resourceType: "application",
    action: "user_create",
    allowedRoles: ["admin", "evil_genius"],
    conditions: [{ type: "department_match" }],
  },
  {
    id: "policy-user-deactivate",
    name: "User Deactivate",
    resourceType: "application",
    action: "user_deactivate",
    allowedRoles: ["admin", "evil_genius"],
    conditions: [{ type: "department_match" }],
  },
  {
    id: "policy-policy-create",
    name: "Policy Create",
    resourceType: "application",
    action: "policy_create",
    allowedRoles: ["admin", "evil_genius"],
    conditions: [{ type: "department_match" }],
  },
  {
    id: "policy-policy-delete",
    name: "Policy Delete",
    resourceType: "application",
    action: "policy_delete",
    allowedRoles: ["admin", "evil_genius"],
    conditions: [{ type: "department_match" }],
  },
  // Finance-specific (SOD-relevant) policies
  {
    id: "policy-create-po",
    name: "Create Purchase Order",
    resourceType: "application",
    action: "create_purchase_order",
    allowedRoles: ["admin", "evil_genius", "editor"],
    conditions: [{ type: "department_match" }],
  },
  {
    id: "policy-approve-payment",
    name: "Approve Payment",
    resourceType: "application",
    action: "approve_payment",
    allowedRoles: ["admin", "evil_genius"],
    conditions: [{ type: "department_match" }],
  },
  {
    id: "policy-view-reports",
    name: "View Reports",
    resourceType: "application",
    action: "view_reports",
    allowedRoles: ["admin", "evil_genius", "editor", "viewer"],
    conditions: [{ type: "department_match" }],
  },
  {
    id: "policy-export-data",
    name: "Export Data",
    resourceType: "application",
    action: "export_data",
    allowedRoles: ["admin", "evil_genius", "editor"],
    conditions: [{ type: "department_match" }],
  },
];

export const ALL_POLICIES: ZluriAccessPolicy[] = [...TODO_POLICIES, ...IGA_POLICIES, ...PAM_POLICIES];
