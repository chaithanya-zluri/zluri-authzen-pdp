# Zluri AuthZEN PDP — Complete Context Reference

This document provides a comprehensive reference for the entire demo dataset, policy engine logic, and all 16 search scenarios. It is intended to help anyone reading the codebase understand *why* each API call returns the results it does.

---

## Table of Contents

1. [Identity Directory](#1-identity-directory)
2. [Application Catalog](#2-application-catalog)
3. [Policy Rules](#3-policy-rules)
4. [PAM Data — Service Accounts](#4-pam-data--service-accounts)
5. [PAM Data — Vault Enrollments](#5-pam-data--vault-enrollments)
6. [PAM Data — Actions & Destructive Registry](#6-pam-data--actions--destructive-registry)
7. [ISPM Data — Usage & Over-Provisioning](#7-ispm-data--usage--over-provisioning)
8. [ITDR Data — Threat Indicators](#8-itdr-data--threat-indicators)
9. [ITDR Data — Action Baselines](#9-itdr-data--action-baselines)
10. [IGA Data — Certifications & Licenses](#10-iga-data--certifications--licenses)
11. [Search Data — Todos, Licenses, Actions](#11-search-data--todos-licenses-actions)
12. [Decision Flow — How a Request Is Evaluated](#12-decision-flow--how-a-request-is-evaluated)
13. [User-Application Access Matrix](#13-user-application-access-matrix)
14. [Scenario Deep-Dives (All 16)](#14-scenario-deep-dives-all-16)

---

## 1. Identity Directory

**File:** `src/data/users.ts`

Five Rick & Morty characters. Each has roles (used for policy matching) and a department (used for application access via `department_match` condition).

| User | Email | Roles | Department | IDP Identity (base64) |
|------|-------|-------|------------|----------------------|
| Rick Sanchez | `rick@the-citadel.com` | `admin`, `evil_genius` | Science | `CiRmZDA2MTRkMy1jMzlh...` |
| Morty Smith | `morty@the-citadel.com` | `editor` | Operations | `CiRmZDE2MTRkMy1jMzlh...` |
| Summer Smith | `summer@the-smiths.com` | `editor` | Marketing | `CiRmZDI2MTRkMy1jMzlh...` |
| Beth Smith | `beth@the-smiths.com` | `viewer` | Medical | `CiRmZDM2MTRkMy1jMzlh...` |
| Jerry Smith | `jerry@the-smiths.com` | `viewer` | HR | `CiRmZDQ2MTRkMy1jMzlh...` |

**Identity resolution:** The interop test harness sends `subject.id` as a base64-encoded IDP identity string (not an email). The `identity-resolver.ts` tries email lookup first, then falls back to IDP identity lookup. Both resolve to the same `ZluriUser`.

**Why these departments matter:** Every application defines an `departments[]` array listing which departments can access it. The `department_match` condition in the policy engine checks `user.department ∈ app.departments`. This drives which users can reach which apps in search scenarios.

---

## 2. Application Catalog

**File:** `src/data/iga-data.ts` → `APPLICATIONS[]`

Seven applications, each with department access lists, compliance scope, and sensitivity ratings.

| App ID | Name | Category | Departments | Sensitivity | Compliance | Environment | Notes |
|--------|------|----------|-------------|-------------|------------|-------------|-------|
| `salesforce` | Salesforce | CRM | Sales, Marketing, Operations | high | SOC2 | production | Auto-provision: yes |
| `github` | GitHub | Development | Science, Operations, Engineering | critical | SOC2 | production | Auto-provision: yes |
| `figma` | Figma | Design | Marketing, Design | medium | — | — | Auto-provision: no |
| `jira` | Jira | Project Management | Science, Operations, Marketing, Engineering | medium | SOC2 | — | Auto-provision: yes |
| `financial-tool` | Financial Reporting Tool | Finance | Finance, Science | critical | SOX, SOC2 | production | Auto-provision: no |
| `aws-production` | AWS Production | Cloud Infrastructure | Science, Engineering | critical | SOC2, SOX | production | Auto-provision: no |
| `okta-admin` | Okta Admin Console | Identity Provider | Science, Operations | critical | SOC2 | — | `adminConsole: true` |

**Department → App access lookup (the core access logic for `can_access`):**

| Department | Accessible Apps |
|------------|----------------|
| Science (Rick) | salesforce ❌, github ✅, figma ❌, jira ✅, financial-tool ✅, aws-production ✅, okta-admin ✅ |
| Operations (Morty) | salesforce ✅, github ✅*, figma ❌, jira ✅, financial-tool ❌, aws-production ❌, okta-admin ✅ |
| Marketing (Summer) | salesforce ✅, github ❌, figma ✅, jira ✅, financial-tool ❌, aws-production ❌, okta-admin ❌ |
| Medical (Beth) | salesforce ❌, github ❌, figma ❌, jira ❌, financial-tool ❌, aws-production ❌, okta-admin ❌ |
| HR (Jerry) | salesforce ❌, github ❌, figma ❌, jira ❌, financial-tool ❌, aws-production ❌, okta-admin ❌ |

*Note: The `can_access` policy requires `admin`, `evil_genius`, or `editor` role AND department match. So Beth (viewer, Medical) and Jerry (viewer, HR) get zero apps even if their department happened to match, because the role check fails first.*

**Why Rick gets `financial-tool`:** Rick's department is "Science", and the financial-tool's departments list includes "Science". This is an intentional design choice to demonstrate how role accumulation + department matching can lead to unexpected cross-domain access — exactly the kind of finding IGA tools surface.

---

## 3. Policy Rules

**File:** `src/data/policies.ts`

### Todo Policies (7 rules — drives the 38 interop tests)

| Policy ID | Action | Allowed Roles | Conditions | Effect |
|-----------|--------|---------------|------------|--------|
| `policy-read-user` | `can_read_user` | admin, evil_genius, editor, viewer | none | All users can read any user profile |
| `policy-read-todos` | `can_read_todos` | admin, evil_genius, editor, viewer | none | All users can read the todo list |
| `policy-create-todo` | `can_create_todo` | admin, evil_genius, editor | none | Viewers (Beth, Jerry) cannot create |
| `policy-update-todo-evil-genius` | `can_update_todo` | evil_genius | none | Rick can update ANY todo |
| `policy-update-todo-editor` | `can_update_todo` | editor | ownership | Morty/Summer can update own only |
| `policy-delete-todo-admin` | `can_delete_todo` | admin, evil_genius | none | Rick can delete ANY todo |
| `policy-delete-todo-editor` | `can_delete_todo` | editor | ownership | Morty/Summer can delete own only |

**Why Rick has both `admin` and `evil_genius`:** The interop tests require Rick to both update any todo (evil_genius role, no ownership check) AND delete any todo (admin role, no ownership check). Two separate policies handle these — evaluated in order, first match wins.

### IGA Policies (4 rules)

| Policy ID | Action | Allowed Roles | Conditions |
|-----------|--------|---------------|------------|
| `policy-retain-access` | `should_retain_access` | all | `certification_current` |
| `policy-provision` | `should_provision` | all | `department_match` |
| `policy-reclaim-license` | `should_reclaim_license` | all | `inactivity_check` |
| `policy-app-access` | `can_access` | admin, evil_genius, editor | `department_match` |

**Important:** `should_retain_access`, `should_provision`, and `should_reclaim_license` are IGA-specific actions. They get intercepted BEFORE the normal policy engine flow by `evaluateIGAAction()` in `iga-policy-evaluator.ts`, which returns enriched responses with `context.reason` and `context.recommendation`.

### PAM Policies (26 rules)

These encode privileged actions per application. Most require `admin`/`evil_genius` roles + `department_match`.

**AWS Production actions (11 actions, 11 policies):**
- Destructive (admin/evil_genius only): `iam_create_user`, `iam_delete_user`, `iam_attach_policy`, `ec2_terminate_instance`, `s3_delete_bucket`, `kms_disable_key`, `kms_create_key`, `rds_delete_cluster`
- Read-level (all roles): `s3_read`, `s3_list`
- Operational (admin/evil_genius/editor): `ec2_launch_instance`

**GitHub actions (6 actions):**
- Destructive (admin/evil_genius): `repo_delete`, `org_manage_members`, `org_billing`
- Write (admin/evil_genius/editor): `repo_create`, `repo_push`
- Admin (admin/evil_genius): `admin_manage`

**Okta actions (6 actions):**
- All admin/evil_genius + department_match: `user_create`, `user_deactivate`, `policy_create`, `policy_delete`
- Special: `admin_manage` (no department_match), `direct_password_login` (vault_check condition)

**Finance actions (5 actions, SOD-relevant):**
- `create_purchase_order` (admin/evil_genius/editor), `approve_payment` (admin/evil_genius only)
- `view_reports` (all roles), `export_data` (admin/evil_genius/editor)
- `admin_manage` (admin/evil_genius)

---

## 4. PAM Data — Service Accounts

**File:** `src/data/iga-data.ts` → `SERVICE_ACCOUNTS[]`

Two non-human identities used in PAM scenarios. They are NOT evaluated through the normal policy engine — instead, the search engine includes them in subject search results when `context.include_service_accounts === true` by checking if the service account's `associatedApplications[]` includes the target resource.

| Service Account | Name | Roles | Credential Age | Vault Brokered | Associated Apps |
|-----------------|------|-------|----------------|----------------|-----------------|
| `ci-bot@acme-corp.iam.gserviceaccount.com` | CI/CD Pipeline Bot | admin | **387 days** (stale!) | **No** | github, aws-production, jira |
| `monitoring-svc@acme-corp.iam.gserviceaccount.com` | Monitoring Service | viewer | 120 days | Yes | aws-production, github |

**Why the CI bot has stale credentials:** At 387 days old, the CI bot's credentials exceed any reasonable rotation policy (typically 90-180 days). This is a common real-world finding — CI/CD service accounts are set up once and forgotten. The search results surface `credential_age_days: 387` so PAM tools can flag it for rotation.

**Why the CI bot is not vault-brokered:** This represents the real-world pattern where service accounts bypass PAM vaults entirely, using long-lived API keys or service account JSON files. The `vault_brokered: false` flag surfaces this gap.

---

## 5. PAM Data — Vault Enrollments

**File:** `src/data/iga-data.ts` → `VAULT_ENROLLMENTS[]`

Eight records mapping users to applications with their access method. This drives the "Vault Gap Analysis" scenario (Scenario 8).

| User | Application | Enrolled | Access Method | Implications |
|------|-------------|----------|---------------|-------------|
| Rick | github | Yes | `vault_brokered` | Secure — all access goes through PAM vault |
| Rick | aws-production | Yes | `vault_brokered` | Secure — vault-brokered |
| Rick | okta-admin | **No** | **`direct_password`** | **Risk** — Rick accesses Okta Admin with a direct password, bypassing the vault |
| Morty | github | Yes | `sso` | Secure — SSO federated access |
| Morty | salesforce | Yes | `sso` | Secure — SSO federated access |
| Summer | figma | **No** | **`direct_password`** | **Risk** — direct password access, no vault |
| Summer | salesforce | Yes | `sso` | Secure — SSO federated access |
| Jerry | figma | **No** | **`direct_password`** | **Risk** — direct password access, no vault |

**How `vault_check` condition works:** The `direct_password_login` action has a `vault_check` condition. The condition evaluator (`checkVaultBypass()`) returns `true` only if the user's access method is `direct_password`. This means the policy only permits the action for users who ARE bypassing the vault — the search then surfaces these users as findings.

**Three access methods explained:**
- `vault_brokered`: User authenticates through the PAM vault, which manages credential checkout/check-in, session recording, and automatic rotation
- `direct_password`: User has a direct username/password credential, unmanaged by the vault — highest risk
- `sso`: User authenticates through SSO federation (e.g., Okta SAML), lower risk since SSO provides centralized session control

---

## 6. PAM Data — Actions & Destructive Registry

**File:** `src/data/iga-data.ts` → `PAM_ACTIONS{}` + `DESTRUCTIVE_ACTIONS`

### PAM Actions by Application

App-specific action sets used by the search engine's `getActionsForResource()` function. When an action search targets one of these apps, only these actions (plus generic `can_*`/`should_*` actions) are evaluated.

| Application | Actions (count) | Details |
|------------|----------------|---------|
| `aws-production` | 11 | `iam_create_user`, `iam_delete_user`, `iam_attach_policy`, `ec2_terminate_instance`, `ec2_launch_instance`, `s3_delete_bucket`, `s3_read`, `s3_list`, `kms_disable_key`, `kms_create_key`, `rds_delete_cluster` |
| `github` | 6 | `admin_manage`, `repo_delete`, `repo_create`, `repo_push`, `org_manage_members`, `org_billing` |
| `okta-admin` | 6 | `admin_manage`, `user_create`, `user_deactivate`, `policy_create`, `policy_delete`, `direct_password_login` |
| `financial-tool` | 5 | `create_purchase_order`, `approve_payment`, `view_reports`, `export_data`, `admin_manage` |

### Destructive Actions (15 total)

Actions flagged as destructive in search result enrichment. When `jit_eligible: true` is in the request context, these get `jit_recommendation: "convert_to_jit"` in the response.

```
iam_create_user, iam_delete_user, iam_attach_policy,
ec2_terminate_instance, s3_delete_bucket, kms_disable_key, rds_delete_cluster,
repo_delete, org_manage_members, org_billing,
admin_manage, user_deactivate, policy_delete,
approve_payment
```

**Why `iam_create_user` is destructive:** Creating an IAM user can establish a persistent backdoor. In PAM, "destructive" means the action has irreversible or high-impact consequences, not just data deletion. Similarly, `approve_payment` is destructive because fraudulent payment approval can't be easily reversed.

**Why `ec2_launch_instance` is NOT destructive:** Launching instances is an operational action — it creates resources but doesn't destroy or compromise existing ones. It's allowed for editors, not just admins.

---

## 7. ISPM Data — Usage & Over-Provisioning

**File:** `src/data/iga-data.ts` → `USAGE_DATA[]`

Seven records tracking how users actually use their permissions. The `overProvisioningScore` is calculated as `(permitted - used) / permitted` — a score of 1.0 means the user uses NONE of their permissions.

| User | Application | Actions Used (90d) | Actions Never Used | Last Active | Total Permitted | OP Score | Interpretation |
|------|-------------|-------------------|-------------------|-------------|----------------|----------|----------------|
| Rick | github | 4 (`admin_manage`, `repo_create`, `repo_push`, `repo_delete`) | none | 2026-02-10 | 6 | 0.33 | Healthy — Rick actively uses most of his GitHub privileges |
| Rick | aws-production | 3 (`ec2_launch_instance`, `s3_read`, `s3_list`) | 8 (all IAM, KMS, RDS, ec2_terminate, s3_delete) | 2026-02-12 | 11 | **0.73** | **Over-provisioned** — Rick has 11 AWS permissions but only uses 3. The 8 unused include all destructive actions |
| Morty | salesforce | 1 (`can_read_todos`) | 2 (`can_create_todo`, `can_update_todo`) | 2026-01-20 | 6 | **0.83** | **Over-provisioned** — Morty reads Salesforce but never creates or updates |
| Morty | github | 1 (`repo_push`) | 2 (`repo_create`, `repo_delete`) | 2026-02-05 | 4 | **0.75** | **Over-provisioned** — Morty only pushes code, never creates/deletes repos |
| Summer | figma | 0 | 2 (`can_create_todo`, `can_update_todo`) | 2025-10-01 | 3 | **1.0** | **Completely dormant** — Summer hasn't used Figma in ~4 months |
| Jerry | figma | 0 | 1 (`can_read_todos`) | 2025-08-01 | 1 | **1.0** | **Completely dormant** — Jerry hasn't used Figma in ~6 months |
| Beth | salesforce | 0 | 2 (`can_read_todos`, `can_read_user`) | 2025-09-15 | 2 | **1.0** | **Completely dormant** — Beth hasn't used Salesforce in ~5 months |

**Over-provisioning score interpretation:**
- **0.0 – 0.3:** Healthy. User actively uses most permissions.
- **0.3 – 0.7:** Moderate risk. Some permissions could be right-sized.
- **0.7 – 0.9:** High risk. User has far more permissions than they use. Candidate for role right-sizing.
- **1.0:** Critical. User has permissions but uses NONE of them. Immediate candidate for access revocation or role downgrade.

**Why Rick's AWS OP score is 0.73:** Rick has admin access to all 11 AWS actions but only uses 3 operational ones (launch instances, read/list S3). He never uses destructive actions like `iam_delete_user` or `ec2_terminate_instance`. This is the classic "standing privilege" problem — an admin keeps destructive capabilities permanently even though they only need read/operational access day-to-day. The PAM recommendation is to convert these 8 unused destructive actions to JIT (just-in-time) access.

---

## 8. ITDR Data — Threat Indicators

**File:** `src/data/iga-data.ts` → `THREAT_INDICATORS[]`

Three active threat indicators representing ongoing security incidents. These are surfaced in search result enrichment when the PDP finds threat data for a user.

| User | Threat Type | Detected | Severity | Incident ID | Interpretation |
|------|------------|----------|----------|-------------|----------------|
| Morty | `credential_compromise` | 2026-02-12 14:30 UTC | **critical** | ITDR-2026-001 | Morty's credentials may be in attacker hands. All his sessions need immediate review. |
| Morty | `impossible_travel` | 2026-02-11 09:00 UTC | **high** | ITDR-2026-002 | Morty logged in from two geographically distant locations within an impossible timeframe. Confirms the credential compromise. |
| Summer | `anomalous_behavior` | 2026-02-10 16:00 UTC | medium | *(none)* | Summer's usage pattern deviates from normal. Lower severity — worth monitoring but not immediate containment. |

**How threats affect search results:**
- When searching for resources a user can access (Scenario 13), if the user has threat indicators AND `context.response_mode === "containment"`, each accessible resource gets `containment_action: "session_revoke_recommended"` and a `risk_level` based on app sensitivity.
- When searching for subjects with access to an app (Scenario 15), the `threat_indicators` array is included in each subject's properties — showing the ITDR team which peer users are already compromised.
- The `getActiveThreatIndicator()` function returns only `critical` or `high` severity threats. This means only Morty has "active" threats. Summer's `medium` severity threat is surfaced in enrichment but doesn't trigger the `threat_indicator` policy condition.

---

## 9. ITDR Data — Action Baselines

**File:** `src/data/iga-data.ts` → `ACTION_BASELINES{}`

Baseline action sets recorded at a known-good point in time. Used for privilege escalation detection (Scenario 14).

| User | Application | Baseline Actions | Interpretation |
|------|-------------|-----------------|----------------|
| Morty | aws-production | `s3_read`, `s3_list` | At baseline, Morty could only read and list S3 objects |
| Morty | github | `repo_push` | At baseline, Morty could only push to repos |
| Rick | aws-production | `ec2_launch_instance`, `s3_read`, `s3_list`, `ec2_terminate_instance` | At baseline, Rick had 4 AWS actions |
| Rick | github | `admin_manage`, `repo_create`, `repo_push`, `repo_delete` | At baseline, Rick had 4 GitHub actions |

**How escalation detection works:** The ITDR system sends the baseline as `context.baseline_actions`. The PDP evaluates ALL current permitted actions, then compares each against the baseline. Any action NOT in the baseline gets `escalation_detected: true`. If baseline_actions aren't provided but `context.itdr_analysis === "privilege_escalation_detection"`, the PDP uses the stored baselines from `ACTION_BASELINES`.

---

## 10. IGA Data — Certifications & Licenses

**File:** `src/data/iga-data.ts` → `CERTIFICATIONS[]` + `LICENSES[]`

### Certifications

| Cert ID | User | App | Status | Expires | Interpretation |
|---------|------|-----|--------|---------|----------------|
| cert-001 | Rick | Salesforce | `certified` | 2026-10-01 | Valid — Rick's access is certified |
| cert-002 | Morty | Salesforce | `certified` | 2026-10-01 | Valid — Morty's access is certified |
| cert-003 | Jerry | Salesforce | **`expired`** | 2025-01-01 | **Expired** — Jerry's certification lapsed over a year ago |

**How `certification_current` works:** The condition checks if a certification exists, has status `certified`, and hasn't expired. Jerry's expired certification means `should_retain_access` returns `false` for him.

### Licenses

| License ID | App | Vendor | Total Seats | Used | Cost/Seat | Threshold |
|-----------|-----|--------|-------------|------|-----------|-----------|
| figma-seat-42 | Figma | Figma Inc. | 50 | 45 | $45/mo | 20% |
| salesforce-seat-100 | Salesforce | Salesforce Inc. | 100 | 98 | $150/mo | 30% |

The `should_reclaim_license` action evaluates whether a specific license seat should be reclaimed based on inactivity and utilization thresholds.

---

## 11. Search Data — Todos, Licenses, Actions

**File:** `src/data/search-data.ts`

### Todos (6 records)

| ID | Title | Owner |
|----|-------|-------|
| todo-1 | Destroy the Galactic Federation | Rick |
| todo-2 | Do homework | Morty |
| todo-3 | Plan summer vacation | Summer |
| todo-4 | Horse surgery | Beth |
| todo-5 | Get a job | Jerry |
| todo-6 | Build portal gun v2 | Rick |

### Search Licenses (4 records)

Used by the license reclamation search. These exist separately from `LICENSES` in `iga-data.ts` because they represent seat-level records (the search iterates over them).

| ID | App | Cost/Seat | Last Active | Utilization |
|----|-----|-----------|-------------|-------------|
| figma-seat-42 | Figma | $45 | 2025-08-01 | 12% |
| salesforce-seat-100 | Salesforce | $150 | 2025-11-01 | 35% |
| github-seat-77 | GitHub | $21 | 2026-02-10 | 80% |
| jira-seat-55 | Jira | $14 | 2025-06-15 | 8% |

### Available Actions (34 total)

5 Todo actions + 4 IGA actions + 2 PAM generic + 11 AWS + 6 GitHub + 4 Okta + 4 Finance = 34 searchable actions (note: some overlap with PAM_ACTIONS per-app sets).

---

## 12. Decision Flow — How a Request Is Evaluated

```
evaluate(request)
  │
  ├─ Is action in IGA_ACTIONS? ("should_retain_access", "should_provision", "should_reclaim_license")
  │   └─ Yes → evaluateIGAAction() → returns enriched response with context.reason
  │
  ├─ resolveSubjectEmail(subject)
  │   └─ Try email lookup → Try IDP base64 lookup → return email or undefined
  │
  ├─ resolveRoles(subject)
  │   └─ Look up user → return user.roles[] (e.g., ["admin", "evil_genius"])
  │
  ├─ Find applicable policies: ALL_POLICIES.filter(p => p.action === request.action.name)
  │   └─ May match multiple policies (e.g., two policies for "can_update_todo")
  │
  └─ For each matching policy (first-match-wins):
      ├─ Check role: policy.allowedRoles.some(r => roles.includes(r))
      │   └─ If no role match → skip to next policy
      │
      ├─ Check conditions (if any):
      │   ├─ "ownership" → isOwner(email, resource) — checks resource.properties.ownerID
      │   ├─ "department_match" → user.department ∈ app.departments
      │   ├─ "certification_current" → cert exists + status=certified + not expired
      │   ├─ "inactivity_check" → resource.properties.last_active > threshold
      │   ├─ "vault_check" → user has direct_password access method
      │   ├─ "privilege_scope" → user.roles includes admin or evil_genius
      │   ├─ "standing_privilege" → always true (enrichment shows the risk)
      │   ├─ "over_provisioning" → always true (enrichment shows the score)
      │   ├─ "dormancy_check" → usage.lastActiveDate > threshold days ago
      │   ├─ "department_boundary" → user.department NOT in authorized_departments
      │   ├─ "threat_indicator" → active critical/high threat exists for user
      │   └─ "baseline_comparison" → always true (enrichment shows escalation)
      │
      └─ All conditions pass → return {decision: true} (+ optional context for non-Todo actions)
```

**Default deny:** If no matching policy permits the action, the engine returns `{decision: false}`.

**Search flow:** The search engine iterates over all users (or resources, or actions), calls `evaluate()` for each, and collects results where `decision === true`. Each result is then enriched with domain-specific metadata by the security domain evaluator.

---

## 13. User-Application Access Matrix

This matrix shows the result of `can_access` for each user × application combination. It's determined by the `policy-app-access` policy which requires `admin`/`evil_genius`/`editor` role AND `department_match`.

| | salesforce | github | figma | jira | financial-tool | aws-production | okta-admin |
|---|---|---|---|---|---|---|---|
| **Rick** (admin+evil_genius, Science) | ❌ (dept) | ✅ | ❌ (dept) | ✅ | ✅ | ✅ | ✅ |
| **Morty** (editor, Operations) | ✅ | ✅* | ❌ (dept) | ✅ | ❌ (dept) | ❌ (dept) | ✅ |
| **Summer** (editor, Marketing) | ✅ | ❌ (dept) | ✅ | ✅ | ❌ (dept) | ❌ (dept) | ❌ (dept) |
| **Beth** (viewer, Medical) | ❌ (role) | ❌ (role) | ❌ (role) | ❌ (role) | ❌ (role) | ❌ (role) | ❌ (role) |
| **Jerry** (viewer, HR) | ❌ (role) | ❌ (role) | ❌ (role) | ❌ (role) | ❌ (role) | ❌ (role) | ❌ (role) |

*`(dept)` = denied by department mismatch. `(role)` = denied by role (viewer not in allowedRoles for `can_access`).

**Rick doesn't get Salesforce:** Salesforce's departments are `[Sales, Marketing, Operations]`. Rick is in `Science` — no match. Even though Rick is an admin, the `department_match` condition still fails because the IGA evaluator checks the app's department list.

**Morty gets GitHub:** GitHub's departments include `Operations`, and Morty is in Operations. Combined with his `editor` role, he passes both checks.

---

## 14. Scenario Deep-Dives (All 16)

### IGA Scenarios

#### Scenario 1: Access Certification — Who has access to a SOX-scoped financial app?

**Endpoint:** `POST /access/v1/search/subject`
**Question:** "For our quarterly SOX review, who currently has `can_access` permission on the financial-tool?"

**What happens:**
1. Search engine iterates all 5 users
2. For each user, evaluates: `{subject: user, action: {name: "can_access"}, resource: {type: "application", id: "financial-tool", ...}}`
3. Policy `policy-app-access` requires `admin`/`evil_genius`/`editor` + `department_match`
4. Financial tool's departments: `[Finance, Science]`
5. Rick (admin, Science) → department matches, role matches → **permit**
6. Morty (editor, Operations) → department doesn't match → **deny**
7. Summer (editor, Marketing) → department doesn't match → **deny**
8. Beth (viewer, Medical) → role doesn't match → **deny**
9. Jerry (viewer, HR) → role doesn't match → **deny**

**Expected result:** Only Rick is returned.

**Enrichment:** Rick's result includes vault enrollment (for financial-tool, if any), usage data, threat indicators, and department. The `certification_campaign_id` in context is passthrough metadata for the calling system.

---

#### Scenario 2: Offboarding — What can a departing employee still access?

**Endpoint:** `POST /access/v1/search/resource`
**Question:** "Morty is leaving. What applications can he currently reach?"

**What happens:**
1. Search engine iterates all 7 applications (from `SEARCH_APPLICATIONS`)
2. For each app, evaluates: `{subject: {type: "user", id: "morty@the-citadel.com"}, action: {name: "can_access"}, resource: app}`
3. Using the access matrix above, Morty gets: salesforce, github, jira, okta-admin

**Expected result:** 4 applications with enriched properties (name, category, sensitivity, compliance_scope).

**Why this matters for offboarding:** The search result is the deprovisioning checklist. The HRIS system triggers offboarding → the IGA platform queries this endpoint → each returned application is a system where Morty's access needs to be revoked. Without this, orphaned accounts persist (a top SOC2 finding).

---

#### Scenario 3: SOD Violation Detection — What conflicting actions does a user hold?

**Endpoint:** `POST /access/v1/search/action`
**Question:** "Does Rick hold both `create_purchase_order` and `approve_payment` on the financial tool? That's a SOD violation."

**What happens:**
1. Search engine uses `getActionsForResource("financial-tool")` → returns 5 finance-specific actions + generic `can_*`/`should_*` actions
2. For each action, evaluates against Rick
3. Rick (admin, Science) with financial-tool (departments: Finance, Science) → department matches
4. `create_purchase_order` requires admin/evil_genius/editor → Rick passes → **permit**
5. `approve_payment` requires admin/evil_genius → Rick passes → **permit**
6. Both are in `conflicting_action_pairs: [["create_purchase_order", "approve_payment"]]`

**Enrichment:** Both actions get `sod_relevant: true` and `sod_conflict_pair: ["create_purchase_order", "approve_payment"]`. The calling SOD engine can immediately flag this as a violation — Rick can both create and approve payments.

---

#### Scenario 4: License Reclamation — Whose licenses should be reclaimed?

**Endpoint:** `POST /access/v1/search/subject`
**Question:** "Who should lose their Figma license seat (figma-seat-42)?"

**What happens:**
1. The resource is a license (type: "license"), not an application
2. `should_reclaim_license` is an IGA action — intercepted by `evaluateIGAAction()`
3. For each user, the evaluator checks `resource.properties.last_active` against `context.inactivity_threshold_days`
4. The figma-seat-42 has `last_active: "2025-08-01"` — that's ~6 months ago
5. With a 90-day threshold, this is inactive → `decision: true` for all evaluated users

**Note:** Since `should_reclaim_license` is intercepted by the IGA evaluator (which uses resource properties, not user-specific data), the search returns users who "match the reclamation criteria" — effectively all users with any role pass the policy (since `policy-reclaim-license` allows all roles).

---

### PAM Scenarios

#### Scenario 5: Privileged Account Discovery — Who has admin access to GitHub?

**Endpoint:** `POST /access/v1/search/subject`
**Question:** "Who has `admin_manage` access to GitHub? Include service accounts."

**What happens:**
1. `admin_manage` policy requires `admin`/`evil_genius` role (no department_match for this action)
2. Rick (admin + evil_genius) → **permit**
3. Morty (editor) → role doesn't match → **deny**
4. Others → all denied
5. `context.include_service_accounts === true` triggers service account inclusion
6. CI bot has `github` in `associatedApplications` → **included**
7. Monitoring service has `github` in `associatedApplications` → **included**

**Expected result:** Rick + 2 service accounts

**Enrichment for Rick:** `vault_brokered: true` (GitHub), `access_method: "vault_brokered"`, `over_provisioning_score: 0.33`, `days_since_active: ~3`, `dormant: false`, `department: "Science"`

**Enrichment for CI bot:** `credential_age_days: 387` (stale!), `vault_brokered: false` (unmanaged!), `associated_applications: [github, aws-production, jira]`

---

#### Scenario 6: Blast Radius Analysis — What can a compromised identity reach?

**Endpoint:** `POST /access/v1/search/resource`
**Question:** "Rick's credentials may be compromised. What's the blast radius?"

**What happens:**
1. Evaluates Rick's `can_access` against all 7 applications
2. From the access matrix: Rick gets github, jira, financial-tool, aws-production, okta-admin (5 apps)
3. `context.analysis_type === "blast_radius"` triggers containment enrichment IF Rick has threat indicators

**Enrichment:** Each accessible resource gets app metadata (name, category, sensitivity, compliance_scope, environment). If Rick had active threats, they'd also get `containment_action` and `risk_level`.

---

#### Scenario 7: Standing Privilege Elimination — What destructive actions does this admin hold?

**Endpoint:** `POST /access/v1/search/action`
**Question:** "What permanent destructive actions does Rick hold on AWS Production?"

**What happens:**
1. `getActionsForResource("aws-production")` → 11 AWS-specific actions + generic actions
2. Evaluates each against Rick (admin, Science) with aws-production (departments: Science, Engineering)
3. Rick passes all admin-level actions because he has admin role + Science department matches
4. `context.jit_eligible === true` activates JIT recommendations

**Enrichment per action:**
- Destructive actions (e.g., `iam_delete_user`): `{destructive: true, jit_recommendation: "convert_to_jit", used_last_90d: false, never_used: true}`
- Non-destructive actions (e.g., `s3_read`): `{used_last_90d: true, never_used: false}`

**Interpretation:** Rick has 11 AWS permissions. Usage data shows he only uses 3 (ec2_launch_instance, s3_read, s3_list). The 8 unused destructive actions should be converted from standing (permanent) privileges to JIT access requiring approval.

---

#### Scenario 8: Vault Gap Analysis — Who bypasses the PAM vault?

**Endpoint:** `POST /access/v1/search/subject`
**Question:** "Who has `direct_password_login` access to the Okta Admin Console?"

**What happens:**
1. `direct_password_login` policy allows all roles but has `vault_check` condition
2. `checkVaultBypass()` checks each user's vault enrollment for okta-admin
3. Rick → enrolled: false, accessMethod: "direct_password" → condition returns true → **permit**
4. Morty → no enrollment record for okta-admin → condition returns true (no record = potential direct access) → **permit** (if role + dept match)
5. Morty (editor, Operations) with okta-admin (departments: Science, Operations) → passes if dept matches

**Note:** The vault_check returns `true` for users with `direct_password` OR no enrollment record at all (absence of evidence = potential risk). This is the conservative approach — "we can't prove they use the vault, so flag them."

---

### ISPM Scenarios

#### Scenario 9: Over-Provisioned Account Detection — Permitted vs. actual usage?

**Endpoint:** `POST /access/v1/search/action`
**Question:** "What actions does Morty have on Salesforce, and which does he actually use?"

**What happens:**
1. Since salesforce has no entry in `PAM_ACTIONS`, `getActionsForResource` returns all 34 `AVAILABLE_ACTIONS`
2. Each action evaluated against Morty + Salesforce (Morty: editor, Operations; Salesforce departments: Sales, Marketing, Operations)
3. The policy engine permits actions where Morty has the right role AND department matches

**Enrichment:** Each permitted action gets usage flags from `USAGE_DATA`:
- `can_read_todos`: `{used_last_90d: true, never_used: false}` — Morty uses this
- `can_create_todo`: `{used_last_90d: false, never_used: true}` — Morty never uses this
- `can_update_todo`: `{used_last_90d: false, never_used: true}` — Morty never uses this

**Interpretation:** Morty's over-provisioning score for Salesforce is 0.83 — he uses 1 out of 6 permissions. Recommendation: downgrade Morty from editor to viewer on Salesforce.

---

#### Scenario 10: Dormant Privileged Access — Who has admin access but never uses it?

**Endpoint:** `POST /access/v1/search/subject`
**Question:** "Who has `admin_manage` access to GitHub but is dormant?"

**What happens:**
1. `admin_manage` policy allows admin/evil_genius only
2. Rick passes → **permit** (with usage enrichment showing last active 3 days ago, not dormant)
3. Others denied by role check

**Enrichment for Rick:** `{days_since_active: 3, dormant: false, over_provisioning_score: 0.33}`

**If the dormancy threshold were set very low (e.g., 1 day):** Rick would show `dormant: true` if he hadn't used GitHub today. The threshold is configurable via `context.dormancy_threshold_days`.

---

#### Scenario 11: Identity Attack Surface Mapping — Blast radius of an identity?

**Endpoint:** `POST /access/v1/search/resource`
**Question:** "If Rick is compromised, what's his total attack surface across all apps?"

**What happens:**
1. Rick's `can_access` evaluated against all 7 apps
2. Returns: github, jira, financial-tool, aws-production, okta-admin (5 apps)
3. `context.ispm_analysis === "attack_surface_mapping"` triggers risk contribution enrichment

**Enrichment per app:** `{identity_risk_contribution: "high" or "medium", over_provisioning_score: <score>}`
- GitHub (critical) → `identity_risk_contribution: "high"`
- Financial-tool (critical) → `identity_risk_contribution: "high"`
- AWS Production (critical) → `identity_risk_contribution: "high"`
- Okta Admin (critical) → `identity_risk_contribution: "high"`
- Jira (medium) → `identity_risk_contribution: "medium"`

**Interpretation:** Rick has access to 5 applications, 4 of which are critical sensitivity. His identity is a high-value target. If compromised, an attacker reaches SOX systems (financial-tool, AWS), the identity provider (Okta Admin), and the code repository (GitHub) in a single hop.

---

#### Scenario 12: Misconfigured Permission Detection — Department boundary violations?

**Endpoint:** `POST /access/v1/search/subject`
**Question:** "Who has access to Figma but is NOT in Marketing or Design?"

**What happens:**
1. Figma's `authorized_departments` from the request: `["Marketing", "Design"]`
2. The `can_access` policy requires editor+ role AND department_match
3. But the question is inverted — we want to find people whose department does NOT match. This is handled by the `department_boundary` condition in the security domain evaluator, but for `can_access` the standard `department_match` condition in the IGA evaluator controls access.
4. Summer (editor, Marketing) → Marketing matches Figma's departments `[Marketing, Design]` → **permit** — Summer's access is correctly configured
5. Rick (admin, Science) → Science not in `[Marketing, Design]` → department_match fails → **deny**

**Enrichment:** Each returned subject includes `department` so the ISPM tool can flag non-matching departments. Summer (Marketing) matches → correctly configured. If the Figma app had a broader department list that admitted someone from Science, their result would show department: "Science" as a misconfiguration finding.

---

### ITDR Scenarios

#### Scenario 13: Compromised Credential Response — What can Morty access RIGHT NOW?

**Endpoint:** `POST /access/v1/search/resource`
**Question:** "Morty's credentials are compromised (ITDR-2026-001). What can he reach? We need containment targets."

**What happens:**
1. Morty's `can_access` evaluated against all 7 apps
2. Morty (editor, Operations) passes for: salesforce, github, jira, okta-admin (4 apps)
3. `context.response_mode === "containment"` activates containment enrichment
4. Morty HAS threat indicators (credential_compromise + impossible_travel)

**Enrichment per app:**
- Salesforce: `{containment_action: "session_revoke_recommended", risk_level: "high"}` (sensitivity: high)
- GitHub: `{containment_action: "session_revoke_recommended", risk_level: "critical"}` (sensitivity: critical)
- Jira: `{containment_action: "session_revoke_recommended", risk_level: "high"}` (sensitivity: medium → risk: high)
- Okta Admin: `{containment_action: "session_revoke_recommended", risk_level: "critical"}` (sensitivity: critical)

**Interpretation:** The ITDR team gets an instant containment list. Priority order by risk_level: GitHub and Okta Admin (critical) first, then Salesforce and Jira (high). Each needs session revocation + forced re-authentication.

---

#### Scenario 14: Privilege Escalation Detection — What new actions did Rick gain?

**Endpoint:** `POST /access/v1/search/action`
**Question:** "Rick's AWS baseline was 4 actions. What does he have now? Any new ones = escalation."

**What happens:**
1. Rick's actions on aws-production evaluated (11 AWS-specific + generic)
2. Rick passes all admin-level actions
3. `context.baseline_actions: ["ec2_launch_instance", "s3_read", "s3_list", "ec2_terminate_instance"]`
4. Each returned action checked against baseline

**Enrichment examples:**
- `ec2_launch_instance`: `{in_baseline: true}` — expected
- `iam_create_user`: `{in_baseline: false, escalation_detected: true}` — **NEW privilege!**
- `iam_delete_user`: `{in_baseline: false, escalation_detected: true}` — **NEW privilege!**
- `s3_delete_bucket`: `{in_baseline: false, escalation_detected: true}` — **NEW privilege!**

**Interpretation:** Rick gained 7 new actions since the baseline (all the IAM, KMS, RDS, and s3_delete actions). These are all destructive. This could indicate privilege escalation via role change, policy modification, or misconfiguration. The ITDR team investigates who granted these and whether it's legitimate.

---

#### Scenario 15: Lateral Movement Mapping — Who else has equivalent access?

**Endpoint:** `POST /access/v1/search/subject`
**Question:** "Morty's account is compromised. Who else can reach Salesforce? They're lateral movement targets."

**What happens:**
1. `can_access` on salesforce evaluated for all users
2. Salesforce departments: `[Sales, Marketing, Operations]`
3. Rick (Science) → department doesn't match → **deny**
4. Morty (Operations) → **permit**
5. Summer (Marketing) → **permit**
6. Beth (viewer) → role denied
7. Jerry (viewer) → role denied

**Expected result:** Morty + Summer

**Enrichment:**
- Morty: `{threat_indicators: [{type: "credential_compromise", severity: "critical", incident_id: "ITDR-2026-001"}, {type: "impossible_travel", severity: "high", incident_id: "ITDR-2026-002"}], department: "Operations"}`
- Summer: `{threat_indicators: [{type: "anomalous_behavior", severity: "medium"}], department: "Marketing"}`

**Interpretation:** Both Morty and Summer have Salesforce access. Morty is already compromised (critical threat). Summer has anomalous behavior (medium). The ITDR team should apply enhanced monitoring to Summer and investigate whether the attacker has already moved laterally from Morty's account to Summer's.

---

#### Scenario 16: Shadow Admin Detection — Undisclosed admins?

**Endpoint:** `POST /access/v1/search/subject`
**Question:** "Rick is the only designated admin for GitHub repo_delete. Is anyone else doing it?"

**What happens:**
1. `repo_delete` policy requires admin/evil_genius + department_match
2. Rick (admin + evil_genius, Science) → github departments include Science → **permit**
3. No one else has admin/evil_genius role → all denied

**Expected result:** Only Rick

**Enrichment:** `{is_expected_admin: true}` (Rick is in the `expected_admin_list`)

**If another user had gained repo_delete access:** They'd appear in results with `{is_expected_admin: false, shadow_admin: true}` — flagging them as a shadow admin who gained destructive capabilities through misconfiguration or role drift.

---

## Appendix: Enrichment Reference

### Subject Search Enrichment (applied to every result in `/search/subject`)

| Field | Source | When Added | Example |
|-------|--------|------------|---------|
| `vault_brokered` | Vault enrollment data | Always (if enrollment exists) | `true` |
| `access_method` | Vault enrollment data | Always (if enrollment exists) | `"vault_brokered"`, `"direct_password"`, `"sso"` |
| `over_provisioning_score` | Usage data | Always (if usage data exists) | `0.73` |
| `actions_used_last_90d` | Usage data | Always (if usage data exists) | `4` |
| `total_permitted_actions` | Usage data | Always (if usage data exists) | `6` |
| `days_since_active` | Usage data | Always (if last active date exists) | `3` |
| `dormant` | Usage data + context threshold | Always (if last active date exists) | `false` |
| `threat_indicators` | Threat indicator data | When user has threat indicators | `[{type: "credential_compromise", severity: "critical"}]` |
| `department` | User directory | Always (if user has department) | `"Science"` |
| `is_expected_admin` | Request context | When `expected_admin_list` provided | `true` |
| `shadow_admin` | Request context | When user NOT in expected admin list | `true` |

### Resource Search Enrichment (applied to every result in `/search/resource`)

| Field | Source | When Added | Example |
|-------|--------|------------|---------|
| `name` | Application catalog | Always (if app found) | `"GitHub"` |
| `category` | Application catalog | Always (if app found) | `"Development"` |
| `sensitivity` | Application catalog | Always | `"critical"` |
| `compliance_scope` | Application catalog | When app has compliance scope | `["SOC2"]` |
| `environment` | Application catalog | When app has environment | `"production"` |
| `containment_action` | Threat indicators + context | When user has threats AND `response_mode: "containment"` or `analysis_type: "blast_radius"` | `"session_revoke_recommended"` |
| `risk_level` | App sensitivity | Same conditions as containment_action | `"critical"` or `"high"` |
| `identity_risk_contribution` | App sensitivity | When `ispm_analysis: "attack_surface_mapping"` | `"high"` or `"medium"` |
| `over_provisioning_score` | Usage data | When `ispm_analysis: "attack_surface_mapping"` | `0.73` |

### Action Search Enrichment (applied to every result in `/search/action`)

| Field | Source | When Added | Example |
|-------|--------|------------|---------|
| `destructive` | Destructive actions registry | When action is in DESTRUCTIVE_ACTIONS set | `true` |
| `jit_recommendation` | Request context | When `destructive: true` AND `jit_eligible: true` in context | `"convert_to_jit"` |
| `used_last_90d` | Usage data | Always (if usage data exists) | `true` |
| `never_used` | Usage data | Always (if usage data exists) | `true` |
| `in_baseline` | Baseline data / context | When `baseline_actions` in context OR `itdr_analysis: "privilege_escalation_detection"` | `true` |
| `escalation_detected` | Baseline comparison | When action NOT in baseline | `true` |
| `sod_relevant` | Request context | When `sod_check: true` AND action is in a conflicting pair | `true` |
| `sod_conflict_pair` | Request context | Same as sod_relevant | `["create_purchase_order", "approve_payment"]` |
