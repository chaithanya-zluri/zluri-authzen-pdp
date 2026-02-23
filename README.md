# Zluri AuthZEN PDP

An [OpenID AuthZEN](https://openid.github.io/authzen/) compliant Policy Decision Point (PDP) built by Zluri, demonstrating how an IGA (Identity Governance & Administration) platform maps to the AuthZEN Access Evaluation API.

## What is this?

This is a standalone AuthZEN PDP implementation that:

1. **Passes the AuthZEN interop test harness** — all 35 single evaluation and 3 batch evaluation test cases using the Rick & Morty Todo scenario
2. **Demonstrates IGA-specific authorization** — access certification, provisioning decisions, and SaaS license optimization through the same standard API
3. **Implements the full AuthZEN API surface** — single evaluation, batch evaluations, search APIs, and discovery
4. **Showcases PAM, ISPM, and ITDR scenarios** — privileged access management, identity security posture, and identity threat detection via the `/search` endpoints with enriched result metadata

## Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/access/v1/evaluation` | POST | Single access evaluation (REQUIRED) |
| `/access/v1/evaluations` | POST | Batch access evaluations |
| `/access/v1/search/subject` | POST | Find authorized subjects |
| `/access/v1/search/resource` | POST | Find accessible resources |
| `/access/v1/search/action` | POST | Find permitted actions |
| `/.well-known/authzen-configuration` | GET | PDP discovery |
| `/health` | GET | Health check |

## Quick Start

```bash
# Install dependencies
npm install

# Start the PDP server (development)
npm run dev

# Run the interop test harness
npm test
```

The server starts on port 8080 by default.

## Running Tests

```bash
# Start the server first
npm run dev &

# Run all interop tests
npx ts-node test/runner.ts http://localhost:8080

# Markdown output
npx ts-node test/runner.ts http://localhost:8080 markdown
```

## Docker

```bash
docker build -t zluri-authzen-pdp .
docker run -p 8080:8080 zluri-authzen-pdp
```

## IGA-Specific Scenarios

Beyond the standard Todo interop tests, this PDP demonstrates IGA-specific authorization:

### Access Certification (`should_retain_access`)

Should a user retain access to an application during a quarterly review?

```bash
curl -X POST http://localhost:8080/access/v1/evaluation \
  -H "Content-Type: application/json" \
  -d '{
    "subject": {"type": "user", "id": "morty@the-citadel.com"},
    "action": {"name": "should_retain_access"},
    "resource": {"type": "application", "id": "salesforce",
      "properties": {"last_used": "2026-01-15T00:00:00Z"}}
  }'
# -> {"decision":true,"context":{"reason":"Used 28 days ago...","recommendation":"certify"}}
```

### Provisioning Decision (`should_provision`)

Should a user be auto-provisioned access to an application?

```bash
curl -X POST http://localhost:8080/access/v1/evaluation \
  -H "Content-Type: application/json" \
  -d '{
    "subject": {"type": "user", "id": "morty@the-citadel.com"},
    "action": {"name": "should_provision"},
    "resource": {"type": "application", "id": "github"}
  }'
# -> {"decision":true,"context":{"reason":"Department 'Operations' policy auto-approves..."}}
```

### License Reclamation (`should_reclaim_license`)

Should an inactive user's SaaS license be reclaimed?

```bash
curl -X POST http://localhost:8080/access/v1/evaluation \
  -H "Content-Type: application/json" \
  -d '{
    "subject": {"type": "user", "id": "jerry@the-smiths.com"},
    "action": {"name": "should_reclaim_license"},
    "resource": {"type": "license", "id": "figma-seat-42",
      "properties": {"last_active": "2025-03-01", "utilization_percent": 5, "cost_per_seat": 45}},
    "context": {"inactivity_threshold_days": 90}
  }'
# -> {"decision":true,"context":{"reason":"Inactive for 348 days...","potential_savings":"$45/month"}}
```

---

## Search API Scenarios (IGA / PAM / ISPM / ITDR)

The `/search` endpoints are the real differentiator. They answer the hardest questions across four security domains by evaluating every subject, resource, or action against the policy engine and returning enriched metadata.

### IGA (Identity Governance & Administration)

#### 1. Access Certification — Who has access to a SOX-scoped financial app?

```bash
curl -X POST http://localhost:8080/access/v1/search/subject \
  -H "Content-Type: application/json" \
  -d '{
    "action": {"name": "can_access"},
    "resource": {"type": "application", "id": "financial-tool",
      "properties": {"compliance_scope": ["SOX"]}},
    "context": {"certification_campaign_id": "Q1-2026-SOX-REVIEW"}
  }'
# Returns all users whose department matches the financial tool's allowed departments
```

#### 2. Offboarding — What can a departing employee still access?

```bash
curl -X POST http://localhost:8080/access/v1/search/resource \
  -H "Content-Type: application/json" \
  -d '{
    "subject": {"type": "user", "id": "morty@the-citadel.com",
      "properties": {"employment_status": "terminating"}},
    "action": {"name": "can_access"},
    "resource": {"type": "application"},
    "context": {"lifecycle_event": "offboarding"}
  }'
# Returns every application the user can reach, with sensitivity and compliance metadata
```

#### 3. SOD Violation Detection — What conflicting actions does a user hold?

```bash
curl -X POST http://localhost:8080/access/v1/search/action \
  -H "Content-Type: application/json" \
  -d '{
    "subject": {"type": "user", "id": "rick@the-citadel.com"},
    "resource": {"type": "application", "id": "financial-tool"},
    "context": {
      "sod_check": true,
      "conflicting_action_pairs": [["create_purchase_order", "approve_payment"]]
    }
  }'
# Returns all permitted actions; conflicting pairs flagged with sod_relevant: true
```

#### 4. License Reclamation Search — Whose licenses should be reclaimed?

```bash
curl -X POST http://localhost:8080/access/v1/search/subject \
  -H "Content-Type: application/json" \
  -d '{
    "action": {"name": "should_reclaim_license"},
    "resource": {"type": "license", "id": "figma-seat-42",
      "properties": {"last_active": "2025-08-01", "utilization_percent": 12, "cost_per_seat": 45}},
    "context": {"inactivity_threshold_days": 90}
  }'
# Returns all users who match the reclamation criteria
```

### PAM (Privileged Access Management)

#### 5. Privileged Account Discovery — Who has admin access to GitHub?

```bash
curl -X POST http://localhost:8080/access/v1/search/subject \
  -H "Content-Type: application/json" \
  -d '{
    "action": {"name": "admin_manage"},
    "resource": {"type": "application", "id": "github",
      "properties": {"sensitivity": "critical"}},
    "context": {"privilege_scope": "administrative", "include_service_accounts": true}
  }'
# Returns privileged users AND service accounts with credential age, vault enrollment status
```

#### 6. Blast Radius Analysis — What can a compromised identity reach?

```bash
curl -X POST http://localhost:8080/access/v1/search/resource \
  -H "Content-Type: application/json" \
  -d '{
    "subject": {"type": "user", "id": "rick@the-citadel.com"},
    "action": {"name": "can_access"},
    "resource": {"type": "application"},
    "context": {"pam_incident_id": "PAM-INC-0042", "analysis_type": "blast_radius"}
  }'
# Returns every app the identity can reach with sensitivity, compliance scope, environment
```

#### 7. Standing Privilege Elimination — What destructive actions does this admin hold?

```bash
curl -X POST http://localhost:8080/access/v1/search/action \
  -H "Content-Type: application/json" \
  -d '{
    "subject": {"type": "user", "id": "rick@the-citadel.com"},
    "resource": {"type": "application", "id": "aws-production",
      "properties": {"environment": "production"}},
    "context": {"pam_assessment": "standing_privilege_review", "jit_eligible": true}
  }'
# Returns all actions; destructive ones flagged with jit_recommendation: "convert_to_jit"
# and used_last_90d / never_used usage data
```

#### 8. Vault Gap Analysis — Who bypasses the PAM vault?

```bash
curl -X POST http://localhost:8080/access/v1/search/subject \
  -H "Content-Type: application/json" \
  -d '{
    "action": {"name": "direct_password_login"},
    "resource": {"type": "application", "id": "okta-admin",
      "properties": {"admin_console": true}},
    "context": {"exclude_vault_brokered": true}
  }'
# Returns users with direct password access instead of vault-brokered sessions
```

### ISPM (Identity Security Posture Management)

#### 9. Over-Provisioned Account Detection — Permitted vs. actual usage?

```bash
curl -X POST http://localhost:8080/access/v1/search/action \
  -H "Content-Type: application/json" \
  -d '{
    "subject": {"type": "user", "id": "morty@the-citadel.com"},
    "resource": {"type": "application", "id": "salesforce"},
    "context": {"ispm_analysis": "over_provisioning_check"}
  }'
# Returns all permitted actions with used_last_90d and never_used flags
# Over-provisioning score: (permitted - used) / permitted
```

#### 10. Dormant Privileged Access — Who has admin access but never uses it?

```bash
curl -X POST http://localhost:8080/access/v1/search/subject \
  -H "Content-Type: application/json" \
  -d '{
    "action": {"name": "admin_manage"},
    "resource": {"type": "application", "id": "github"},
    "context": {"ispm_analysis": "dormant_privilege_detection", "dormancy_threshold_days": 60}
  }'
# Returns privileged users with days_since_active, dormant flag, over_provisioning_score
```

#### 11. Identity Attack Surface Mapping — What is the blast radius of this identity?

```bash
curl -X POST http://localhost:8080/access/v1/search/resource \
  -H "Content-Type: application/json" \
  -d '{
    "subject": {"type": "user", "id": "rick@the-citadel.com"},
    "action": {"name": "can_access"},
    "resource": {"type": "application"},
    "context": {"ispm_analysis": "attack_surface_mapping"}
  }'
# Returns all reachable apps with identity_risk_contribution and over_provisioning_score
```

#### 12. Misconfigured Permission Detection — Who violates department boundaries?

```bash
curl -X POST http://localhost:8080/access/v1/search/subject \
  -H "Content-Type: application/json" \
  -d '{
    "action": {"name": "can_access"},
    "resource": {"type": "application", "id": "figma",
      "properties": {"authorized_departments": ["Marketing", "Design"]}},
    "context": {"ispm_analysis": "misconfigured_permissions", "flag_department_violations": true}
  }'
# Any subject from a non-authorized department = misconfigured permission
```

### ITDR (Identity Threat Detection & Response)

#### 13. Compromised Credential Response — What can this compromised user access RIGHT NOW?

```bash
curl -X POST http://localhost:8080/access/v1/search/resource \
  -H "Content-Type: application/json" \
  -d '{
    "subject": {"type": "user", "id": "morty@the-citadel.com",
      "properties": {"threat_indicator": "credential_compromise"}},
    "action": {"name": "can_access"},
    "resource": {"type": "application"},
    "context": {"itdr_incident_id": "ITDR-2026-001", "response_mode": "containment"}
  }'
# Returns all accessible apps with containment_action: "session_revoke_recommended"
# and risk_level based on app sensitivity
```

#### 14. Privilege Escalation Detection — What new actions did this user gain?

```bash
curl -X POST http://localhost:8080/access/v1/search/action \
  -H "Content-Type: application/json" \
  -d '{
    "subject": {"type": "user", "id": "rick@the-citadel.com"},
    "resource": {"type": "application", "id": "aws-production"},
    "context": {
      "itdr_analysis": "privilege_escalation_detection",
      "baseline_actions": ["ec2_launch_instance", "s3_read", "s3_list", "ec2_terminate_instance"],
      "baseline_timestamp": "2026-01-01T00:00:00Z"
    }
  }'
# Returns all current actions; any NOT in baseline marked escalation_detected: true
```

#### 15. Lateral Movement Mapping — Who else has equivalent access?

```bash
curl -X POST http://localhost:8080/access/v1/search/subject \
  -H "Content-Type: application/json" \
  -d '{
    "action": {"name": "can_access"},
    "resource": {"type": "application", "id": "salesforce"},
    "context": {
      "itdr_incident_id": "ITDR-2026-002",
      "threat_type": "impossible_travel",
      "compromised_user": "morty@the-citadel.com",
      "analysis_purpose": "lateral_movement_mapping"
    }
  }'
# Returns all peer users with equivalent access = potential lateral movement targets
# Includes threat_indicators for already-compromised identities
```

#### 16. Shadow Admin Detection — Who has admin-level actions without being a designated admin?

```bash
curl -X POST http://localhost:8080/access/v1/search/subject \
  -H "Content-Type: application/json" \
  -d '{
    "action": {"name": "repo_delete"},
    "resource": {"type": "application", "id": "github"},
    "context": {
      "itdr_analysis": "shadow_admin_detection",
      "expected_admin_list": ["rick@the-citadel.com"]
    }
  }'
# Anyone NOT in expected_admin_list = shadow admin (shadow_admin: true)
```

---

## Search Result Enrichment

Every search result is automatically enriched with domain-specific metadata depending on the context provided in the request:

| Context Key | Enrichment Added |
|-------------|-----------------|
| `include_service_accounts: true` | Service accounts included in subject search with credential age, vault status |
| `sod_check` + `conflicting_action_pairs` | Conflicting actions flagged with `sod_relevant` and `sod_conflict_pair` |
| `jit_eligible: true` | Destructive actions get `jit_recommendation: "convert_to_jit"` |
| `response_mode: "containment"` | Resources get `containment_action` and `risk_level` |
| `analysis_type: "blast_radius"` | Resources get containment recommendations |
| `ispm_analysis: "attack_surface_mapping"` | Resources get `identity_risk_contribution` score |
| `ispm_analysis: "over_provisioning_check"` | Actions get `used_last_90d` and `never_used` flags |
| `dormancy_threshold_days` | Subjects get `dormant` flag and `days_since_active` |
| `expected_admin_list` | Subjects get `shadow_admin` flag if not in expected list |
| `baseline_actions` | Actions get `escalation_detected` if not in baseline |

## Architecture

```
Request -> Auth Middleware -> Policy Engine -> Response
                                |
                                +-- Role Resolver (identity -> roles)
                                +-- Ownership Evaluator (resource.properties.ownerID)
                                +-- IGA Policy Evaluator (certification, provisioning, license)
                                +-- Security Domain Evaluator (PAM, ISPM, ITDR conditions)
                                |
                         Search Engine
                                +-- Subject Search (+ service account discovery)
                                +-- Resource Search (+ blast radius enrichment)
                                +-- Action Search (+ SOD/JIT/escalation enrichment)
```

The PDP maps Zluri IGA concepts to AuthZEN primitives:

| Zluri Concept | AuthZEN Primitive |
|---------------|-------------------|
| User/Employee | `subject` (type: "user") |
| Service Account | `subject` (type: "service_account") |
| SaaS Application | `resource` (type: "application") |
| License Seat | `resource` (type: "license") |
| Role | `subject.properties.roles[]` |
| Access Review | `action: "should_retain_access"` |
| Provisioning | `action: "should_provision"` |
| Admin Manage | `action: "admin_manage"` |
| Destructive Actions | `action: "ec2_terminate_instance"`, `"s3_delete_bucket"`, etc. |
| Compliance Scope | `resource.properties.compliance_scope` |
| Threat Indicator | Enriched in search results via `context` |

## Data Model

All data is in-memory for demo purposes. In production, the data layer would integrate with Zluri's APIs.

| Data | File | Contents |
|------|------|----------|
| Users | `src/data/users.ts` | 5 Rick & Morty characters with roles, departments, IDP identities |
| Policies | `src/data/policies.ts` | 7 Todo + 4 IGA + 26 PAM policies |
| Applications | `src/data/iga-data.ts` | 7 apps (Salesforce, GitHub, Figma, Jira, Financial Tool, AWS, Okta) |
| Service Accounts | `src/data/iga-data.ts` | 2 service accounts with credential age and vault status |
| Vault Enrollments | `src/data/iga-data.ts` | 8 enrollment records (vault_brokered, direct_password, sso) |
| Usage Data | `src/data/iga-data.ts` | 7 usage records with over-provisioning scores |
| Threat Indicators | `src/data/iga-data.ts` | 3 indicators (credential_compromise, impossible_travel, anomalous_behavior) |
| Licenses | `src/data/iga-data.ts` | 4 license records for reclamation scenarios |
| Search Records | `src/data/search-data.ts` | 6 todos, 7 apps, 4 licenses, 34 actions |

## Demo Dataset & Data Assumptions

All data is hardcoded in-memory for interop demo purposes. Below is a detailed breakdown of every data element and the design rationale behind each.

### Users & Identity Directory

Five Rick & Morty characters serve as the identity directory. Each user has a **role** (for policy matching) and a **department** (for application access via the `department_match` condition).

| User | Email | Roles | Department |
|------|-------|-------|------------|
| Rick Sanchez | `rick@the-citadel.com` | `admin`, `evil_genius` | Science |
| Morty Smith | `morty@the-citadel.com` | `editor` | Operations |
| Summer Smith | `summer@the-smiths.com` | `editor` | Marketing |
| Beth Smith | `beth@the-smiths.com` | `viewer` | Medical |
| Jerry Smith | `jerry@the-smiths.com` | `viewer` | HR |

**Identity resolution:** The interop test harness sends `subject.id` as a **base64-encoded IDP identity string**, not an email. The identity resolver tries email lookup first, then falls back to the base64 IDP identity map. Both resolve to the same user object.

**Why Rick has two roles:** The interop tests require Rick to update *any* todo (which uses the `evil_genius` role with no ownership check) AND delete *any* todo (which uses the `admin` role). Two separate policies handle these capabilities.

### Applications (7 total)

| App ID | Name | Category | Departments Allowed | Sensitivity | Compliance | Environment |
|--------|------|----------|-------------------|-------------|------------|-------------|
| `salesforce` | Salesforce | CRM | Sales, Marketing, Operations | high | SOC2 | production |
| `github` | GitHub | Development | Science, Operations, Engineering | critical | SOC2 | production |
| `figma` | Figma | Design | Marketing, Design | medium | — | — |
| `jira` | Jira | Project Management | Science, Operations, Marketing, Engineering | medium | SOC2 | — |
| `financial-tool` | Financial Reporting Tool | Finance | Finance, Science | critical | SOX, SOC2 | production |
| `aws-production` | AWS Production | Cloud Infrastructure | Science, Engineering | critical | SOC2, SOX | production |
| `okta-admin` | Okta Admin Console | Identity Provider | Science, Operations | critical | SOC2 | — |

**`aws-production`** and **`okta-admin`** are the two PAM-focused applications added specifically for privileged access scenarios. AWS Production represents a cloud infrastructure environment with 11 distinct IAM/EC2/S3/KMS/RDS actions. Okta Admin represents the identity provider admin console — a critical target for identity attacks.

**Department-based access:** Each application defines a `departments[]` array. The `department_match` condition checks if the requesting user's department appears in this list. This is the core mechanism that determines which users can access which applications beyond the basic role check.

### Service Accounts (2 non-human identities)

| ID | Name | Roles | Credential Age | Vault Brokered | Associated Apps |
|----|------|-------|----------------|----------------|-----------------|
| `ci-bot@acme-corp.iam.gserviceaccount.com` | CI/CD Pipeline Bot | admin | **387 days** | **No** | github, aws-production, jira |
| `monitoring-svc@acme-corp.iam.gserviceaccount.com` | Monitoring Service | viewer | 120 days | Yes | aws-production, github |

**Why the CI bot has stale credentials (387 days):** CI/CD service accounts are commonly set up once and forgotten. At 387 days, this credential far exceeds any reasonable rotation policy (typically 90-180 days). The search results surface `credential_age_days: 387` so PAM tools can flag it for immediate rotation.

**Why the CI bot is not vault-brokered:** This represents real-world service accounts that bypass PAM vaults entirely, using long-lived API keys or service account JSON files. The `vault_brokered: false` flag highlights this uncontrolled access path.

**How service accounts appear in search results:** They are NOT evaluated through the normal policy engine. Instead, the search engine includes them when `context.include_service_accounts === true` by checking if the service account's `associatedApplications[]` contains the target resource.

### Vault Enrollments (8 records)

| User | Application | Enrolled | Access Method | Risk |
|------|-------------|----------|---------------|------|
| Rick | github | Yes | `vault_brokered` | Low — vault-managed |
| Rick | aws-production | Yes | `vault_brokered` | Low — vault-managed |
| Rick | okta-admin | **No** | **`direct_password`** | **High** — bypasses vault |
| Morty | github | Yes | `sso` | Low — SSO federated |
| Morty | salesforce | Yes | `sso` | Low — SSO federated |
| Summer | figma | **No** | **`direct_password`** | **High** — bypasses vault |
| Summer | salesforce | Yes | `sso` | Low — SSO federated |
| Jerry | figma | **No** | **`direct_password`** | **High** — bypasses vault |

**Three access methods:**
- **`vault_brokered`**: User authenticates through the PAM vault which manages credential checkout/check-in, session recording, and automatic rotation. Lowest risk.
- **`sso`**: User authenticates through SSO federation (e.g., Okta SAML). Lower risk since SSO provides centralized session control, but credentials aren't vault-managed.
- **`direct_password`**: User has a direct username/password credential, completely unmanaged. Highest risk — no rotation enforcement, no session recording, no checkout workflow.

**How the `vault_check` condition works:** The `direct_password_login` action uses a `vault_check` condition. The evaluator returns `true` only when the access method is `direct_password` — meaning the policy *permits* the action for users who ARE bypassing the vault. The search then surfaces these users as security findings.

### PAM Actions per Application

Application-specific action sets define what privileged operations are possible on each system:

**AWS Production (11 actions):**
| Action | Type | Allowed Roles | Destructive |
|--------|------|---------------|-------------|
| `iam_create_user` | IAM | admin, evil_genius | ✅ Yes |
| `iam_delete_user` | IAM | admin, evil_genius | ✅ Yes |
| `iam_attach_policy` | IAM | admin, evil_genius | ✅ Yes |
| `ec2_terminate_instance` | Compute | admin, evil_genius | ✅ Yes |
| `ec2_launch_instance` | Compute | admin, evil_genius, editor | ❌ No |
| `s3_delete_bucket` | Storage | admin, evil_genius | ✅ Yes |
| `s3_read` | Storage | all roles | ❌ No |
| `s3_list` | Storage | all roles | ❌ No |
| `kms_disable_key` | Crypto | admin, evil_genius | ✅ Yes |
| `kms_create_key` | Crypto | admin, evil_genius | ❌ No |
| `rds_delete_cluster` | Database | admin, evil_genius | ✅ Yes |

**GitHub (6 actions):**
| Action | Allowed Roles | Destructive |
|--------|---------------|-------------|
| `admin_manage` | admin, evil_genius | ✅ Yes |
| `repo_delete` | admin, evil_genius | ✅ Yes |
| `repo_create` | admin, evil_genius, editor | ❌ No |
| `repo_push` | admin, evil_genius, editor | ❌ No |
| `org_manage_members` | admin, evil_genius | ✅ Yes |
| `org_billing` | admin, evil_genius | ✅ Yes |

**Okta Admin (6 actions):**
| Action | Allowed Roles | Destructive |
|--------|---------------|-------------|
| `admin_manage` | admin, evil_genius | ✅ Yes |
| `user_create` | admin, evil_genius | ❌ No |
| `user_deactivate` | admin, evil_genius | ✅ Yes |
| `policy_create` | admin, evil_genius | ❌ No |
| `policy_delete` | admin, evil_genius | ✅ Yes |
| `direct_password_login` | all roles (vault_check) | ❌ No |

**Financial Tool (5 actions):**
| Action | Allowed Roles | Destructive |
|--------|---------------|-------------|
| `create_purchase_order` | admin, evil_genius, editor | ❌ No |
| `approve_payment` | admin, evil_genius | ✅ Yes |
| `view_reports` | all roles | ❌ No |
| `export_data` | admin, evil_genius, editor | ❌ No |
| `admin_manage` | admin, evil_genius | ✅ Yes |

### Destructive Action Registry (15 operations)

The following actions are flagged as "destructive" in the enrichment engine. When `jit_eligible: true` appears in the request context, each of these gets `jit_recommendation: "convert_to_jit"` in the response:

```
iam_create_user       iam_delete_user       iam_attach_policy
ec2_terminate_instance s3_delete_bucket      kms_disable_key
rds_delete_cluster    repo_delete           org_manage_members
org_billing           admin_manage          user_deactivate
policy_delete         approve_payment
```

**Why `iam_create_user` is destructive:** Creating an IAM user can establish a persistent backdoor. In PAM, "destructive" means the action has irreversible or high-impact consequences — not just data deletion. Similarly, `approve_payment` is destructive because fraudulent payment approval can't be easily reversed.

**Why `ec2_launch_instance` is NOT destructive:** Launching instances is an operational action — it creates resources but doesn't destroy or compromise existing ones. It's allowed for editors, not just admins.

**Why `kms_create_key` is NOT destructive:** Creating a key is additive and doesn't compromise existing keys. Disabling a key (`kms_disable_key`), however, can make encrypted data permanently inaccessible.

### Usage Data & Over-Provisioning Scores (7 records)

| User | Application | Actions Used (90d) | Actions Never Used | OP Score | Interpretation |
|------|-------------|-------------------|--------------------|----------|----------------|
| Rick | github | 4 (admin_manage, repo_create, repo_push, repo_delete) | none | **0.33** | Healthy — Rick actively uses most GitHub privileges |
| Rick | aws-production | 3 (ec2_launch_instance, s3_read, s3_list) | 8 (all IAM, KMS, RDS, terminate, s3_delete) | **0.73** | High risk — 8 unused destructive actions |
| Morty | salesforce | 1 (can_read_todos) | 2 (can_create_todo, can_update_todo) | **0.83** | High risk — Morty reads Salesforce but never writes |
| Morty | github | 1 (repo_push) | 2 (repo_create, repo_delete) | **0.75** | High risk — Morty only pushes code |
| Summer | figma | 0 | 2 (can_create_todo, can_update_todo) | **1.0** | Critical — completely dormant (~4 months) |
| Jerry | figma | 0 | 1 (can_read_todos) | **1.0** | Critical — completely dormant (~6 months) |
| Beth | salesforce | 0 | 2 (can_read_todos, can_read_user) | **1.0** | Critical — completely dormant (~5 months) |

**Over-provisioning score formula:** `(total_permitted - actions_used_90d) / total_permitted`
- **0.0 – 0.3:** Healthy. User actively uses most permissions.
- **0.3 – 0.7:** Moderate. Some permissions could be right-sized.
- **0.7 – 0.9:** High risk. Far more permissions than used. Candidate for role right-sizing.
- **1.0:** Critical. Zero usage. Immediate candidate for access revocation.

**Why Rick's AWS score is 0.73:** Rick has admin access to all 11 AWS actions but only uses 3 operational ones (launch instances, read/list S3). He never exercises destructive actions like `iam_delete_user` or `ec2_terminate_instance`. This is the classic "standing privilege" problem — the PAM recommendation is to convert those 8 unused destructive actions to JIT (just-in-time) access.

### Threat Indicators (3 active incidents)

| User | Threat Type | Severity | Incident ID | Detected | Interpretation |
|------|------------|----------|-------------|----------|----------------|
| Morty | `credential_compromise` | **critical** | ITDR-2026-001 | 2026-02-12 14:30 UTC | Credentials may be in attacker hands |
| Morty | `impossible_travel` | **high** | ITDR-2026-002 | 2026-02-11 09:00 UTC | Logins from impossible geographic distance |
| Summer | `anomalous_behavior` | medium | *(none)* | 2026-02-10 16:00 UTC | Deviating usage pattern |

**How threat severity affects behavior:**
- **Critical/High** threats are considered "active" by `getActiveThreatIndicator()`. Only Morty has active threats. This triggers the `threat_indicator` policy condition.
- **Medium** threats (Summer) are surfaced in search result enrichment but don't trigger policy conditions.
- When `context.response_mode === "containment"` is provided in a resource search AND the user has threat indicators, each accessible resource gets `containment_action: "session_revoke_recommended"` with a `risk_level` based on app sensitivity.

### Action Baselines (for Privilege Escalation Detection)

Baseline action sets represent a known-good point in time. The ITDR system compares current permissions against these baselines to detect privilege escalation.

| User | Application | Baseline Actions |
|------|-------------|-----------------|
| Morty | aws-production | `s3_read`, `s3_list` |
| Morty | github | `repo_push` |
| Rick | aws-production | `ec2_launch_instance`, `s3_read`, `s3_list`, `ec2_terminate_instance` |
| Rick | github | `admin_manage`, `repo_create`, `repo_push`, `repo_delete` |

**How escalation detection works:** The caller sends `context.baseline_actions: [...]` or sets `context.itdr_analysis: "privilege_escalation_detection"`. The PDP evaluates all current permitted actions, then compares each against the baseline. Any action NOT in the baseline gets `escalation_detected: true`. If `baseline_actions` isn't provided in the context, the PDP falls back to the stored baselines from `ACTION_BASELINES`.

### Certifications & Licenses

**Certifications (3 records):**

| User | Application | Status | Expires |
|------|-------------|--------|---------|
| Rick | Salesforce | `certified` | 2026-10-01 |
| Morty | Salesforce | `certified` | 2026-10-01 |
| Jerry | Salesforce | **`expired`** | 2025-01-01 |

Jerry's expired certification drives the `should_retain_access` denial — when a user's certification lapses, they should not retain access.

**License Pools (2 records):**

| License ID | Application | Total Seats | Used | Cost/Seat/Month | Utilization Threshold |
|-----------|-------------|-------------|------|-----------------|----------------------|
| figma-seat-42 | Figma | 50 | 45 | $45 | 20% |
| salesforce-seat-100 | Salesforce | 100 | 98 | $150 | 30% |

---

## Running & Interpreting Test Cases

### Running the Interop Test Suite

```bash
# Start the PDP server
npm run dev

# In a separate terminal, run the full test suite
npx ts-node test/runner.ts http://localhost:8080

# For markdown output
npx ts-node test/runner.ts http://localhost:8080 markdown
```

The test suite loads `test/decisions-authorization-api-1_0-02.json` and runs:
- **35 single evaluation tests** → `POST /access/v1/evaluation`
- **3 batch evaluation tests** → `POST /access/v1/evaluations`

The runner compares only the `decision` field (true/false). Any additional `context` in the response is ignored by the test harness.

### Running a Single Test Case Manually

You can test any individual case with `curl`. Here's how to run a test case and interpret the results:

#### Example 1: "Rick can update Morty's todo" (Permit)

```bash
curl -s -X POST http://localhost:8080/access/v1/evaluation \
  -H "Content-Type: application/json" \
  -d '{
    "subject": {"type": "user", "id": "CiRmZDA2MTRkMy1jMzlhLTQ3ODEtYjdiZC04Yjk2ZjVhNTEwMGQSBWxvY2Fs"},
    "action": {"name": "can_update_todo"},
    "resource": {"type": "todo", "id": "todo-2", "properties": {"ownerID": "morty@the-citadel.com"}}
  }' | jq .
```

**Response:** `{"decision": true}`

**Why this works — step-by-step evaluation trace:**

1. **Identity resolution:** The base64 string `CiRmZDA2MTRkMy1jMzlh...` is looked up in the IDP identity map → resolves to Rick (`rick@the-citadel.com`)
2. **Role resolution:** Rick's roles are `["admin", "evil_genius"]`
3. **Policy matching:** Two policies match `can_update_todo`:
   - `policy-update-todo-evil-genius`: allowedRoles = `["evil_genius"]`, no conditions
   - `policy-update-todo-editor`: allowedRoles = `["editor"]`, conditions = `[ownership]`
4. **First-match evaluation:** `policy-update-todo-evil-genius` is checked first. Rick has the `evil_genius` role → role matches. No additional conditions → **permit**
5. **Result:** `{decision: true}` — Rick can update ANY todo because the `evil_genius` policy has no ownership restriction

#### Example 2: "Morty cannot update Rick's todo" (Deny)

```bash
curl -s -X POST http://localhost:8080/access/v1/evaluation \
  -H "Content-Type: application/json" \
  -d '{
    "subject": {"type": "user", "id": "CiRmZDE2MTRkMy1jMzlhLTQ3ODEtYjdiZC04Yjk2ZjVhNTEwMGQSBWxvY2Fs"},
    "action": {"name": "can_update_todo"},
    "resource": {"type": "todo", "id": "todo-1", "properties": {"ownerID": "rick@the-citadel.com"}}
  }' | jq .
```

**Response:** `{"decision": false}`

**Why this is denied — step-by-step:**

1. **Identity resolution:** Base64 → Morty (`morty@the-citadel.com`)
2. **Role resolution:** Morty's roles = `["editor"]`
3. **Policy matching:** Two policies match `can_update_todo`:
   - `policy-update-todo-evil-genius`: requires `evil_genius` → Morty doesn't have it → **skip**
   - `policy-update-todo-editor`: requires `editor` → Morty has it → check conditions
4. **Condition check:** `ownership` condition → checks if `resource.properties.ownerID === morty@the-citadel.com` → ownerID is `rick@the-citadel.com` → **ownership fails**
5. **No more policies** → default deny → `{decision: false}`

Morty can only update todos he owns. He's an editor, not an evil_genius.

#### Example 3: "Beth cannot create todo" (Deny)

```bash
curl -s -X POST http://localhost:8080/access/v1/evaluation \
  -H "Content-Type: application/json" \
  -d '{
    "subject": {"type": "user", "id": "CiRmZDM2MTRkMy1jMzlhLTQ3ODEtYjdiZC04Yjk2ZjVhNTEwMGQSBWxvY2Fs"},
    "action": {"name": "can_create_todo"},
    "resource": {"type": "todo", "id": "new-todo"}
  }' | jq .
```

**Response:** `{"decision": false}`

**Why this is denied:**

1. **Identity resolution:** Base64 → Beth (`beth@the-smiths.com`)
2. **Role resolution:** Beth's roles = `["viewer"]`
3. **Policy matching:** One policy matches `can_create_todo`:
   - `policy-create-todo`: requires `admin`, `evil_genius`, or `editor` → Beth is `viewer` → **role denied**
4. **Default deny** → `{decision: false}`

Beth is a viewer. Viewers can only read users and todos — they cannot create, update, or delete.

#### Example 4: Batch Evaluation — "Morty can delete own but not Rick's"

```bash
curl -s -X POST http://localhost:8080/access/v1/evaluations \
  -H "Content-Type: application/json" \
  -d '{
    "subject": {"type": "user", "id": "CiRmZDE2MTRkMy1jMzlhLTQ3ODEtYjdiZC04Yjk2ZjVhNTEwMGQSBWxvY2Fs"},
    "action": {"name": "can_delete_todo"},
    "evaluations": [
      {"resource": {"type": "todo", "id": "todo-2", "properties": {"ownerID": "morty@the-citadel.com"}}},
      {"resource": {"type": "todo", "id": "todo-1", "properties": {"ownerID": "rick@the-citadel.com"}}}
    ]
  }' | jq .
```

**Response:**
```json
{
  "evaluations": [
    {"decision": true},
    {"decision": false}
  ]
}
```

**Why:** Morty (editor) has two policies for `can_delete_todo`:
- `policy-delete-todo-admin`: requires admin/evil_genius → Morty doesn't have it → skip
- `policy-delete-todo-editor`: requires editor + ownership check
  - **Evaluation 1:** todo-2 owner is `morty@the-citadel.com` = Morty → ownership passes → **permit**
  - **Evaluation 2:** todo-1 owner is `rick@the-citadel.com` ≠ Morty → ownership fails → **deny**

The batch merges the top-level `subject` and `action` with each per-evaluation `resource` override.

#### Example 5: IGA-Specific — "Should reclaim Jerry's license"

```bash
curl -s -X POST http://localhost:8080/access/v1/evaluation \
  -H "Content-Type: application/json" \
  -d '{
    "subject": {"type": "user", "id": "jerry@the-smiths.com"},
    "action": {"name": "should_reclaim_license"},
    "resource": {"type": "license", "id": "figma-seat-42",
      "properties": {"last_active": "2025-03-01", "utilization_percent": 5, "cost_per_seat": 45}},
    "context": {"inactivity_threshold_days": 90}
  }' | jq .
```

**Response:**
```json
{
  "decision": true,
  "context": {
    "reason": "Inactive for 348 days, utilization at 5% (threshold: 20%)",
    "potential_savings": "$45/month",
    "recommendation": "reclaim"
  }
}
```

**Why this works differently:**

1. **IGA interception:** `should_reclaim_license` is an IGA-specific action. It's intercepted BEFORE the normal policy engine by `evaluateIGAAction()`.
2. **Inactivity check:** `last_active: "2025-03-01"` is ~348 days ago (well beyond the 90-day threshold)
3. **Utilization check:** 5% is below the 20% threshold from the license pool data
4. **Enriched response:** Unlike Todo actions (which return only `{decision: true/false}`), IGA actions return `context` with a human-readable reason, cost savings, and recommendation

### Understanding the Subject Identity Format

The interop test harness uses **base64-encoded IDP identity strings** as `subject.id`, not emails. Here's the mapping:

| Base64 ID (truncated) | Decodes To | User |
|----------------------|------------|------|
| `CiRmZDA2MTRkMy1jMzlh...` | `fd0614d3-c39a-4781-b7bd-8b96f5a5100d` | Rick |
| `CiRmZDE2MTRkMy1jMzlh...` | `fd1614d3-c39a-4781-b7bd-8b96f5a5100d` | Morty |
| `CiRmZDI2MTRkMy1jMzlh...` | `fd2614d3-c39a-4781-b7bd-8b96f5a5100d` | Summer |
| `CiRmZDM2MTRkMy1jMzlh...` | `fd3614d3-c39a-4781-b7bd-8b96f5a5100d` | Beth |
| `CiRmZDQ2MTRkMy1jMzlh...` | `fd4614d3-c39a-4781-b7bd-8b96f5a5100d` | Jerry |

For IGA/PAM/ISPM/ITDR scenarios (which are tested via `curl`, not the interop harness), you can use email addresses directly as `subject.id` — the identity resolver handles both formats.

### Complete Decision Matrix

This matrix shows the expected result for every user × action combination tested by the interop suite:

| User | `can_read_user` | `can_read_todos` | `can_create_todo` | `can_update_todo` (own) | `can_update_todo` (other's) | `can_delete_todo` (own) | `can_delete_todo` (other's) |
|------|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **Rick** | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| **Morty** | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | ❌ |
| **Summer** | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | ❌ |
| **Beth** | ✅ | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ |
| **Jerry** | ✅ | ✅ | ❌ | ❌ | ❌ | ❌ | ❌ |

**Reading the matrix:**
- ✅ `can_read_user` / `can_read_todos` for ALL users: These policies allow all four roles (admin, evil_genius, editor, viewer)
- ✅ `can_create_todo` for Rick/Morty/Summer, ❌ for Beth/Jerry: Create requires admin/evil_genius/editor. Viewers are excluded.
- ✅ `can_update_todo` (own) for Rick/Morty/Summer: Rick uses evil_genius (any todo), editors use ownership check (own todo only)
- ✅ `can_update_todo` (other's) ONLY for Rick: Only evil_genius can update ANY todo. Editors fail the ownership check.
- ✅ `can_delete_todo` (own) for Rick/Morty/Summer: Rick uses admin (any todo), editors use ownership check
- ✅ `can_delete_todo` (other's) ONLY for Rick: Only admin/evil_genius can delete ANY todo

### Understanding the Policy Evaluation Order

The policy engine uses **first-match-wins** semantics. For actions with multiple matching policies, the order matters:

**`can_update_todo`** has two policies in order:
1. `policy-update-todo-evil-genius` — requires `evil_genius`, no conditions
2. `policy-update-todo-editor` — requires `editor`, ownership condition

For Rick: Policy 1 matches (has evil_genius) → permit immediately. Policy 2 never checked.
For Morty: Policy 1 fails (no evil_genius) → Policy 2 checked (has editor) → ownership evaluated.

**`can_delete_todo`** has two policies in order:
1. `policy-delete-todo-admin` — requires `admin` or `evil_genius`, no conditions
2. `policy-delete-todo-editor` — requires `editor`, ownership condition

Same logic: Rick matches Policy 1 (has admin). Morty falls through to Policy 2 (has editor, needs ownership).

## Spec Version

This implementation targets **AuthZEN Authorization API 1.0 — Draft 02** (`authorization-api-1_0-02`).
