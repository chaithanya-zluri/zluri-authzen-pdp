// AuthZEN Access Evaluation API types (spec v02 - authorization-api-1_0-02)

export interface AuthZENSubject {
  type: string;
  id: string;
  properties?: Record<string, any>;
}

export interface AuthZENAction {
  name: string;
  properties?: Record<string, any>;
}

export interface AuthZENResource {
  type: string;
  id: string;
  properties?: Record<string, any>;
}

export interface AuthZENContext {
  [key: string]: any;
}

// POST /access/v1/evaluation
export interface EvaluationRequest {
  subject: AuthZENSubject;
  action: AuthZENAction;
  resource: AuthZENResource;
  context?: AuthZENContext;
}

export interface EvaluationResponse {
  decision: boolean;
  context?: AuthZENContext;
}

// POST /access/v1/evaluations (batch)
export interface EvaluationsRequest {
  subject?: AuthZENSubject;
  action?: AuthZENAction;
  resource?: AuthZENResource;
  context?: AuthZENContext;
  evaluations: Array<{
    subject?: AuthZENSubject;
    action?: AuthZENAction;
    resource?: AuthZENResource;
    context?: AuthZENContext;
  }>;
  options?: {
    evaluations_semantic?: "execute_all" | "deny_on_first_deny" | "permit_on_first_permit";
  };
}

export interface EvaluationsResponse {
  evaluations: EvaluationResponse[];
}

// POST /access/v1/search/{subject,resource,action}
export interface SearchRequest {
  subject?: AuthZENSubject;
  action?: AuthZENAction;
  resource?: AuthZENResource;
  context?: AuthZENContext;
  page?: {
    limit?: number;
    token?: string;
  };
}

export interface SearchResponse {
  results: Array<{
    type: string;
    id: string;
    properties?: Record<string, any>;
  }>;
  page?: {
    next_token?: string;
    count?: number;
    total?: number;
  };
}

// GET /.well-known/authzen-configuration
export interface WellKnownConfiguration {
  issuer: string;
  access_evaluation_endpoint: string;
  access_evaluations_endpoint?: string;
  subject_search_endpoint?: string;
  resource_search_endpoint?: string;
  action_search_endpoint?: string;
}
