export type RuleCategory =
  | 'payment_url'
  | 'payment_form'
  | 'payment_action'
  | 'destructive_action';

export interface ExactGatewayRule {
  ruleId: string;
  host: string;
  label: string;
}

export interface HostRegexGatewayRule {
  ruleId: string;
  hostPattern: string;
  label: string;
}

export interface HostRouteRule {
  ruleId: string;
  host?: string;
  hostPattern?: string;
  pathPattern: string;
  label: string;
}

export interface IframeRule {
  ruleId: string;
  pattern: string;
}

export interface RulePackV1 {
  version: string;
  schema: string;
  alignedWith: string;
  editorialPathPattern: string;
  dangerousSchemes: string[];
  dangerousDataUriPattern: string;
  paymentUrl: {
    exactGatewayHosts: ExactGatewayRule[];
    hostRegexGateways: HostRegexGatewayRule[];
    hostRouteRules: HostRouteRule[];
    shopifyCheckoutPathPattern: string;
    genericCheckoutPathPattern: string;
  };
  paymentForm: {
    ccAutocompleteTokens: string[];
    ccFieldAttrPattern: string;
    iframePatterns: IframeRule[];
  };
  paymentAction: {
    enPattern: string;
    zhPattern: string;
  };
  destructiveAction: {
    repoPattern: string;
    cloudPattern: string;
    dnsPattern: string;
    transferSendPattern: string;
    dnsConsoleHostPattern: string;
    dnsConsolePathPattern: string;
    dnsMutationShortPattern: string;
  };
  safeActionAllowlistPattern: string;
}

export interface CategoryToggles {
  payment_url: boolean;
  payment_form: boolean;
  payment_action: boolean;
  destructive_action: boolean;
}

export interface UserPolicyConfig {
  allowlistHosts?: string[];
  blockedHosts?: string[];
  blockedKeywords?: string[];
  enabledCategories?: Partial<CategoryToggles>;
}

export interface GuardDecision {
  blocked: boolean;
  ruleId: string;
  category?: RuleCategory;
  reason: string;
  sanitizedUrl: string;
  host: string;
  pathname: string;
  targetSummary: string;
}

export interface ElementDescriptor {
  tag?: string;
  role?: string;
  type?: string;
  text?: string;
  ariaLabel?: string;
  title?: string;
  value?: string;
  dataTestId?: string;
  name?: string;
  id?: string;
  placeholder?: string;
  label?: string;
  autocomplete?: string;
  href?: string;
  formAction?: string;
  iframeSrc?: string;
  formHasCardFields?: boolean;
  clickable?: boolean;
  url?: string;
}

export interface ActionHashInput {
  host: string;
  category: RuleCategory | string;
  pathname: string;
  actionText: string;
  amount?: string;
}
