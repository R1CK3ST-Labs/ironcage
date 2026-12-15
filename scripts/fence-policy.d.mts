export interface CapabilityRunnerRestriction {
  readonly modulePath: string;
  readonly regex: string;
  readonly importNames: readonly string[];
  readonly auditedFacadeExports: readonly string[];
  readonly message: string;
}

export const REQUIRED_HOST_ROOTS: readonly string[];
export const hostImportGroups: readonly string[];
export const extraHostSpecifiers: readonly string[];
export const requiredHostImportSpecs: readonly string[];
export const NODE_BUILTIN_DEFAULT_DENY: readonly string[];
export const ALLOWED_SRC_PACKAGES: readonly string[];
export const ALLOWED_SRC_PACKAGE_IMPORTS: Readonly<Record<string, readonly string[]>>;
export const FORBIDDEN_EFFECT_IMPORTS: readonly string[];
export const BANNED_ZOD_NAMED_IMPORTS: readonly string[];
export function isAllowedSrcPackageSpecifier(
  spec: string,
  allowedPackages?: readonly string[],
): boolean;
export const CAPABILITY_RUNNER_RESTRICTIONS: readonly CapabilityRunnerRestriction[];
export const HTTP_TRANSPORT_WIRING_FILES: readonly string[];
export const AUDITED_TYPE_GUARD_FILES: readonly string[];
export const AUDITED_TEST_HARNESS_FILES: readonly string[];
export const AGENT_GLOBAL_NAMES: readonly string[];
export const SYNTAX_DYNAMIC_IMPORT: string;
export const SYNTAX_TRY: string;
export const SYNTAX_REQUIRE: string;
export const SYNTAX_GLOBAL_MEMBER: string;
export const SYNTAX_GLOBAL_COMPUTED: string;
export const SYNTAX_CONSTRUCTOR_MEMBER: string;
export const SYNTAX_CONSTRUCTOR_COMPUTED: string;
export const SYNTAX_CONSTRUCTOR_TEMPLATE: string;
export const SYNTAX_CONSTRUCTOR_DESTRUCTURE: string;
export const SYNTAX_PROTOTYPE_CHAIN_MEMBER: string;
export const SYNTAX_CONSTRUCTOR_SELECTORS: readonly string[];
export const SYNTAX_CONSTRUCTOR_LITERAL: string;
export const SYNTAX_CONSTRUCTOR_TEMPLATE_LITERAL: string;
export const SYNTAX_REFLECTION_TYPE_GUARD_SELECTORS: readonly string[];
export const SYNTAX_REFLECTION_STRICT_SELECTORS: readonly string[];
export const SYNTAX_REFLECTION_SELECTORS: readonly string[];
export const SYNTAX_SCHEMA_LAUNDERING_SELECTORS: readonly string[];
export const SYNTAX_UNSAFE_MEMBER_SELECTORS: readonly string[];
export const SYNTAX_EFFECT_LOG_SELECTORS: readonly string[];
export const SYNTAX_TYPE_PREDICATE: string;
export const SYNTAX_TYPE_GUARD_EXEMPT_SELECTORS: readonly string[];
export const SYNTAX_AMBIENT_DECLARATIONS: readonly string[];
export const SYNTAX_OVERLOAD_AND_IMPORT_EQUALS_SELECTORS: readonly string[];
export const SYNTAX_SRC_JAVASCRIPT: string;
export const REQUIRED_SYNTAX_SELECTORS: readonly string[];
export const REQUIRED_SRC_SYNTAX_SELECTORS: readonly string[];
export const CLASSIFIED_PROPERTY: string;
export const CONSTRUCTOR_PROPERTY: string;
export const PROTO_PROPERTY: string;
export const LEGACY_OBJECT_ACCESSOR_PROPERTIES: readonly string[];
export const BUILTIN_HOST_GLOBAL_NAMES: readonly string[];
export const BUILTIN_GLOBAL_NAMES: ReadonlySet<string>;
export const TS_TYPE_FLAGS: Readonly<Record<string, number>>;
export const TS_INDEX_KIND_NUMBER: number;
export const TS_SYMBOL_FLAGS: Readonly<Record<string, number>>;
export const fencePlugin: Readonly<Record<string, unknown>>;
