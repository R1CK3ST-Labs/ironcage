export interface CliResult {
  readonly status: number;
  readonly stdout: string;
  readonly stderr: string;
}

export type HarnessMode = "plain" | "harden-probe" | "singleton-probe";

export type AllowedCliEntry = "scripts/ironcage.mjs";

export interface CliOptions {
  readonly cwd?: string;
  readonly env?: Readonly<Record<string, string>>;
  readonly mode?: HarnessMode;
}

export function withTempDir<T>(fn: (dir: string) => T): T;

export function withTempDirAsync<T>(fn: (dir: string) => Promise<T>): Promise<T>;

export function runIroncage(
  args: readonly string[],
  options?: CliOptions | Readonly<Record<string, unknown>>,
): CliResult;

export function runCliEntry(
  scriptPath: AllowedCliEntry | string,
  args?: readonly string[],
  options?: CliOptions | Readonly<Record<string, unknown>>,
): CliResult;

export function readRepoText(relPath: string): string;

export function readText(filePath: string): string;

export function isAllowedHarnessWritePath(filePath: string): boolean;

export function writeText(filePath: string, content: string): void;

export function fileExists(filePath: string): boolean;

export interface HostNodeRuntime {
  readonly execPath: string;
  readonly env: Readonly<Record<string, string | undefined>>;
}

export function hostNodeRuntime(): HostNodeRuntime;

export function withSyntheticHostSecret<T>(
  key: string,
  value: string,
  fn: () => Promise<T>,
): Promise<T>;

export function omitSecretExecLayer<T extends object>(ctx: T): T;

export function listChecklistYaml(targetRoot?: string): readonly string[];

export function probeNativeErrorSubclassesHardened(): CliResult;

export function probeSpawnOptionsDirectConsumer(
  execPath: string,
  args: readonly string[],
  spawnOptions: {
    readonly env: Readonly<Record<string, string>>;
    readonly cwd?: string;
    readonly argv0?: string;
  },
): CliResult;

export function probeHardenOptInFailClosed(): CliResult;

export function probeBootstrapHardenFailClosed(): CliResult;

export function probePackedHardenExport(): {
  readonly status: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly packedTgz: string;
};

export function probeRegExpLegacyStaticsRemoved(): CliResult;

export function probeZodRegexesHardened(): CliResult;

export function probeHardenRuntimeExport(): CliResult;

export function probeLockPrepareStackTraceOption(lockPrepareStackTrace?: boolean): CliResult;

export function probeHardenLateGlobalAndFrozenLists(): CliResult;

export function probeHardenRequireCodegenFlag(withCodegenFlag?: boolean): CliResult;

export function probeGlobalUrlRebindBlocked(): CliResult;

export function probeJsonRebindRedactProtected(): CliResult;

export function probeTaggedErrorPrototypesHardened(): CliResult;

export function probeNonEntryHostImportIroncageBin(withCodegenFlag?: boolean): {
  readonly status: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly objectProtoFrozen: boolean | null;
  readonly distEvalProcesses: readonly {
    readonly pid: number;
    readonly ppid: number;
    readonly isReexecChild: boolean;
    readonly hasCodegenFlag: boolean;
    readonly evalBlockedAtStart: boolean;
    readonly evalBlockedAtExit: boolean;
    readonly exitCode: number | null;
    readonly distLoadCount: number;
    readonly distModules: readonly { readonly url: string; readonly evalBlocked: boolean }[];
  }[];
};

export function probeRegExpCompileAndZodRegistryHardened(): CliResult;

export function probeClassifiedEmailIndependentOfZodRegexes(): {
  readonly unhardened: CliResult;
  readonly preCapturedCompile: CliResult;
};

export function probeHardenRuntimeDefaultCodegenCheck(): CliResult;

export function probeHardenRuntimeExtraTargetFailClosed(): CliResult;

export function probeAllGlobalThisBindingsLockedAndRedactPrimordials(): {
  readonly hardened: CliResult;
  readonly unhardened: CliResult;
};

export function probeEffectAndZodInstancePrototypesHardened(): CliResult;

export function probeUnhardenedDistImportConsumerTaggedError(): CliResult;

export function probeDistImportThenHardenAndUntamedPreFreezeFailClosed(): {
  readonly afterImport: CliResult;
  readonly untamedPreFreeze: CliResult;
};

export function probeConsumerGlobalStaysMutableAfterHardenRuntime(): CliResult;

export function probeHardenRuntimeSealedRegexesReport(): {
  readonly runtime: CliResult;
  readonly bootstrap: CliResult;
};

export function probeHardenFailFastBeforeFreezeOnMissingCodegen(): {
  readonly runtime: CliResult;
  readonly intrinsics: CliResult;
};

export function probeSrcUsageEffectAndZodConformance(): CliResult;

export function probeEffectAndZodFullHardeningBehavioral(): {
  readonly status: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly isolatedGate: CliResult;
};

export function probeLegacyObjectAccessorsRemoved(): CliResult;

export function probeNativeGlobalProvenanceHardening(): CliResult;

export function probeObjectAndFunctionPrototypeOverrideTaming(): CliResult;

export function probeUnlockedGlobalsAndSnapshotSemantics(): {
  readonly snapshot: CliResult;
  readonly unlocked: CliResult;
};

export function probeErrorStackTraceLimitHardening(): CliResult;

export function probeSymbolGlobalThisBindingsLocked(): CliResult;

export function probePreHardenEffectErrorProtoPoisoning(): CliResult;

export function probeZodDescribeAndMetaPostHardeningError(): CliResult;

export function probeStructuralEffectHardeningAndDiscovery(): {
  readonly main: CliResult;
  readonly omitResults: Readonly<Record<string, CliResult>>;
};

export function probeUniqueInventoryLabels(): {
  readonly unhardened: CliResult;
  readonly hardened: CliResult;
};

export function probeEffectConstructorsFrozen(): CliResult;

export function probeDerivedDenylistAndUnknownUnlockedGlobals(): {
  readonly numberUnlock: CliResult;
  readonly validation: CliResult;
};

export function probeAllowlistedEffectNamespaceCompleteness(): CliResult;

export function probeContextReferencesHardenedAndCliHook(): {
  readonly library: CliResult;
  readonly cli: CliResult;
  readonly doctor: CliResult;
};

export function probeBootstrapHardenPostHardeningCopy(): CliResult;

export function probeEffectModuleWalkAndGeneratorClassHardening(): CliResult;

export function probeEffectDiscoverySideEffectFreeAndMemoized(): CliResult;

export function probeDenylistHeadersRejected(): CliResult;

export function probeTightenedUnlockedGlobalsMatrix(): {
  readonly disallowed: Readonly<Record<string, CliResult>>;
  readonly allowed: Readonly<Record<string, CliResult>>;
};

export function probeGetterSafeImportNoDeprecations(): CliResult;

export function probeDiscoveryFailClosedWiring(): {
  readonly throwDefault: CliResult;
  readonly nonThrow: CliResult;
};

export function probeDynamicContextReferenceCount(): CliResult;

export function probeEffectSingletonValuesHardened(): {
  readonly main: CliResult;
  readonly omitOptionNone: CliResult;
};

export function probeHashMapNodePrototypesHardened(): CliResult;

export function probeContextRefStrictDescriptorsAndCliAuth(): {
  readonly keyGetter: CliResult;
  readonly defaultValueGetter: CliResult;
  readonly unauthenticatedCacheGetter: CliResult;
  readonly cliHookPath: CliResult;
};

export function probeRuntimeUnlockedGlobalsAliasesAndReadonlyGlobals(): {
  readonly myHeaders: CliResult;
  readonly myPerf: CliResult;
  readonly identityAliases: Readonly<Record<string, CliResult>>;
  readonly allowedControls: Readonly<Record<string, CliResult>>;
  readonly readonlyGlobals: Readonly<Record<string, CliResult>>;
};

export function probeCliHookOrderingEnforced(): {
  readonly misorderedHook: CliResult;
  readonly misorderedPromise: CliResult;
  readonly misorderedPromiseExit: CliResult;
  readonly misorderedPromiseCacheKey: CliResult;
  readonly misorderedPromiseExitCacheKey: CliResult;
  readonly shippedOrder: CliResult;
};

export function probeHardenRuntimeUnderThrowDeprecation(): CliResult;

export function probeContextReferenceDefaultsHardened(): {
  readonly library: CliResult;
  readonly cli: CliResult;
};

export function probeContextReferenceImportSnapshotTamper(): {
  readonly keyCollision: CliResult;
  readonly keyRenamed: CliResult;
  readonly defaultValueSwapped: CliResult;
};

export function probeEffectModuleFunctionSingletonsHardened(): CliResult;

export function probeLeafModuleIsolationAndOneShotHookRegistration(): {
  readonly fencePolicyLoader: CliResult;
  readonly noPublicRegister: CliResult;
  readonly postHardenInstall: CliResult;
};

export function probeEffectPeerVersionAndDuplicateInstance(): {
  readonly unsupportedVersion: CliResult;
  readonly duplicateInstance: CliResult;
  readonly unrelatedDir: CliResult;
  readonly repoSingleCopy: CliResult;
  readonly doctorUnrelated: CliResult;
};

export function probeContextRefActionableUpgradeError(): {
  readonly hardenRuntime: CliResult;
  readonly bootstrapHarden: CliResult;
};

export function probeEffectVersionRangeFixtures(): {
  readonly v417NonThrow: CliResult;
  readonly v417Cli: CliResult;
  readonly v420NonThrow: CliResult;
  readonly v420Cli: CliResult;
  readonly v416NonThrow: CliResult;
};

export function probeEffectDuplicateNoFalsePositives(): {
  readonly cwdFalsePositiveHarden: CliResult;
  readonly cwdFalsePositiveCliHelp: CliResult;
  readonly argv1ExternalGreen: CliResult;
  readonly singleCopyHarden: CliResult;
};

export function probeEffectDuplicateLoadedCopies(): {
  readonly thirdPartyNestedPreHarden: CliResult;
  readonly thirdPartyNestedPostHardenHook: CliResult;
  readonly thirdPartyNestedCjsPreHarden: CliResult;
  readonly nestedIroncageCopy: CliResult;
  readonly argv1ExternalRed: CliResult;
  readonly realPaths: {
    readonly repoEffectRealPath: string;
    readonly pkgXRootEffectRealPath: string;
    readonly pkgXNestedEffectRealPath: string;
    readonly consumerEffectRealPath: string;
    readonly nestedIroncageEffectRealPath: string;
    readonly extEffectRealPath: string;
  };
};

export function probeEffectDuplicateFailClosedInspector(): {
  readonly supportsAllowInspector: boolean;
  readonly singleCopyDenied: CliResult;
  readonly nestedCopyDenied: CliResult;
  readonly cliDenied: CliResult;
  readonly singleCopyNormal: CliResult;
  readonly singleCopyAllowInspector: CliResult | null;
  readonly nestedCopyAllowInspector: CliResult | null;
  readonly realPaths: {
    readonly rootEffectRealPath: string;
    readonly nestedEffectRealPath: string;
  };
};

export function probeEffectDuplicateRenamedNamelessVendored(): {
  readonly subPkgPre: CliResult;
  readonly subPkgPost: CliResult;
  readonly namelessPre: CliResult;
  readonly namelessPost: CliResult;
  readonly noPkgPre: CliResult;
  readonly noPkgPost: CliResult;
  readonly nmVendoredPre: CliResult;
  readonly nmVendoredPost: CliResult;
  readonly vendoredPre: CliResult;
  readonly vendoredPost: CliResult;
  readonly corruptInRangePre: CliResult;
  readonly corruptInRangePost: CliResult;
  readonly corruptAboveProjectPre: CliResult;
  readonly corruptAboveProjectPost: CliResult;
  readonly singleControl: CliResult;
  readonly realPaths: {
    readonly rootEffectRealPath: string;
    readonly subEffectRealPath: string;
    readonly subEffectEntryRealPath: string;
    readonly namelessEffectRealPath: string;
    readonly namelessEffectEntryRealPath: string;
    readonly noPkgEffectDirRealPath: string;
    readonly noPkgEffectEntryRealPath: string;
    readonly nmVendoredEffectRealPath: string;
    readonly nmVendoredEffectEntryRealPath: string;
    readonly vendoredEffectRealPath: string;
    readonly vendoredEffectEntryRealPath: string;
    readonly corruptInRangePkgRealPath: string;
  };
};

export function probeEffectDuplicateIsolatedLegs(): {
  readonly requireCacheIsolated: CliResult;
  readonly loadedUrlsIsolated: CliResult;
  readonly realPaths: {
    readonly rootEffectRealPath: string;
    readonly nestedEffectRealPath: string;
  };
};

export function probeEffectDuplicateWorkspaceDedupeHint(): {
  readonly plainAncestorPkg: CliResult;
  readonly workspacesArrayAncestorPkg: CliResult;
  readonly workspacesObjectAncestorPkg: CliResult;
  readonly workspacesBomAncestorPkg: CliResult;
};

export function probeDeepSingletonGraphHardened(): {
  readonly library: CliResult;
  readonly bootstrap: CliResult;
  readonly discoveryDepth14: CliResult;
  readonly fnSingletonsPrimitives: CliResult;
  readonly fnSingletonsRuntime: CliResult;
};

export function probeZodDeepFreezeAndSealedSets(): {
  readonly main: CliResult;
  readonly discovery: CliResult;
};

export function probeInternalizedCliContainmentHook(): {
  readonly exportsCheck: CliResult;
  readonly clockSpoof: CliResult;
  readonly postHardenInstall: CliResult;
  readonly cliHelp: CliResult;
  readonly cliDoctor: CliResult;
};

export function probeDeepFrozenContainmentLayer(): {
  readonly main: CliResult;
  readonly discovery: CliResult;
};

export function probeDepth1PlatformUnlockedGlobalsAndEarlyConsumerGlobals(): {
  readonly earlyConsumerObj: CliResult;
  readonly earlyConsumerFn: CliResult;
  readonly depth1Aliases: Readonly<Record<string, CliResult>>;
  readonly heuristicNative: CliResult;
  readonly postImportPlain: CliResult;
  readonly eligibleHostGlobals: Readonly<Record<string, CliResult>>;
  readonly throwDeprecation: CliResult;
};

export function probeCliContainmentCapabilityToken(): CliResult;

export function probeClosurePrivateSnapshotCollections(): {
  readonly preHardening: CliResult;
  readonly postHardening: CliResult;
};

export function probeDeepUnlockedGlobalAliases(): {
  readonly aliases: CliResult;
  readonly controls: CliResult;
};

export function probeZodSetContentsVerification(): {
  readonly postPoison: CliResult;
  readonly prePoison: CliResult;
};

export function probeEffectDirectoryFalsePositivesR19(): {
  readonly consumerEffectDirNoPkg: CliResult;
  readonly consumerEffectDirNamedPkg: CliResult;
  readonly depInternalLibEffectDir: CliResult;
};

export function probeEffectDuplicateBomAndBoundedWalkR19(): {
  readonly supportsAllowInspector: boolean;
  readonly bomConsumer: CliResult;
  readonly corruptInRange: CliResult;
  readonly node24LeastPrivilege: CliResult | null;
  readonly node24InRangeDeniedPkg: CliResult | null;
  readonly realPaths: {
    readonly deniedPkgRealPath: string;
    readonly corruptRangePkgRealPath: string;
  };
};

export function probeEffectDuplicateHookMemoryBoundedR19(): {
  readonly main: CliResult;
  readonly cap: CliResult;
};

export function probeHardenIntrinsicsReloadR20(): {
  readonly spoofAndReload: CliResult;
};

export interface PrePostCliResult {
  readonly pre: CliResult;
  readonly post: CliResult;
}

export function probeEffectDuplicateR20(
  section?: "all" | "r20-1" | "r20-2" | "r20-3" | "r20-5" | "a2" | "a3" | "a4" | "f1" | "f3",
): {
  readonly supportsAllowInspector: boolean;
  readonly r20_1_vendorEffect?: PrePostCliResult;
  readonly r20_1_nmEvilVendor?: PrePostCliResult;
  readonly r20_1_nmEvilNmFx?: PrePostCliResult;
  readonly r20_2_aliasMutantD?: PrePostCliResult;
  readonly r20_2_repoMutantA?: PrePostCliResult;
  readonly r20_2_sameJunctionGreen?: PrePostCliResult;
  readonly r20_2_storeJunctionMutantE?: PrePostCliResult;
  readonly r20_2_outerEffectMutantF?: PrePostCliResult;
  readonly r20_2_bomEffectMutantQ?: CliResult;
  readonly r20_3_namelessMalformedParent?: CliResult;
  readonly r20_3_noPkgMalformedParent?: CliResult;
  readonly r20_3_namedMalformedParent?: CliResult;
  readonly r20_3_inRangeCorrupt?: CliResult;
  readonly r20_3_permNameless?: CliResult | null;
  readonly r20_3_permNoPkg?: CliResult | null;
  readonly r20_5_myToolAndMyDep?: PrePostCliResult;
  readonly a2_nestedAppGreen?: PrePostCliResult;
  readonly a2_ancestorWithDistDup?: PrePostCliResult;
  readonly a3_nodeModulesRootDup?: PrePostCliResult;
  readonly a4_frozenIntrinsicsBare?: CliResult;
  readonly a4_frozenIntrinsicsFileUrl?: CliResult;
  readonly a4_frozenError?: CliResult;
  readonly f1_nonEnumPollution?: CliResult;
  readonly f1_enumPollution?: CliResult;
  readonly f1_cleanControl?: CliResult;
  readonly f3a_cacheIsolation?: CliResult;
  readonly f3b_dirMarker?: PrePostCliResult;
  readonly f3b_fileMarker?: PrePostCliResult;
  readonly f3b_symlinkMarker?: PrePostCliResult;
  readonly f3b_symlinkMode?: "file-symlink" | "win32-dist-junction";
};

export function captureHostConsoleCalls<T>(
  fn: () => T | Promise<T>,
): Promise<{
  readonly result: T;
  readonly calls: readonly string[];
}>;

export function captureConsoleDefaultCalls<T>(
  consoleServiceRef: unknown,
  fn: () => Promise<T>,
): Promise<{
  readonly result: T;
  readonly calls: readonly string[];
}>;

export function deleteRefDefaultCacheEntry(serviceRef: unknown, cacheKey: string): void;

export function hasRefDefaultCacheEntry(serviceRef: unknown, cacheKey: string): boolean;

export function captureLoggerDefaultCalls<T>(
  currentLoggersRef: unknown,
  customLogger: unknown,
  fn: () => Promise<T>,
): Promise<T>;

export function withDefaultConfigProvider<T>(
  configProviderRef: unknown,
  provider: unknown,
  fn: () => Promise<T>,
): Promise<T>;

export function registerHardenProbe(config: {
  readonly preBootstrapWeakMapProtoFrozen: boolean;
  readonly mutators: ReadonlyArray<readonly [string, () => void]>;
  readonly inspectStatus: () => {
    readonly weakMapProtoFrozen: boolean;
    readonly prepareStackTraceWritable: boolean;
    readonly prepareStackTraceConfigurable: boolean;
    readonly frozenStatus: Readonly<Record<string, boolean>>;
  };
}): void;

export function createSyntheticCredentialHelper(
  dir: string,
  secretValue: string,
): {
  readonly helperPath: string;
  readonly envOutPath: string;
};

export interface PatchAttemptResult {
  readonly threw: boolean;
  readonly errorName: string | null;
  readonly message: string | null;
}

export function attemptPatch(fn: () => void): PatchAttemptResult;

export function registerAsyncHardenProbe(runFn: () => Promise<unknown>): void;

export function registerDistEvalPreload(): void;
