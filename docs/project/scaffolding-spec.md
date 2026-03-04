# Scaffolding Spec

Setup the project foundation before the implementor loop starts. Everything here must be in place and passing before Phase 1 Stage 1A begins.

---

## package.json

```json
{
  "name": "skill-scanner-ts",
  "version": "0.1.0",
  "description": "Security scanner for AI agent skill packages",
  "type": "module",
  "main": "dist/index.js",
  "bin": {
    "skill-scanner-ts": "./dist/cli.js"
  },
  "files": [
    "dist",
    "README.md"
  ],
  "scripts": {
    "format": "biome format --write src test",
    "format:check": "biome format src test",
    "lint": "biome lint src test",
    "check": "biome check src test",
    "typecheck": "tsc --noEmit",
    "test": "vitest run",
    "test:watch": "vitest",
    "build": "tsc",
    "verify": "bun run format:check && bun run lint && bun run typecheck && bun run test"
  },
  "dependencies": {
    "@ai-sdk/anthropic": "^3.0.53",
    "@ai-sdk/openai": "^3.0.39",
    "@litko/yara-x": "^0.5.0",
    "ai": "^6.0.106",
    "c12": "^3.3.3",
    "citty": "^0.2.1",
    "confusables": "^1.1.1",
    "consola": "^3.4.2",
    "file-type": "^21.3.0",
    "gray-matter": "^4.0.3",
    "ollama-ai-provider-v2": "^3.3.1",
    "pathe": "^2.0.3",
    "tar": "^7.5.9",
    "tree-sitter-bash": "^0.25.1",
    "tree-sitter-python": "^0.25.0",
    "web-tree-sitter": "^0.26.6",
    "yaml": "^2.8.2",
    "zod": "^4.3.6"
  },
  "devDependencies": {
    "@biomejs/biome": "2.4.4",
    "@types/node": "^22.0.0",
    "typescript": "^5.9.3",
    "vitest": "^4.0.18"
  },
  "engines": {
    "node": ">=20.0.0"
  },
  "license": "Apache-2.0"
}
```

### Dependency Notes

| Package | Purpose | Why This Version |
|---|---|---|
| `@litko/yara-x` | YARA-X rule engine via NAPI-RS | Ships prebuilt binaries, no compilation. Node >= 20. |
| `web-tree-sitter` | AST parsing engine (WASM) | Replaces native `tree-sitter` which is abandoned. v0.26.6, works in Bun. |
| `tree-sitter-python` / `tree-sitter-bash` | Grammar WASM files for web-tree-sitter | Ship `.wasm` files used by `web-tree-sitter`. Native postinstalls blocked (irrelevant). |
| `gray-matter` | YAML frontmatter parsing from SKILL.md | Unmaintained but stable. If issues arise, replace with manual `yaml` + regex split. |
| `ai` + `@ai-sdk/openai` + `@ai-sdk/anthropic` | Vercel AI SDK for LLM analyzer | Pure JS, no native deps. Zod peer dep supports v4. |
| `zod` | Runtime validation, LLM structured output schemas | v4.x is current stable. Breaking changes from v3 — do NOT use v3 patterns. |
| `file-type` | NOT included yet. Add in Phase 2 Stage 2B when file magic detection is needed. | v21.x is ESM-only, which is fine. |
| `c12` + `citty` + `consola` + `pathe` | CLI framework stack (from ccs-cloner) | Same versions as ccs-cloner. |
| `yaml` | YAML parsing for policy files and signature rules | v2.x. Used alongside gray-matter (which handles frontmatter specifically). |

### Zod v4 Migration Note

ccs-cloner uses Zod v3. This project uses Zod v4. Key differences the implementor needs to know:
- `z.object()` → same API
- `z.enum()` → same API
- `z.infer<typeof schema>` → same API
- `z.string().email()` etc. → same API
- New: `z.interface()` for open-ended objects
- Error formatting changed — don't port Zod v3 error handling patterns from ccs-cloner

---

## tsconfig.json

Match ccs-cloner exactly:

```json
{
  "compilerOptions": {
    "target": "ESNext",
    "module": "ESNext",
    "moduleResolution": "bundler",
    "lib": ["ESNext"],
    "types": ["node"],
    "strict": true,
    "strictNullChecks": true,
    "noImplicitAny": true,
    "noImplicitReturns": true,
    "noUnusedLocals": true,
    "noUnusedParameters": true,
    "exactOptionalPropertyTypes": false,
    "noFallthroughCasesInSwitch": true,
    "forceConsistentCasingInFileNames": true,
    "skipLibCheck": true,
    "esModuleInterop": true,
    "allowSyntheticDefaultImports": true,
    "resolveJsonModule": true,
    "declaration": true,
    "declarationMap": true,
    "sourceMap": true,
    "outDir": "./dist",
    "rootDir": "."
  },
  "include": ["src/**/*.ts", "test/**/*.ts"],
  "exclude": ["node_modules", "dist"]
}
```

---

## biome.json

Biome 2.4.4 changed config keys from earlier versions. `organizeImports` moved to `assist.actions.source`, `files.ignore` became `files.includes` with negation. Upstream data files (src/data/) excluded from format/lint.

See `biome.json` in project root for the actual config.

---

## vitest.config.ts

```typescript
import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    globals: true,
    root: ".",
    include: ["test/**/*.test.ts"],
    coverage: {
      provider: "v8",
      include: ["src/**/*.ts"],
      exclude: ["src/data/**", "src/cli.ts"],
    },
  },
});
```

---

## Directory Structure (create empty)

```
src/
├── index.ts                     # SDK public exports (empty barrel)
├── cli.ts                       # CLI entry (stub)
├── types/
│   └── index.ts                 # Type re-exports (empty)
├── errors/
│   └── index.ts                 # Error hierarchy (empty)
├── core/
│   └── analyzers/
├── rules/
├── policy/
├── threats/
├── utils/
├── config/
├── checks/
├── analysis/
├── commands/
├── output/
└── data/
    ├── packs/
    │   └── core/
    │       ├── signatures/      # Copy 9 YAML files from upstream
    │       ├── yara/            # Copy 14 YARA files from upstream
    │       └── pack.yaml        # Copy from upstream
    ├── prompts/                 # Copy 6 prompt files from upstream
    ├── default_policy.yaml      # Copy from upstream
    ├── strict_policy.yaml       # Copy from upstream
    └── permissive_policy.yaml   # Copy from upstream
test/
├── fixtures/
│   └── skills/                  # Test skill directories (create in Phase 1B)
└── .gitkeep
```

---

## Upstream Data Files

Copy these from `skill-scanner/skill_scanner/data/` into `src/data/` unchanged:

```
# Signature rules
packs/core/signatures/command_injection.yaml
packs/core/signatures/data_exfiltration.yaml
packs/core/signatures/hardcoded_secrets.yaml
packs/core/signatures/obfuscation.yaml
packs/core/signatures/prompt_injection.yaml
packs/core/signatures/resource_abuse.yaml
packs/core/signatures/social_engineering.yaml
packs/core/signatures/supply_chain.yaml
packs/core/signatures/unauthorized_tool_use.yaml

# YARA rules
packs/core/yara/autonomy_abuse_generic.yara
packs/core/yara/capability_inflation_generic.yara
packs/core/yara/code_execution_generic.yara
packs/core/yara/coercive_injection_generic.yara
packs/core/yara/command_injection_generic.yara
packs/core/yara/credential_harvesting_generic.yara
packs/core/yara/embedded_binary_detection.yara
packs/core/yara/indirect_prompt_injection_generic.yara
packs/core/yara/prompt_injection_generic.yara
packs/core/yara/prompt_injection_unicode_steganography.yara
packs/core/yara/script_injection_generic.yara
packs/core/yara/sql_injection_generic.yara
packs/core/yara/system_manipulation_generic.yara
packs/core/yara/tool_chaining_abuse_generic.yara

# Pack manifest
packs/core/pack.yaml

# LLM prompts
prompts/boilerplate_protection_rule_prompt.md
prompts/code_alignment_threat_analysis_prompt.md
prompts/llm_response_schema.json
prompts/skill_meta_analysis_prompt.md
prompts/skill_threat_analysis_prompt.md
prompts/unified_response_schema.md

# Policy presets
default_policy.yaml
strict_policy.yaml
permissive_policy.yaml
```

---

## Minimal Entry Points

### src/index.ts
```typescript
// SDK public exports — populated during Phase 1
export {};
```

### src/cli.ts
```typescript
#!/usr/bin/env node
// CLI entry — populated during Phase 5
console.log("skill-scanner-ts: not yet implemented");
process.exit(0);
```

---

## Verification

After scaffolding, this must pass:

```bash
bun install
bun run format:check
bun run lint
bun run typecheck
bun run test  # 0 tests, 0 failures
```

All four commands exit 0. The project compiles, lints, and formats cleanly with no source code yet.
