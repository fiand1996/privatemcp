import { z } from "zod";
import {
  McpProviderKind,
  McpScope,
  type McpModuleDescriptor,
  type McpToolDescriptor,
  type McpToolParameter,
} from "@repo/contracts";
import type {
  McpModuleDefinition,
  McpPromptDefinition,
  McpToolDefinition,
} from "./types.js";

export function defineTool<TShape extends z.ZodRawShape>(
  def: McpToolDefinition<TShape>,
): McpToolDefinition<TShape> {
  return def;
}

export function definePrompt<TShape extends z.ZodRawShape>(
  def: McpPromptDefinition<TShape>,
): McpPromptDefinition<TShape> {
  return def;
}

export function defineMcpModule(
  def: McpModuleDefinition,
): McpModuleDefinition {
  return {
    ...def,
    kind: def.kind ?? McpProviderKind.BUILTIN,
    prompts: def.prompts ?? [],
  };
}

function formatZodType(schema: z.ZodTypeAny): string {
  if (schema instanceof z.ZodString) return "string";
  if (schema instanceof z.ZodNumber) return "number";
  if (schema instanceof z.ZodBoolean) return "boolean";
  if (schema instanceof z.ZodEnum) {
    const options = schema.options as readonly string[];
    return options.map((v) => `"${v}"`).join(" | ");
  }
  if (schema instanceof z.ZodArray) return "array";
  if (schema instanceof z.ZodObject) return "object";
  if (schema instanceof z.ZodLiteral) return JSON.stringify(schema.value);
  return "unknown";
}

export function introspectZodShape(shape: z.ZodRawShape): McpToolParameter[] {
  const params: McpToolParameter[] = [];

  for (const [name, rawField] of Object.entries(shape)) {
    let current = rawField as z.ZodTypeAny;
    let required = true;
    let defaultValue: string | undefined;
    let description = current.description;

    // Unwrap optional / default / nullable wrappers to inspect underlying type
    for (let i = 0; i < 6; i++) {
      if (!description && current.description) {
        description = current.description;
      }
      if (current instanceof z.ZodOptional) {
        required = false;
        current = current.unwrap() as z.ZodTypeAny;
        continue;
      }
      if (current instanceof z.ZodDefault) {
        required = false;
        const rawDefault = current.def.defaultValue;
        const val =
          typeof rawDefault === "function"
            ? (rawDefault as () => unknown)()
            : rawDefault;
        defaultValue =
          typeof val === "string" ? val : JSON.stringify(val);
        current = current.unwrap() as z.ZodTypeAny;
        continue;
      }
      if (current instanceof z.ZodNullable) {
        required = false;
        current = current.unwrap() as z.ZodTypeAny;
        continue;
      }
      break;
    }

    if (!description && current.description) {
      description = current.description;
    }

    params.push({
      name,
      type: formatZodType(current),
      required,
      ...(defaultValue !== undefined ? { defaultValue } : {}),
      description: description ?? "",
    });
  }

  return params;
}

export function buildModuleToolDescriptors(
  mod: McpModuleDefinition,
): McpToolDescriptor[] {
  return mod.tools.map((tool) => {
    const shape =
      typeof tool.inputSchema === "function"
        ? tool.inputSchema({ readonlyEndpoint: false })
        : tool.inputSchema;

    const description =
      typeof tool.description === "function"
        ? tool.description({ readonlyEndpoint: false })
        : tool.description;

    const requiredScope: McpScope =
      tool.catalogScope ??
      (typeof tool.requiredScope === "function"
        ? McpScope.READ
        : tool.requiredScope);

    return {
      name: tool.name,
      moduleId: mod.id,
      moduleName: mod.name,
      title: tool.title,
      description,
      requiredScope,
      readonlyAvailable: tool.readonlyAvailable,
      risk: tool.risk,
      parameters: introspectZodShape(shape),
      exampleArgs: tool.exampleArgs,
    };
  });
}

export function buildModuleDescriptor(
  mod: McpModuleDefinition,
): McpModuleDescriptor {
  return {
    id: mod.id,
    name: mod.name,
    description: mod.description,
    version: mod.version,
    kind: mod.kind ?? McpProviderKind.BUILTIN,
    toolCount: mod.tools.length,
    promptCount: mod.prompts?.length ?? 0,
    readonlyToolCount: mod.tools.filter((t) => t.readonlyAvailable).length,
  };
}
