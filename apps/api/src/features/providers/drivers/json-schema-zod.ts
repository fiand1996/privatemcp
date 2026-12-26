import { z } from "zod";
import type { McpToolParameter } from "@repo/contracts";

function fieldJsonSchemaToZod(raw: unknown): z.ZodTypeAny {
  if (!raw || typeof raw !== "object") {
    return z.unknown();
  }

  const schema = raw as Record<string, unknown>;
  const description =
    typeof schema.description === "string" ? schema.description : undefined;

  let zodType: z.ZodTypeAny;

  if (Array.isArray(schema.enum) && schema.enum.length > 0) {
    const allStrings = schema.enum.every((v) => typeof v === "string");
    if (allStrings && schema.enum.length >= 1) {
      zodType = z.enum(schema.enum as [string, ...string[]]);
    } else {
      zodType = z.unknown();
    }
  } else {
    const rawType = Array.isArray(schema.type)
      ? schema.type.find((t) => t !== "null")
      : schema.type;

    switch (rawType) {
      case "string":
        zodType = z.string();
        break;
      case "integer":
        zodType = z.number().int();
        break;
      case "number":
        zodType = z.number();
        break;
      case "boolean":
        zodType = z.boolean();
        break;
      case "array":
        zodType = z.array(fieldJsonSchemaToZod(schema.items));
        break;
      case "object": {
        const props =
          schema.properties && typeof schema.properties === "object"
            ? (schema.properties as Record<string, unknown>)
            : null;
        if (props && Object.keys(props).length > 0) {
          zodType = jsonSchemaToZodObject(schema);
        } else {
          zodType = z.record(z.string(), z.unknown());
        }
        break;
      }
      default:
        zodType = z.unknown();
        break;
    }
  }

  const isNullable =
    schema.nullable === true ||
    (Array.isArray(schema.type) && schema.type.includes("null"));
  if (isNullable) {
    zodType = zodType.nullable();
  }

  if (description) {
    zodType = zodType.describe(description);
  }

  return zodType;
}

export function jsonSchemaToZodObject(
  inputSchema: Record<string, unknown> | undefined,
): z.ZodObject<z.ZodRawShape> {
  const shape: Record<string, z.ZodTypeAny> = {};
  if (!inputSchema || typeof inputSchema !== "object") {
    return z.object(shape).passthrough();
  }

  const properties =
    inputSchema.properties && typeof inputSchema.properties === "object"
      ? (inputSchema.properties as Record<string, unknown>)
      : {};
  const requiredSet = new Set(
    Array.isArray(inputSchema.required)
      ? inputSchema.required.filter((v): v is string => typeof v === "string")
      : [],
  );

  for (const [key, propSchema] of Object.entries(properties)) {
    let field = fieldJsonSchemaToZod(propSchema);
    if (!requiredSet.has(key)) {
      field = field.optional();
    }
    shape[key] = field;
  }

  return z.object(shape).passthrough();
}

function formatJsonSchemaType(raw: unknown): string {
  if (!raw || typeof raw !== "object") return "unknown";
  const schema = raw as Record<string, unknown>;
  if (Array.isArray(schema.enum) && schema.enum.length > 0) {
    return schema.enum.map((v) => JSON.stringify(v)).join(" | ");
  }
  if (Array.isArray(schema.type)) {
    return schema.type.join(" | ");
  }
  if (typeof schema.type === "string") {
    return schema.type;
  }
  return "unknown";
}

export function jsonSchemaToToolParameters(
  inputSchema: Record<string, unknown> | undefined,
): McpToolParameter[] {
  if (!inputSchema || typeof inputSchema !== "object") return [];
  const properties =
    inputSchema.properties && typeof inputSchema.properties === "object"
      ? (inputSchema.properties as Record<string, unknown>)
      : {};
  const requiredSet = new Set(
    Array.isArray(inputSchema.required)
      ? inputSchema.required.filter((v): v is string => typeof v === "string")
      : [],
  );

  return Object.entries(properties).map(([name, rawProp]) => {
    const prop =
      rawProp && typeof rawProp === "object"
        ? (rawProp as Record<string, unknown>)
        : {};
    const hasDefault = prop.default !== undefined;
    return {
      name,
      type: formatJsonSchemaType(prop),
      required: requiredSet.has(name),
      ...(hasDefault
        ? {
            defaultValue:
              typeof prop.default === "string"
                ? prop.default
                : JSON.stringify(prop.default),
          }
        : {}),
      description: typeof prop.description === "string" ? prop.description : "",
    };
  });
}
