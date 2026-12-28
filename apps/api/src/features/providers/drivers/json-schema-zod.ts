import { z } from "zod";
import type { McpToolParameter } from "@repo/contracts";

const MAX_SCHEMA_DEPTH = 16;

type JsonSchemaObject = Record<string, unknown>;
type PrimitiveLiteral = string | number | boolean | null;

function isPrimitiveLiteral(value: unknown): value is PrimitiveLiteral {
  return (
    value === null ||
    typeof value === "string" ||
    typeof value === "number" ||
    typeof value === "boolean"
  );
}

function isPlainObject(value: unknown): value is JsonSchemaObject {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function resolveLocalRef(
  ref: string,
  rootSchema: JsonSchemaObject,
): JsonSchemaObject | null {
  if (!ref.startsWith("#/")) return null;
  const tokens = ref
    .slice(2)
    .split("/")
    .map((token) => token.replace(/~1/g, "/").replace(/~0/g, "~"));

  let current: unknown = rootSchema;
  for (const token of tokens) {
    if (Array.isArray(current)) {
      const idx = Number.parseInt(token, 10);
      if (!Number.isInteger(idx) || idx < 0 || idx >= current.length) {
        return null;
      }
      current = current[idx];
    } else if (isPlainObject(current) && token in current) {
      current = current[token];
    } else {
      return null;
    }
  }

  return isPlainObject(current) ? current : null;
}

function isNullOnlySchema(
  raw: unknown,
  rootSchema: JsonSchemaObject,
  seenRefs: Set<string>,
): boolean {
  if (!isPlainObject(raw)) return false;
  if (typeof raw.$ref === "string" && !seenRefs.has(raw.$ref)) {
    const resolved = resolveLocalRef(raw.$ref, rootSchema);
    if (resolved) {
      return isNullOnlySchema(
        resolved,
        rootSchema,
        new Set([...seenRefs, raw.$ref]),
      );
    }
  }
  if (raw.type === "null") return true;
  if ("const" in raw && raw.const === null) return true;
  if (Array.isArray(raw.enum) && raw.enum.length === 1 && raw.enum[0] === null) {
    return true;
  }
  return false;
}

function resolveSchemaIfRef(
  raw: unknown,
  rootSchema: JsonSchemaObject,
  seenRefs: Set<string>,
): { schema: JsonSchemaObject; nextSeen: Set<string> } | null {
  if (!isPlainObject(raw)) return null;
  if (typeof raw.$ref !== "string") {
    return { schema: raw, nextSeen: seenRefs };
  }
  if (seenRefs.has(raw.$ref)) return null;
  const target = resolveLocalRef(raw.$ref, rootSchema);
  if (!target) return null;

  const nextSeen = new Set([...seenRefs, raw.$ref]);
  // Merge sibling keywords (e.g. description / nullable / default) alongside $ref
  const merged: JsonSchemaObject = { ...target };
  for (const [k, v] of Object.entries(raw)) {
    if (k !== "$ref") {
      merged[k] = v;
    }
  }
  return resolveSchemaIfRef(merged, rootSchema, nextSeen);
}

function singleTypeToZod(
  typeName: string,
  schema: JsonSchemaObject,
  rootSchema: JsonSchemaObject,
  seenRefs: Set<string>,
  depth: number,
): z.ZodTypeAny {
  switch (typeName) {
    case "string":
      return z.string();
    case "integer":
      return z.number().int();
    case "number":
      return z.number();
    case "boolean":
      return z.boolean();
    case "null":
      return z.null();
    case "array":
      return z.array(
        fieldJsonSchemaToZod(schema.items, rootSchema, seenRefs, depth + 1),
      );
    case "object": {
      const props = isPlainObject(schema.properties) ? schema.properties : null;
      if (props && Object.keys(props).length > 0) {
        return jsonSchemaToZodObjectInternal(
          schema,
          rootSchema,
          seenRefs,
          depth + 1,
        );
      }
      if (isPlainObject(schema.additionalProperties)) {
        return z.record(
          z.string(),
          fieldJsonSchemaToZod(
            schema.additionalProperties,
            rootSchema,
            seenRefs,
            depth + 1,
          ),
        );
      }
      return z.record(z.string(), z.unknown());
    }
    default:
      return z.unknown();
  }
}

function buildUnionZod(
  branches: unknown[],
  rootSchema: JsonSchemaObject,
  seenRefs: Set<string>,
  depth: number,
): { zodType: z.ZodTypeAny; hasNull: boolean } {
  let hasNull = false;
  const nonNullZod: z.ZodTypeAny[] = [];

  for (const branch of branches) {
    if (isNullOnlySchema(branch, rootSchema, seenRefs)) {
      hasNull = true;
      continue;
    }
    nonNullZod.push(
      fieldJsonSchemaToZod(branch, rootSchema, seenRefs, depth + 1),
    );
  }

  if (nonNullZod.length === 0) {
    return { zodType: hasNull ? z.null() : z.unknown(), hasNull: false };
  }
  if (nonNullZod.length === 1) {
    return { zodType: nonNullZod[0]!, hasNull };
  }
  return {
    zodType: z.union(
      nonNullZod as [z.ZodTypeAny, z.ZodTypeAny, ...z.ZodTypeAny[]],
    ),
    hasNull,
  };
}

function tryMergeAllOfObjects(
  branches: unknown[],
  rootSchema: JsonSchemaObject,
  seenRefs: Set<string>,
  siblingSchema?: JsonSchemaObject,
  depth = 0,
): JsonSchemaObject | null {
  if (depth > MAX_SCHEMA_DEPTH) return null;
  const mergedProps: JsonSchemaObject = {};
  const mergedRequired = new Set<string>();
  let anyObjectProps = false;

  for (const branch of branches) {
    const resolved = resolveSchemaIfRef(branch, rootSchema, seenRefs);
    if (!resolved) return null;
    const s =
      Array.isArray(resolved.schema.allOf) && resolved.schema.allOf.length > 0
        ? (tryMergeAllOfObjects(
            resolved.schema.allOf,
            rootSchema,
            resolved.nextSeen,
            resolved.schema,
            depth + 1,
          ) ?? resolved.schema)
        : resolved.schema;
    const isObj =
      s.type === "object" ||
      (s.type === undefined && isPlainObject(s.properties));
    if (!isObj) return null;

    if (isPlainObject(s.properties)) {
      anyObjectProps = true;
      Object.assign(mergedProps, s.properties);
    }
    if (Array.isArray(s.required)) {
      for (const reqKey of s.required) {
        if (typeof reqKey === "string") mergedRequired.add(reqKey);
      }
    }
  }

  if (siblingSchema) {
    if (isPlainObject(siblingSchema.properties)) {
      anyObjectProps = true;
      Object.assign(mergedProps, siblingSchema.properties);
    }
    if (Array.isArray(siblingSchema.required)) {
      for (const reqKey of siblingSchema.required) {
        if (typeof reqKey === "string") mergedRequired.add(reqKey);
      }
    }
  }

  if (!anyObjectProps) return null;
  return {
    type: "object",
    properties: mergedProps,
    ...(mergedRequired.size > 0
      ? { required: Array.from(mergedRequired) }
      : {}),
  };
}

function fieldJsonSchemaToZod(
  raw: unknown,
  rootSchema: JsonSchemaObject,
  seenRefs: Set<string>,
  depth: number,
): z.ZodTypeAny {
  if (depth > MAX_SCHEMA_DEPTH || !isPlainObject(raw)) {
    return z.unknown();
  }

  const resolved = resolveSchemaIfRef(raw, rootSchema, seenRefs);
  if (!resolved) {
    return z.unknown();
  }
  const { schema, nextSeen } = resolved;

  const description =
    typeof schema.description === "string" ? schema.description : undefined;

  let zodType: z.ZodTypeAny;
  let alreadyNullable = false;

  if ("const" in schema) {
    zodType = isPrimitiveLiteral(schema.const)
      ? z.literal(schema.const)
      : z.unknown();
  } else if (Array.isArray(schema.enum) && schema.enum.length > 0) {
    const allStrings = schema.enum.every((v) => typeof v === "string");
    if (allStrings) {
      zodType = z.enum(schema.enum as [string, ...string[]]);
    } else if (schema.enum.every(isPrimitiveLiteral)) {
      const unique = Array.from(new Set(schema.enum as PrimitiveLiteral[]));
      if (unique.length === 1) {
        zodType = z.literal(unique[0]!);
      } else {
        const literals: z.ZodTypeAny[] = unique.map((v) => z.literal(v));
        zodType = z.union(
          literals as [z.ZodTypeAny, z.ZodTypeAny, ...z.ZodTypeAny[]],
        );
      }
    } else {
      zodType = z.unknown();
    }
  } else if (Array.isArray(schema.anyOf) && schema.anyOf.length > 0) {
    const { zodType: unionZod, hasNull } = buildUnionZod(
      schema.anyOf,
      rootSchema,
      nextSeen,
      depth,
    );
    zodType = hasNull ? unionZod.nullable() : unionZod;
    alreadyNullable = hasNull;
  } else if (Array.isArray(schema.oneOf) && schema.oneOf.length > 0) {
    const { zodType: unionZod, hasNull } = buildUnionZod(
      schema.oneOf,
      rootSchema,
      nextSeen,
      depth,
    );
    zodType = hasNull ? unionZod.nullable() : unionZod;
    alreadyNullable = hasNull;
  } else if (Array.isArray(schema.allOf) && schema.allOf.length > 0) {
    const mergedObj = tryMergeAllOfObjects(
      schema.allOf,
      rootSchema,
      nextSeen,
      schema,
      depth,
    );
    if (mergedObj) {
      zodType = jsonSchemaToZodObjectInternal(
        mergedObj,
        rootSchema,
        nextSeen,
        depth + 1,
      );
    } else if (schema.allOf.length === 1) {
      zodType = fieldJsonSchemaToZod(
        schema.allOf[0],
        rootSchema,
        nextSeen,
        depth + 1,
      );
    } else {
      const parts = schema.allOf.map((branch) =>
        fieldJsonSchemaToZod(branch, rootSchema, nextSeen, depth + 1),
      );
      zodType = parts.reduce((acc, next) => z.intersection(acc, next));
    }
  } else if (Array.isArray(schema.type)) {
    const types = schema.type.filter((t): t is string => typeof t === "string");
    const hasNull = types.includes("null");
    const nonNullTypes = types.filter((t) => t !== "null");
    if (nonNullTypes.length === 0) {
      zodType = hasNull ? z.null() : z.unknown();
    } else if (nonNullTypes.length === 1) {
      const base = singleTypeToZod(
        nonNullTypes[0]!,
        schema,
        rootSchema,
        nextSeen,
        depth,
      );
      zodType = hasNull ? base.nullable() : base;
      alreadyNullable = hasNull;
    } else {
      const variants = nonNullTypes.map((t) =>
        singleTypeToZod(t, schema, rootSchema, nextSeen, depth),
      );
      const union = z.union(
        variants as [z.ZodTypeAny, z.ZodTypeAny, ...z.ZodTypeAny[]],
      );
      zodType = hasNull ? union.nullable() : union;
      alreadyNullable = hasNull;
    }
  } else if (typeof schema.type === "string") {
    zodType = singleTypeToZod(schema.type, schema, rootSchema, nextSeen, depth);
  } else if (isPlainObject(schema.properties)) {
    zodType = singleTypeToZod("object", schema, rootSchema, nextSeen, depth);
  } else if (schema.items !== undefined) {
    zodType = singleTypeToZod("array", schema, rootSchema, nextSeen, depth);
  } else {
    zodType = z.unknown();
  }

  if (schema.nullable === true && !alreadyNullable) {
    zodType = zodType.nullable();
  }

  if (description) {
    zodType = zodType.describe(description);
  }

  return zodType;
}

function normalizeRootObjectSchema(
  schema: JsonSchemaObject,
  rootSchema: JsonSchemaObject,
  seenRefs: Set<string>,
): JsonSchemaObject {
  const resolved = resolveSchemaIfRef(schema, rootSchema, seenRefs);
  const current = resolved ? resolved.schema : schema;
  const nextSeen = resolved ? resolved.nextSeen : seenRefs;

  if (Array.isArray(current.allOf) && current.allOf.length > 0) {
    const merged = tryMergeAllOfObjects(
      current.allOf,
      rootSchema,
      nextSeen,
      current,
    );
    if (merged) {
      return {
        ...current,
        properties: merged.properties,
        ...(merged.required ? { required: merged.required } : {}),
      };
    }
  }

  return current;
}

function jsonSchemaToZodObjectInternal(
  inputSchema: JsonSchemaObject,
  rootSchema: JsonSchemaObject,
  seenRefs: Set<string>,
  depth: number,
): z.ZodObject<z.ZodRawShape> {
  const shape: Record<string, z.ZodTypeAny> = {};
  const normalized = normalizeRootObjectSchema(
    inputSchema,
    rootSchema,
    seenRefs,
  );

  const properties = isPlainObject(normalized.properties)
    ? normalized.properties
    : {};
  const requiredSet = new Set(
    Array.isArray(normalized.required)
      ? normalized.required.filter((v): v is string => typeof v === "string")
      : [],
  );

  for (const [key, propSchema] of Object.entries(properties)) {
    let field = fieldJsonSchemaToZod(propSchema, rootSchema, seenRefs, depth);
    if (!requiredSet.has(key)) {
      field = field.optional();
    }
    shape[key] = field;
  }

  return z.object(shape).passthrough();
}

export function jsonSchemaToZodObject(
  inputSchema: Record<string, unknown> | undefined,
): z.ZodObject<z.ZodRawShape> {
  if (!isPlainObject(inputSchema)) {
    return z.object({}).passthrough();
  }
  return jsonSchemaToZodObjectInternal(inputSchema, inputSchema, new Set(), 0);
}

function formatJsonSchemaType(
  raw: unknown,
  rootSchema: JsonSchemaObject,
  seenRefs: Set<string>,
  depth: number,
): string {
  if (depth > MAX_SCHEMA_DEPTH || !isPlainObject(raw)) return "unknown";
  const resolved = resolveSchemaIfRef(raw, rootSchema, seenRefs);
  if (!resolved) return "unknown";
  const { schema, nextSeen } = resolved;

  let formatted: string;
  if ("const" in schema) {
    formatted = JSON.stringify(schema.const);
  } else if (Array.isArray(schema.enum) && schema.enum.length > 0) {
    formatted = schema.enum.map((v) => JSON.stringify(v)).join(" | ");
  } else if (Array.isArray(schema.anyOf) && schema.anyOf.length > 0) {
    formatted = schema.anyOf
      .map((b) => formatJsonSchemaType(b, rootSchema, nextSeen, depth + 1))
      .join(" | ");
  } else if (Array.isArray(schema.oneOf) && schema.oneOf.length > 0) {
    formatted = schema.oneOf
      .map((b) => formatJsonSchemaType(b, rootSchema, nextSeen, depth + 1))
      .join(" | ");
  } else if (Array.isArray(schema.allOf) && schema.allOf.length > 0) {
    formatted =
      schema.allOf.length === 1 && !isPlainObject(schema.properties)
        ? formatJsonSchemaType(schema.allOf[0], rootSchema, nextSeen, depth + 1)
        : "object";
  } else if (Array.isArray(schema.type)) {
    formatted = schema.type.join(" | ");
  } else if (schema.type === "array") {
    const itemType =
      schema.items !== undefined
        ? formatJsonSchemaType(schema.items, rootSchema, nextSeen, depth + 1)
        : "";
    formatted =
      itemType && itemType !== "unknown" && !itemType.includes(" | ")
        ? `${itemType}[]`
        : "array";
  } else if (typeof schema.type === "string") {
    formatted = schema.type;
  } else if (isPlainObject(schema.properties)) {
    formatted = "object";
  } else {
    formatted = "unknown";
  }

  if (schema.nullable === true && !formatted.includes("null")) {
    formatted = `${formatted} | null`;
  }
  return formatted;
}

export function jsonSchemaToToolParameters(
  inputSchema: Record<string, unknown> | undefined,
): McpToolParameter[] {
  if (!isPlainObject(inputSchema)) return [];
  const normalized = normalizeRootObjectSchema(
    inputSchema,
    inputSchema,
    new Set(),
  );
  const properties = isPlainObject(normalized.properties)
    ? normalized.properties
    : {};
  const requiredSet = new Set(
    Array.isArray(normalized.required)
      ? normalized.required.filter((v): v is string => typeof v === "string")
      : [],
  );

  return Object.entries(properties).map(([name, rawProp]) => {
    const prop = isPlainObject(rawProp) ? rawProp : {};
    const resolved = resolveSchemaIfRef(prop, inputSchema, new Set());
    const mergedProp = resolved ? resolved.schema : prop;
    const hasDefault = mergedProp.default !== undefined;
    return {
      name,
      type: formatJsonSchemaType(prop, inputSchema, new Set(), 0),
      required: requiredSet.has(name),
      ...(hasDefault
        ? {
            defaultValue:
              typeof mergedProp.default === "string"
                ? mergedProp.default
                : JSON.stringify(mergedProp.default),
          }
        : {}),
      description:
        typeof mergedProp.description === "string"
          ? mergedProp.description
          : "",
    };
  });
}
