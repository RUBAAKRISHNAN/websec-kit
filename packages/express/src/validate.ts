import type { Request, RequestHandler } from "express";
import { logBlocked, sendError, type WebsecContext } from "./context";
import { pinQuery } from "./sanitize";

/*
 * Standard Schema (https://standardschema.dev) is a tiny shared interface that
 * zod 4 (and 3.24+), valibot and arktype all implement. Accepting it means we
 * don't tie users to one zod version.
 */
export interface StandardSchemaV1<Output = unknown> {
  readonly "~standard": {
    readonly version: 1;
    readonly vendor: string;
    readonly validate: (value: unknown) => StandardResult<Output> | Promise<StandardResult<Output>>;
  };
}
type StandardResult<Output> =
  | { readonly value: Output; readonly issues?: undefined }
  | { readonly issues: readonly StandardIssue[] };
interface StandardIssue {
  readonly message: string;
  readonly path?: readonly (PropertyKey | { readonly key: PropertyKey })[] | undefined;
}

export interface ValidationSchemas {
  body?: StandardSchemaV1;
  query?: StandardSchemaV1;
  params?: StandardSchemaV1;
}

export interface ValidationIssue {
  location: "body" | "query" | "params";
  path: string;
  message: string;
}

const LOCATIONS = ["params", "query", "body"] as const;

function issuePath(issue: StandardIssue): string {
  return (issue.path ?? [])
    .map((part) => String(typeof part === "object" ? part.key : part))
    .join(".");
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Validates body, query and params. On success the PARSED values replace the
 * originals, so routes only see validated data (unknown fields stripped by
 * zod's default object behaviour). On failure: 400 VALIDATION_FAILED, with
 * the issues listed only when validation.exposeIssues is true.
 *
 * validation.stripUnknown: false rejects unknown top-level fields instead.
 * validate() always runs when you add it to a route, whatever
 * validation.enabled says: skipping validation silently would be unsafe.
 */
export function createValidate(ctx: WebsecContext, schemas: ValidationSchemas): RequestHandler {
  const { stripUnknown, exposeIssues } = ctx.config.validation;

  const run = async (req: Request): Promise<ValidationIssue[]> => {
    const issues: ValidationIssue[] = [];
    const results: Partial<Record<(typeof LOCATIONS)[number], unknown>> = {};
    for (const location of LOCATIONS) {
      const schema = schemas[location];
      if (schema === undefined) continue;
      const input: unknown = req[location];
      const result = await schema["~standard"].validate(input);
      if (result.issues !== undefined) {
        for (const issue of result.issues) {
          issues.push({ location, path: issuePath(issue), message: issue.message });
        }
        continue;
      }
      if (!stripUnknown && isRecord(input) && isRecord(result.value)) {
        const output = result.value;
        for (const key of Object.keys(input)) {
          if (!(key in output)) issues.push({ location, path: key, message: "Unknown field" });
        }
      }
      results[location] = result.value;
    }
    if (issues.length === 0) {
      if ("body" in results) req.body = results.body;
      if ("params" in results) req.params = results.params as Request["params"];
      if ("query" in results) {
        pinQuery(req);
        (req as { query: unknown }).query = results.query;
      }
    }
    return issues;
  };

  return function validate(req, res, next) {
    run(req).then(
      (issues) => {
        if (issues.length === 0) {
          next();
          return;
        }
        logBlocked(ctx, req, "VALIDATION_FAILED", {
          fields: issues.map((i) => `${i.location}.${i.path}`),
        });
        sendError(
          req,
          res,
          400,
          "VALIDATION_FAILED",
          "The request is not valid.",
          exposeIssues ? { issues } : {},
        );
      },
      (error: unknown) => {
        next(error);
      },
    );
  };
}
