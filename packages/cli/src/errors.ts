/** An error the user can act on: printed as a plain message (no stack), exit code 2. */
export class CliError extends Error {
  override name = "CliError";
}
