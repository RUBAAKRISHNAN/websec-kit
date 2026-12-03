// The Express 4 copy is installed under the alias "express4" so both major
// versions can be tested side by side. It has the same public API surface we
// use, so the Express 5 types are reused for it.
declare module "express4" {
  import express from "express";
  export default express;
}
