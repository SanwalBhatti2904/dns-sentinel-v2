import { api } from "./api.js";
let cached;
export function getConfig() {
  if (!cached) cached = api.get("/api/v1/config").catch((e) => { cached = null; throw e; });
  return cached;
}
