/**
 * The released version of CAP SECURITY: the one place it is written. /api/health and the MCP server
 * (serverInfo.version) both read it. The operator's site lists the versions (caplogue-site/build.mjs,
 * VERSIONS); its build stops when the newest entry there is not this version.
 */
export const CAP_VERSION = "1.0.0";
