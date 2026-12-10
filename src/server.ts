// ============================================================================
// b1-mcp-server — Server Setup
// ============================================================================
//
// Creates the MCP server and registers all tools.
//
// Connection model:
//   The server starts WITHOUT any connection. The AI uses the
//   connect_database tool to switch between databases loaded from
//   ~/.claude/connections.json. DirectDb, Service Layer, or both are connected
//   from the same profile, depending on which credentials it configures.
//
// ============================================================================

import { createRequire } from 'node:module';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { loadConfig, Config } from './config/settings.js';
import { AuditLogger } from './logging/auditLogger.js';
import { DbAdapter, DirectDbModule } from './db/adapter.js';
import { ServiceLayerAdapter } from './sl/serviceLayerAdapter.js';
import { ConnectionManager } from './config/connectionManager.js';
import { UnlockListener } from './config/unlockSocket.js';
import { RateLimiter } from './rateLimit/rateLimiter.js';
import { registerSqlTool } from './tools/executeSql.js';
import { registerSchemaTool } from './tools/schemaIntrospection.js';
import { registerCheckConnectionTool } from './tools/checkConnection.js';
import { createServiceLayerRelogin, registerConnectDatabaseTool } from './tools/connectDatabase.js';
import { registerServiceLayerTool } from './tools/executeServiceLayer.js';
import { OperationCoordinator } from './security/operationCoordinator.js';
import { ServiceLayerTrustStore } from './security/serviceLayerTrustStore.js';

// Read from package.json rather than hardcoding: a literal here silently drifted
// to 1.0.0 while the package was 1.1.0, and serverInfo.version is what an
// operator reads to confirm a restart actually picked up new code.
// '../package.json' resolves identically from src/ (tsx, vitest) and dist/
// (published: node_modules/b1-mcp-server/dist/server.js -> ../package.json).
const SERVER_VERSION: string = createRequire(import.meta.url)('../package.json').version;

export interface CreatedServer {
  server: McpServer;
  /** Exposed so the entry point can disconnect both sides on shutdown. */
  adapter: DbAdapter;
  slAdapter: ServiceLayerAdapter;
  /** Names passed to server.tool(), in registration order, for the startup log. */
  toolNames: string[];
  /** Exposed so the entry point can zero the key and remove the unlock socket on exit. */
  connectionManager: ConnectionManager;
  unlockListener: UnlockListener;
}

/**
 * Creates, initialises, and returns the MCP server with its adapters.
 *
 * @param directDb - A DirectDb instance (src/db/directDb.ts) or a test double.
 */
export async function createServer(
  directDb: DirectDbModule,
): Promise<CreatedServer> {
  const config = loadConfig();
  const logger = new AuditLogger(config);

  // Create adapters (both start unconnected)
  const adapter = new DbAdapter(directDb);
  const slAdapter = new ServiceLayerAdapter();
  const coordinator = new OperationCoordinator();
  const slTrustStore = new ServiceLayerTrustStore(config.slTrustFile);

  // Load connection profiles
  const connectionManager = new ConnectionManager(config.connectionsFile || undefined);
  // Encrypted credentials: open the unlock socket whenever the manager locks
  // (at startup, or after the passphrase changes under a running server).
  const unlockListener = new UnlockListener({
    target: connectionManager,
    onExhausted: () => { connectionManager.unlockDisabled = true; },
  });
  connectionManager.onLocked = () => {
    unlockListener.ensure().catch((err: Error) =>
      console.error(`[unlock] Could not open the unlock socket: ${err.message}`));
  };
  connectionManager.load();

  const rateLimiter = new RateLimiter({
    maxCalls: config.rateLimitMaxCalls,
    windowMs: config.rateLimitWindowMs,
  });

  // Create MCP server
  const server = new McpServer({
    name: 'b1-mcp-server',
    version: SERVER_VERSION,
  });

  // Record each name through the public server.tool(): the SDK keeps its
  // registry private, and a hand-written list in the startup log went stale.
  const toolNames: string[] = [];
  const registerTool = server.tool.bind(server) as (name: string, ...rest: unknown[]) => unknown;
  server.tool = ((name: string, ...rest: unknown[]) => {
    toolNames.push(name);
    return registerTool(name, ...rest);
  }) as typeof server.tool;

  // Register tools — all tools share the same adapters (single active connection)
  registerConnectDatabaseTool(server, adapter, slAdapter, logger, config, connectionManager, rateLimiter, coordinator, slTrustStore);
  registerSqlTool(server, adapter, logger, config, rateLimiter, coordinator);
  registerSchemaTool(server, adapter, logger, config, rateLimiter, coordinator);
  registerServiceLayerTool(
    server, slAdapter, adapter, logger, config, rateLimiter, coordinator, connectionManager,
    createServiceLayerRelogin(slAdapter, config, connectionManager, slTrustStore),
  );
  registerCheckConnectionTool(server, adapter, slAdapter, logger, config, rateLimiter, coordinator);

  const profileCount = connectionManager.listAll().length;
  logger.debug(
    `All tools registered. No database connected. ${profileCount} profile(s) available — use connect_database tool.`
  );

  return { server, adapter, slAdapter, toolNames, connectionManager, unlockListener };
}
