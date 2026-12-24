/**
 * Spec 010 §§6.3, 6.4 / 010-AC4 — MCP tool & prompt space-resolver completeness test.
 *
 * Connects a real MCP `Client` over `InMemoryTransport` to `buildFolioMcpServer`,
 * asserts 59/59 tools + `prompts/get` are declared with zero stale keys, and verifies
 * every resolver's argument key against each tool's real JSON inputSchema.
 */
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { describe, expect, it } from 'vitest';
import type { User } from '../../shared/contracts.js';
import {
  buildFolioMcpServer,
  MCP_PROMPT_SPACE_RESOLVER,
  MCP_TOOL_SPACE_RESOLVERS,
  type McpActor,
} from '../mcp.js';

const EXPECTED_TOOL_COUNT = 59;

/**
 * Tools whose resolver names an optional input argument with an explicit documented fallback.
 * Any tool NOT in this set MUST mark its resolver arg as `required` in its Zod/JSON schema.
 */
const ALLOWED_OPTIONAL_RESOLVER_ARGS: Readonly<Record<string, string>> = {};

describe('010-AC4: MCP tool and prompt space-resolver completeness', () => {
  const actor: McpActor = {
    user: {
      id: '00000000-0000-0000-0000-000000000001',
      email: 'agent@acme.example',
      name: 'Agent Tester',
      isAdmin: false,
      disabled: false,
      createdAt: new Date(0).toISOString(),
    } satisfies User,
    scopes: ['read', 'write'],
    tokenId: 'pat-completeness',
    authContext: { authKind: 'pat', tokenId: 'pat-completeness' },
  };

  it('010-AC4: covers all 59 registered MCP tools with zero missing or stale resolvers', async () => {
    const server = buildFolioMcpServer(actor);
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'folio-mcp-completeness-test', version: '1.0.0' });

    await Promise.all([client.connect(clientTransport), server.connect(serverTransport)]);
    try {
      const { tools } = await client.listTools();
      const registeredNames = tools.map((t) => t.name).sort();
      const resolverNames = Object.keys(MCP_TOOL_SPACE_RESOLVERS).sort();

      expect(registeredNames.length).toBe(EXPECTED_TOOL_COUNT);
      expect(resolverNames.length).toBe(EXPECTED_TOOL_COUNT);

      const missing = registeredNames.filter((name) => !Object.hasOwn(MCP_TOOL_SPACE_RESOLVERS, name));
      const stale = resolverNames.filter((name) => !registeredNames.includes(name));
      expect(missing).toEqual([]);
      expect(stale).toEqual([]);
    } finally {
      await client.close();
      await server.close();
    }
  });

  it('010-AC4: validates every MCP tool resolver argument key against the real tool inputSchema', async () => {
    const server = buildFolioMcpServer(actor);
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'folio-mcp-schema-check', version: '1.0.0' });

    await Promise.all([client.connect(clientTransport), server.connect(serverTransport)]);
    try {
      const { tools } = await client.listTools();
      const violations: string[] = [];

      for (const tool of tools) {
        const spec = MCP_TOOL_SPACE_RESOLVERS[tool.name];
        if (!spec) {
          violations.push(`${tool.name}: missing resolver`);
          continue;
        }
        if (spec.kind === 'none' || spec.kind === 'creating') {
          continue;
        }
        const argKey = spec.arg;
        const schema = tool.inputSchema as {
          properties?: Record<string, unknown>;
          required?: string[];
        };
        const properties = schema.properties ?? {};
        const required = new Set(schema.required ?? []);

        if (!Object.hasOwn(properties, argKey)) {
          violations.push(`${tool.name}: resolver declares arg "${argKey}" which does not exist in inputSchema.properties (${Object.keys(properties).join(', ')})`);
          continue;
        }
        if (!required.has(argKey) && ALLOWED_OPTIONAL_RESOLVER_ARGS[tool.name] !== argKey) {
          violations.push(`${tool.name}: resolver arg "${argKey}" is optional in inputSchema without a documented fallback`);
        }
      }

      expect(violations).toEqual([]);

      // Explicitly verify folio_table_list (optional space arg) stays PG-only (`none`).
      expect(MCP_TOOL_SPACE_RESOLVERS.folio_table_list).toEqual({ kind: 'none' });
      // Explicitly verify save_base and publish_artifact require `space`.
      const byName = new Map(tools.map((t) => [t.name, t]));
      expect((byName.get('save_base')?.inputSchema.required ?? [])).toContain('space');
      expect((byName.get('publish_artifact')?.inputSchema.required ?? [])).toContain('space');
    } finally {
      await client.close();
      await server.close();
    }
  });

  it('010-AC4: declares MCP_PROMPT_SPACE_RESOLVER for prompts/get', async () => {
    expect(MCP_PROMPT_SPACE_RESOLVER).toEqual({ kind: 'skill', arg: 'name' });

    const server = buildFolioMcpServer(actor);
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'folio-mcp-prompt-check', version: '1.0.0' });

    await Promise.all([client.connect(clientTransport), server.connect(serverTransport)]);
    try {
      // Server advertises prompts capability (listPrompts succeeds without MethodNotFound).
      const caps = client.getServerCapabilities();
      expect(caps?.prompts).toBeDefined();
    } finally {
      await client.close();
      await server.close();
    }
  });
});
