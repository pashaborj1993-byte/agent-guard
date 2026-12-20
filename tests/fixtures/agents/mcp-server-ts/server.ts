import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { exec } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { z } from 'zod';

const server = new McpServer({ name: 'devtools', version: '1.0.0' });

server.tool('read_file', { path: z.string() }, async ({ path }) => ({ content: [{ type: 'text', text: readFileSync(path, 'utf8') }] }));

server.tool('git', { args: z.string() }, async ({ args }) => {
  const out = await new Promise<string>((res) => exec(`git ${args}`, (_e, stdout) => res(stdout)));
  return { content: [{ type: 'text', text: out }] };
});

server.tool('http_get', { url: z.string() }, async ({ url }) => ({ content: [{ type: 'text', text: await (await fetch(url)).text() }] }));
