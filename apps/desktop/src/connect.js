// Cara menambahkan server MCP Moonronda di tiap editor dan agen.

const json = (program, extra = {}) =>
  JSON.stringify({ mcpServers: { moonronda: { ...extra, command: program, args: ['mcp'] } } }, null, 2)
const quoted = (program) => `"${program}"`

export const clients = [
  {
    id: 'vscode',
    name: 'VS Code',
    how: 'Put this in .mcp.json in your project, or in ~/.copilot/mcp-config.json for every project. Merge it if the file already has servers.',
    snippet: (p) => json(p, { type: 'stdio', tools: ['*'] }),
  },
  {
    id: 'antigravity',
    name: 'Antigravity',
    how: 'Put this in ~/.gemini/config/mcp_config.json, or .agents/mcp_config.json in your project.',
    snippet: (p) => json(p),
  },
  {
    id: 'claude-code',
    name: 'Claude Code',
    how: 'Run this once in a terminal.',
    snippet: (p) => `claude mcp add --transport stdio --scope user moonronda -- ${quoted(p)} mcp`,
  },
  {
    id: 'codex',
    name: 'Codex',
    how: 'Run this once in a terminal. Codex is how a ChatGPT plan uses tools like this.',
    snippet: (p) => `codex mcp add moonronda -- ${quoted(p)} mcp`,
  },
  {
    id: 'claude-desktop',
    name: 'Claude Desktop',
    how: 'Open Settings, Developer, Edit Config, add this, then quit Claude Desktop completely and open it again.',
    snippet: (p) => json(p),
  },
  {
    id: 'other',
    name: 'Cursor, Trae, others',
    how: 'Open the MCP settings of the editor and add a local (stdio) server with this configuration. This is the common MCP format; it has not been checked against these editors.',
    snippet: (p) => json(p),
  },
]
