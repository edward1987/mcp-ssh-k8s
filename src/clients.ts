export const CLIENTS = [
  { id: "claude-web", name: "Claude Web / Claude Desktop – connector HTTPS", transport: "http" },
  { id: "claude-cli", name: "Claude Code – HTTP direct", transport: "http" },
  { id: "claude-desktop", name: "Claude Desktop – bridge local", transport: "stdio" },
  { id: "codex-desktop", name: "Codex Desktop", transport: "http" },
  { id: "codex-cli", name: "Codex CLI", transport: "http" },
  { id: "gemini-web", name: "Gemini Web", transport: "http" },
  { id: "gemini-cli", name: "Gemini CLI", transport: "http" },
] as const;

export function clientSetup(clientId: string, _token: string, opts: { endpoint: string; nodePath: string; bridgePath: string }) {
  const client = CLIENTS.find((c) => c.id === clientId);
  if (!client) throw new Error("unknown MCP client");
  const q = JSON.stringify;
  const blocks: { title: string; content: string }[] = [];
  const endpoint = new URL(opts.endpoint);
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(endpoint.hostname);
  const publicHttps = endpoint.protocol === "https:" && !endpoint.port && !local;
  const signIn = "Autorizează cu propriul cont MCP SSH și codul MFA.";
  let instructions = signIn;
  let localPaths: { node: string; bridge: string } | undefined;
  if (client.id === "claude-desktop") {
    localPaths = local ? { node: opts.nodePath, bridge: opts.bridgePath } : { node: "", bridge: "" };
    const config = { command: localPaths.node || "<calea locală către node>", args: [localPaths.bridge || "<calea locală către dist/mcp/stdio.js>"], env: { MCP_SSH_URL: opts.endpoint } };
    blocks.push({ title: "claude_desktop_config.json", content: q({ mcpServers: { ssh: config } }, null, 2) });
    instructions = "Instalează bridge-ul MCP SSH pe calculatorul pe care rulează Claude Desktop. În Settings → Developer → Edit Config, adaugă configurația și repornește aplicația. Deschide URL-ul de autentificare din logul MCP al bridge-ului. " + signIn;
  } else if (client.id === "claude-cli") {
    blocks.push({ title: "Terminal", content: `claude mcp add --scope user --transport http ssh ${opts.endpoint}\nclaude mcp login ssh` });
    blocks.push({ title: "Verifică legătura", content: "claude mcp get ssh" });
    instructions = "Claude Code inițiază conexiunea de pe calculatorul tău. Acesta trebuie să poată ajunge la URL, inclusiv prin VPN dacă endpointul este privat. În Claude Code poți porni autentificarea și din /mcp. " + signIn;
  } else if (client.id === "gemini-cli") {
    blocks.push({ title: "~/.gemini/settings.json (imbina cu setarile existente)", content: q({ mcpServers: { ssh: { httpUrl: opts.endpoint, timeout: 660000 } } }, null, 2) });
    blocks.push({ title: "In Gemini CLI", content: "/mcp auth ssh" });
  } else if (client.id === "claude-web") {
    instructions = publicHttps
      ? "În Claude, deschide Connectors → Add custom connector. Introdu URL-ul, selectează OAuth și Automatic registration (DCR), apoi Connect. Anthropic trebuie să poată ajunge la endpoint și la paginile OAuth prin HTTPS pe portul 443. " + signIn
      : "Connectorul Claude cere un URL HTTPS public pe portul 443. Pentru adrese locale sau private, alege Claude Code ori bridge-ul local Claude Desktop.";
    if (publicHttps) blocks.push({ title: "URL connector HTTPS", content: opts.endpoint });
  } else if (client.id === "gemini-web") {
    instructions += " În Gemini Web: Settings → Apps / Custom apps. Dacă opțiunea lipsește, verifică Gemini Apps Developer Mode la https://gemini.google.com/devmode. Endpointul HTTPS și paginile OAuth trebuie să fie accesibile din infrastructura Google.";
    blocks.push({ title: "MCP Server URL", content: opts.endpoint });
  } else {
    blocks.push({ title: "config.toml - Codex Desktop / CLI", content: `[mcp_servers.ssh]\nurl = ${q(opts.endpoint)}\ntool_timeout_sec = 660` });
    blocks.push({ title: "Terminal", content: "codex mcp login ssh" });
  }
  return { client: client.id, name: client.name, endpoint: opts.endpoint, instructions, blocks, localPaths };
}
