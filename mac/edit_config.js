// Adds or removes one MCP server in an AI app's settings, on the Mac. Reads the settings from
// standard input and prints the new version; mac/pactguard saves it and keeps a backup.
// Run with: osascript -l JavaScript edit_config.js connect|disconnect NAME COMMAND FOLDER
function edit(text, op, name, command, folder) {
  var data = text.trim() ? JSON.parse(text) : {};
  if (data === null || typeof data !== "object" || Array.isArray(data)) throw new Error("not a settings file");
  var servers = data.mcpServers === undefined ? {} : data.mcpServers;
  if (servers === null || typeof servers !== "object" || Array.isArray(servers)) throw new Error("bad mcpServers");
  if (op === "connect") servers[name] = { command: command, args: ["run", "--name", name, "--workspace", folder] };
  else delete servers[name];
  data.mcpServers = servers;
  return JSON.stringify(data, null, 2);
}

function run(argv) {
  ObjC.import("Foundation");
  var bytes = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile;
  var text = $.NSString.alloc.initWithDataEncoding(bytes, $.NSUTF8StringEncoding).js;
  return edit(text, argv[0], argv[1], argv[2], argv[3]);
}
