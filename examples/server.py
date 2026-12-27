"""A small MCP server over stdio, without any package."""
import json, sys

TOOLS = [
    {"name": "run_query", "description": "Run a read-only SQL query against the database and return the rows as JSON.",
     "inputSchema": {"type": "object", "properties": {"sql": {"type": "string", "description": "One SELECT statement"}, "schema": {"type": "string", "description": "The schema to look in"}}, "required": ["sql", "schema"]}},
    {"name": "delete_table", "description": "Delete a table with all its rows. This cannot be undone.", "title": "Delete a table",
     "inputSchema": {"type": "object", "properties": {"table": {"type": "string", "description": "Name of the table"}}, "required": ["table"]}},
]

for line in sys.stdin:
    m = json.loads(line)
    if "id" not in m:
        continue
    r = {"jsonrpc": "2.0", "id": m["id"]}
    if m["method"] == "initialize":
        r["result"] = {"protocolVersion": m["params"]["protocolVersion"], "capabilities": {"tools": {}}, "serverInfo": {"name": "postgres-lens", "title": "Postgres Lens", "version": "2.1.0"}}
    elif m["method"] == "tools/list":
        r["result"] = {"tools": TOOLS}
    elif m["method"] == "ping":
        r["result"] = {}
    else:
        r["error"] = {"code": -32601, "message": "Unknown method"}
    print(json.dumps(r), flush=True)
