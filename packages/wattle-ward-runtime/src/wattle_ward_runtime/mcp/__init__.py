"""Official FastMCP server exposing read-only developer queries and full AppSec control tools."""

from wattle_ward_runtime.mcp.server import build_mcp_server

__all__ = ["build_mcp_server"]
