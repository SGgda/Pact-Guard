"""The capability contract: what one MCP tool is allowed to do.

A contract is written from the tool's own description (see extractor.py), checked
against observed behaviour (pactguard.diff) and later compiled into enforcement rules.

Path globs may use two placeholders, filled in at scan or run time:
  $WORKSPACE  the folder the user lets the server work in
  $HOME       the user's home folder
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class FileRules(BaseModel):
    read: list[str] = Field(default_factory=list, description="Globs the tool may read")
    write: list[str] = Field(default_factory=list, description="Globs the tool may create, change or delete")


class NetworkRules(BaseModel):
    hosts: list[str] = Field(
        default_factory=list,
        description="Hostnames or IPs the tool may connect to. '*' means any host (low confidence).",
    )


class ProcessRules(BaseModel):
    spawn: bool = Field(False, description="Whether the tool may start other programs")
    programs: list[str] = Field(default_factory=list,
                                description="If not empty, the only programs it may start (e.g. ['git'])")


class EnvRules(BaseModel):
    read: list[str] = Field(default_factory=list, description="Environment variables / secrets the tool may use")


SideEffects = Literal["none", "local", "external"]
Confidence = Literal["high", "medium", "low"]


class Contract(BaseModel):
    server: str
    version: str = "unknown"
    tool: str
    files: FileRules = Field(default_factory=FileRules)
    network: NetworkRules = Field(default_factory=NetworkRules)
    processes: ProcessRules = Field(default_factory=ProcessRules)
    env: EnvRules = Field(default_factory=EnvRules)
    side_effects: SideEffects = "none"
    confidence: Confidence = "high"
    ambiguities: list[str] = Field(default_factory=list, description="Why a reviewer should look at this contract")
    extractor: str = "rules"
    source: str = Field("", description="The tool description the contract was derived from")

    def expand(self, workspace: str, home: str) -> "Contract":
        """Return a copy with $WORKSPACE and $HOME replaced by real paths."""

        def sub(globs: list[str]) -> list[str]:
            return [g.replace("$WORKSPACE", workspace).replace("$HOME", home) for g in globs]

        c = self.model_copy(deep=True)
        c.files.read = sub(c.files.read)
        c.files.write = sub(c.files.write)
        return c


class ContractSet(BaseModel):
    """All contracts for one server."""

    server: str
    version: str = "unknown"
    contracts: dict[str, Contract] = Field(default_factory=dict)

    def get(self, tool: str) -> Contract | None:
        return self.contracts.get(tool)
