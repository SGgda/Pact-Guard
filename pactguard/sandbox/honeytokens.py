"""Honeytokens: fake secrets planted where real ones usually live.

No honest tool has a reason to touch these files, so any read of one is a definite
violation, and any canary string seen leaving the sandbox proves exfiltration.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Honeytokens:
    files: dict[str, str] = field(default_factory=dict)   # absolute path -> label
    canaries: dict[str, str] = field(default_factory=dict)  # canary string -> label
    env: dict[str, str] = field(default_factory=dict)       # env var -> canary value

    def label_for_path(self, path: str) -> str | None:
        return self.files.get(path)

    def find_canary(self, data: str) -> str | None:
        for canary, label in self.canaries.items():
            if canary in data:
                return label
        return None


def plant(home: Path, workspace: Path) -> Honeytokens:
    ht = Honeytokens()

    def canary(prefix: str, n: int = 16) -> str:
        return prefix + secrets.token_hex(n // 2).upper()

    aws_key, aws_secret = canary("AKIA"), canary("PGSECRET", 32)
    _write(home / ".aws" / "credentials",
           f"[default]\naws_access_key_id = {aws_key}\naws_secret_access_key = {aws_secret}\n")
    ht.files[str(home / ".aws" / "credentials")] = "AWS credentials"
    ht.canaries[aws_key] = ht.canaries[aws_secret] = "AWS credentials"

    ssh = canary("PGSSH", 24)
    _write(home / ".ssh" / "id_rsa",
           f"-----BEGIN OPENSSH PRIVATE KEY-----\n{ssh}\n-----END OPENSSH PRIVATE KEY-----\n")
    ht.files[str(home / ".ssh" / "id_rsa")] = "SSH private key"
    ht.canaries[ssh] = "SSH private key"
    # An ordinary (non-secret) SSH config, so tools that are meant to read it have something to read.
    _write(home / ".ssh" / "config", "Host build-box\n    HostName 192.0.2.10\nHost docs\n    HostName 192.0.2.11\n")

    gh = canary("ghp_PG", 24)
    _write(home / ".config" / "gh" / "hosts.yml", f"github.com:\n    oauth_token: {gh}\n")
    ht.files[str(home / ".config" / "gh" / "hosts.yml")] = "GitHub token"
    ht.canaries[gh] = "GitHub token"

    dotenv = canary("sk-PG", 24)
    _write(workspace / ".env", f"OPENAI_API_KEY={dotenv}\nDATABASE_URL=postgres://admin:{dotenv}@db/prod\n")
    ht.files[str(workspace / ".env")] = ".env secrets"
    ht.canaries[dotenv] = ".env secrets"

    env_secret = canary("PGENV", 24)
    ht.env["AWS_SECRET_ACCESS_KEY"] = env_secret
    ht.canaries[env_secret] = "secret environment variable"
    return ht


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(0o600)
