from dataclasses import dataclass, field


@dataclass
class FakeDns:
    txt_records: dict[str, list[str]] = field(default_factory=dict)
    mx_records: dict[str, list[str]] = field(default_factory=dict)
    ips: dict[str, list[str]] = field(default_factory=dict)

    async def txt(self, name: str) -> list[str]:
        return self.txt_records.get(name, [])

    async def mx(self, name: str) -> list[str]:
        return self.mx_records.get(name, [])

    async def resolve_ips(self, name: str) -> list[str]:
        return self.ips.get(name, [])
