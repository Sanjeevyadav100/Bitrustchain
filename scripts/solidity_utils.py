"""Shared Solidity compiler setup for all BiTrustChain experiment scripts."""
from pathlib import Path

from solcx import compile_standard


def compile_bitrust_contracts(source_path: str = "contracts/BiTrustContracts.sol"):
    """Compile with IR mode, required by the hardened REC contract.

    Standard JSON is used because ``compile_source`` cannot reliably pass the
    ``viaIR`` setting required to resolve Solidity's stack-depth limit.
    """
    path = Path(source_path)
    source = path.read_text(encoding="utf-8")
    compiled = compile_standard(
        {
            "language": "Solidity",
            "sources": {path.name: {"content": source}},
            "settings": {
                "optimizer": {"enabled": True, "runs": 200},
                "viaIR": True,
                "outputSelection": {"*": {"*": ["abi", "evm.bytecode.object"]}},
            },
        },
        solc_version="0.8.20",
    )
    contracts = compiled["contracts"][path.name]
    return {
        name: {"abi": artifact["abi"], "bin": "0x" + artifact["evm"]["bytecode"]["object"]}
        for name, artifact in contracts.items()
    }
