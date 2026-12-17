"""OracleNode schema — deterministic validation contract and regression corpus metadata."""

from __future__ import annotations

from typing import Literal

from wattle_ward_core.domain.enums import NodeType, OracleAssertionType, ValidationStatus
from wattle_ward_core.domain.nodes.base import BaseNode


class OracleNode(BaseNode):
    node_type: Literal[NodeType.ORACLE] = NodeType.ORACLE
    vulnerability_id: str
    service_id: str = ""
    assertion_type: OracleAssertionType = OracleAssertionType.EXIT_CODE
    expected_value: str
    repro_script_ref: str
    oracle_spec_hash: str
    last_validation_status: ValidationStatus = ValidationStatus.PENDING
    last_trace_ref: str | None = None
    regression_test_registered: bool = False
