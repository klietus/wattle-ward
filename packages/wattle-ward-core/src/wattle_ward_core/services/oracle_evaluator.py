"""DeterministicOracleEvaluator — objective pass/fail evaluation for OracleSpec contracts."""

from __future__ import annotations

import re

from wattle_ward_core.domain.enums import OracleAssertionType, ValidationStatus
from wattle_ward_core.domain.verification import OracleSpec, ReportValidationPayload
from wattle_ward_core.ports.execution import SandboxExecutionResult


class DeterministicOracleEvaluator:
    """Evaluates raw sandbox execution outputs against a typed OracleSpec contract."""

    def evaluate(
        self,
        spec: OracleSpec,
        execution: SandboxExecutionResult,
    ) -> ReportValidationPayload:
        matched = False
        if spec.assertion_type == OracleAssertionType.EXIT_CODE:
            matched = str(execution.exit_code) == spec.expected_value.strip()
        elif spec.assertion_type == OracleAssertionType.REGEX_MATCH:
            combined = f"{execution.stdout}\n{execution.stderr}"
            matched = re.search(spec.expected_value, combined) is not None
        elif spec.assertion_type == OracleAssertionType.HTTP_STATUS:
            if execution.http_status is not None:
                matched = str(execution.http_status) == spec.expected_value.strip()
            else:
                match = re.search(r"HTTP_STATUS:(\d{3})", execution.stdout)
                matched = match is not None and match.group(1) == spec.expected_value.strip()
        elif spec.assertion_type == OracleAssertionType.COREDUMP:
            expected_bool = spec.expected_value.strip().lower() in {"true", "1", "yes"}
            matched = execution.coredump_detected is expected_bool

        return ReportValidationPayload(
            status=ValidationStatus.PASS if matched else ValidationStatus.FAIL,
            stdout=execution.stdout,
            stderr=execution.stderr,
            exit_code=execution.exit_code,
            oracle_matched=matched,
        )
