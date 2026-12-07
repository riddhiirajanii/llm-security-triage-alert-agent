"""Asset inventory and identity context lookup tools."""

from __future__ import annotations

from typing import Any


HOST_INVENTORY: dict[str, dict[str, Any]] = {
    "prod-db-01": {
        "environment": "production",
        "criticality": "critical",
        "role": "primary_postgres_database",
        "compliance_scope": ["PCI-DSS", "SOC2"],
        "owner_team": "data-platform",
        "ip": "10.10.20.11",
    },
    "prod-auth-01": {
        "environment": "production",
        "criticality": "critical",
        "role": "identity_provider_ssh_bastion",
        "compliance_scope": ["SOC2", "ISO27001"],
        "owner_team": "security-infra",
        "ip": "10.10.1.10",
    },
    "prod-api-02": {
        "environment": "production",
        "criticality": "high",
        "role": "customer_api_gateway",
        "compliance_scope": ["PCI-DSS"],
        "owner_team": "core-backend",
        "ip": "10.10.12.22",
    },
    "dc-01.corp.local": {
        "environment": "corporate",
        "criticality": "critical",
        "role": "active_directory_domain_controller",
        "compliance_scope": ["SOC2"],
        "owner_team": "corp-it",
        "ip": "10.10.2.5",
    },
    "ci-runner-04": {
        "environment": "build",
        "criticality": "medium",
        "role": "github_actions_runner",
        "compliance_scope": [],
        "owner_team": "devops",
        "ip": "10.20.1.50",
    },
    "dev-ws-19": {
        "environment": "workstation",
        "criticality": "medium",
        "role": "developer_laptop",
        "compliance_scope": [],
        "owner_team": "engineering",
        "ip": "10.30.4.19",
    },
    "backup-srv-01": {
        "environment": "production",
        "criticality": "high",
        "role": "nightly_backup_server",
        "compliance_scope": ["SOC2"],
        "owner_team": "sre",
        "ip": "10.10.8.15",
    },
}

USER_DIRECTORY: dict[str, dict[str, Any]] = {
    "root": {
        "privilege_level": "superadmin",
        "is_service_account": False,
        "department": "system",
        "interactive_login_allowed": False,
        "note": "Direct root SSH login is prohibited by policy.",
    },
    "admin": {
        "privilege_level": "admin",
        "is_service_account": False,
        "department": "security-infra",
        "interactive_login_allowed": True,
        "mfa_enrolled": True,
    },
    "svc-backup": {
        "privilege_level": "service",
        "is_service_account": True,
        "department": "sre",
        "allowed_hosts": ["backup-srv-01", "prod-db-01"],
        "allowed_actions": ["backup_transfer", "s3_sync", "pg_dump"],
    },
    "svc-ci": {
        "privilege_level": "service",
        "is_service_account": True,
        "department": "devops",
        "allowed_hosts": ["ci-runner-04"],
        "allowed_actions": ["package_fetch", "artifact_upload", "git_pull"],
    },
    "alice.chen": {
        "privilege_level": "standard",
        "is_service_account": False,
        "department": "finance",
        "mfa_enrolled": True,
        "expected_hosts": ["dev-ws-19"],
    },
    "bob.patel": {
        "privilege_level": "developer",
        "is_service_account": False,
        "department": "engineering",
        "mfa_enrolled": True,
        "expected_hosts": ["dev-ws-19", "ci-runner-04"],
    },
    "sre.oncall": {
        "privilege_level": "admin",
        "is_service_account": False,
        "department": "sre",
        "mfa_enrolled": True,
        "expected_hosts": ["prod-auth-01", "prod-api-02", "prod-db-01"],
    },
}


def get_host_context(host: str) -> dict[str, Any]:
    """Retrieve asset criticality, role, and compliance scope for a host."""
    key = (host or "").strip()
    if key in HOST_INVENTORY:
        return {"host": key, "found": True, **HOST_INVENTORY[key]}
    criticality = "high" if key.startswith("prod-") else "medium"
    return {
        "host": key,
        "found": False,
        "environment": "production" if key.startswith("prod-") else "unknown",
        "criticality": criticality,
        "role": "unclassified_host",
        "compliance_scope": [],
    }


def get_user_context(user: str | None) -> dict[str, Any]:
    """Retrieve identity privilege level, department, and policy constraints for a user."""
    if not user:
        return {"user": None, "found": False, "privilege_level": "unknown"}
    key = user.strip()
    if key in USER_DIRECTORY:
        return {"user": key, "found": True, **USER_DIRECTORY[key]}
    return {
        "user": key,
        "found": False,
        "privilege_level": "standard",
        "is_service_account": key.startswith("svc-"),
        "department": "unknown",
    }
