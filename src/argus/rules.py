from dataclasses import dataclass
from .scanner import Vulnerability, calculate_risk_score

@dataclass
class DetectionRule:
    "Represent a security detection rule"
    id: str
    title: str
    severity: str
    description: str
    references: list[str]

TELNET_EXPOSED_RULE = DetectionRule(
                id="ARGUS-TELNET-001",
                title="Telnet Service Exposed",
                severity="High",
                description=("Telnet transmits communication without strong encryption and should generally be replaced with a secure alternative such as SSH"),
                references=[]
                )

HTTP_TRACE_RULE = DetectionRule(
                id="ARGUS-HTTP-002",
                title="HTTP TRACE Method Enabled",
                severity="Medium",
                description=("The HTTP server allows the TRACE method, which may expose request information and can increase the risk of Cross-Site Tracing in vulnerable environments."),
                references=[]
                )

FTP_ANONYMOUS_LOGIN_RULE = DetectionRule(
    id="ARGUS-FTP-001",
    title="Anonymous FTP Login Enabled",
    severity="Medium",
    description=("The FTP service allows anonymous authentication. This may expose files or information to unauthenticatd users"),
    references=[]
    )

SSH_PROTOCOL_1_RULE = DetectionRule(
    id="ARGUS-SSH-001",
    title="SSH protocol 1 Supported",
    severity="High",
    description=("The SSH service supports the legacy SSH Protocol 1, which should be disabled in favor of SSH protocol 2"),
    references=[]
    )

HTTP_MISSING_SECURITY_HEADER_RULE = DetectionRule(
    id="ARGUS-HTTP-001",
    title="Missing X-Content-Type-Options Header",
    severity="Low",
    description=("The HTTP response does not include the X-Content-Type-Options header"),
    references=[]
    )

HTTP_SERVER_DISCLOSURE_RULE = DetectionRule(
    id="ARGUS-HTTP-003",
    title="HTTP Server Information Disclosure",
    severity="Low",
    description=("The HTTP server exposes server information through the Server response header."),
    references=[]
    )

DETECTIONRULES = [TELNET_EXPOSED_RULE,
                  HTTP_TRACE_RULE,
                  FTP_ANONYMOUS_LOGIN_RULE,
                  SSH_PROTOCOL_1_RULE,
                  HTTP_MISSING_SECURITY_HEADER_RULE,
                  HTTP_SERVER_DISCLOSURE_RULE
                  ]

def get_rule(rule_id):
    "Return a detection rule by its ID"
    for rule in DETECTIONRULES:
        if rule.id == rule_id:
            return rule
    return None

def create_finding(rule, evidence, confidence="High"):
    "Create a vulnerability finding from a detection rule"
    return Vulnerability(
        id=rule.id,
        title=rule.title,
        severity=rule.severity,
        confidence=confidence,
        risk_score=calculate_risk_score(rule.severity),
        match_type="security_check",
        description=rule.description,
        evidence=evidence,
        references=rule.references
    )
