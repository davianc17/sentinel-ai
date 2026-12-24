
WINDOWS_AUTH_STATUS = {
    "0xc000006d": "Logon failure: invalid authentication information.",
    "0xc000006a": "Incorrect password.",
    "0xc0000064": "User account does not exist.",
    "0xc0000234": "Account is locked out.",
    "0xc0000072": "Account is disabled.",
    "0xc0000071": "Password has expired.",
    "0xc000015b": "Requested logon type has not been granted.",
}

WINDOWS_LOGON_TYPES = {
    2: "Interactive",
    3: "Network",
    4: "Batch",
    5: "Service",
    7: "Unlock",
    8: "NetworkCleartext",
    9: "NewCredentials",
    10: "RemoteInteractive",
    11: "CachedInteractive",
}


def get_security_context(alert) -> list[str]:
    context = []
    message = (alert.message or "").lower()
    raw = alert.raw_data or {}

    if alert.event_code == "4625":
        context.append(
            "Windows Event 4625 records a failed logon, "
            "not a successful compromise."
        )

        for code, meaning in WINDOWS_AUTH_STATUS.items():
            if code in str(raw).lower():
                context.append(f"{code}: {meaning}")

        context.append(
            "Windows logon type reference: "
            + str(WINDOWS_LOGON_TYPES)
        )

    if alert.source_ip in ("::1", "127.0.0.1"):
        context.append(
            "The source address is loopback. "
            "It does not establish a remote attacker."
        )

    if alert.event_code == "4104":
        context.append(
            "Event 4104 records PowerShell script block content. "
            "It does not independently prove malicious intent."
        )

    if "secedit" in message and "passwordhistorysize" in message:
        context.extend([
            "PasswordHistorySize is a password policy setting, "
            "not a password or credential.",
            "Exporting security policy with secedit is common "
            "in administrative and compliance assessments.",
            "Deleting a temporary configuration file may be "
            "routine cleanup, not evidence of concealment.",
            "Consider automated security configuration "
            "assessment tools as a possible explanation."
        ])

    if "S-1-5-18" in str(raw):
        context.append(
            "SID S-1-5-18 identifies the Windows LocalSystem account. "
            "It does not identify the originating human operator."
        )

    if alert.integration == "wazuh-fim":
        context.append(
            "File integrity monitoring confirms observed changes, "
            "not whether those changes were authorized."
        )

    return context
