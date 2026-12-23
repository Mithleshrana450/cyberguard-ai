"""
Built-in incident checklists (Phase 4.9a).

General good practice, written for this product; every step is done by a person.
Organizations can add their own (IncidentPlaybook).
"""

BUILT_IN: dict[str, dict] = {
    "phishing": {
        "name": "Phishing email",
        "description": "A suspicious email reached someone in the organization.",
        "steps": [
            ("Collect the original email", "Ask for the .eml file, not a screenshot. Check it under Phishing Detection."),
            ("Find everyone who received it", "Search the mail system by sender, subject and link."),
            ("Find out who clicked, replied or entered a password", "Ask the recipients and check web or proxy logs."),
            ("Remove the email from all mailboxes", ""),
            ("Block the sender and links", "In the mail filter and web filter. Add them as threat indicators."),
            ("Reset passwords of affected people", "Also sign out their active sessions and check multi-factor settings."),
            ("Check affected mailboxes for new forwarding rules", ""),
            ("Tell staff what to look out for", ""),
        ],
    },
    "malware": {
        "name": "Malware on a device",
        "description": "A computer or server may be infected.",
        "steps": [
            ("Disconnect the device from the network", "Leave it powered on so that evidence in memory is not lost."),
            ("Record who uses the device and what it can reach", ""),
            ("Preserve evidence", "Open a forensic case and record file fingerprints before cleaning anything."),
            ("Identify the malware and how it got in", ""),
            ("Look for the same signs on other devices", "Search the SIEM for the same files, addresses and accounts."),
            ("Change passwords used on the device", "Do this from a clean device."),
            ("Rebuild or clean the device", "Rebuilding from a trusted image is safer than cleaning."),
            ("Restore data from a backup made before the infection", ""),
            ("Watch the device closely after it returns to use", ""),
        ],
    },
    "account": {
        "name": "Stolen account",
        "description": "Someone else may be using a person's account.",
        "steps": [
            ("Confirm with the account's owner", "Use the phone or meet in person, not the affected account."),
            ("Reset the password and end all sessions", ""),
            ("Check multi-factor devices and recovery details", "Remove any the owner does not recognize."),
            ("Review what the account did", "Sign-ins, files opened, messages sent and settings changed."),
            ("Undo unwanted changes", "Forwarding rules, new accounts, access keys and granted app permissions."),
            ("Check other accounts with the same password", ""),
            ("Turn on multi-factor sign-in", ""),
        ],
    },
    "data_leak": {
        "name": "Data leak",
        "description": "Information may have reached people who should not have it.",
        "steps": [
            ("Stop the leak", "Remove public access, revoke links or keys, and take down the copy if possible."),
            ("Record what data was exposed, how much and for how long", ""),
            ("Find out who accessed it", "Check access logs and preserve them."),
            ("Tell the legal or privacy contact", "Reporting deadlines can be short, and only they can decide what applies."),
            ("Decide who must be informed", "Affected people, customers, partners or authorities."),
            ("Replace exposed passwords and keys", ""),
            ("Fix the cause and check for similar exposures", ""),
        ],
    },
    "web_attack": {
        "name": "Website attack",
        "description": "A website or web application was attacked or changed.",
        "steps": [
            ("Preserve web server and application logs", "Copy them before they are overwritten."),
            ("Limit the damage", "Use maintenance mode, a firewall rule or turn off the affected feature."),
            ("Find the weakness that was used", "Run a website scan and compare it with the logs."),
            ("Look for added files, accounts and scheduled jobs", ""),
            ("Fix the weakness", ""),
            ("Restore changed content from a trusted copy", ""),
            ("Replace passwords and keys the site uses", ""),
            ("Scan again to confirm the fix", ""),
        ],
    },
}
