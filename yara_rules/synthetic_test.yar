/*
    SENTINEL V2 - harmless synthetic YARA test rule.

    This rule exists only to prove that the optional YARA pipeline is wired up.
    It matches a marker string that has no malicious meaning and is useful for
    automated tests and for checking a new YARA installation.

    Suggested test file contents (plain text):
        SENTINEL_SYNTHETIC_YARA_CANARY

    Do not use this file as a malware detection rule.
*/

rule Sentinel_Synthetic_Canary : sentinel_test synthetic
{
    meta:
        description = "Harmless canary rule for SENTINEL YARA integration tests"
        author = "SENTINEL Project"
        severity = "info"
        confidence = "high"
        reference = "local synthetic test"

    strings:
        $canary = "SENTINEL_SYNTHETIC_YARA_CANARY" ascii wide nocase

    condition:
        $canary
}
