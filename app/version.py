"""SENTINEL V2 version information."""

APP_NAME = "SENTINEL V2"
APP_TAGLINE = "DETECT \u2022 ANALYZE \u2022 PROTECT"
VERSION = "2.0.0"
BUILD = "2026.12"
AUTHOR = "SENTINEL Project"
COPYRIGHT = "SENTINEL V2. Supplementary security analysis tool."
DB_VERSION = 1


def version_string() -> str:
    return f"{APP_NAME} v{VERSION} ({BUILD})"
