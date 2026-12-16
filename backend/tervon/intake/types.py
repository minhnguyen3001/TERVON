from enum import StrEnum


class InputType(StrEnum):
    """Stored in the database as text, so values are the lowercase member names."""

    EMAIL = "email"
    URL = "url"
    DOCUMENT = "document"
    FILE = "file"
    REPOSITORY = "repository"
    NETWORK_CAPTURE = "network_capture"
    PAGE = "page"  # a page URL plus derived form/link metadata (JSON), from the Chrome plug-in
