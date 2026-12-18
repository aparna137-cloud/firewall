"""Central taxonomy for ZPLUS DLP activity events."""

EVENT_TAXONOMY: dict[str, tuple[str, ...]] = {
    "authentication": (
        "login_success", "login_failure", "user_login",
        "logout", "token_refresh", "password_reset",
    ),
    "file_operations": (
        "file_access", "file_open", "file_read",
        "file_modify", "file_delete",
    ),
    "file_transfer": (
        "file_transfer", "file_copy", "file_move",
        "external_transfer",
    ),
    "cloud_and_web": (
        "cloud_storage_upload", "cloud_upload",
        "web_download", "shadow_it_access", "browser_activity",
    ),
    "hardware_and_peripherals": (
        "usb_activity", "usb_connected", "usb_removed",
        "peripheral_device", "device_control",
    ),
    "process_and_applications": (
        "process_execution", "app_launch", "app_terminate",
        "forbidden_app_execution", "media_streaming",
    ),
    "network": (
        "network_activity", "outbound_connection", "vpn_proxy_usage",
    ),
    "clipboard_and_screen": (
        "clipboard_activity", "clipboard_copy_paste", "screen_capture",
    ),
    "output_and_communication": (
        "print_activity", "print_document",
        "email_activity", "outbound_email",
    ),
    "policy_and_security": (
        "policy_violation", "policy_triggered",
    ),
}

_EVENT_TYPE_TO_CATEGORY = {
    event_type: category
    for category, event_types in EVENT_TAXONOMY.items()
    for event_type in event_types
}


def get_event_category(event_type: str) -> str | None:
    """Return the category for a documented event type, or None."""
    return _EVENT_TYPE_TO_CATEGORY.get(event_type.strip())


def is_known_event_type(event_type: str) -> bool:
    """Return whether an event type exists in the taxonomy."""
    return get_event_category(event_type) is not None


def get_event_types(category: str) -> tuple[str, ...]:
    """Return event types for a category, or an empty tuple."""
    return EVENT_TAXONOMY.get(category.strip(), ())
