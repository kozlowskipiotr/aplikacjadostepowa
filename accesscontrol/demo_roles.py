"""Role-specific event scopes and presentation on the demonstration station."""

from .polish import display_timestamp as local_stamp

# Event types visible to a Service operator; everything else is hidden from that role.
SERVICE_EVENTS = (
    'camera_online', 'camera_unavailable', 'camera_unverified', 'camera_obscured',
    'camera_checking_image', 'camera_quality_suspected', 'camera_night_mode',
    'camera_scan_obscured', 'service_scan_passed', 'service_scan_failed',
    'service_repair_succeeded', 'service_repair_failed',
    'service_module_disabled', 'service_module_disable_failed',
    'database_offline', 'database_offline_restored', 'sd_unavailable',
    'sd_unavailable_restored', 'sd_full', 'sd_full_restored', 'sd_cleaned',
    'offline_storage_90', 'offline_storage_90_restored', 'sd_write_failed',
    'sd_write_failed_restored', 'emergency_power', 'primary_power_restored',
    'battery_monitoring','battery_critical',
    'controller_offline', 'controller_restored', 'sql_connection_failed', 'service_pin_auth_started', 'service_console_started', 'service_console_exited', 'service_pin_cancelled',
)
# Event types shown to security as alerts that require acknowledgement.
SECURITY_ALERTS = ('login_start_spam', 'pin_failure_limit', 'zone_access_alert', 'reception_door_opened', 'reception_security_called', 'service_console_disabled', 'service_pin_limit')
ACCESS_RESULTS = {
    'granted': 'Dopuszczono',
    'conditional': 'Dopuszczono warunkowo',
    'denied': 'Odmówiono',
    'incomplete': 'Nie zakończono',
}


def access_result(attempt):
    """Map an attempt to a key of ACCESS_RESULTS.

    A grant that needed a PIN is reported as 'conditional'; pending, retry and error
    outcomes as 'incomplete'.
    """
    decision = attempt['decision']
    if decision == 'granted':
        return 'granted' if attempt['method'] == 'face' else 'conditional'
    if decision == 'denied':
        return 'denied'
    return 'incomplete'
