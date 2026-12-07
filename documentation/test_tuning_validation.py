from datetime import datetime

def classify_log_clearing(event_id, approved_maintenance):
    if str(event_id) != "1102":
        return "NO_ALERT"
    if approved_maintenance:
        return "MAINTENANCE_CONTEXT_REQUIRES_VERIFICATION"
    return "HIGH_PRIORITY_ALERT"


def classify_scheduled_task(is_schtasks, is_create, has_remote_hta,
                            approved_deployment):
    if not (is_schtasks and is_create and has_remote_hta):
        return "NO_ALERT"
    if approved_deployment:
        return "DEPLOYMENT_CONTEXT_REQUIRES_VERIFICATION"
    return "HIGH_PRIORITY_ALERT"


def classify_service_installation(event_id, suspicious_image_path,
                                  approved_deployment):
    if str(event_id) != "7045" or not suspicious_image_path:
        return "NO_ALERT"
    if approved_deployment:
        return "SERVICE_CONTEXT_REQUIRES_VERIFICATION"
    return "HIGH_PRIORITY_ALERT"


tests = [
    ("Log clearing - approved maintenance",
     classify_log_clearing(1102, True),
     "MAINTENANCE_CONTEXT_REQUIRES_VERIFICATION"),

    ("Log clearing - no approval evidence",
     classify_log_clearing(1102, False),
     "HIGH_PRIORITY_ALERT"),

    ("Scheduled task - approved deployment",
     classify_scheduled_task(True, True, True, True),
     "DEPLOYMENT_CONTEXT_REQUIRES_VERIFICATION"),

    ("Scheduled task - unapproved deployment",
     classify_scheduled_task(True, True, True, False),
     "HIGH_PRIORITY_ALERT"),

    ("Service installation - approved deployment",
     classify_service_installation(7045, True, True),
     "SERVICE_CONTEXT_REQUIRES_VERIFICATION"),

    ("Service installation - no approval evidence",
     classify_service_installation(7045, True, False),
     "HIGH_PRIORITY_ALERT"),
]

passed = 0

print("CYBERION THREATSHIELD - SYNTHETIC TUNING VALIDATION")
print("Run time:", datetime.now().isoformat(timespec="seconds"))
print("-" * 65)

for name, actual, expected in tests:
    result = actual == expected
    passed += int(result)
    print(f"{'PASS' if result else 'FAIL'} | {name}")
    print("       Expected:", expected)
    print("       Actual:  ", actual)

print("-" * 65)
print(f"Tests passed: {passed}/{len(tests)}")
print("Overall result:", "PASS" if passed == len(tests) else "FAIL")
print()
print("IMPORTANT: These are synthetic logic tests.")
print("They are not observed false positives or production SIEM tests.")
