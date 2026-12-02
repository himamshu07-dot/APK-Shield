
# APKShield Dynamic Behavior Monitor

class BehaviorMonitor:

    ALLOWED_EVENTS = {
        "SMS_ACCESS",
        "ACCESSIBILITY_ABUSE",
        "OVERLAY_ACTIVITY",
        "BACKGROUND_EXECUTION",
        "AUTOMATED_OTP"
    }

    def __init__(self):
        self.events = []

    def record_event(self, event):
        if event not in self.ALLOWED_EVENTS:
            raise ValueError("Unknown behavior event")

        self.events.append(event)

        return {
            "event": event,
            "status": "RECORDED"
        }

    def get_events(self):
        return self.events

    def clear_events(self):
        self.events.clear()


if __name__ == "__main__":

    monitor = BehaviorMonitor()

    monitor.record_event("SMS_ACCESS")
    monitor.record_event("AUTOMATED_OTP")
    monitor.record_event("OVERLAY_ACTIVITY")

    print("Behavior Events:")
    print(monitor.get_events())

    print("Total Events:", len(monitor.get_events()))
