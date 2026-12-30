"""One alert per burst of wall-controller start requests."""
from collections import deque
from time import monotonic


class StartRequestGuard:
    """Detects five start requests within 10 s and reports each burst once."""
    def __init__(self, clock=monotonic):
        """clock is replaceable for tests."""
        self.clock = clock
        self.presses = deque()
        self.last = None
        self.alerted = False

    def press(self):
        """Register a request; True means a new burst was detected.

        Reporting is re-armed after 30 s without any request.
        """
        now = self.clock()
        if self.last is not None and now - self.last >= 30:
            self.presses.clear()
            self.alerted = False
        self.last = now
        while self.presses and now - self.presses[0] > 10:
            self.presses.popleft()
        self.presses.append(now)
        if len(self.presses) >= 5 and not self.alerted:
            self.alerted = True
            return True
        # Only the last five requests are needed to detect a burst.
        while len(self.presses) > 5:
            self.presses.popleft()
        return False
