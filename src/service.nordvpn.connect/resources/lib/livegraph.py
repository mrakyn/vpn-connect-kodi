"""Small in-memory time series; no extra network requests or persistent traffic data."""
import math

SECONDS = 60

def number(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0

class LiveGraph:
    def __init__(self):
        self.reset()

    def reset(self):
        self.points = []

    def sample(self, traffic, now):
        second = int(now)
        self.points = [p for p in self.points if second-SECONDS < p[0] <= second]
        rx, tx = traffic.get("rx_bps"), traffic.get("tx_bps")
        if not (number(rx) and number(tx)):
            return
        point = [second, round(rx), round(tx)]
        if self.points and self.points[-1][0] == second:
            self.points[-1] = point
        else:
            self.points.append(point)

    def snapshot(self):
        return list(self.points)

def slots(points, now):
    """Time-align to last 60 seconds; missing samples are not fabricated zeros."""
    end = int(now)
    start = end - SECONDS + 1
    result = [None] * SECONDS
    for p in points if isinstance(points, list) else ():
        if (isinstance(p, list) and len(p) == 3 and type(p[0]) is int
                and start <= p[0] <= end and number(p[1]) and number(p[2])):
            result[p[0]-start] = (p[1], p[2])
    return result

def chart_scale(samples):
    peak = max((max(p) for p in samples if p is not None), default=0)
    value = max(peak, 1_000_000)
    power = 10 ** math.floor(math.log10(value))
    for factor in (1, 2, 5, 10):
        if factor*power >= value:
            return factor*power
