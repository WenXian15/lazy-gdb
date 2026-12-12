#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RING_CAP 16
#define ALERT_THRESHOLD 9000

typedef struct {
    const char *name;
    uint32_t alert_count;
    void (*emit)(const char *sink_name, uint16_t peak);
} AlertSink;

typedef struct {
    uint16_t samples[RING_CAP];
    AlertSink *sink;
    size_t head;
    size_t tail;
    size_t count;
    uint32_t total_ingested;
} TelemetryRing;

static void console_emit(const char *sink_name, uint16_t peak) {
    printf("[ALERT:%s] peak sample=%u exceeded threshold %u\n",
           sink_name, peak, ALERT_THRESHOLD);
    fflush(stdout);
}

static void ring_init(TelemetryRing *ring, AlertSink *sink) {
    memset(ring, 0, sizeof(*ring));
    ring->sink = sink;
}

static int ring_push_one(TelemetryRing *ring, uint16_t value) {
    if (ring->count >= RING_CAP) {
        return -1;
    }
    ring->samples[ring->head] = value;
    ring->head = (ring->head + 1) % RING_CAP;
    ring->count++;
    ring->total_ingested++;
    return 0;
}

static int ring_pop_one(TelemetryRing *ring, uint16_t *out) {
    if (ring->count == 0) {
        return -1;
    }
    *out = ring->samples[ring->tail];
    ring->tail = (ring->tail + 1) % RING_CAP;
    ring->count--;
    return 0;
}

/* Fast-path batch ingest for calibration bursts. */
static int ring_write_burst(TelemetryRing *ring, const uint16_t *burst, size_t n) {
    if (ring->count + n > RING_CAP) {
        return -1;
    }
    memcpy(&ring->samples[ring->head], burst, n * sizeof(uint16_t));
    ring->head = (ring->head + n) % RING_CAP;
    ring->count += n;
    ring->total_ingested += (uint32_t)n;
    return 0;
}

static void flush_alerts(TelemetryRing *ring, uint16_t peak) {
    AlertSink *sink = ring->sink;
    sink->alert_count++;
    sink->emit(sink->name, peak);
}

static uint16_t drain_and_scan(TelemetryRing *ring, size_t to_drain) {
    uint16_t peak = 0;
    for (size_t i = 0; i < to_drain; i++) {
        uint16_t val = 0;
        if (ring_pop_one(ring, &val) == 0 && val > peak) {
            peak = val;
        }
    }
    return peak;
}

int main(void) {
    AlertSink default_sink = {
        .name = "thermal-primary",
        .alert_count = 0,
        .emit = console_emit,
    };

    TelemetryRing ring;
    ring_init(&ring, &default_sink);

    printf("[boot] TelemetryRing cap=%d sizeof(samples)=%zu sink=%p\n",
           RING_CAP, sizeof(ring.samples), (void *)ring.sink);
    fflush(stdout);

    for (int iter = 1; iter <= 65; iter++) {
        /* Steady-state sensor reading */
        uint16_t sample = (uint16_t)(1000 + iter * 10);
        if (iter == 22 || iter == 35 || iter == 50) {
            /* Thermal spike that triggers flush_alerts() once drained */
            sample = (uint16_t)(9500 + iter);
        }

        ring_push_one(&ring, sample);

        /* Periodic calibration burst every 14 iterations starting at iter 2 */
        if (iter >= 2 && (iter - 2) % 14 == 0) {
            uint16_t burst[6] = {
                (uint16_t)(0x2000 + iter),
                (uint16_t)(0x2100 + iter),
                (uint16_t)(0x2200 + iter),
                (uint16_t)(0x2300 + iter),
                (uint16_t)(0x2400 + iter),
                (uint16_t)(0x2500 + iter),
            };
            printf("[iter %02d] calibration burst(n=6) head=%zu count=%zu\n",
                   iter, ring.head, ring.count);
            fflush(stdout);
            ring_write_burst(&ring, burst, 6);
        }

        /* Maintain a 3-sample sliding window */
        uint16_t peak = 0;
        if (ring.count > 3) {
            peak = drain_and_scan(&ring, ring.count - 3);
        }

        if (iter % 10 == 0 || peak > ALERT_THRESHOLD) {
            printf("[iter %02d] head=%zu tail=%zu count=%zu peak=%u total=%u\n",
                   iter, ring.head, ring.tail, ring.count, peak, ring.total_ingested);
            fflush(stdout);
        }

        if (peak > ALERT_THRESHOLD) {
            flush_alerts(&ring, peak);
        }
    }

    printf("[done] processed %u samples cleanly\n", ring.total_ingested);
    return 0;
}
