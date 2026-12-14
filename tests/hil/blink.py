"""The LED toggles once a second: flash, boot, then time toggles on the console.

Timed by when each line reached the bench host (``console.matched_at``), not when ``expect()``
returned on the coordinator, so network delay between them doesn't count. The first toggle
after boot is skipped: right after a flash the probe's serial port may deliver the boot banner
and the first lines late, in one batch.

The probe's serial port can also hold the output for a few seconds later on, then deliver
several lines at once (seen once in 120 runs of the bench's soak, Dec 14 2026). Lines that
arrive together say nothing about the LED, and a period worked out across them comes out far
too short. So the period is measured over a window of four toggles with no two arriving
together; a window that has some is logged and a new one taken, up to three. Firmware that
toggles at the wrong rate has no such lines, so its first window measures it, and fails."""

import itertools

from jigworks import Measurement, measures, phase, test, units

TOGGLE = r"LED state: (ON|OFF)"
GAPS = 3  # per window
WINDOWS = 3
TOGETHER = 0.1  # s: two toggles this close arrived in one batch


@phase(kind="setup")
def flash_and_boot(t):
    t.dut.power.cycle()
    t.dut.flash(t.artifact)
    t.dut.console.expect(r"\*\*\* Booting Zephyr", timeout="10s")


@phase
@measures(
    Measurement("toggle_period")
    .with_unit(units.SECOND)
    .in_range(minimum="0.9s", maximum="1.1s")
)
def blinks(t):
    con = t.dut.console
    con.expect(TOGGLE, timeout="5s")  # the first toggle after boot
    con.expect(TOGGLE, timeout="5s")
    times = [con.matched_at]
    for window in range(1, WINDOWS + 1):
        for _ in range(GAPS):
            con.expect(TOGGLE, timeout="5s")
            times.append(con.matched_at)
        gaps = [b - a for a, b in itertools.pairwise(times)]
        if all(g >= TOGETHER for g in gaps) or window == WINDOWS:
            break
        t.log.warning(
            "window %d: toggles arrived together (the serial port held them), gaps %s; "
            "measuring a new window",
            window,
            ", ".join(f"{g:.3f}s" for g in gaps),
        )
        times = times[-1:]
    t.measure("toggle_period", (times[-1] - times[0]) / GAPS)


@phase(kind="teardown")
def power_off(t):
    t.dut.power.off()


test = test("blink", phases=[flash_and_boot, blinks, power_off])
