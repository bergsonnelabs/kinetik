# Kinetik

A small wireless motion sensor: Core.ST.W5 (STM32WBA55, Bluetooth LE) +
Power.L1.T (charger, tiny LiPo) + Sense.I.9 (ICM-20948 accel/gyro + AK09916
magnetometer), built from [tiles](https://github.com/bergsonnelabs/tiles).

## Use it from a browser

Open **https://bergsonnelabs.github.io/kinetik/**, click **Add device**, pick a
`Kinetik-XXXX` board. Add a second one to stream both side by side.

- Works in Chrome or Edge on macOS, Windows, Linux and Android.
  On an iPhone, use the free **Bluefy** browser (Safari and Chrome on iOS have no
  Web Bluetooth).
- Live plots, battery, signal strength, and settings: sample rate, sensors,
  ranges, radio power, connection interval, samples per packet. Settings are
  stored on the board.
- **Record**, then **Save CSV**: one file for all boards, one row per sample.
- The battery-life and current figures are a model, not a measurement yet.

## Firmware

`firmware/kinetik/main.c` is the whole application, with the Bluetooth packet
formats documented at the top. Change it, then build and flash:

```sh
git clone https://github.com/bergsonnelabs/tiles   # next to this repo
cd firmware/kinetik
make                                               # or: make SDK_ROOT=/path/to/tiles
probe-rs download --chip STM32WBA55CG --binary-format elf build/kinetik.elf
probe-rs reset --chip STM32WBA55CG
```

Flashing needs a CoreProbe (or any CMSIS-DAP / ST-Link probe) on the board's SWD
pads. A board in its dock needs the probe's 5 V on to power up; see
`tools/coreprobe_power.py` in tiles.

Notes:
- Each board advertises as `Kinetik-XXXX`, from its chip ID.
- The status LED blinks for 1 ms every 2 s.
- Below 3.0 V on battery the board turns itself off (charger ship mode) until it
  is put on charge again. After that, or after a cell swap, apply charge power
  once to wake it.
