/**
 * Kinetik v0: a Core.ST.W5 + Power.L1.T + Sense.I.9 (rev c) motion sensor over
 * Bluetooth LE, with its settings changeable from the host.
 *
 * The packet formats below are the contract with the hosts (web page, Python
 * package): change them together, and bump KINETIK_PROTOCOL when a layout
 * changes.
 *
 * Build: make SDK_ROOT=/path/to/tiles (tiles main from 2026-12-04 or later:
 * BLE update, Sense.I.9 rev selection). Flash over the CoreProbe:
 *   probe-rs download --chip STM32WBA55CG --binary-format elf build/kinetik.elf
 * probe-rs erases only the pages it writes, so the board's BLE update key in
 * flash page 124 survives.
 *
 * GATT (base UUID 0000xxxx-8e22-4541-9d4c-21edae82ed19):
 *
 *   0x4B10  service "Kinetik"
 *   0x4B11  Stream    notify     IMU samples while subscribed (below)
 *   0x4B12  Status    read/notify every 2 s: battery, link, counters
 *   0x4B13  Settings  read/write settings_t; applied at once, kept in nvm
 *   0x4B14  Command   write      1 = reboot, 2 = restore default settings
 *   0x180F  Battery Service (SIG), Battery Level 0x2A19, for the OS
 *   0x5C00  Studio Link (added by the SDK): Studio Update, firmware over BLE
 *
 * Stream notification, little-endian:
 *   u8  protocol (KINETIK_PROTOCOL)
 *   u8  fields     bit0 accel, bit1 gyro, bit2 mag (which blocks a record has;
 *                  at least one is set)
 *   u8  count      records in this notification
 *   u8  flags      bit0: the IMU FIFO overflowed since the last notification
 *   u32 n0         sample number of the first record (counts from subscribe)
 *   u32 rate_mhz   true sample rate in mHz; sample n was taken at n*1000/rate_mhz s
 *                  (the IMU runs at 1125/(1+div) Hz, so 100 Hz asked is 102.27 Hz)
 *   count x record:
 *     i16 ax ay az             if fields bit0
 *     i16 gx gy gz             if fields bit1
 *     i16 mx my mz             if fields bit2 (latest magnetometer reading; with
 *                              mag alone, the rate is the mag's: 10/20/50/100 Hz)
 *
 *   Raw counts. Accel LSB/g = 16384 >> accel_fs; gyro LSB/dps = 131 >> gyro_fs
 *   (exactly 131, 65.5, 32.8, 16.4); mag 0.15 uT/LSB.
 *
 * Power: the IMU sleeps and the magnetometer powers down while nobody is
 * subscribed; the gyro is switched off when its field is not selected. A cell
 * under 3.0 V on battery twice in a row puts the charger into ship mode
 * (about 10 nA) until charge power returns.
 */
#include <string.h>
#include "core.h"
#include "core_ble.h"
#include "core_nvm.h"
#include "core_reset.h"
#include "core_uid.h"
#include "core_watchdog.h"
#include "tile_handles.h"
#include "tile_power_l_1t.h"
#include "tile_sense_i_9.h"

#define KINETIK_PROTOCOL 1u

/* ---- BLE stack hooks the SDK does not wrap (both safe while connected) ---- */
extern volatile uint8_t  ble_connected;
extern volatile uint16_t ble_conn_handle;
extern uint8_t hci_read_rssi(uint16_t conn_handle, uint8_t *rssi);
extern uint8_t aci_hal_set_tx_power_level(uint8_t en_high_power, uint8_t pa_level);

/* ---- Settings ---- */
#define F_ACCEL 0x01u
#define F_GYRO  0x02u
#define F_MAG   0x04u

typedef struct __attribute__((packed)) {
    uint8_t  version;      /* settings layout, SETTINGS_VERSION */
    uint8_t  fields;       /* F_ACCEL | F_GYRO | F_MAG, at least one */
    uint16_t rate_hz;      /* requested rate, 5..562; the true rate is in each packet */
    uint8_t  accel_fs;     /* 0..3: +-2, 4, 8, 16 g */
    uint8_t  gyro_fs;      /* 0..3: +-250, 500, 1000, 2000 dps */
    uint8_t  tx_level;     /* 0..2: -20, 0, +10 dBm */
    uint8_t  batch;        /* records per notification, 1..max for the fields */
    uint16_t conn_ms;      /* requested connection interval (min; max = min + 15) */
    uint16_t adv_ms;       /* advertising interval while nobody is connected */
} settings_t;              /* 12 bytes */

#define SETTINGS_VERSION 1u
#define NVM_SETTINGS     0u

static const settings_t k_defaults = {
    .version = SETTINGS_VERSION, .fields = F_ACCEL, .rate_hz = 100,
    .accel_fs = 0, .gyro_fs = 2, .tx_level = 1, .batch = 5,
    .conn_ms = 30, .adv_ms = 300,
};
static settings_t s_set;

/* ---- Status ---- */
typedef struct __attribute__((packed)) {
    uint16_t vbat_mv;
    uint8_t  pct;
    uint8_t  power;        /* bit0 charge power present, bit1 charging, bit2 charge done */
    uint32_t uptime_s;
    int8_t   rssi_dbm;     /* link RSSI at the device; 127 = not connected */
    int8_t   tx_dbm;
    uint16_t conn_ms;      /* requested interval (the central decides the real one) */
    uint32_t samples;      /* samples sent since boot */
    uint16_t fifo_overflows;
    uint16_t notify_fails;
    uint32_t rate_mhz;     /* current true sample rate */
} status_t;                /* 24 bytes */

static status_t s_status;

/* ---- Hardware ---- */
static tile_t *chg = &tile_power_l_1t_i2c3_0;
static tile_t *imu = &tile_sense_i_9_i2c3_0;
static core_ble_char_t ch_stream, ch_status, ch_settings, ch_command, ch_batt;

#define CELL_CHARGE_MA  10u      /* about 1 C for the small cell; see the 20 Oct bench */
#define CELL_TERM_PCT   10u
#define CELL_CUTOFF_MV  3000u

#define HDR_LEN   12u
#define PKT_MAX   244u           /* ATT MTU 251 less ATT and L2CAP overhead, with margin */

static const int8_t  k_tx_dbm[3]  = { -20, 0, 10 };
static const uint8_t k_tx_code[3] = { 0x00, 0x19, 0x1F };  /* same codes as core_ble_set_tx_power */

static uint8_t  s_streaming;
static uint32_t s_n;               /* next sample number */
static uint32_t s_rate_mhz;
static uint8_t  s_overflow;
static volatile uint8_t s_pending_reboot;
static uint32_t s_t0;                       /* stream start, for the mag-only clock */
static int16_t  s_magbuf[3 * 40];
static uint8_t  s_magbuf_n;

/* ICM-20948 registers this file touches directly (bank 0). */
#define ICM_BANK_SEL   0x7F
#define ICM_PWR_MGMT_2 0x07
#define ICM_INT_STAT_2 0x1B
#define ICM_FIFO_R_W   0x72

static void icm_w(uint8_t reg, uint8_t v)
{
    imu->hal->i2c_write(imu->hal->handle, imu->id, reg, &v, 1);
}

static uint8_t rec_len(uint8_t fields)
{
    return (uint8_t)(((fields & F_ACCEL) ? 6u : 0u) + ((fields & F_GYRO) ? 6u : 0u) + ((fields & F_MAG) ? 6u : 0u));
}

/* Bytes per sample in the IMU FIFO: accel and gyro only; 0 when neither is on. */
static uint8_t fifo_len(uint8_t fields)
{
    return (uint8_t)(((fields & F_ACCEL) ? 6u : 0u) + ((fields & F_GYRO) ? 6u : 0u));
}

static uint8_t max_batch(uint8_t fields)
{
    return (uint8_t)((PKT_MAX - HDR_LEN) / rec_len(fields));
}

/* Clamp a settings block to what this firmware can do. */
static void sanitize(settings_t *s)
{
    s->version = SETTINGS_VERSION;
    s->fields &= (uint8_t)(F_ACCEL | F_GYRO | F_MAG);
    if (!s->fields) s->fields = F_ACCEL;
    if (s->rate_hz < 5)   s->rate_hz = 5;
    if (s->rate_hz > 562) s->rate_hz = 562;
    if (s->accel_fs > 3) s->accel_fs = 3;
    if (s->gyro_fs > 3)  s->gyro_fs = 3;
    if (s->tx_level > 2) s->tx_level = 2;
    uint8_t mb = max_batch(s->fields);
    if (s->batch < 1)  s->batch = 1;
    if (s->batch > mb) s->batch = mb;
    if (s->conn_ms < 15)   s->conn_ms = 15;
    if (s->conn_ms > 1000) s->conn_ms = 1000;
    if (s->adv_ms < 20)    s->adv_ms = 20;
    if (s->adv_ms > 5000)  s->adv_ms = 5000;
}

/* ---- IMU ---- */
static void imu_apply_ranges(void)
{
    static const sense_i_9_accel_range_t ar[4] = {
        SENSE_I_9_ACCEL_2G, SENSE_I_9_ACCEL_4G, SENSE_I_9_ACCEL_8G, SENSE_I_9_ACCEL_16G };
    static const sense_i_9_gyro_range_t gr[4] = {
        SENSE_I_9_GYRO_250DPS, SENSE_I_9_GYRO_500DPS, SENSE_I_9_GYRO_1000DPS, SENSE_I_9_GYRO_2000DPS };
    tile_sense_i_9_set_accel_range(imu, ar[s_set.accel_fs]);
    tile_sense_i_9_set_gyro_range(imu, gr[s_set.gyro_fs]);
}

static void imu_start(void)
{
    tile_sense_i_9_wake(imu);
    core_delay_ms(2);
    icm_w(ICM_BANK_SEL, 0x00);
    icm_w(ICM_PWR_MGMT_2, (uint8_t)(((s_set.fields & F_ACCEL) ? 0x00 : 0x38) |
                                    ((s_set.fields & F_GYRO)  ? 0x00 : 0x07)));  /* unused sensors off */
    imu_apply_ranges();

    /* ODR = 1125 / (1 + div) Hz for accel and gyro alike. */
    uint32_t div = (1125u + s_set.rate_hz / 2u) / s_set.rate_hz;
    div = div ? div - 1u : 0u;
    if (div > 255u) div = 255u;
    tile_sense_i_9_set_accel_odr(imu, (uint16_t)div);
    tile_sense_i_9_set_gyro_odr(imu, (uint8_t)div);
    s_rate_mhz = 1125000u / (1u + div);

    if (s_set.fields & F_MAG) {
        sense_i_9_mag_mode_t m = SENSE_I_9_MAG_CONTINUOUS_100HZ;
        uint32_t mag_hz = 100;
        if (s_set.rate_hz <= 10)      { m = SENSE_I_9_MAG_CONTINUOUS_10HZ; mag_hz = 10; }
        else if (s_set.rate_hz <= 20) { m = SENSE_I_9_MAG_CONTINUOUS_20HZ; mag_hz = 20; }
        else if (s_set.rate_hz <= 50) { m = SENSE_I_9_MAG_CONTINUOUS_50HZ; mag_hz = 50; }
        tile_sense_i_9_set_mag_mode(imu, m);
        if (!fifo_len(s_set.fields)) s_rate_mhz = mag_hz * 1000u;   /* mag alone sets the pace */
    } else {
        tile_sense_i_9_set_mag_mode(imu, SENSE_I_9_MAG_POWER_DOWN);
    }

    tile_sense_i_9_fifo_config(imu, SENSE_I_9_FIFO_STREAM, (s_set.fields & F_ACCEL) ? 1 : 0,
                               (s_set.fields & F_GYRO) ? 1 : 0, 0);
    tile_sense_i_9_fifo_flush(imu);
    s_t0 = core_millis();
    s_magbuf_n = 0;
    s_n = 0;
    s_overflow = 0;
    s_streaming = 1;
}

static void imu_stop(void)
{
    tile_sense_i_9_fifo_config(imu, SENSE_I_9_FIFO_STREAM, 0, 0, 0);
    tile_sense_i_9_set_mag_mode(imu, SENSE_I_9_MAG_POWER_DOWN);
    tile_sense_i_9_sleep(imu);
    s_streaming = 0;
}

static void send_packet(const uint8_t *body, uint8_t batch)
{
    uint8_t pkt[PKT_MAX];
    const uint8_t rl = rec_len(s_set.fields);
    pkt[0] = KINETIK_PROTOCOL;
    pkt[1] = s_set.fields;
    pkt[2] = batch;
    pkt[3] = s_overflow;
    memcpy(&pkt[4], &s_n, 4);
    memcpy(&pkt[8], &s_rate_mhz, 4);
    memcpy(&pkt[HDR_LEN], body, (size_t)rl * batch);
    if (core_ble_set_value(ch_stream, pkt, (uint16_t)(HDR_LEN + rl * batch)) == 0) {
        s_overflow = 0;
        s_status.samples += batch;
    } else {
        s_status.notify_fails++;
    }
    s_n += batch;       /* the samples were taken either way: a gap in n is a loss */
}

/* Mag alone: no FIFO, so read it on the millisecond clock at the mag's rate. */
static void mag_only_pump(void)
{
    uint32_t due = (uint32_t)(((uint64_t)(s_n + s_magbuf_n) * 1000000u) / s_rate_mhz);
    if (core_millis() - s_t0 < due) return;
    tile_sense_i_9_get_raw_mags(imu, &s_magbuf[s_magbuf_n * 3u]);
    if (++s_magbuf_n >= s_set.batch) {
        send_packet((const uint8_t *)s_magbuf, s_set.batch);
        s_magbuf_n = 0;
    }
}

/* Drain whole batches from the FIFO; one notification per batch. */
static void stream_pump(void)
{
    const uint8_t fifo_rec = fifo_len(s_set.fields);
    const uint8_t batch = s_set.batch;
    if (!fifo_rec) { mag_only_pump(); return; }

    uint16_t bytes = tile_sense_i_9_fifo_count(imu);   /* leaves bank 0 selected */
    if (bytes >= 500u) {                               /* near the 512-byte top: count it */
        uint8_t st = 0;
        imu->hal->i2c_read(imu->hal->handle, imu->id, ICM_INT_STAT_2, &st, 1);
        if (st & 0x1Fu) { s_overflow = 1; s_status.fifo_overflows++; }
    }
    if (bytes < (uint16_t)fifo_rec * batch) return;

    int16_t mag[3] = { 0, 0, 0 };
    if (s_set.fields & F_MAG) tile_sense_i_9_get_raw_mags(imu, mag);

    uint8_t raw[12 * 20];
    uint8_t body[PKT_MAX];
    imu->hal->i2c_read(imu->hal->handle, imu->id, ICM_FIFO_R_W, raw, (uint16_t)(fifo_rec * batch));

    uint8_t *o = body;
    for (uint8_t i = 0; i < batch; i++) {
        const uint8_t *r = &raw[i * fifo_rec];
        for (uint8_t k = 0; k < fifo_rec / 2u; k++) {      /* FIFO is big-endian */
            int16_t v = (int16_t)((r[2 * k] << 8) | r[2 * k + 1]);
            memcpy(o, &v, 2); o += 2;
        }
        if (s_set.fields & F_MAG) { memcpy(o, mag, 6); o += 6; }
    }
    send_packet(body, batch);
}

/* ---- Radio settings that apply at once ---- */
static void apply_radio(void)
{
    aci_hal_set_tx_power_level(1, k_tx_code[s_set.tx_level]);
    core_ble_set_conn_params(s_set.conn_ms, (uint16_t)(s_set.conn_ms + 15u), 0, 4000);
    core_ble_set_adv_interval(s_set.adv_ms, (uint16_t)(s_set.adv_ms + s_set.adv_ms / 4u));
}

/* ---- Charger and battery ---- */
static void charger_setup(void)
{
    tile_power_l_1t_init(core_tiles_pal(&core_i2c3), 0, chg, NULL);
    tile_power_l_1t_set_charge_current_ma(chg, CELL_CHARGE_MA);
    tile_power_l_1t_set_termination_percent(chg, CELL_TERM_PCT);
    tile_power_l_1t_set_charge_voltage_mv(chg, 4200);
    tile_power_l_1t_set_battery_uvlo_mv(chg, CELL_CUTOFF_MV);
}

static void status_update(void)
{
    power_l_1t_status_t st;
    tile_power_l_1t_get_charge_status(chg, &st);
    s_status.vbat_mv  = tile_power_l_1t_get_vbat_mv(chg);
    s_status.pct      = tile_power_l_1t_get_percent(chg);
    s_status.power    = (uint8_t)((st.vin_pgood ? 1u : 0u) | (st.charging ? 2u : 0u) | (st.charge_done ? 4u : 0u));
    s_status.uptime_s = core_millis() / 1000u;
    s_status.tx_dbm   = k_tx_dbm[s_set.tx_level];
    s_status.conn_ms  = s_set.conn_ms;
    s_status.rate_mhz = s_rate_mhz;
    s_status.rssi_dbm = 127;
    if (ble_connected) {
        uint8_t r = 127;
        if (hci_read_rssi(ble_conn_handle, &r) == 0) s_status.rssi_dbm = (int8_t)r;
    }
    core_ble_set_value(ch_status, &s_status, sizeof s_status);
    core_ble_set_value(ch_batt, &s_status.pct, 1);

    /* Bare cell: two readings under the cutoff on battery end the session. */
    static uint8_t low;
    if (!st.vin_pgood && s_status.vbat_mv > 1000u && s_status.vbat_mv < CELL_CUTOFF_MV) low++;
    else low = 0;
    if (low >= 2) {
        if (s_streaming) imu_stop();
        tile_power_l_1t_enter_ship_mode(chg);
        while (1) core_delay_ms(100);   /* the rail goes away here; the watchdog covers the rest */
    }
}

/* ---- GATT ---- */
/* Write callbacks run inside the BLE stack's event handling: they only stage
 * the request, and the main loop applies it (I2C, nvm, the radio). */
static settings_t s_new_set;
static volatile uint8_t s_new_set_pending;

static void on_settings_write(const uint8_t *data, uint16_t len, void *ctx)
{
    (void)ctx;
    settings_t s = s_set;
    memcpy(&s, data, len < sizeof s ? len : sizeof s);   /* a short write changes the leading fields */
    s_new_set = s;
    s_new_set_pending = 1;
}

static void on_command(const uint8_t *data, uint16_t len, void *ctx)
{
    (void)ctx;
    if (len < 1) return;
    if (data[0] == 1) s_pending_reboot = 1;
    if (data[0] == 2) { s_new_set = k_defaults; s_new_set_pending = 1; }
}

static void apply_new_settings(void)
{
    settings_t s = s_new_set;
    s_new_set_pending = 0;
    sanitize(&s);
    s_set = s;
    core_nvm_write(NVM_SETTINGS, &s_set, sizeof s_set);
    core_ble_set_value(ch_settings, &s_set, sizeof s_set);
    apply_radio();
    if (s_streaming) imu_start();   /* restart with the new rate, fields and ranges */
}

static void services(void)
{
    core_ble_svc_t svc = core_ble_add_service_id("Kinetik", 0x4B10);
    ch_stream   = core_ble_add_char_id(svc, "Stream", 0x4B11, CORE_BLE_NOTIFY,
                                       CORE_BLE_BYTES(PKT_MAX), NULL, NULL);
    ch_status   = core_ble_add_char_id(svc, "Status", 0x4B12, CORE_BLE_READ | CORE_BLE_NOTIFY,
                                       CORE_BLE_BYTES(sizeof(status_t)), NULL, NULL);
    ch_settings = core_ble_add_char_id(svc, "Settings", 0x4B13, CORE_BLE_RW,
                                       CORE_BLE_BYTES(sizeof(settings_t)), on_settings_write, NULL);
    ch_command  = core_ble_add_char_id(svc, "Command", 0x4B14, CORE_BLE_WRITE,
                                       CORE_BLE_UINT8, on_command, NULL);
    core_ble_svc_t bs = core_ble_add_service_sig("Battery", 0x180F);
    ch_batt = core_ble_add_char_sig(bs, "Battery Level", 0x2A19,
                                    CORE_BLE_READ | CORE_BLE_NOTIFY, CORE_BLE_UINT8, NULL, NULL);
}

/* ---- main ---- */
int main(void)
{
    core_init();
    core_led_init();
    LED_OFF();

    core_nvm_read(NVM_SETTINGS, &s_set, sizeof s_set);
    if (s_set.version != SETTINGS_VERSION) s_set = k_defaults;
    sanitize(&s_set);

    charger_setup();
    core_watchdog_feed();
    tile_sense_i_9_init(core_tiles_pal(&core_i2c3), 0, imu, NULL);   /* ~50 ms */
    imu_stop();

    /* "Kinetik-XXXX": four hex digits of a hash of the chip's 96-bit UID. The
     * UID words of chips from one wafer differ in only a few bits, so a plain
     * XOR fold (core_uid_hash) gave neighbouring boards the same name; mixing
     * each word through the murmur3 finalizer spreads every bit. */
    static char name[16];
    static const char hex[] = "0123456789ABCDEF";
    uint32_t h = 0, w[3];
    core_uid_read(w);
    for (int i = 0; i < 3; i++) {
        h ^= w[i];
        h ^= h >> 16; h *= 0x85ebca6bu; h ^= h >> 13; h *= 0xc2b2ae35u; h ^= h >> 16;
    }
    memcpy(name, "Kinetik-", 8);
    for (int i = 0; i < 4; i++) name[8 + i] = hex[(h >> (12 - 4 * i)) & 0xFu];
    name[12] = 0;

    core_ble_set_tx_power(s_set.tx_level);
    core_ble_set_adv_interval(s_set.adv_ms, (uint16_t)(s_set.adv_ms + s_set.adv_ms / 4u));
    core_ble_set_conn_params(s_set.conn_ms, (uint16_t)(s_set.conn_ms + 15u), 0, 4000);
    core_ble_set_services(services);
    core_ble_init();
    core_ble_set_value(ch_settings, &s_set, sizeof s_set);
    core_ble_advertise(name);

    status_update();
    uint32_t last_status = core_millis();
    uint32_t last_blink = 0;
    while (1) {
        core_watchdog_feed();
        core_ble_process();

        uint32_t now = core_millis();
        int sub = core_ble_subscribed(ch_stream);
        if (sub && !s_streaming) imu_start();
        if (!sub && s_streaming) imu_stop();
        if (s_streaming) stream_pump();

        if (now - last_status >= 2000u) {
            last_status = now;
            status_update();
        }
        /* Heartbeat: a 1 ms blink every 2 s, connected or not. */
        if (now - last_blink >= 2000u) { last_blink = now; LED_ON(); core_delay_ms(1); LED_OFF(); }

        if (s_new_set_pending) apply_new_settings();
        if (s_pending_reboot) { core_delay_ms(100); core_reset(); }
    }
}
