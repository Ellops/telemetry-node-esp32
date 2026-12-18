#![no_std]
#![no_main]
#![deny(
    clippy::mem_forget,
    reason = "mem::forget is generally not safe to do with esp_hal types, especially those \
    holding buffers for the duration of a data transfer."
)]
#![deny(clippy::large_stack_frames)]

extern crate alloc;

use core::cell::{Cell, RefCell};
use core::sync::atomic::{AtomicBool, Ordering};

use critical_section::Mutex;
use embassy_executor::Spawner;
use embassy_net::{Ipv4Address, Runner, Stack, StackResources, tcp::TcpSocket};
use embassy_time::{Duration, Instant, Timer};
use embedded_io_async::Write;
use esp_backtrace as _;
use esp_hal::{
    clock::CpuClock,
    gpio::{Level, Output, OutputConfig},
    i2c::master::{Config as I2cConfig, I2c},
    rng::Rng,
    time::Rate,
    timer::timg::TimerGroup,
};
use esp_radio::wifi::{
    AuthenticationMethodConfig, Config as WifiConfig, Interface, WifiController, sta::StationConfig,
};
use esp_storage::FlashStorage;
use firmware::{
    config,
    node_config::NodeConfig,
    ota::{self, BootMode, OtaDevice},
    sensors::{self, SensorSampler},
};
use log::{error, info, warn};
use static_cell::StaticCell;
use tgw_ota_core::OtaNodeManager;
use tgw1_wire::{
    AckStatus, CommandGuard, CommandOpcode, Frame, FramePayload, OtaErrorCode, OtaState,
    OtaStatusPayload, StreamFramer,
};

// Application descriptor required by the ESP-IDF second-stage bootloader.
esp_bootloader_esp_idf::esp_app_desc!();

static STACK_RESOURCES: StaticCell<StackResources<3>> = StaticCell::new();
static LAST_RSSI_DBM: Mutex<Cell<Option<i16>>> = Mutex::new(Cell::new(None));
static FLASH: StaticCell<RefCell<FlashStorage<'static>>> = StaticCell::new();
static NODE: StaticCell<NodeConfig> = StaticCell::new();
static TRIAL_CONFIRMED: AtomicBool = AtomicBool::new(false);

/// Reply reassembly buffer: room for the largest `TGW1` frame (23 + 1024 + 2 bytes) plus one
/// 256-byte socket read. A smaller buffer overflows on back-to-back 289-byte OTA chunk frames.
const FRAMER_CAPACITY: usize = 1536;
/// Hardware revision this firmware accepts OTA images for.
const OTA_HW_REV: u16 = 1;
/// A trial image must reach the gateway and confirm within this time, or it resets and rolls back.
const TRIAL_CONFIRM_DEADLINE_SECS: u64 = 120;
/// Report OTA progress to the gateway every this many chunks.
const OTA_STATUS_EVERY_CHUNKS: u32 = 64;

/// Boot-state device plus the verification core (absent when no OTA key was built in).
struct OtaRuntime {
    device: OtaDevice,
    manager: Option<OtaNodeManager<ota::EspAbFlash>>,
    chunks: u32,
}

#[allow(
    clippy::large_stack_frames,
    reason = "reads the 3 KB partition table once at boot"
)]
fn init_ota(flash: ota::SharedFlash) -> Option<OtaRuntime> {
    let device = match OtaDevice::boot(flash) {
        Ok(device) => device,
        Err(err) => {
            warn!("OTA disabled: {err:?} (flash with partitions.csv to enable it)");
            return None;
        }
    };
    info!(
        "TGW firmware v{} running from slot {:?} ({:?} boot)",
        config::fw_version(),
        device.active_slot(),
        device.mode()
    );
    let manager = match config::ota_pubkey().map(|k| ed25519_dalek::VerifyingKey::from_bytes(&k)) {
        Some(Ok(key)) => Some(OtaNodeManager::new(
            device.ab_flash(),
            key,
            OTA_HW_REV,
            device.active_slot(),
            config::fw_version(),
        )),
        _ => {
            warn!("OTA updates disabled: TGW_OTA_PUBKEY missing or invalid at build time");
            None
        }
    };
    Some(OtaRuntime {
        device,
        manager,
        chunks: 0,
    })
}

/// Resets a trial image that hasn't confirmed in time; its next boot then rolls back.
#[embassy_executor::task]
async fn trial_watchdog() {
    Timer::after(Duration::from_secs(TRIAL_CONFIRM_DEADLINE_SECS)).await;
    if !TRIAL_CONFIRMED.load(Ordering::Acquire) {
        warn!(
            "Trial image did not confirm within {TRIAL_CONFIRM_DEADLINE_SECS}s: resetting to roll back"
        );
        esp_hal::system::software_reset();
    }
}

async fn send_frame(socket: &mut TcpSocket<'_>, buf: &mut [u8], frame: &Frame) -> Result<(), ()> {
    let len = frame.encode_to_slice(buf).map_err(|err| {
        error!("Failed to encode frame: {err}");
    })?;
    socket.write_all(&buf[..len]).await.map_err(|err| {
        warn!("TCP write failed: {err:?}");
    })?;
    socket.flush().await.map_err(|err| {
        warn!("TCP flush failed: {err:?}");
    })
}

async fn send_ota_status(
    socket: &mut TcpSocket<'_>,
    buf: &mut [u8],
    uid: u32,
    seq: u32,
    status: OtaStatusPayload,
) -> Result<(), ()> {
    let frame = Frame::ota_status(uid, seq, Instant::now().as_millis(), status);
    send_frame(socket, buf, &frame).await
}

fn set_last_rssi(rssi: Option<i16>) {
    critical_section::with(|cs| {
        LAST_RSSI_DBM.borrow(cs).set(rssi);
    });
}

fn last_rssi() -> Option<i16> {
    critical_section::with(|cs| LAST_RSSI_DBM.borrow(cs).get())
}

#[allow(
    clippy::large_stack_frames,
    reason = "holds Wi-Fi station config and async connection state"
)]
#[embassy_executor::task]
async fn wifi_connection_task(mut controller: WifiController<'static>, node: &'static NodeConfig) {
    let auth = if node.wifi_password().is_empty() {
        AuthenticationMethodConfig::Open
    } else {
        AuthenticationMethodConfig::Wpa2Personal(
            node.wifi_password()
                .try_into()
                .expect("Wi-Fi password must be <= 64 bytes"),
        )
    };

    let station_cfg = WifiConfig::Station(
        StationConfig::default()
            .with_ssid(
                node.wifi_ssid()
                    .try_into()
                    .expect("Wi-Fi SSID must be <= 32 bytes"),
            )
            .with_authentication(auth),
    );

    if let Err(err) = controller.set_config(&station_cfg) {
        error!("Failed to apply Wi-Fi station config: {err:?}");
        return;
    }

    loop {
        // The network name stays out of the log: logs get pasted into issues and shown in tools.
        info!("Connecting to Wi-Fi...");
        match controller.connect_async().await {
            Ok(connected) => {
                let rssi = controller.rssi().ok().and_then(|v| i16::try_from(v).ok());
                set_last_rssi(rssi);
                info!(
                    "Wi-Fi connected (channel={}, aid={}, rssi={:?})",
                    connected.channel, connected.aid, rssi
                );

                match controller.wait_for_disconnect_async().await {
                    Ok(info_disc) => warn!(
                        "Wi-Fi disconnected (reason={:?}, rssi={})",
                        info_disc.reason, info_disc.rssi
                    ),
                    Err(err) => warn!("Wi-Fi disconnect wait error: {err:?}"),
                }
                set_last_rssi(None);
            }
            Err(err) => {
                warn!("Wi-Fi connect failed: {err:?}; retrying in 3s");
                set_last_rssi(None);
                Timer::after(Duration::from_secs(3)).await;
            }
        }
    }
}

#[embassy_executor::task]
async fn net_task(mut runner: Runner<'static, Interface>) {
    runner.run().await;
}

async fn wait_for_ipv4(stack: Stack<'_>) {
    info!("Waiting for Wi-Fi link & DHCPv4 lease...");
    loop {
        if stack.is_link_up()
            && let Some(v4) = stack.config_v4()
        {
            info!("DHCPv4 ready: ip={}, gateway={:?}", v4.address, v4.gateway);
            return;
        }
        Timer::after(Duration::from_millis(250)).await;
    }
}

#[allow(
    clippy::large_stack_frames,
    reason = "holds the reply StreamFramer and read scratch buffer"
)]
async fn read_gateway_reply(
    socket: &mut TcpSocket<'_>,
    framer: &mut StreamFramer<FRAMER_CAPACITY>,
) -> Result<Frame, ()> {
    let mut rx = [0u8; 256];
    loop {
        if let Some(res) = framer.next_frame() {
            return res.map_err(|err| {
                warn!("Malformed gateway reply frame: {err}");
            });
        }
        let n = socket.read(&mut rx).await.map_err(|err| {
            warn!("TCP read error waiting for ACK/NACK: {err:?}");
        })?;
        if n == 0 {
            warn!("Gateway closed TCP connection");
            return Err(());
        }
        if framer.push(&rx[..n]) < n {
            warn!("Reply StreamFramer buffer overflow");
            return Err(());
        }
    }
}

#[allow(
    clippy::large_stack_frames,
    reason = "holds TCP socket buffers and TGW1/TGW2 frame scratch buffers"
)]
async fn stream_telemetry_session(
    stack: Stack<'_>,
    node: &NodeConfig,
    sampler: &mut SensorSampler,
    led: &mut Output<'_>,
    sequence: &mut u32,
    ota_rt: &mut Option<OtaRuntime>,
) -> Result<(), ()> {
    let mut rx_buf = [0u8; 2048]; // a wider TCP window keeps OTA chunk streams moving
    let mut tx_buf = [0u8; 512];
    let mut socket = TcpSocket::new(stack, &mut rx_buf, &mut tx_buf);
    socket.set_timeout(Some(Duration::from_secs(10)));

    let uid = node.device_uid();
    let gw_ip = node.gateway_ip();
    let gw_port = node.gateway_port();
    let remote = (
        Ipv4Address::new(gw_ip[0], gw_ip[1], gw_ip[2], gw_ip[3]),
        gw_port,
    );

    info!(
        "Connecting to telemetry-gateway at {}.{}.{}.{}:{}...",
        gw_ip[0], gw_ip[1], gw_ip[2], gw_ip[3], gw_port
    );
    if let Err(err) = socket.connect(remote).await {
        warn!("TCP connect failed: {err:?}");
        return Err(());
    }
    info!("Connected to telemetry-gateway (device_uid=0x{uid:08X})");

    let mut framer = StreamFramer::<FRAMER_CAPACITY>::new();
    let mut cmd_guard = CommandGuard::new();
    let mut tx_frame = [0u8; 320];
    let interval = Duration::from_secs(node.sample_interval_secs());
    let hb_every = node.heartbeat_every();
    let mut ota_active = false;

    loop {
        let seq = *sequence;
        let uptime_ms = Instant::now().as_millis();
        let is_heartbeat = hb_every > 0 && seq.is_multiple_of(hb_every);

        let frame = if is_heartbeat {
            let uptime_secs = u32::try_from(uptime_ms / 1000).unwrap_or(u32::MAX);
            Frame::heartbeat(uid, seq, uptime_ms, uptime_secs)
        } else {
            let (sample, flags) = sampler.sample(last_rssi());
            Frame::telemetry(uid, seq, uptime_ms, flags, sample)
        };

        let encoded_len = match frame.encode_to_slice(&mut tx_frame) {
            Ok(len) => len,
            Err(err) => {
                error!("Failed to encode TGW1 frame: {err}");
                socket.close();
                return Err(());
            }
        };

        if let Err(err) = socket.write_all(&tx_frame[..encoded_len]).await {
            warn!("TCP write failed for seq={seq}: {err:?}");
            socket.close();
            return Err(());
        }
        if let Err(err) = socket.flush().await {
            warn!("TCP flush failed for seq={seq}: {err:?}");
            socket.close();
            return Err(());
        }
        // A sequence number names one frame: once this frame is on the wire, never reuse it,
        // even if the session fails before its ACK arrives (the gateway drops duplicates).
        *sequence = seq.wrapping_add(1);

        loop {
            match read_gateway_reply(&mut socket, &mut framer).await {
                Ok(reply) => match reply.payload {
                    // Replies to earlier frames (e.g. ACKs for OTA status reports) are stale:
                    // skip them, or each later cycle would stop on an old reply and fall behind.
                    FramePayload::Ack { acked_seq, .. } | FramePayload::Nack { acked_seq, .. }
                        if ota_active || acked_seq != seq =>
                    {
                        continue;
                    }
                    FramePayload::Ack {
                        acked_seq,
                        status: AckStatus::Ok,
                    } => {
                        led.toggle();
                        info!("[seq={seq}] sent {encoded_len}B -> ACK(seq={acked_seq}, Ok)");
                        if acked_seq == seq
                            && let Some(rt) = ota_rt.as_mut()
                            && rt.device.mode() == BootMode::Trial
                        {
                            match rt.device.confirm() {
                                Ok(()) => {
                                    TRIAL_CONFIRMED.store(true, Ordering::Release);
                                    info!("Trial firmware v{} confirmed", config::fw_version());
                                    let confirmed = OtaStatusPayload {
                                        version_code: config::fw_version(),
                                        state: OtaState::Confirmed,
                                        error_code: OtaErrorCode::None,
                                        bytes_received: 0,
                                    };
                                    send_ota_status(
                                        &mut socket,
                                        &mut tx_frame,
                                        uid,
                                        seq,
                                        confirmed,
                                    )
                                    .await?;
                                }
                                Err(err) => warn!("Failed to confirm trial firmware: {err:?}"),
                            }
                        }
                        break;
                    }
                    FramePayload::OtaOffer(offer) => {
                        let Some(manager) = ota_rt.as_mut().and_then(|rt| rt.manager.as_mut())
                        else {
                            warn!(
                                "Ignoring OTA offer v{}: OTA is disabled",
                                offer.version_code
                            );
                            continue;
                        };
                        let status =
                            ota::status_to_wire(&manager.handle_offer(&ota::offer_to_core(&offer)));
                        info!(
                            "OTA offer v{} ({} bytes): {:?} {:?}",
                            offer.version_code, offer.image_size, status.state, status.error_code
                        );
                        ota_active = status.state == OtaState::Downloading;
                        if let Some(rt) = ota_rt.as_mut() {
                            rt.chunks = 0;
                        }
                        send_ota_status(&mut socket, &mut tx_frame, uid, seq, status).await?;
                    }
                    FramePayload::OtaChunk(chunk) => {
                        let Some(rt) = ota_rt.as_mut() else { continue };
                        let Some(manager) = rt.manager.as_mut() else {
                            continue;
                        };
                        let status =
                            ota::status_to_wire(&manager.handle_chunk(&ota::chunk_to_core(&chunk)));
                        rt.chunks += 1;
                        match status.state {
                            OtaState::Downloading => {
                                if rt.chunks % OTA_STATUS_EVERY_CHUNKS == 0 {
                                    send_ota_status(&mut socket, &mut tx_frame, uid, seq, status)
                                        .await?;
                                }
                            }
                            OtaState::VerifiedPendingReboot => {
                                info!(
                                    "OTA image verified ({} bytes, signature and SHA-256 OK)",
                                    status.bytes_received
                                );
                                send_ota_status(&mut socket, &mut tx_frame, uid, seq, status)
                                    .await?;
                                let written = rt.device.active_slot().other();
                                let _ = manager.reboot_into_trial();
                                socket.close();
                                Timer::after(Duration::from_millis(200)).await;
                                // Returns only if switching slots failed.
                                let Err(err) = rt.device.activate_and_reset(written);
                                error!("Failed to activate slot {written:?}: {err:?}");
                                return Err(());
                            }
                            _ => {
                                warn!(
                                    "OTA rejected: {:?} {:?} at {} bytes",
                                    status.state, status.error_code, status.bytes_received
                                );
                                ota_active = false;
                                send_ota_status(&mut socket, &mut tx_frame, uid, seq, status)
                                    .await?;
                            }
                        }
                    }
                    FramePayload::Ack { acked_seq, status } => {
                        warn!("[seq={seq}] ACK(seq={acked_seq}, status={status:?})");
                        break;
                    }
                    FramePayload::Nack { acked_seq, status } => {
                        warn!("[seq={seq}] NACK(seq={acked_seq}, status={status:?})");
                        break;
                    }
                    FramePayload::Command(cmd) => {
                        let reply_frame =
                            if cmd_guard.verify_and_accept(uid, &cmd, node.command_key()) {
                                if cmd.opcode == CommandOpcode::SetRelay && cmd.target == 0 {
                                    led.set_level(if cmd.param_i32 != 0 {
                                        Level::High
                                    } else {
                                        Level::Low
                                    });
                                }
                                info!(
                                    "Executed signed command {:?}(target={}, val={}, nonce={})",
                                    cmd.opcode, cmd.target, cmd.param_i32, cmd.cmd_nonce
                                );
                                Frame::ack(uid, cmd.cmd_nonce, AckStatus::Ok)
                            } else {
                                warn!(
                                    "Rejected command nonce={} (bad HMAC or replay)",
                                    cmd.cmd_nonce
                                );
                                Frame::nack(uid, cmd.cmd_nonce, AckStatus::Malformed)
                            };
                        if let Ok(rlen) = reply_frame.encode_to_slice(&mut tx_frame) {
                            let _ = socket.write_all(&tx_frame[..rlen]).await;
                            let _ = socket.flush().await;
                        }
                    }
                    other => {
                        warn!("[seq={seq}] unexpected reply payload: {other:?}");
                        break;
                    }
                },
                Err(()) => {
                    socket.close();
                    return Err(());
                }
            }
        }

        Timer::after(interval).await;
    }
}

#[allow(
    clippy::large_stack_frames,
    reason = "initializes embassy-net stack and peripherals in main"
)]
#[esp_rtos::main]
async fn main(spawner: Spawner) -> ! {
    esp_println::logger::init_logger_from_env();

    let hal_config = esp_hal::Config::default().with_cpu_clock(CpuClock::max());
    let peripherals = esp_hal::init(hal_config);

    esp_alloc::heap_allocator!(#[esp_hal::ram(reclaimed)] size: 66320);

    let timg0 = TimerGroup::new(peripherals.TIMG0);
    esp_rtos::start(timg0.timer0, peripherals.FROM_CPU_INTR0);

    let flash = FLASH.init(RefCell::new(FlashStorage::new(peripherals.FLASH)));
    let node: &'static NodeConfig = NODE.init(NodeConfig::load(flash));
    let mut ota_rt = init_ota(flash);
    if ota_rt
        .as_ref()
        .is_some_and(|rt| rt.device.mode() == BootMode::Trial)
    {
        spawner.spawn(trial_watchdog().expect("spawn trial_watchdog"));
    }
    let mut status_led = Output::new(peripherals.GPIO8, Level::Low, OutputConfig::default());

    // 100 kHz is plenty for 50 Hz polling and tolerates long jumper wires.
    match I2c::new(
        peripherals.I2C0,
        I2cConfig::default().with_frequency(Rate::from_khz(100)),
    ) {
        Ok(i2c) => {
            let i2c = i2c
                .with_sda(peripherals.GPIO6)
                .with_scl(peripherals.GPIO7)
                .into_async();
            spawner.spawn(sensors::sensor_task(i2c, node.device_uid()).expect("spawn sensor_task"));
        }
        Err(err) => warn!("I2C setup failed ({err:?}): frames carry simulated values"),
    }

    let wifi_controller = WifiController::new(peripherals.WIFI, Default::default())
        .expect("Failed to initialize Wi-Fi controller");
    let wifi_interface = Interface::station();

    let rng = Rng::new();
    let net_seed = u64::from(rng.random()) | (u64::from(rng.random()) << 32);
    let resources = STACK_RESOURCES.init(StackResources::<3>::new());
    let (stack, runner) = embassy_net::new(
        wifi_interface,
        embassy_net::Config::dhcpv4(Default::default()),
        resources,
        net_seed,
    );

    spawner.spawn(wifi_connection_task(wifi_controller, node).expect("spawn wifi_connection_task"));
    spawner.spawn(net_task(runner).expect("spawn net_task"));

    wait_for_ipv4(stack).await;

    let mut sampler = SensorSampler::new();
    let mut sequence = 1_u32;
    let mut backoff_secs = 2_u64;

    loop {
        if !stack.is_link_up() {
            wait_for_ipv4(stack).await;
        }

        if stream_telemetry_session(
            stack,
            node,
            &mut sampler,
            &mut status_led,
            &mut sequence,
            &mut ota_rt,
        )
        .await
        .is_ok()
        {
            backoff_secs = 2;
        } else {
            warn!("Reconnecting TCP session in {backoff_secs}s...");
            Timer::after(Duration::from_secs(backoff_secs)).await;
            backoff_secs = (backoff_secs + 1).min(5);
        }
    }
}
