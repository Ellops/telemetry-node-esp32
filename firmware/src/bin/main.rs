#![no_std]
#![no_main]
#![deny(
    clippy::mem_forget,
    reason = "mem::forget is generally not safe to do with esp_hal types, especially those \
    holding buffers for the duration of a data transfer."
)]
#![deny(clippy::large_stack_frames)]

extern crate alloc;

use core::cell::Cell;

use critical_section::Mutex;
use embassy_executor::Spawner;
use embassy_net::{Ipv4Address, Runner, Stack, StackResources, tcp::TcpSocket};
use embassy_time::{Duration, Instant, Timer};
use embedded_io_async::Write;
use esp_backtrace as _;
use esp_hal::{
    clock::CpuClock,
    gpio::{Level, Output, OutputConfig},
    rng::Rng,
    timer::timg::TimerGroup,
};
use esp_radio::wifi::{
    AuthenticationMethodConfig, Config as WifiConfig, Interface, WifiController, sta::StationConfig,
};
use firmware::{config, sensors::SensorSampler};
use log::{error, info, warn};
use static_cell::StaticCell;
use tgw1_wire::{AckStatus, CommandGuard, CommandOpcode, Frame, FramePayload, StreamFramer};

// Application descriptor required by the ESP-IDF second-stage bootloader.
esp_bootloader_esp_idf::esp_app_desc!();

static STACK_RESOURCES: StaticCell<StackResources<3>> = StaticCell::new();
static LAST_RSSI_DBM: Mutex<Cell<Option<i16>>> = Mutex::new(Cell::new(None));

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
async fn wifi_connection_task(mut controller: WifiController<'static>) {
    let auth = if config::WIFI_PASSWORD.is_empty() {
        AuthenticationMethodConfig::Open
    } else {
        AuthenticationMethodConfig::Wpa2Personal(
            config::WIFI_PASSWORD
                .try_into()
                .expect("TGW_WIFI_PASSWORD must be <= 64 bytes"),
        )
    };

    let station_cfg = WifiConfig::Station(
        StationConfig::default()
            .with_ssid(
                config::WIFI_SSID
                    .try_into()
                    .expect("TGW_WIFI_SSID must be <= 32 bytes"),
            )
            .with_authentication(auth),
    );

    if let Err(err) = controller.set_config(&station_cfg) {
        error!("Failed to apply Wi-Fi station config: {err:?}");
        return;
    }

    loop {
        info!("Connecting to Wi-Fi SSID '{}'...", config::WIFI_SSID);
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
    reason = "holds StreamFramer<384> and read scratch buffer"
)]
async fn read_gateway_reply(
    socket: &mut TcpSocket<'_>,
    framer: &mut StreamFramer<384>,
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
    sampler: &mut SensorSampler,
    led: &mut Output<'_>,
    sequence: &mut u32,
) -> Result<(), ()> {
    let mut rx_buf = [0u8; 512];
    let mut tx_buf = [0u8; 512];
    let mut socket = TcpSocket::new(stack, &mut rx_buf, &mut tx_buf);
    socket.set_timeout(Some(Duration::from_secs(10)));

    let gw_ip = config::gateway_ip();
    let gw_port = config::gateway_port();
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
    info!(
        "Connected to telemetry-gateway (device_uid=0x{:08X})",
        config::device_uid()
    );

    let mut framer = StreamFramer::<384>::new();
    let mut cmd_guard = CommandGuard::new();
    let mut tx_frame = [0u8; 320];
    let interval = Duration::from_secs(config::sample_interval_secs());
    let hb_every = config::heartbeat_every();

    loop {
        let seq = *sequence;
        let uptime_ms = Instant::now().as_millis();
        let is_heartbeat = hb_every > 0 && seq.is_multiple_of(hb_every);

        let frame = if is_heartbeat {
            let uptime_secs = u32::try_from(uptime_ms / 1000).unwrap_or(u32::MAX);
            Frame::heartbeat(config::device_uid(), seq, uptime_ms, uptime_secs)
        } else {
            let (sample, flags) = sampler.sample(last_rssi());
            Frame::telemetry(config::device_uid(), seq, uptime_ms, flags, sample)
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

        loop {
            match read_gateway_reply(&mut socket, &mut framer).await {
                Ok(reply) => match reply.payload {
                    FramePayload::Ack {
                        acked_seq,
                        status: AckStatus::Ok,
                    } => {
                        led.toggle();
                        info!("[seq={seq}] sent {encoded_len}B -> ACK(seq={acked_seq}, Ok)");
                        break;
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
                        let uid = config::device_uid();
                        let reply_frame =
                            if cmd_guard.verify_and_accept(uid, &cmd, config::command_psk()) {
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

        *sequence = seq.wrapping_add(1);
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

    let mut status_led = Output::new(peripherals.GPIO8, Level::Low, OutputConfig::default());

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

    spawner.spawn(wifi_connection_task(wifi_controller).expect("spawn wifi_connection_task"));
    spawner.spawn(net_task(runner).expect("spawn net_task"));

    wait_for_ipv4(stack).await;

    let mut sampler = SensorSampler::new();
    let mut sequence = 1_u32;
    let mut backoff_secs = 2_u64;

    loop {
        if !stack.is_link_up() {
            wait_for_ipv4(stack).await;
        }

        if stream_telemetry_session(stack, &mut sampler, &mut status_led, &mut sequence)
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
