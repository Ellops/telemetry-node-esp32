use std::env;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::process;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tgw1_wire::{
    AckStatus, FLAG_CALIBRATED, FLAG_FAULT, FLAG_LOW_BATTERY, Frame, FramePayload, StreamFramer,
    TelemetrySample,
};

#[derive(Debug, Clone)]
pub struct SimConfig {
    pub host: String,
    pub port: u16,
    pub uid: u32,
    pub count: u32,
    pub interval_ms: u64,
    pub heartbeat_every: u32,
    pub anomaly: bool,
    pub allow_nack: bool,
}

impl Default for SimConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 9000,
            uid: 0x3200_0001,
            count: 5,
            interval_ms: 1000,
            heartbeat_every: 3,
            anomaly: false,
            allow_nack: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionReport {
    pub frames_sent: u32,
    pub acks_ok: u32,
    pub nacks: u32,
}

fn parse_u32_hex_or_dec(raw: &str) -> Result<u32, String> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).map_err(|e| format!("invalid hex u32 '{raw}': {e}"))
    } else {
        raw.parse::<u32>()
            .map_err(|e| format!("invalid u32 '{raw}': {e}"))
    }
}

fn print_help() {
    println!(
        "node-sim — Host TCP simulator for TGW1 telemetry frames\n\
         \n\
         USAGE:\n\
         \tnode-sim [OPTIONS]\n\
         \n\
         OPTIONS:\n\
         \t--host <ADDR>            Gateway host or IP (default: 127.0.0.1)\n\
         \t--port <PORT>            Gateway TCP port (default: 9000)\n\
         \t--uid <ID>               32-bit device UID in hex (0x...) or decimal (default: 0x32000001)\n\
         \t--count <N>              Number of frames to send; 0 = continuous (default: 5)\n\
         \t--interval-ms <MS>       Delay between frames in milliseconds (default: 1000)\n\
         \t--heartbeat-every <N>    Send a heartbeat every Nth frame; 0 = disable (default: 3)\n\
         \t--anomaly                Inject over-temp (92.5 C) + fault flag on every 2nd sample\n\
         \t--allow-nack             Exit 0 even if gateway returns NACK\n\
         \t-h, --help               Show this help text"
    );
}

fn parse_args<I>(args: I) -> Result<Option<SimConfig>, String>
where
    I: IntoIterator<Item = String>,
{
    let mut cfg = SimConfig::default();
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(None);
            }
            "--host" => {
                cfg.host = iter
                    .next()
                    .ok_or_else(|| "--host requires a value".to_string())?;
            }
            "--port" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--port requires a value".to_string())?;
                cfg.port = v
                    .parse::<u16>()
                    .map_err(|e| format!("invalid --port '{v}': {e}"))?;
            }
            "--uid" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--uid requires a value".to_string())?;
                cfg.uid = parse_u32_hex_or_dec(&v)?;
            }
            "--count" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--count requires a value".to_string())?;
                cfg.count = v
                    .parse::<u32>()
                    .map_err(|e| format!("invalid --count '{v}': {e}"))?;
            }
            "--interval-ms" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--interval-ms requires a value".to_string())?;
                cfg.interval_ms = v
                    .parse::<u64>()
                    .map_err(|e| format!("invalid --interval-ms '{v}': {e}"))?;
            }
            "--heartbeat-every" => {
                let v = iter
                    .next()
                    .ok_or_else(|| "--heartbeat-every requires a value".to_string())?;
                cfg.heartbeat_every = v
                    .parse::<u32>()
                    .map_err(|e| format!("invalid --heartbeat-every '{v}': {e}"))?;
            }
            "--anomaly" => cfg.anomaly = true,
            "--allow-nack" => cfg.allow_nack = true,
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(Some(cfg))
}

fn unix_timestamp_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn build_sample(seq: u32, anomaly: bool) -> (TelemetrySample, u8) {
    let phase = (seq % 12) as f32;
    let is_anomaly = anomaly && seq.is_multiple_of(2);

    let temperature_c = if is_anomaly {
        92.5
    } else {
        41.0 + phase * 0.75
    };
    let current_a = 3.1 + (phase * 0.15);
    let vibration_g = if is_anomaly {
        1.45
    } else {
        0.25 + phase * 0.03
    };
    let battery_mv = 3760_u16.saturating_sub(u16::try_from((seq % 10) * 25).unwrap_or(0));
    let rssi_dbm = -56 - i16::try_from(seq % 9).unwrap_or(0);

    let mut flags = FLAG_CALIBRATED;
    if battery_mv < 3300 {
        flags |= FLAG_LOW_BATTERY;
    }
    if is_anomaly {
        flags |= FLAG_FAULT;
    }

    (
        TelemetrySample {
            temperature_c,
            current_a,
            vibration_g,
            battery_mv,
            rssi_dbm,
        },
        flags,
    )
}

fn read_reply(stream: &mut TcpStream, framer: &mut StreamFramer<64>) -> Result<Frame, String> {
    let mut rx = [0u8; 64];
    loop {
        if let Some(res) = framer.next_frame() {
            return res.map_err(|e| format!("invalid gateway reply frame: {e}"));
        }
        let n = stream
            .read(&mut rx)
            .map_err(|e| format!("failed reading reply from gateway: {e}"))?;
        if n == 0 {
            return Err("gateway closed TCP connection before sending reply".to_string());
        }
        let pushed = framer.push(&rx[..n]);
        if pushed < n {
            return Err("reply framer buffer overflow".to_string());
        }
    }
}

pub fn run_session(config: &SimConfig) -> Result<SessionReport, String> {
    let addr = format!("{}:{}", config.host, config.port);
    let mut stream =
        TcpStream::connect(&addr).map_err(|e| format!("failed to connect to {addr}: {e}"))?;
    let timeout = Some(Duration::from_secs(5));
    stream
        .set_read_timeout(timeout)
        .map_err(|e| format!("failed to set read timeout: {e}"))?;
    stream
        .set_write_timeout(timeout)
        .map_err(|e| format!("failed to set write timeout: {e}"))?;

    println!(
        "Connected to {addr} (device_uid=0x{:08X}, count={}, interval={}ms)",
        config.uid, config.count, config.interval_ms
    );

    let started = Instant::now();
    let mut framer = StreamFramer::<64>::new();
    let mut report = SessionReport {
        frames_sent: 0,
        acks_ok: 0,
        nacks: 0,
    };

    let mut seq = 1_u32;
    loop {
        if config.count > 0 && report.frames_sent >= config.count {
            break;
        }

        let is_heartbeat = config.heartbeat_every > 0 && seq.is_multiple_of(config.heartbeat_every);
        let ts_ms = unix_timestamp_ms();
        let frame = if is_heartbeat {
            let uptime = u32::try_from(started.elapsed().as_secs()).unwrap_or(u32::MAX);
            Frame::heartbeat(config.uid, seq, ts_ms, uptime)
        } else {
            let (sample, flags) = build_sample(seq, config.anomaly);
            Frame::telemetry(config.uid, seq, ts_ms, flags, sample)
        };

        let mut tx_buf = [0u8; 64];
        let encoded_len = frame
            .encode_to_slice(&mut tx_buf)
            .map_err(|e| format!("failed to encode TGW1 frame: {e}"))?;

        let tx_start = Instant::now();
        stream
            .write_all(&tx_buf[..encoded_len])
            .map_err(|e| format!("failed writing frame seq={seq}: {e}"))?;
        stream
            .flush()
            .map_err(|e| format!("failed flushing TCP stream: {e}"))?;

        let reply = read_reply(&mut stream, &mut framer)?;
        let rtt = tx_start.elapsed();
        report.frames_sent += 1;

        match reply.payload {
            FramePayload::Ack { acked_seq, status } => {
                if status == AckStatus::Ok {
                    report.acks_ok += 1;
                } else {
                    report.nacks += 1;
                }
                match frame.payload {
                    FramePayload::Telemetry(s) => println!(
                        "[seq={seq}] TELEMETRY ({encoded_len}B) temp={:.2}C current={:.2}A vib={:.2}g batt={}mV rssi={}dBm -> ACK(seq={acked_seq}, status={status:?}) in {:.2}ms",
                        s.temperature_c,
                        s.current_a,
                        s.vibration_g,
                        s.battery_mv,
                        s.rssi_dbm,
                        rtt.as_secs_f64() * 1000.0
                    ),
                    FramePayload::Heartbeat { uptime_secs } => println!(
                        "[seq={seq}] HEARTBEAT ({encoded_len}B) uptime={uptime_secs}s -> ACK(seq={acked_seq}, status={status:?}) in {:.2}ms",
                        rtt.as_secs_f64() * 1000.0
                    ),
                    _ => {}
                }
            }
            FramePayload::Nack { acked_seq, status } => {
                report.nacks += 1;
                println!(
                    "[seq={seq}] NACK(seq={acked_seq}, status={status:?}) in {:.2}ms",
                    rtt.as_secs_f64() * 1000.0
                );
            }
            other => {
                return Err(format!("unexpected reply payload: {other:?}"));
            }
        }

        seq = seq.wrapping_add(1);
        if config.count == 0 || report.frames_sent < config.count {
            thread::sleep(Duration::from_millis(config.interval_ms));
        }
    }

    if report.nacks > 0 && !config.allow_nack {
        return Err(format!(
            "gateway rejected {} of {} frames with NACK",
            report.nacks, report.frames_sent
        ));
    }

    Ok(report)
}

fn main() {
    let config = match parse_args(env::args().skip(1)) {
        Ok(Some(cfg)) => cfg,
        Ok(None) => return,
        Err(err) => {
            eprintln!("Argument error: {err}");
            process::exit(2);
        }
    };

    if let Err(err) = run_session(&config) {
        eprintln!("Simulation failed: {err}");
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use tgw1_wire::ACK_FRAME_LEN;

    #[test]
    fn parses_hex_and_decimal_uid() {
        let cfg = parse_args([
            "--host".to_string(),
            "10.0.0.5".to_string(),
            "--port".to_string(),
            "9001".to_string(),
            "--uid".to_string(),
            "0x32000001".to_string(),
            "--count".to_string(),
            "4".to_string(),
            "--anomaly".to_string(),
        ])
        .expect("parse args")
        .expect("config");

        assert_eq!(cfg.host, "10.0.0.5");
        assert_eq!(cfg.port, 9001);
        assert_eq!(cfg.uid, 0x3200_0001);
        assert_eq!(cfg.count, 4);
        assert!(cfg.anomaly);
    }

    #[test]
    fn exchanges_telemetry_and_heartbeat_with_mock_gateway() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let port = listener.local_addr().expect("local addr").port();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept client");
            let mut framer = StreamFramer::<128>::new();
            let mut rx = [0u8; 64];
            let mut received_types = Vec::new();

            while received_types.len() < 3 {
                let n = stream.read(&mut rx).expect("read from sim");
                assert!(n > 0, "unexpected EOF");
                framer.push(&rx[..n]);
                while let Some(frame_res) = framer.next_frame() {
                    let frame = frame_res.expect("valid TGW1 frame");
                    received_types.push(frame.payload.msg_type());
                    let ack = Frame::ack(frame.device_uid, frame.sequence, AckStatus::Ok);
                    let mut out = [0u8; ACK_FRAME_LEN];
                    let len = ack.encode_to_slice(&mut out).expect("encode ack");
                    stream.write_all(&out[..len]).expect("write ack");
                }
            }
            received_types
        });

        let cfg = SimConfig {
            host: "127.0.0.1".to_string(),
            port,
            uid: 0x3200_0001,
            count: 3,
            interval_ms: 10,
            heartbeat_every: 3,
            anomaly: true,
            allow_nack: false,
        };

        let report = run_session(&cfg).expect("run sim session");
        assert_eq!(
            report,
            SessionReport {
                frames_sent: 3,
                acks_ok: 3,
                nacks: 0,
            }
        );

        let received_types = server.join().expect("server thread");
        assert_eq!(received_types, vec![0x01, 0x01, 0x02]);
    }
}
