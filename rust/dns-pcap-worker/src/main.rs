use serde::Serialize;
use std::collections::HashSet;
use std::env;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process;

const MAX_PACKET_BYTES: usize = 1_048_576;
const MAX_QUESTIONS_PER_MESSAGE: usize = 32;
const MAX_COMPRESSION_JUMPS: usize = 32;

#[derive(Clone, Copy)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    #[allow(dead_code)]
    fn u16(self, b: &[u8]) -> u16 {
        let a = [b[0], b[1]];
        match self {
            Endian::Little => u16::from_le_bytes(a),
            Endian::Big => u16::from_be_bytes(a),
        }
    }

    fn u32(self, b: &[u8]) -> u32 {
        let a = [b[0], b[1], b[2], b[3]];
        match self {
            Endian::Little => u32::from_le_bytes(a),
            Endian::Big => u32::from_be_bytes(a),
        }
    }
}

struct PcapMeta {
    endian: Endian,
    nanosecond_timestamps: bool,
    link_type: u32,
}

#[derive(Debug, Default, Serialize)]
struct Event {
    event: String,

    #[serde(skip_serializing_if = "Option::is_none")]
    file: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    timestamp_us: Option<u64>,

    #[serde(skip_serializing_if = "Option::is_none")]
    src_ip: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    dst_ip: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    src_port: Option<u16>,

    #[serde(skip_serializing_if = "Option::is_none")]
    dst_port: Option<u16>,

    #[serde(skip_serializing_if = "Option::is_none")]
    transport: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    dns_id: Option<u16>,

    #[serde(skip_serializing_if = "Option::is_none")]
    is_response: Option<bool>,

    #[serde(skip_serializing_if = "Option::is_none")]
    opcode: Option<u8>,

    #[serde(skip_serializing_if = "Option::is_none")]
    rcode: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    truncated: Option<bool>,

    #[serde(skip_serializing_if = "Option::is_none")]
    question_count: Option<u16>,

    #[serde(skip_serializing_if = "Option::is_none")]
    answer_count: Option<u16>,

    #[serde(skip_serializing_if = "Option::is_none")]
    authority_count: Option<u16>,

    #[serde(skip_serializing_if = "Option::is_none")]
    additional_count: Option<u16>,

    #[serde(skip_serializing_if = "Option::is_none")]
    qname: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    qtype: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    qclass: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    packet_len: Option<usize>,

    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    packets_seen: Option<u64>,

    #[serde(skip_serializing_if = "Option::is_none")]
    dns_messages: Option<u64>,

    #[serde(skip_serializing_if = "Option::is_none")]
    parse_errors: Option<u64>,
}

#[derive(Debug)]
struct DnsQuestion {
    name: String,
    qtype: u16,
    qclass: u16,
}

#[derive(Debug)]
struct DnsMessage {
    id: u16,
    is_response: bool,
    opcode: u8,
    rcode: u8,
    truncated: bool,
    question_count: u16,
    answer_count: u16,
    authority_count: u16,
    additional_count: u16,
    questions: Vec<DnsQuestion>,
}

#[derive(Debug)]
struct IpInfo {
    src_ip: String,
    dst_ip: String,
    protocol: u8,
}

#[derive(Debug)]
struct DnsCandidate {
    src_ip: String,
    dst_ip: String,
    src_port: u16,
    dst_port: u16,
    transport: String,
    payload: Vec<u8>,
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();

    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        eprintln!("Usage: dns-pcap-worker <capture.pcap>");
        eprintln!("Reads offline classic PCAP and writes DNS JSON Lines to stdout.");
        process::exit(if args.is_empty() { 2 } else { 0 });
    }

    if args.len() != 1 {
        eprintln!("Error: expected exactly one PCAP file path.");
        process::exit(2);
    }

    let path = PathBuf::from(&args[0]);
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());

    if let Err(err) = analyze_file(&path, &mut out) {
        let event = Event {
            event: "fatal_error".to_string(),
            file: Some(path.display().to_string()),
            error: Some(err),
            ..Default::default()
        };

        let _ = write_event(&mut out, &event);
        let _ = out.flush();
        process::exit(1);
    }

    let _ = out.flush();
}

fn analyze_file<W: Write>(path: &Path, out: &mut W) -> Result<(), String> {
    let file = File::open(path).map_err(|e| format!("failed to open PCAP: {e}"))?;
    let mut reader = BufReader::new(file);

    let meta = read_global_header(&mut reader)?;

    let mut packets_seen: u64 = 0;
    let mut dns_messages: u64 = 0;
    let mut parse_errors: u64 = 0;

    loop {
        let mut record_header = [0_u8; 16];

        match read_record_header(&mut reader, &mut record_header) {
            Ok(HeaderRead::Full) => {}
            Ok(HeaderRead::CleanEof) => break,
            Ok(HeaderRead::Partial(n)) => {
                parse_errors += 1;
                write_json(
                    out,
                    Event {
                        event: "parse_error".to_string(),
                        error: Some(format!(
                            "truncated PCAP record header ({n} of 16 bytes) at end of file"
                        )),
                        ..Default::default()
                    },
                )?;
                break;
            }
            Err(e) => return Err(format!("failed to read PCAP record header: {e}")),
        }

        let ts_sec = meta.endian.u32(&record_header[0..4]) as u64;
        let ts_frac = meta.endian.u32(&record_header[4..8]) as u64;
        let incl_len = meta.endian.u32(&record_header[8..12]) as usize;

        let timestamp_us = if meta.nanosecond_timestamps {
            ts_sec.saturating_mul(1_000_000) + ts_frac / 1_000
        } else {
            ts_sec.saturating_mul(1_000_000) + ts_frac
        };

        if incl_len > MAX_PACKET_BYTES {
            parse_errors += 1;
            write_json(
                out,
                Event {
                    event: "parse_error".to_string(),
                    timestamp_us: Some(timestamp_us),
                    packet_len: Some(incl_len),
                    error: Some(format!(
                        "PCAP record exceeds maximum supported packet size of {MAX_PACKET_BYTES} bytes"
                    )),
                    ..Default::default()
                },
            )?;
            break;
        }

        let mut packet = vec![0_u8; incl_len];

        if let Err(e) = reader.read_exact(&mut packet) {
            parse_errors += 1;
            write_json(
                out,
                Event {
                    event: "parse_error".to_string(),
                    timestamp_us: Some(timestamp_us),
                    packet_len: Some(incl_len),
                    error: Some(format!("truncated PCAP packet data: {e}")),
                    ..Default::default()
                },
            )?;
            break;
        }

        packets_seen += 1;

        let Some(candidate) = extract_dns_candidate(&packet, meta.link_type) else {
            continue;
        };

        match parse_dns_message(&candidate.payload) {
            Ok(message) => {
                dns_messages += 1;

                if message.questions.is_empty() {
                    let mut event = base_dns_event("dns_message", timestamp_us, &candidate, packet.len(), &message);
                    event.qname = None;
                    event.qtype = None;
                    event.qclass = None;
                    write_json(out, event)?;
                } else {
                    for question in &message.questions {
                        let mut event = base_dns_event(
                            if message.is_response {
                                "dns_response"
                            } else {
                                "dns_query"
                            },
                            timestamp_us,
                            &candidate,
                            packet.len(),
                            &message,
                        );

                        event.qname = Some(question.name.clone());
                        event.qtype = Some(qtype_name(question.qtype));
                        event.qclass = Some(qclass_name(question.qclass));

                        write_json(out, event)?;
                    }
                }
            }
            Err(error) => {
                parse_errors += 1;

                write_json(
                    out,
                    Event {
                        event: "parse_error".to_string(),
                        timestamp_us: Some(timestamp_us),
                        src_ip: Some(candidate.src_ip),
                        dst_ip: Some(candidate.dst_ip),
                        src_port: Some(candidate.src_port),
                        dst_port: Some(candidate.dst_port),
                        transport: Some(candidate.transport),
                        packet_len: Some(packet.len()),
                        error: Some(error),
                        ..Default::default()
                    },
                )?;
            }
        }
    }

    write_json(
        out,
        Event {
            event: "summary".to_string(),
            file: Some(path.display().to_string()),
            packets_seen: Some(packets_seen),
            dns_messages: Some(dns_messages),
            parse_errors: Some(parse_errors),
            ..Default::default()
        },
    )?;

    Ok(())
}

enum HeaderRead {
    Full,
    CleanEof,
    Partial(usize),
}

/// Reads a 16-byte record header, distinguishing a clean end of file from a
/// file that stops in the middle of a header.
fn read_record_header<R: Read>(reader: &mut R, buf: &mut [u8; 16]) -> io::Result<HeaderRead> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => {
                return Ok(if filled == 0 {
                    HeaderRead::CleanEof
                } else {
                    HeaderRead::Partial(filled)
                })
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(HeaderRead::Full)
}

fn write_json<W: Write>(out: &mut W, event: Event) -> Result<(), String> {
    write_event(out, &event).map_err(|e| format!("failed to write JSON output: {e}"))
}

fn write_event<W: Write>(out: &mut W, event: &Event) -> io::Result<()> {
    serde_json::to_writer(&mut *out, event).map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    out.write_all(b"\n")
}

fn read_global_header<R: Read>(reader: &mut R) -> Result<PcapMeta, String> {
    let mut header = [0_u8; 24];

    reader
        .read_exact(&mut header)
        .map_err(|e| format!("failed to read PCAP global header: {e}"))?;

    let (endian, nanosecond_timestamps) = match header[0..4] {
        [0xd4, 0xc3, 0xb2, 0xa1] => (Endian::Little, false),
        [0xa1, 0xb2, 0xc3, 0xd4] => (Endian::Big, false),
        [0x4d, 0x3c, 0xb2, 0xa1] => (Endian::Little, true),
        [0xa1, 0xb2, 0x3c, 0x4d] => (Endian::Big, true),
        _ => return Err("unsupported PCAP magic; only classic PCAP is supported in this version".to_string()),
    };

    let link_type = endian.u32(&header[20..24]);

    Ok(PcapMeta {
        endian,
        nanosecond_timestamps,
        link_type,
    })
}

fn base_dns_event(
    event_type: &str,
    timestamp_us: u64,
    candidate: &DnsCandidate,
    packet_len: usize,
    message: &DnsMessage,
) -> Event {
    Event {
        event: event_type.to_string(),
        timestamp_us: Some(timestamp_us),
        src_ip: Some(candidate.src_ip.clone()),
        dst_ip: Some(candidate.dst_ip.clone()),
        src_port: Some(candidate.src_port),
        dst_port: Some(candidate.dst_port),
        transport: Some(candidate.transport.clone()),
        dns_id: Some(message.id),
        is_response: Some(message.is_response),
        opcode: Some(message.opcode),
        rcode: Some(rcode_name(message.rcode)),
        truncated: Some(message.truncated),
        question_count: Some(message.question_count),
        answer_count: Some(message.answer_count),
        authority_count: Some(message.authority_count),
        additional_count: Some(message.additional_count),
        packet_len: Some(packet_len),
        ..Default::default()
    }
}

fn extract_dns_candidate(packet: &[u8], link_type: u32) -> Option<DnsCandidate> {
    let (network_payload, ethertype) = parse_link_layer(packet, link_type)?;
    let (ip_info, transport_payload) = parse_ip_payload(network_payload, ethertype)?;
    parse_transport(transport_payload, ip_info)
}

fn parse_link_layer(packet: &[u8], link_type: u32) -> Option<(&[u8], u16)> {
    match link_type {
        1 => parse_ethernet(packet),
        0 => {
            if packet.len() < 4 {
                return None;
            }
            let payload = &packet[4..];
            Some((payload, ethertype_from_ip_version(payload)?))
        }
        101 => Some((packet, ethertype_from_ip_version(packet)?)),
        113 => {
            if packet.len() < 16 {
                return None;
            }
            let ethertype = be16(packet, 14)?;
            Some((&packet[16..], ethertype))
        }
        228 => Some((packet, 0x0800)),
        229 => Some((packet, 0x86dd)),
        276 => {
            if packet.len() < 20 {
                return None;
            }
            let ethertype = be16(packet, 0)?;
            Some((&packet[20..], ethertype))
        }
        _ => None,
    }
}

fn parse_ethernet(packet: &[u8]) -> Option<(&[u8], u16)> {
    if packet.len() < 14 {
        return None;
    }

    let mut offset = 14_usize;
    let mut ethertype = be16(packet, 12)?;

    for _ in 0..2 {
        match ethertype {
            0x8100 | 0x88a8 | 0x9100 => {
                if packet.len() < offset + 4 {
                    return None;
                }
                ethertype = be16(packet, offset + 2)?;
                offset += 4;
            }
            _ => break,
        }
    }

    if packet.len() < offset {
        return None;
    }

    Some((&packet[offset..], ethertype))
}

fn ethertype_from_ip_version(packet: &[u8]) -> Option<u16> {
    match packet.first()? >> 4 {
        4 => Some(0x0800),
        6 => Some(0x86dd),
        _ => None,
    }
}

fn parse_ip_payload(packet: &[u8], ethertype: u16) -> Option<(IpInfo, &[u8])> {
    match ethertype {
        0x0800 => parse_ipv4(packet),
        0x86dd => parse_ipv6(packet),
        _ => None,
    }
}

fn parse_ipv4(packet: &[u8]) -> Option<(IpInfo, &[u8])> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }

    let ihl = ((packet[0] & 0x0f) as usize) * 4;

    if ihl < 20 || packet.len() < ihl {
        return None;
    }

    let total_len = be16(packet, 2)? as usize;
    let end = total_len.min(packet.len());

    if end < ihl {
        return None;
    }

    let fragment_offset = be16(packet, 6)? & 0x1fff;

    if fragment_offset != 0 {
        return None;
    }

    let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]).to_string();
    let dst_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]).to_string();

    Some((
        IpInfo {
            src_ip,
            dst_ip,
            protocol: packet[9],
        },
        &packet[ihl..end],
    ))
}

fn parse_ipv6(packet: &[u8]) -> Option<(IpInfo, &[u8])> {
    if packet.len() < 40 || packet[0] >> 4 != 6 {
        return None;
    }

    let payload_len = be16(packet, 4)? as usize;
    let end = (40 + payload_len).min(packet.len());

    if end < 40 {
        return None;
    }

    let mut next_header = packet[6];
    let mut offset = 40_usize;

    for _ in 0..8 {
        match next_header {
            6 | 17 => break,
            0 | 43 | 60 => {
                if packet.len() < offset + 2 {
                    return None;
                }
                next_header = packet[offset];
                let ext_len = ((packet[offset + 1] as usize) + 1) * 8;
                offset = offset.checked_add(ext_len)?;
                if offset > end {
                    return None;
                }
            }
            44 => {
                if packet.len() < offset + 8 {
                    return None;
                }
                let fragment_offset = be16(packet, offset + 2)? >> 3;
                if fragment_offset != 0 {
                    return None;
                }
                next_header = packet[offset];
                offset += 8;
            }
            59 => return None,
            _ => break,
        }
    }

    if offset > end {
        return None;
    }

    let src = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?).to_string();
    let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?).to_string();

    Some((
        IpInfo {
            src_ip: src,
            dst_ip: dst,
            protocol: next_header,
        },
        &packet[offset..end],
    ))
}

fn parse_transport(payload: &[u8], ip: IpInfo) -> Option<DnsCandidate> {
    match ip.protocol {
        17 => parse_udp_dns(payload, ip),
        6 => parse_tcp_dns(payload, ip),
        _ => None,
    }
}

fn parse_udp_dns(payload: &[u8], ip: IpInfo) -> Option<DnsCandidate> {
    if payload.len() < 8 {
        return None;
    }

    let src_port = be16(payload, 0)?;
    let dst_port = be16(payload, 2)?;
    let udp_len = be16(payload, 4)? as usize;

    if !is_dns_port(src_port) && !is_dns_port(dst_port) {
        return None;
    }

    if udp_len < 8 {
        return None;
    }

    let dns_len = udp_len.saturating_sub(8).min(payload.len().saturating_sub(8));

    if dns_len == 0 {
        return None;
    }

    Some(DnsCandidate {
        src_ip: ip.src_ip,
        dst_ip: ip.dst_ip,
        src_port,
        dst_port,
        transport: "udp".to_string(),
        payload: payload[8..8 + dns_len].to_vec(),
    })
}

fn parse_tcp_dns(payload: &[u8], ip: IpInfo) -> Option<DnsCandidate> {
    if payload.len() < 4 {
        return None;
    }

    let src_port = be16(payload, 0)?;
    let dst_port = be16(payload, 2)?;

    if !is_dns_port(src_port) && !is_dns_port(dst_port) {
        return None;
    }

    if payload.len() < 6 {
        return None;
    }

    let dns_len = be16(payload, 4)? as usize;

    if dns_len == 0 {
        return None;
    }

    let available = dns_len.min(payload.len().saturating_sub(6));

    if available == 0 {
        return None;
    }

    Some(DnsCandidate {
        src_ip: ip.src_ip,
        dst_ip: ip.dst_ip,
        src_port,
        dst_port,
        transport: "tcp".to_string(),
        payload: payload[6..6 + available].to_vec(),
    })
}

fn is_dns_port(port: u16) -> bool {
    port == 53 || port == 5353
}

fn parse_dns_message(data: &[u8]) -> Result<DnsMessage, String> {
    if data.len() < 12 {
        return Err("DNS message shorter than 12-byte header".to_string());
    }

    let id = be16(data, 0).ok_or("missing DNS ID")?;
    let flags = be16(data, 2).ok_or("missing DNS flags")?;
    let question_count = be16(data, 4).ok_or("missing QDCOUNT")?;
    let answer_count = be16(data, 6).ok_or("missing ANCOUNT")?;
    let authority_count = be16(data, 8).ok_or("missing NSCOUNT")?;
    let additional_count = be16(data, 10).ok_or("missing ARCOUNT")?;

    let mut offset = 12_usize;
    let mut questions = Vec::new();

    let parse_count = question_count.min(MAX_QUESTIONS_PER_MESSAGE as u16);

    for _ in 0..parse_count {
        let (name, next) = read_dns_name(data, offset)?;

        if next + 4 > data.len() {
            return Err("truncated DNS question type/class".to_string());
        }

        let qtype = be16(data, next).ok_or("missing DNS QTYPE")?;
        let qclass = be16(data, next + 2).ok_or("missing DNS QCLASS")?;

        questions.push(DnsQuestion {
            name,
            qtype,
            qclass,
        });

        offset = next + 4;
    }

    Ok(DnsMessage {
        id,
        is_response: flags & 0x8000 != 0,
        opcode: ((flags >> 11) & 0x0f) as u8,
        rcode: (flags & 0x0f) as u8,
        truncated: flags & 0x0200 != 0,
        question_count,
        answer_count,
        authority_count,
        additional_count,
        questions,
    })
}

fn read_dns_name(data: &[u8], offset: usize) -> Result<(String, usize), String> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = offset;
    let mut end_offset: Option<usize> = None;
    let mut jumps = 0_usize;
    let mut visited = HashSet::new();
    let mut name_len = 0_usize;

    loop {
        if pos >= data.len() {
            return Err("DNS name extends beyond message".to_string());
        }

        let len = data[pos];

        if len & 0xc0 == 0xc0 {
            if pos + 1 >= data.len() {
                return Err("truncated DNS compression pointer".to_string());
            }

            let ptr = (((len & 0x3f) as usize) << 8) | data[pos + 1] as usize;

            if ptr >= data.len() {
                return Err("DNS compression pointer outside message".to_string());
            }

            if !visited.insert(ptr) {
                return Err("DNS compression pointer loop detected".to_string());
            }

            jumps += 1;

            if jumps > MAX_COMPRESSION_JUMPS {
                return Err("too many DNS compression pointer jumps".to_string());
            }

            if end_offset.is_none() {
                end_offset = Some(pos + 2);
            }

            pos = ptr;
            continue;
        }

        if len & 0xc0 != 0 {
            return Err("unsupported DNS label type".to_string());
        }

        pos += 1;

        if len == 0 {
            break;
        }

        let label_len = len as usize;

        if pos + label_len > data.len() {
            return Err("DNS label extends beyond message".to_string());
        }

        name_len += label_len + 1;

        if name_len > 255 {
            return Err("DNS name exceeds 255-byte presentation limit".to_string());
        }

        labels.push(escape_label(&data[pos..pos + label_len]));
        pos += label_len;
    }

    let name = if labels.is_empty() {
        ".".to_string()
    } else {
        format!("{}.", labels.join("."))
    };

    Ok((name, end_offset.unwrap_or(pos)))
}

fn escape_label(label: &[u8]) -> String {
    let mut out = String::new();

    for &b in label {
        match b {
            b'.' | b'\\' => {
                out.push('\\');
                out.push(b as char);
            }
            0x21..=0x7e => out.push(b as char),
            _ => {
                let _ = write!(out, "\\{:03}", b);
            }
        }
    }

    out
}

fn be16(data: &[u8], offset: usize) -> Option<u16> {
    if data.len() < offset + 2 {
        return None;
    }

    Some(u16::from_be_bytes([data[offset], data[offset + 1]]))
}

fn qtype_name(qtype: u16) -> String {
    match qtype {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        43 => "DS",
        46 => "RRSIG",
        47 => "NSEC",
        48 => "DNSKEY",
        50 => "NSEC3",
        52 => "TLSA",
        61 => "OPENPGPKEY",
        64 => "SVCB",
        65 => "HTTPS",
        257 => "CAA",
        255 => "ANY",
        _ => return format!("TYPE{qtype}"),
    }
    .to_string()
}

fn qclass_name(qclass: u16) -> String {
    match qclass {
        1 => "IN",
        3 => "CH",
        4 => "HS",
        255 => "ANY",
        _ => return format!("CLASS{qclass}"),
    }
    .to_string()
}

fn rcode_name(rcode: u8) -> String {
    match rcode {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        6 => "YXDOMAIN",
        7 => "YXRRSET",
        8 => "NXRRSET",
        9 => "NOTAUTH",
        10 => "NOTZONE",
        16 => "BADVERS",
        17 => "BADKEY",
        18 => "BADTIME",
        19 => "BADMODE",
        20 => "BADNAME",
        21 => "BADALG",
        22 => "BADTRUNC",
        23 => "BADCOOKIE",
        _ => return format!("RCODE{rcode}"),
    }
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_known_qtypes() {
        assert_eq!(qtype_name(1), "A");
        assert_eq!(qtype_name(28), "AAAA");
        assert_eq!(qtype_name(257), "CAA");
        assert_eq!(qtype_name(999), "TYPE999");
    }

    #[test]
    fn parses_simple_dns_query() {
        let mut msg = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];

        msg.extend_from_slice(&[
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
        ]);
        msg.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);

        let parsed = parse_dns_message(&msg).expect("dns query should parse");

        assert_eq!(parsed.id, 0x1234);
        assert!(!parsed.is_response);
        assert_eq!(parsed.question_count, 1);
        assert_eq!(parsed.questions.len(), 1);
        assert_eq!(parsed.questions[0].name, "example.com.");
        assert_eq!(parsed.questions[0].qtype, 1);
        assert_eq!(parsed.questions[0].qclass, 1);
    }

    #[test]
    fn parses_compressed_dns_name() {
        let mut msg = vec![0_u8; 24];

        msg[0] = 0xc0;
        msg[1] = 0x0c;

        msg[12] = 3;
        msg[13] = b'w';
        msg[14] = b'w';
        msg[15] = b'w';
        msg[16] = 0;

        let (name, next) = read_dns_name(&msg, 0).expect("compressed name should parse");

        assert_eq!(name, "www.");
        assert_eq!(next, 2);
    }

    #[test]
    fn rejects_compression_loop() {
        let mut msg = vec![0_u8; 16];

        msg[0] = 0xc0;
        msg[1] = 0x00;

        let err = read_dns_name(&msg, 0).expect_err("loop should be rejected");

        assert!(err.contains("loop"));
    }

    #[test]
    fn rejects_short_dns_header() {
        let err = parse_dns_message(&[0_u8; 4]).expect_err("short header should fail");

        assert!(err.contains("shorter"));
    }

    // ---- end-to-end tests of analyze_file ----

    fn pcap_header(magic: [u8; 4], link: u32) -> Vec<u8> {
        let mut h = Vec::new();
        h.extend_from_slice(&magic);
        h.extend_from_slice(&2u16.to_le_bytes());
        h.extend_from_slice(&4u16.to_le_bytes());
        h.extend_from_slice(&0u32.to_le_bytes());
        h.extend_from_slice(&0u32.to_le_bytes());
        h.extend_from_slice(&65535u32.to_le_bytes());
        h.extend_from_slice(&link.to_le_bytes());
        h
    }

    fn dns_query_bytes(id: u16, name: &str, qtype: u16, response: bool) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(&id.to_be_bytes());
        d.extend_from_slice(&(if response { 0x8180u16 } else { 0x0100u16 }).to_be_bytes());
        d.extend_from_slice(&1u16.to_be_bytes());
        d.extend_from_slice(&0u16.to_be_bytes());
        d.extend_from_slice(&0u16.to_be_bytes());
        d.extend_from_slice(&0u16.to_be_bytes());
        for label in name.split('.') {
            d.push(label.len() as u8);
            d.extend_from_slice(label.as_bytes());
        }
        d.push(0);
        d.extend_from_slice(&qtype.to_be_bytes());
        d.extend_from_slice(&1u16.to_be_bytes());
        d
    }

    fn eth_ipv4_udp(dns: &[u8], sport: u16, dport: u16) -> Vec<u8> {
        let mut p = vec![0u8; 12];
        p.extend_from_slice(&0x0800u16.to_be_bytes());
        let udp_len = (8 + dns.len()) as u16;
        let total = 20 + udp_len;
        p.extend_from_slice(&[0x45, 0]);
        p.extend_from_slice(&total.to_be_bytes());
        p.extend_from_slice(&[0, 0, 0, 0, 64, 17, 0, 0]);
        p.extend_from_slice(&[192, 0, 2, 1]);
        p.extend_from_slice(&[192, 0, 2, 53]);
        p.extend_from_slice(&sport.to_be_bytes());
        p.extend_from_slice(&dport.to_be_bytes());
        p.extend_from_slice(&udp_len.to_be_bytes());
        p.extend_from_slice(&[0, 0]);
        p.extend_from_slice(dns);
        p
    }

    fn record(ts_sec: u32, data: &[u8]) -> Vec<u8> {
        let mut r = Vec::new();
        r.extend_from_slice(&ts_sec.to_le_bytes());
        r.extend_from_slice(&0u32.to_le_bytes());
        r.extend_from_slice(&(data.len() as u32).to_le_bytes());
        r.extend_from_slice(&(data.len() as u32).to_le_bytes());
        r.extend_from_slice(data);
        r
    }

    fn run_bytes(name: &str, bytes: &[u8]) -> (Result<(), String>, Vec<serde_json::Value>) {
        let path = std::env::temp_dir().join(format!("dnsworker-{}-{}.pcap", name, std::process::id()));
        std::fs::write(&path, bytes).unwrap();
        let mut out: Vec<u8> = Vec::new();
        let res = analyze_file(&path, &mut out);
        std::fs::remove_file(&path).ok();
        let lines = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).expect("every output line must be valid JSON"))
            .collect();
        (res, lines)
    }

    #[test]
    fn valid_pcap_emits_jsonl_events_and_summary() {
        let mut f = pcap_header([0xd4, 0xc3, 0xb2, 0xa1], 1);
        f.extend(record(1_700_000_000, &eth_ipv4_udp(&dns_query_bytes(0x1234, "example.com", 1, false), 40000, 53)));
        f.extend(record(1_700_000_001, &eth_ipv4_udp(&dns_query_bytes(0x1234, "example.com", 1, true), 53, 40000)));
        // a non-DNS UDP packet is counted as a packet but yields no event
        f.extend(record(1_700_000_002, &eth_ipv4_udp(b"hello", 1111, 2222)));
        let (res, lines) = run_bytes("valid", &f);
        assert!(res.is_ok());
        assert_eq!(lines.len(), 3, "query + response + summary");
        assert_eq!(lines[0]["event"], "dns_query");
        assert_eq!(lines[0]["qname"], "example.com.");
        assert_eq!(lines[0]["qtype"], "A");
        assert_eq!(lines[0]["src_ip"], "192.0.2.1");
        assert_eq!(lines[0]["dst_port"], 53);
        assert_eq!(lines[0]["transport"], "udp");
        assert_eq!(lines[0]["timestamp_us"], 1_700_000_000u64 * 1_000_000);
        assert_eq!(lines[1]["event"], "dns_response");
        assert_eq!(lines[1]["is_response"], true);
        assert_eq!(lines[1]["rcode"], "NOERROR");
        assert_eq!(lines[2]["event"], "summary");
        assert_eq!(lines[2]["packets_seen"], 3);
        assert_eq!(lines[2]["dns_messages"], 2);
        assert_eq!(lines[2]["parse_errors"], 0);
    }

    #[test]
    fn header_only_pcap_has_empty_summary() {
        let f = pcap_header([0xd4, 0xc3, 0xb2, 0xa1], 1);
        let (res, lines) = run_bytes("headeronly", &f);
        assert!(res.is_ok());
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["packets_seen"], 0);
    }

    #[test]
    fn empty_file_is_a_fatal_error() {
        let (res, lines) = run_bytes("empty", &[]);
        assert!(res.is_err());
        assert!(lines.is_empty());
    }

    #[test]
    fn wrong_magic_is_rejected() {
        let mut f = vec![0x0a, 0x0d, 0x0d, 0x0a];
        f.extend_from_slice(&[0u8; 40]);
        let (res, _) = run_bytes("pcapng", &f);
        assert!(res.unwrap_err().contains("unsupported PCAP magic"));
    }

    #[test]
    fn truncated_packet_data_is_reported_not_fatal() {
        let mut f = pcap_header([0xd4, 0xc3, 0xb2, 0xa1], 1);
        let pkt = eth_ipv4_udp(&dns_query_bytes(1, "a.example", 1, false), 1, 53);
        let mut rec = record(1, &pkt);
        rec.truncate(rec.len() - 10);
        f.extend(rec);
        let (res, lines) = run_bytes("trunc", &f);
        assert!(res.is_ok());
        assert_eq!(lines[0]["event"], "parse_error");
        assert_eq!(lines.last().unwrap()["parse_errors"], 1);
    }

    #[test]
    fn partial_record_header_is_reported() {
        let mut f = pcap_header([0xd4, 0xc3, 0xb2, 0xa1], 1);
        f.extend_from_slice(&[1, 2, 3, 4, 5]);
        let (res, lines) = run_bytes("partialhdr", &f);
        assert!(res.is_ok());
        assert_eq!(lines[0]["event"], "parse_error");
        assert!(lines[0]["error"].as_str().unwrap().contains("truncated PCAP record header"));
    }

    #[test]
    fn malformed_dns_payload_counts_as_parse_error() {
        let mut f = pcap_header([0xd4, 0xc3, 0xb2, 0xa1], 1);
        f.extend(record(1, &eth_ipv4_udp(&[0u8; 5], 5000, 53)));
        let (res, lines) = run_bytes("baddns", &f);
        assert!(res.is_ok());
        assert_eq!(lines[0]["event"], "parse_error");
        assert_eq!(lines[1]["parse_errors"], 1);
    }

    #[test]
    fn oversized_record_stops_analysis_cleanly() {
        let mut f = pcap_header([0xd4, 0xc3, 0xb2, 0xa1], 1);
        let mut rec = Vec::new();
        rec.extend_from_slice(&1u32.to_le_bytes());
        rec.extend_from_slice(&0u32.to_le_bytes());
        rec.extend_from_slice(&(MAX_PACKET_BYTES as u32 + 1).to_le_bytes());
        rec.extend_from_slice(&0u32.to_le_bytes());
        f.extend(rec);
        let (res, lines) = run_bytes("huge", &f);
        assert!(res.is_ok());
        assert_eq!(lines[0]["event"], "parse_error");
    }

    #[test]
    fn big_endian_and_nanosecond_headers_are_accepted() {
        let be = {
            let mut h = Vec::new();
            h.extend_from_slice(&[0xa1, 0xb2, 0xc3, 0xd4]);
            h.extend_from_slice(&[0, 2, 0, 4]);
            h.extend_from_slice(&[0u8; 8]);
            h.extend_from_slice(&65535u32.to_be_bytes());
            h.extend_from_slice(&1u32.to_be_bytes());
            h
        };
        let (res, lines) = run_bytes("be", &be);
        assert!(res.is_ok());
        assert_eq!(lines.len(), 1);
        let ns = pcap_header([0x4d, 0x3c, 0xb2, 0xa1], 1);
        assert!(run_bytes("ns", &ns).0.is_ok());
    }
}
