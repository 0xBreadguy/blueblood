use std::fs;
use std::hint::black_box;
use std::io::Write;
use std::path::PathBuf;
use std::time::Instant;

use anyhow::{Context, Result, bail};
use flate2::write::GzDecoder;
use grammers_crypto::{AuthKey, ObfuscatedCipher, decrypt_data_v2, encrypt_data_v2, factorize};
use grammers_mtproto::DequeBuffer;
use grammers_mtproto::mtp::{Encrypted, Mtp};
use grammers_mtproto::transport::{Abridged, Full, Intermediate, Transport};
use grammers_tl_parser::parse_tl_file;
use grammers_tl_types::{self as tl, Cursor, Deserializable, Identifiable, Serializable};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn make_auth_key() -> AuthKey {
    let mut raw = [0u8; 256];
    for (i, b) in raw.iter_mut().enumerate() {
        *b = ((i * 7 + 3) & 0xff) as u8;
    }
    AuthKey::from_bytes(raw)
}

fn sha256_2(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(a);
    h.update(b);
    let res = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&res);
    out
}

fn build_valid_server_packet(auth_key: &AuthKey, payload: &[u8]) -> Vec<u8> {
    use grammers_crypto::aes::ige_encrypt;
    let pad = 16 + (16 - (payload.len() % 16));
    let mut body = Vec::with_capacity(payload.len() + pad);
    body.extend_from_slice(payload);
    body.resize(payload.len() + pad, 0x3C);

    let raw_key = auth_key.to_bytes();
    let x = 8usize;
    let msg_key_large = sha256_2(&raw_key[88 + x..88 + x + 32], &body);
    let mut msg_key = [0u8; 16];
    msg_key.copy_from_slice(&msg_key_large[8..24]);

    let sha256_a = sha256_2(&msg_key, &raw_key[x..x + 36]);
    let sha256_b = sha256_2(&raw_key[40 + x..40 + x + 36], &msg_key);

    let mut aes_key = [0u8; 32];
    aes_key[0..8].copy_from_slice(&sha256_a[0..8]);
    aes_key[8..24].copy_from_slice(&sha256_b[8..24]);
    aes_key[24..32].copy_from_slice(&sha256_a[24..32]);

    let mut aes_iv = [0u8; 32];
    aes_iv[0..8].copy_from_slice(&sha256_b[0..8]);
    aes_iv[8..24].copy_from_slice(&sha256_a[8..24]);
    aes_iv[24..32].copy_from_slice(&sha256_b[24..32]);

    ige_encrypt(&mut body, &aes_key, &aes_iv);

    let mut out = Vec::with_capacity(24 + body.len());
    out.extend_from_slice(&auth_key.key_id());
    out.extend_from_slice(&msg_key);
    out.extend_from_slice(&body);
    out
}

fn emit(name: &str, iters: u64, total_ns: u128, checksum: u64, extra: &str) {
    let per_iter_ns = total_ns as f64 / iters as f64;
    println!(
        "{{\"bench\":\"{name}\",\"iters\":{iters},\"total_ns\":{total_ns},\"per_iter_ns\":{per_iter_ns:.2},\"checksum\":{checksum},\"extra\":\"{extra}\"}}"
    );
}

fn run_mtproto_v2_bench(name: &str, payload_len: usize, iters: u64) {
    let auth_key = make_auth_key();
    let mut base = vec![0u8; payload_len];
    for (i, b) in base.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(31).wrapping_add(17)) & 0xff) as u8;
    }
    let pad = 16 + (16 - (payload_len % 16));
    let body_len = payload_len + pad;
    let key_id = auth_key.key_id();
    let server_pkt = build_valid_server_packet(&auth_key, &base);
    {
        let mut check = server_pkt.clone();
        let plain = decrypt_data_v2(&mut check, &auth_key).expect("server packet must decrypt");
        assert_eq!(&plain[..payload_len], &base[..]);
    }

    let mut work_enc = vec![0u8; 24 + body_len];
    let mut work_dec = vec![0u8; server_pkt.len()];
    let mut checksum = 0u64;

    let t0 = Instant::now();
    for i in 0..iters {
        work_enc[..8].copy_from_slice(&key_id);
        work_enc[24..24 + payload_len].copy_from_slice(&base);
        work_enc[24] = work_enc[24].wrapping_add((i & 0xff) as u8);
        work_enc[24 + payload_len..].fill(0x5A);
        let mk = encrypt_data_v2(&mut work_enc[24..], &auth_key);
        work_enc[8..24].copy_from_slice(&mk);
        checksum = checksum.wrapping_add(mk[0] as u64).wrapping_add(work_enc[24] as u64);

        work_dec.copy_from_slice(&server_pkt);
        let plain = decrypt_data_v2(&mut work_dec, &auth_key).expect("decrypt failed");
        checksum = checksum.wrapping_add(plain[0] as u64).wrapping_add(plain[payload_len - 1] as u64);
    }
    emit(name, iters, t0.elapsed().as_nanos(), black_box(checksum), &format!("payload={payload_len}B"));
}

async fn run_tcp_loopback_bench(rounds: u64) -> Result<()> {
    let auth_key = make_auth_key();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let reply_body = [0x42u8; 64];
    let server_auth = make_auth_key();

    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let _ = sock.set_nodelay(true);
        let mut init = [0u8; 4];
        sock.read_exact(&mut init).await.unwrap();
        assert_eq!(init, [0xee, 0xee, 0xee, 0xee]);

        let mut hdr = [0u8; 4];
        let mut req_buf = vec![0u8; 4096];
        let mut srv_pkt = build_valid_server_packet(&server_auth, &reply_body);
        let mut framed_reply = Vec::with_capacity(4 + srv_pkt.len());
        framed_reply.extend_from_slice(&(srv_pkt.len() as i32).to_le_bytes());
        framed_reply.append(&mut srv_pkt);

        for _ in 0..rounds {
            sock.read_exact(&mut hdr).await.unwrap();
            let len = i32::from_le_bytes(hdr) as usize;
            assert!(len >= 96);
            if req_buf.len() < len {
                req_buf.resize(len, 0);
            }
            req_buf[..8].fill(0);
            sock.read_exact(&mut req_buf[..len]).await.unwrap();
            assert_eq!(&req_buf[..8], &server_auth.key_id());
            sock.write_all(&framed_reply).await.unwrap();
        }
    });

    let mut client = TcpStream::connect(addr).await?;
    client.set_nodelay(true)?;
    let mut transport = Intermediate::new();
    let mut mtp = Encrypted::build()
        .first_salt(0)
        .compression_threshold(None)
        .finish(auth_key.to_bytes());

    let req_tl = tl::functions::users::GetUsers {
        id: vec![tl::enums::InputUser::UserSelf],
    }
    .to_bytes();

    let mut tx = DequeBuffer::with_capacity(512, 64);
    let mut rx_hdr = [0u8; 4];
    let mut rx_buf = vec![0u8; 4096];
    let mut checksum = 0u64;

    let t0 = Instant::now();
    for _ in 0..rounds {
        tx.clear();
        let _ = mtp.push(&mut tx, &req_tl).expect("push must succeed");
        let _ = mtp.finalize(&mut tx).expect("finalize must emit packet");
        assert!(tx.len() >= 96);
        transport.pack(&mut tx);
        client.write_all(tx.as_ref()).await?;

        client.read_exact(&mut rx_hdr).await?;
        let rlen = i32::from_le_bytes(rx_hdr) as usize;
        rx_buf[..4].copy_from_slice(&rx_hdr);
        client.read_exact(&mut rx_buf[4..4 + rlen]).await?;
        let off = transport.unpack(&mut rx_buf[..4 + rlen]).map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let plain = decrypt_data_v2(&mut rx_buf[off.data_range], &auth_key)
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        checksum = checksum.wrapping_add(plain[0] as u64);
    }
    let elapsed = t0.elapsed().as_nanos();
    server.await?;
    emit("tcp_loopback_rpc_500", rounds, elapsed, black_box(checksum), "intermediate+mtproto2");
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 2 && args[1] == "--version" {
        println!("rust_grammers_bench 0.1.0");
        return Ok(());
    }
    if args.len() < 3 {
        bail!("usage: rust_grammers_bench <fixtures_dir> <all|bench_name> | --version");
    }
    let fixtures_dir = PathBuf::from(&args[1]);
    let mode = args[2].as_str();
    let run_all = mode == "all";
    const KNOWN_MODES: &[&str] = &[
        "all",
        "mtproto_v2_64B", "mtproto_v2_4KB", "mtproto_v2_64KB", "mtproto_v2_1MB",
        "obfuscated_ctr_64KB", "transport_full_64KB", "transport_abridged_1KB",
        "dh_factorize_pq", "tl_schema_parse", "tl_gzip_unpack_dialogs",
        "mtp_envelope_roundtrip", "tcp_loopback_rpc_500",
    ];
    if !KNOWN_MODES.contains(&mode) {
        bail!("unknown benchmark: {mode}");
    }

    if run_all || mode == "mtproto_v2_64B" {
        run_mtproto_v2_bench("mtproto_v2_64B", 64, 50_000);
    }
    if run_all || mode == "mtproto_v2_4KB" {
        run_mtproto_v2_bench("mtproto_v2_4KB", 4096, 10_000);
    }
    if run_all || mode == "mtproto_v2_64KB" {
        run_mtproto_v2_bench("mtproto_v2_64KB", 65_536, 1_000);
    }
    if run_all || mode == "mtproto_v2_1MB" {
        run_mtproto_v2_bench("mtproto_v2_1MB", 1_048_576, 100);
    }
    if run_all || mode == "obfuscated_ctr_64KB" {
        let init = [0x42u8; 64];
        let mut tx_buf = vec![0xABu8; 65_536];
        let mut rx_buf = vec![0xCDu8; 65_536];
        let mut cipher = ObfuscatedCipher::new(&init);
        let iters = 2_000u64;
        let mut checksum = 0u64;
        let t0 = Instant::now();
        for _ in 0..iters {
            cipher.encrypt(&mut tx_buf);
            cipher.decrypt(&mut rx_buf);
            checksum = checksum.wrapping_add(tx_buf[0] as u64 + rx_buf[0] as u64);
        }
        emit("obfuscated_ctr_64KB", iters, t0.elapsed().as_nanos(), black_box(checksum), "aes256_ctr_enc+dec");
    }
    if run_all || mode == "transport_full_64KB" {
        let payload = vec![0x5Au8; 65_536];
        let mut tr = Full::new();
        let mut buf = DequeBuffer::with_capacity(65_600, 16);
        let iters = 5_000u64;
        let mut checksum = 0u64;
        let t0 = Instant::now();
        for _ in 0..iters {
            buf.clear();
            buf.extend_back(&payload);
            tr.pack(&mut buf);
            let off = tr.unpack(buf.as_mut()).unwrap();
            checksum = checksum.wrapping_add(off.data_range.len() as u64);
        }
        emit("transport_full_64KB", iters, t0.elapsed().as_nanos(), black_box(checksum), "pack+unpack+crc32");
    }
    if run_all || mode == "transport_abridged_1KB" {
        let payload = vec![0x5Au8; 1024];
        let mut tr = Abridged::new();
        let mut prime = DequeBuffer::with_capacity(16, 16);
        prime.extend_back(&[0, 0, 0, 0]);
        tr.pack(&mut prime);
        let mut buf = DequeBuffer::with_capacity(1100, 16);
        let iters = 100_000u64;
        let mut checksum = 0u64;
        let t0 = Instant::now();
        for _ in 0..iters {
            buf.clear();
            buf.extend_back(&payload);
            tr.pack(&mut buf);
            let off = tr.unpack(buf.as_mut()).unwrap();
            checksum = checksum.wrapping_add(off.data_range.len() as u64);
        }
        emit("transport_abridged_1KB", iters, t0.elapsed().as_nanos(), black_box(checksum), "pack+unpack");
    }
    if run_all || mode == "dh_factorize_pq" {
        let pqs = [
            1_470_626_929_934_143_021u64,
            2_363_612_107_535_801_713u64,
            2_804_275_833_720_261_793u64,
        ];
        let iters = 200u64;
        let mut checksum = 0u64;
        let t0 = Instant::now();
        for _ in 0..iters {
            for &pq in &pqs {
                let (p, q) = factorize(black_box(pq));
                debug_assert_eq!(p * q, pq);
                checksum = checksum.wrapping_add(p ^ q);
            }
        }
        emit("dh_factorize_pq", iters, t0.elapsed().as_nanos(), black_box(checksum), "3_telegram_64bit_semiprimes");
    }
    if run_all || mode == "tl_schema_parse" {
        let api_tl = fs::read_to_string(fixtures_dir.join("api.tl")).context("read api.tl")?;
        let mtproto_tl = fs::read_to_string(fixtures_dir.join("mtproto.tl")).context("read mtproto.tl")?;
        let iters = 50u64;
        let mut checksum = 0u64;
        let t0 = Instant::now();
        for _ in 0..iters {
            for d in parse_tl_file(&api_tl).flatten() {
                checksum = checksum.wrapping_add(d.id as u64);
            }
            for d in parse_tl_file(&mtproto_tl).flatten() {
                checksum = checksum.wrapping_add(d.id as u64);
            }
        }
        emit("tl_schema_parse", iters, t0.elapsed().as_nanos(), black_box(checksum), "api.tl_298KB+mtproto.tl");
    }
    if run_all || mode == "tl_gzip_unpack_dialogs" {
        let tl_gz = fs::read(fixtures_dir.join("dialogs_slice_tl_gz.bin")).context("read dialogs_slice_tl_gz.bin")?;
        let iters = 200u64;
        let mut checksum = 0u64;
        let mut raw = Vec::with_capacity(28_000);
        let t0 = Instant::now();
        for _ in 0..iters {
            let mut cur = Cursor::from_slice(&tl_gz);
            let cid = u32::deserialize(&mut cur)?;
            assert_eq!(cid, 0x3072_cfa1);
            let gz_bytes = Vec::<u8>::deserialize(&mut cur)?;
            raw.clear();
            let mut dec = GzDecoder::new(&mut raw);
            dec.write_all(&gz_bytes)?;
            dec.finish()?;
            let mut dcur = Cursor::from_slice(&raw);
            let dialogs = tl::enums::messages::Dialogs::deserialize(&mut dcur)?;
            if let tl::enums::messages::Dialogs::Slice(s) = dialogs {
                checksum = checksum.wrapping_add(s.dialogs.len() as u64 + s.chats.len() as u64 + s.users.len() as u64);
            }
        }
        emit("tl_gzip_unpack_dialogs", iters, t0.elapsed().as_nanos(), black_box(checksum), "100_dialogs_gzip+tl_decode");
    }
    if run_all || mode == "mtp_envelope_roundtrip" {
        let auth_key = make_auth_key();
        let req_tl = tl::functions::users::GetUsers {
            id: vec![tl::enums::InputUser::UserSelf],
        }
        .to_bytes();
        let mut mtp = Encrypted::build()
            .first_salt(0)
            .compression_threshold(None)
            .finish(auth_key.to_bytes());
        let mut tr = Intermediate::new();
        let mut prime = DequeBuffer::with_capacity(16, 16);
        prime.extend_back(&[0, 0, 0, 0]);
        tr.pack(&mut prime);

        let mut plain_srv = Vec::new();
        0x1122334455667788i64.serialize(&mut |b| plain_srv.extend_from_slice(b));
        0x0102030405060708i64.serialize(&mut |b| plain_srv.extend_from_slice(b));
        0x6700000000000001i64.serialize(&mut |b| plain_srv.extend_from_slice(b));
        1i32.serialize(&mut |b| plain_srv.extend_from_slice(b));
        let mut rpc_res = Vec::new();
        0xf35c_6d01u32.serialize(&mut |b| rpc_res.extend_from_slice(b));
        0x6700000000000000i64.serialize(&mut |b| rpc_res.extend_from_slice(b));
        let pong = tl::enums::Pong::Pong(tl::types::Pong { msg_id: 1, ping_id: 42 }).to_bytes();
        rpc_res.extend_from_slice(&pong);
        (rpc_res.len() as i32).serialize(&mut |b| plain_srv.extend_from_slice(b));
        plain_srv.extend_from_slice(&rpc_res);
        let srv_pkt = build_valid_server_packet(&auth_key, &plain_srv);
        let mut srv_framed = Vec::with_capacity(4 + srv_pkt.len());
        srv_framed.extend_from_slice(&(srv_pkt.len() as i32).to_le_bytes());
        srv_framed.extend_from_slice(&srv_pkt);

        let mut tx = DequeBuffer::with_capacity(512, 64);
        let mut rx = vec![0u8; srv_framed.len()];
        let iters = 20_000u64;
        let mut checksum = 0u64;
        let t0 = Instant::now();
        for _ in 0..iters {
            tx.clear();
            let _ = mtp.push(&mut tx, &req_tl).expect("push must succeed");
            let _ = mtp.finalize(&mut tx).expect("finalize must emit packet");
            assert!(tx.len() >= 96);
            tr.pack(&mut tx);
            checksum = checksum.wrapping_add(tx.len() as u64);

            rx.copy_from_slice(&srv_framed);
            let off = tr.unpack(&mut rx).unwrap();
            let dec = decrypt_data_v2(&mut rx[off.data_range], &auth_key).unwrap();
            let mut c = Cursor::from_slice(&dec[16..]);
            let _mid = i64::deserialize(&mut c).unwrap();
            let _seq = i32::deserialize(&mut c).unwrap();
            let blen = i32::deserialize(&mut c).unwrap() as usize;
            let mut rc = Cursor::from_slice(&dec[32..32 + blen]);
            let cid = u32::deserialize(&mut rc).unwrap();
            assert_eq!(cid, 0xf35c_6d01);
            let _req_mid = i64::deserialize(&mut rc).unwrap();
            let pong_cid = u32::deserialize(&mut rc).unwrap();
            assert_eq!(pong_cid, tl::types::Pong::CONSTRUCTOR_ID);
            checksum = checksum.wrapping_add(pong_cid as u64);
        }
        emit("mtp_envelope_roundtrip", iters, t0.elapsed().as_nanos(), black_box(checksum), "pack+encrypt+unpack+decrypt");
    }
    if run_all || mode == "tcp_loopback_rpc_500" {
        tokio::runtime::Runtime::new()?.block_on(run_tcp_loopback_bench(500))?;
    }
    Ok(())
}
