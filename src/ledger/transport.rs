use anyhow::{anyhow, Result};

use group::GroupEncoding;
use hex_literal::hex;
use jubjub::Fr;
use jubjub::SubgroupPoint;
use ledger_apdu::APDUCommand;
use ledger_transport_hid::{hidapi::HidApi, TransportNativeHID};
use serde_json::Value;
use std::io::Write;
use zcash_primitives::sapling::ProofGenerationKey;
use zcash_primitives::zip32::DiversifiableFullViewingKey;

fn handle_error_code(code: u16) -> Result<()> {
    match code {
        0x9000 => Ok(()),
        0x6D02 => Err(anyhow!("Zcash Application NOT OPEN")),
        0x6985 => Err(anyhow!("Tx REJECTED by User")),
        0x5515 => Err(anyhow!("Ledger is LOCKED")),
        _ => Err(anyhow!("Ledger device returned error code {:#06x}", code)),
    }
}

#[cfg(not(feature="speculos"))]
fn apdu(data: &[u8]) -> Result<Vec<u8>> {
    let api = HidApi::new()?;
    let transport = TransportNativeHID::new(&api)?;
    let command = APDUCommand {
        cla: data[0],
        ins: data[1],
        p1: data[2],
        p2: data[3],
        data: &data[5..],
    };
    // println!("ins {} {}", data[1], hex::encode(data));
    let response = transport.exchange(&command)?;
    let error_code = response.retcode();
    log::info!("error_code {}", error_code);
    handle_error_code(error_code)?;
    let rep = response.data().to_vec();
    // println!("rep {}", hex::encode(&rep));
    Ok(rep)
}

const TEST_SERVER_IP: Option<&'static str> = option_env!("LEDGER_IP");

#[cfg(feature="speculos")]
#[allow(dead_code)]
fn apdu(data: &[u8]) -> Result<Vec<u8>> {
    let response = ureq::post(&format!("http://{}:5000/apdu", TEST_SERVER_IP.unwrap()))
        .send_string(&format!("{{\"data\": \"{}\"}}", hex::encode(data)))?
        .into_string()?;
    println!("ins {} {}", data[1], hex::encode(data));
    let response_body: Value = serde_json::from_str(&response)?;
    let data = response_body["data"]
        .as_str()
        .ok_or(anyhow!("No data field"))?;
    let data = hex::decode(data)?;
    println!("rep {}", hex::encode(&data));
    let error_code = u16::from_be_bytes(data[data.len() - 2..].try_into().unwrap());
    handle_error_code(error_code)?;
    Ok(data[..data.len() - 2].to_vec())
}

pub fn ledger_init() -> Result<()> {
    let mut bb: Vec<u8> = vec![];
    bb.clear();
    bb.write_all(&hex!("E005000000"))?;
    apdu(&bb)?;

    Ok(())
}

pub fn ledger_get_pubkey() -> Result<Vec<u8>> {
    let mut bb: Vec<u8> = vec![];
    bb.write_all(&hex!("E006000000"))?;
    let pk = apdu(&bb)?;
    Ok(pk)
}

pub fn ledger_get_dfvk() -> Result<DiversifiableFullViewingKey> {
    let mut bb: Vec<u8> = vec![];
    bb.write_all(&hex!("E007000000"))?;
    let dfvk_vec = apdu(&bb)?;
    let mut dfvk = [0; 128];
    dfvk.copy_from_slice(&dfvk_vec);

    let dfvk = DiversifiableFullViewingKey::from_bytes(&dfvk)
        .ok_or(anyhow!("Invalid diversifiable fvk"))?;
    Ok(dfvk)
}

pub fn ledger_get_proofgen_key() -> Result<ProofGenerationKey> {
    let mut bb: Vec<u8> = vec![];
    bb.write_all(&hex!("E009000000"))?;
    let proofgen_key = apdu(&bb)?;
    let proofgen_key = ProofGenerationKey {
        ak: SubgroupPoint::from_bytes(proofgen_key[0..32].try_into().unwrap()).unwrap(),
        nsk: Fr::from_bytes(proofgen_key[32..64].try_into().unwrap()).unwrap(),
    };
    Ok(proofgen_key)
}

// State-machine APDUs added for the v4/ZIP-243 device driver. The device
// computes its own sighash from data fed in via these calls and confirms
// recipient/amount/fee with the user before signing. See
// zcash-ledger/doc/TRANSACTION.md for the wire formats.

/// INIT_TX (INS 0x10). Returns the 32-byte randomization seed the device
/// generated for this transaction.
pub fn ledger_init_tx() -> Result<[u8; 32]> {
    let mut bb: Vec<u8> = vec![];
    bb.write_all(&hex!("E010000000"))?;
    let mseed = apdu(&bb)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&mseed);
    Ok(out)
}

/// ADD_HEADER (INS 0x11). Payload: lock_time(4 LE) || expiry_height(4 LE).
pub fn ledger_add_header(lock_time: u32, expiry_height: u32) -> Result<()> {
    let mut bb: Vec<u8> = vec![];
    bb.write_all(&hex!("E011000008"))?;
    bb.write_all(&lock_time.to_le_bytes())?;
    bb.write_all(&expiry_height.to_le_bytes())?;
    apdu(&bb)?;
    Ok(())
}

/// ADD_T_IN (INS 0x12). Payload: prevout(36) || amount(8 LE) || sequence(4 LE).
/// `prevout_bytes` is the 36-byte OutPoint::write serialization.
pub fn ledger_add_t_in(prevout_bytes: &[u8; 36], amount: u64, sequence: u32) -> Result<()> {
    let mut bb: Vec<u8> = vec![];
    bb.write_all(&hex!("E012000030"))?; // Lc = 48
    bb.write_all(prevout_bytes)?;
    bb.write_all(&amount.to_le_bytes())?;
    bb.write_all(&sequence.to_le_bytes())?;
    apdu(&bb)?;
    Ok(())
}

/// ADD_T_OUT (INS 0x13). Payload: amount(8 LE) || address_type(1) || address_hash(20).
/// address_type = 0 selects P2PKH; address_hash is the 20-byte HASH160 of
/// the recipient's pubkey.
pub fn ledger_add_t_out(amount: u64, address_hash: &[u8; 20]) -> Result<()> {
    let mut bb: Vec<u8> = Vec::with_capacity(5 + 29);
    bb.write_all(&[0xE0, 0x13, 0x01, 0x00, 29])?; // P1=1 confirm; Lc=29
    bb.write_all(&amount.to_le_bytes())?;
    bb.write_all(&[0u8])?; // address_type = 0 (P2PKH)
    bb.write_all(address_hash)?;
    apdu(&bb)?;
    Ok(())
}

/// ADD_S_OUT (INS 0x15). Payload: address(43) || amount(8 LE) || epk(32) ||
/// enc_ciphertext_prefix(52) || rseed(32). The device computes cmu from
/// (diversifier, pk_d, amount, rseed), prompts the user for confirmation,
/// and caches the cmu/epk/enc bytes so the matching ADD_S_OUT_NC stream
/// can cross-check them. Host-chosen rseed is required (the device-side
/// OVERRIDE_RSEED PRNG was retired — see project notes); the host must
/// reuse the same rseed when adding the corresponding output to its own
/// SaplingBuilder, otherwise the cmu bytes inside the streamed
/// OutputDescription will not match what the device just computed.
pub fn ledger_add_s_out(
    address: &[u8; 43],
    amount: u64,
    epk: &[u8; 32],
    enc_compact: &[u8; 52],
    rseed: &[u8; 32],
) -> Result<()> {
    let mut bb: Vec<u8> = Vec::with_capacity(5 + 167);
    bb.write_all(&hex!("E0150100A7"))?; // P1=1 confirm; Lc=0xA7=167
    bb.write_all(address)?;
    bb.write_all(&amount.to_le_bytes())?;
    bb.write_all(epk)?;
    bb.write_all(enc_compact)?;
    bb.write_all(rseed)?;
    apdu(&bb)?;
    Ok(())
}

/// ADD_S_OUT_NC (INS 0x18). Streams the non-compact portion of the v4
/// OutputDescription. Caller must invoke once or more per shielded output,
/// with `is_last=true` on the final chunk; total bytes per output (across
/// all chunks since the matching ADD_S_OUT) must equal 948.
pub fn ledger_add_s_out_nc(chunk: &[u8], is_last: bool) -> Result<()> {
    assert!(chunk.len() <= 250, "ADD_S_OUT_NC chunk too large");
    let mut bb: Vec<u8> = Vec::with_capacity(5 + chunk.len());
    bb.write_all(&[0xE0, 0x18, if is_last { 1 } else { 0 }, 0x00, chunk.len() as u8])?;
    bb.write_all(chunk)?;
    apdu(&bb)?;
    Ok(())
}

/// ADD_S_IN (INS 0x14). Streams the 320-byte ZIP-243 SpendDescription
/// body (cv || anchor || nullifier || rk || zkproof) into the device's
/// ZcashSSpendsHash accumulator during the S_OUT stage. spend_auth_sig
/// is excluded — it lives outside the sighash and is produced by the
/// device via SIGN_SAPLING after CONFIRM_FEE. Caller invokes once or
/// more per spend; total bytes per spend must equal 320 with
/// `is_last=true` on the final chunk.
pub fn ledger_add_s_in(chunk: &[u8], is_last: bool) -> Result<()> {
    assert!(chunk.len() <= 250, "ADD_S_IN chunk too large");
    let mut bb: Vec<u8> = Vec::with_capacity(5 + chunk.len());
    bb.write_all(&[0xE0, 0x14, if is_last { 1 } else { 0 }, 0x00, chunk.len() as u8])?;
    bb.write_all(chunk)?;
    apdu(&bb)?;
    Ok(())
}

/// SET_S_NET (INS 0x16). Payload: 8-byte LE i64 sapling valueBalance.
pub fn ledger_set_s_net(value_balance: i64) -> Result<()> {
    let mut bb: Vec<u8> = vec![];
    bb.write_all(&hex!("E016000008"))?;
    bb.write_all(&value_balance.to_le_bytes())?;
    apdu(&bb)?;
    Ok(())
}

/// CHANGE_STAGE (INS 0x0A). P1 is the target stage: 2=T_OUT, 4=S_OUT, 5=FEE
/// (matches the signing_stage_t enum in zcash-ledger/src/types.h).
pub fn ledger_change_stage(stage: u8) -> Result<()> {
    let mut bb: Vec<u8> = vec![];
    bb.write_all(&[0xE0, 0x0A, stage, 0x00, 0x00])?;
    apdu(&bb)?;
    Ok(())
}

/// CONFIRM_FEE (INS 0x17). P1=1 forces the on-device fee confirmation UI.
pub fn ledger_confirm_fee() -> Result<()> {
    let mut bb: Vec<u8> = vec![];
    bb.write_all(&hex!("E017010000"))?;
    apdu(&bb)?;
    Ok(())
}

/// END_TX (INS 0x30). Tells the device the signing workflow is complete.
pub fn ledger_end_tx() -> Result<()> {
    let mut bb: Vec<u8> = vec![];
    bb.write_all(&hex!("E030000000"))?;
    apdu(&bb)?;
    Ok(())
}

/// GET_S_SIGHASH (INS 0x24). Returns the 32-byte v4/ZIP-243 shielded
/// sig_hash the device computed during the FEE-stage finalisation. Used
/// by the host to construct the sapling binding signature outside the
/// device (the device only signs spend auths via SIGN_SAPLING).
pub fn ledger_get_s_sighash() -> Result<[u8; 32]> {
    let mut bb: Vec<u8> = vec![];
    bb.write_all(&hex!("E024000000"))?;
    let v = apdu(&bb)?;
    if v.len() != 32 {
        return Err(anyhow!("GET_S_SIGHASH: expected 32 bytes, got {}", v.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    Ok(out)
}

/// SIGN_TRANSPARENT (INS 0x21). The device replays the prevout/value/
/// sequence captured at ADD_T_IN time to assemble the per-input S.13
/// addendum on-device. Returns the 64-byte raw ECDSA signature (host
/// converts to DER + appends sighash type).
pub fn ledger_sign_transparent(input_index: u8) -> Result<Vec<u8>> {
    let mut bb: Vec<u8> = vec![];
    bb.write_all(&[0xE0, 0x21, input_index, 0x00, 0x00])?;
    let signature = apdu(&bb)?;
    Ok(signature)
}

/// SIGN_SAPLING (INS 0x22). The device signs the cached shielded sighash.
/// Optional 64-byte alpha override (TEST builds only); in production the
/// device's PRNG supplies alpha.
pub fn ledger_sign_sapling(alpha: Option<&[u8; 64]>) -> Result<Vec<u8>> {
    let mut bb: Vec<u8> = vec![];
    match alpha {
        Some(a) => {
            bb.write_all(&hex!("E022000040"))?;
            bb.write_all(a)?;
        }
        None => {
            bb.write_all(&hex!("E022000000"))?;
        }
    }
    let signature = apdu(&bb)?;
    Ok(signature)
}
