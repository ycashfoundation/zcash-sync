use crate::ledger::builder::transparent_bundle::TransparentBuilder;
use crate::ledger::transport::*;
use crate::{Destination, Source, TransactionPlan};
use anyhow::{anyhow, Result};
use rand::rngs::OsRng;
use rand::RngCore;
use ripemd::{Digest, Ripemd160};
use rust_decimal::Decimal;
use secp256k1::PublicKey;
use sha2::Sha256;
use zcash_client_backend::encoding::{encode_extended_full_viewing_key, encode_transparent_address};
use zcash_primitives::consensus::Network;
use zcash_primitives::consensus::Network::YCashMainNetwork;
use zcash_primitives::consensus::Parameters;
use zcash_primitives::legacy::{Script, TransparentAddress};
use zcash_primitives::zip32::{DiversifiableFullViewingKey, ExtendedFullViewingKey};
use zcash_primitives::{
    consensus::{BlockHeight, BranchId, MainNetwork},
    transaction::{Authorized, TransactionData, TxVersion},
};
use zcash_primitives::transaction::components::{transparent, OutPoint, TxIn};
use zcash_primitives::transaction::sighash::SIGHASH_ALL;
use zcash_proofs::prover::LocalTxProver;

mod sapling_bundle;
mod transparent_bundle;

// Device-side signing_stage_t values (see zcash-ledger/src/types.h).
// change_stage enforces strict +1 transitions, so the host must step through
// every numeric value between T_IN and FEE even when there is nothing to do
// in the intermediate stage.
const STAGE_T_OUT: u8 = 2;
const STAGE_S_IN: u8 = 3;
const STAGE_S_OUT: u8 = 4;
const STAGE_FEE: u8 = 5;

#[allow(dead_code)]
pub fn show_public_keys() -> Result<()> {
    let network = YCashMainNetwork;

    ledger_init()?;
    let pub_key = ledger_get_pubkey()?;
    let pub_key = PublicKey::from_slice(&pub_key)?;
    let pub_key = pub_key.serialize();
    let pub_key = Ripemd160::digest(&Sha256::digest(&pub_key));
    let address = TransparentAddress::PublicKey(pub_key.into());
    let address = encode_transparent_address(
        &network.b58_pubkey_address_prefix(),
        &network.b58_script_address_prefix(),
        &address,
    );
    println!("address {}", address);
    let dfvk = ledger_get_dfvk()?;
    let efvk = ExtendedFullViewingKey::from_diversifiable_full_viewing_key(&dfvk);
    let efvk = encode_extended_full_viewing_key(
        MainNetwork.hrp_sapling_extended_full_viewing_key(),
        &efvk,
    );
    println!("efvk {}", efvk);
    Ok(())
}

/// Drive the device's v4/ZIP-243 state machine end-to-end for a Ycash
/// transaction with transparent inputs and any mix of transparent/sapling
/// outputs. Returns the serialized signed v4 transaction.
///
/// Sapling spends are still rejected — they need the mseed-derived alpha
/// PRNG mirror (see project notes).
pub fn build_ledger_tx(
    network: &Network,
    tx_plan: &TransactionPlan,
    pubkey: PublicKey,
    dfvk: DiversifiableFullViewingKey,
    prover: &LocalTxProver,
) -> Result<Vec<u8>> {
    let pubkey_ser = pubkey.serialize();
    let mut transparent_builder = TransparentBuilder::new(network, &pubkey_ser);

    if transparent_builder.taddr_str != tx_plan.taddr {
        anyhow::bail!(
            "This ledger wallet has a different address {} != {}",
            transparent_builder.taddr_str,
            tx_plan.taddr
        );
    }

    // Pre-flight: transparent inputs only; outputs may be transparent or
    // sapling. Reject Orchard and Sapling spends.
    for sp in tx_plan.spends.iter() {
        match sp.source {
            Source::Transparent { .. } => {}
            Source::Sapling { .. } => anyhow::bail!(
                "Sapling spends are not yet supported by the v4 Ledger driver"
            ),
            Source::Orchard { .. } => anyhow::bail!("Orchard is unsupported"),
        }
    }
    let has_sapling_outputs = tx_plan
        .outputs
        .iter()
        .any(|o| matches!(o.destination, Destination::Sapling(_)));
    for o in tx_plan.outputs.iter() {
        match o.destination {
            Destination::Transparent(_) | Destination::Sapling(_) => {}
            Destination::Orchard(_) => anyhow::bail!("Orchard is unsupported"),
        }
    }

    let mut rng = OsRng;

    // INIT_TX: device clears per-tx state and seeds its alpha PRNG (rseed
    // PRNG is unused in prod — host supplies rseed per output).
    let _mseed = ledger_init_tx()?;

    // Build the host-side sapling bundle up front so we can stream its
    // OutputDescriptions to the device during the S_OUT stage and bind
    // the binding signature after the device returns its computed sighash.
    //
    // Each entry in shielded_records is (orig_pos_in_tx_plan_outputs, rseed,
    // address, amount) and matches the order we called sapling_builder
    // .add_output, which is the librustzcash output add order. The bundle's
    // tx_metadata.output_index(orig_pos) maps that to the (shuffled) index
    // inside bundle.shielded_outputs.
    let mut shielded_records: Vec<([u8; 32], [u8; 43], u64)> = Vec::new();
    let mut sapling_proven: Option<sapling_bundle::SaplingBuilder<sapling_bundle::Proven>> = None;
    let mut unauth_sapling_bundle = None;

    if has_sapling_outputs {
        let proofgen_key = ledger_get_proofgen_key()?;
        let mut sb = sapling_bundle::SaplingBuilder::new(
            network,
            prover,
            dfvk.clone(),
            proofgen_key,
            tx_plan.anchor_height,
        );
        for o in tx_plan.outputs.iter() {
            if let Destination::Sapling(address) = o.destination {
                let mut rseed = [0u8; 32];
                rng.fill_bytes(&mut rseed);
                sb.add_output(rseed, address, &o.memo, o.amount)?;
                shielded_records.push((rseed, address, o.amount));
            }
        }
        let (proven, bundle) = sb.prepare(tx_plan.anchor_height, &mut rng);
        sapling_proven = Some(proven);
        unauth_sapling_bundle = bundle;
    }

    const SEQUENCE: u32 = 0xFFFF_FFFFu32;
    let mut fee: i64 = 0;

    println!("============================================================================================");

    // Stage T_IN (default after INIT_TX): stream each transparent input
    // through ADD_T_IN and mirror into the host-side bundle builder.
    for sp in tx_plan.spends.iter() {
        fee += sp.amount as i64;
        if let Source::Transparent { txid, index } = sp.source {
            let mut prevout = [0u8; 36];
            {
                let mut w: &mut [u8] = &mut prevout;
                OutPoint::new(txid, index).write(&mut w)?;
            }
            ledger_add_t_in(&prevout, sp.amount, SEQUENCE)?;
            transparent_builder.add_input(txid, index, sp.amount)?;
        }
    }

    // T_IN -> T_OUT: device finalises hash_prevouts / hash_sequence and
    // opens hash_outputs.
    ledger_change_stage(STAGE_T_OUT)?;
    for output in tx_plan.outputs.iter() {
        fee -= output.amount as i64;
        if let Destination::Transparent(raw_address) = output.destination {
            if raw_address[0] != 0 {
                anyhow::bail!("Only t1 (P2PKH) outputs are supported");
            }
            let mut hash160 = [0u8; 20];
            hash160.copy_from_slice(&raw_address[1..21]);
            ledger_add_t_out(output.amount, &hash160)?;
            let amount_dec = Decimal::from_i128_with_scale(output.amount as i128, 8);
            let ta = TransparentAddress::PublicKey(hash160);
            println!(
                "{} : {}",
                encode_transparent_address(
                    &network.b58_pubkey_address_prefix(),
                    &network.b58_script_address_prefix(),
                    &ta,
                ),
                amount_dec
            );
            transparent_builder.add_output(raw_address, output.amount)?;
        }
    }

    // T_OUT -> S_IN: no shielded spends in scope, S_IN is a pass-through.
    ledger_change_stage(STAGE_S_IN)?;

    // S_IN -> S_OUT: per shielded output, ADD_S_OUT (compact + rseed) then
    // ADD_S_OUT_NC chunked stream of the 948-byte v4 OutputDescription.
    ledger_change_stage(STAGE_S_OUT)?;
    if let Some(ref bundle) = unauth_sapling_bundle {
        for (orig_pos, (rseed, address, amount)) in shielded_records.iter().enumerate() {
            let bundle_idx = bundle
                .authorization
                .tx_metadata
                .output_index(orig_pos)
                .ok_or_else(|| anyhow!("sapling tx_metadata missing output {}", orig_pos))?;
            let od = &bundle.shielded_outputs[bundle_idx];

            let mut epk = [0u8; 32];
            epk.copy_from_slice(&od.ephemeral_key.0);
            let mut enc52 = [0u8; 52];
            enc52.copy_from_slice(&od.enc_ciphertext[..52]);

            ledger_add_s_out(address, *amount, &epk, &enc52, rseed)?;

            let mut od_bytes: Vec<u8> = Vec::with_capacity(948);
            od.write_v4(&mut od_bytes)?;
            if od_bytes.len() != 948 {
                anyhow::bail!(
                    "OutputDescription::write_v4 produced {} bytes, expected 948",
                    od_bytes.len()
                );
            }

            let mut offset = 0usize;
            while offset < od_bytes.len() {
                let end = std::cmp::min(offset + 250, od_bytes.len());
                let is_last = end == od_bytes.len();
                ledger_add_s_out_nc(&od_bytes[offset..end], is_last)?;
                offset = end;
            }
        }
    }

    // S_OUT -> FEE.
    ledger_change_stage(STAGE_FEE)?;
    let value_balance: i64 = unauth_sapling_bundle
        .as_ref()
        .map(|b| b.value_balance.into())
        .unwrap_or(0);
    // For t→z, value_balance is negative (sapling pool gains value). The
    // device's signed-i64 sighash field matches what write_v4 emits.
    fee += value_balance;
    ledger_set_s_net(value_balance)?;
    ledger_add_header(0, tx_plan.expiry_height)?;
    let fee_dec = Decimal::from_i128_with_scale(fee as i128, 8);
    println!("Fee: {}", fee_dec);
    println!("============================================================================================");
    ledger_confirm_fee()?;

    // Bind the sapling binding signature using the device-computed sighash.
    let authorized_sapling_bundle = if let (Some(unauth), Some(mut proven)) =
        (unauth_sapling_bundle, sapling_proven)
    {
        let sighash = ledger_get_s_sighash()?;
        let authorized = proven.apply_signatures(unauth, &sighash, &mut rng)?;
        Some(authorized)
    } else {
        None
    };

    // Transparent bundle build (prevout/vout from mirror) + per-input
    // SIGN_TRANSPARENT signatures from the device.
    let (_transparent_builder, transparent_bundle) = transparent_builder.prepare();
    let unauth_t_bundle = transparent_bundle
        .ok_or_else(|| anyhow!("transparent bundle is empty"))?;

    let mut authorized_vins: Vec<TxIn<transparent::Authorized>> =
        Vec::with_capacity(unauth_t_bundle.vin.len());
    for (idx, txin) in unauth_t_bundle.vin.iter().enumerate() {
        let sig_compact = ledger_sign_transparent(idx as u8)?;
        let sig = secp256k1::ecdsa::Signature::from_compact(&sig_compact)?;
        let mut sig_der = sig.serialize_der().to_vec();
        sig_der.push(SIGHASH_ALL as u8);
        let script_sig = Script::default() << &*sig_der << &pubkey_ser[..];
        authorized_vins.push(TxIn::<transparent::Authorized> {
            prevout: txin.prevout.clone(),
            script_sig,
            sequence: SEQUENCE,
        });
    }

    let authorized_transparent_bundle = transparent::Bundle::<transparent::Authorized> {
        vin: authorized_vins,
        vout: unauth_t_bundle.vout,
        authorization: transparent::Authorized,
    };

    ledger_end_tx()?;

    let tx = TransactionData::<Authorized> {
        version: TxVersion::Sapling,
        consensus_branch_id: BranchId::YCanopy,
        lock_time: 0,
        expiry_height: BlockHeight::from_u32(tx_plan.expiry_height),
        transparent_bundle: Some(authorized_transparent_bundle),
        sprout_bundle: None,
        sapling_bundle: authorized_sapling_bundle,
        orchard_bundle: None,
    };

    let tx = tx.freeze().unwrap();
    let mut raw_tx = vec![];
    tx.write_v4(&mut raw_tx)?;

    Ok(raw_tx)
}
