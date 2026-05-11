use crate::ledger::builder::transparent_bundle::TransparentBuilder;
use crate::ledger::transport::*;
use crate::{Destination, Source, TransactionPlan};
use anyhow::{anyhow, Result};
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

/// Drive the device's v4/ZIP-243 state machine end-to-end for a transparent-
/// only transaction and return the serialized signed tx. Shielded spends and
/// outputs are deferred to follow-up commits (shielded outputs need
/// ADD_S_OUT_NC chunk streaming and a binding signature; shielded spends
/// additionally need the mseed-derived alpha-sync work documented in the
/// project memory note).
///
/// `_dfvk` and `_prover` are retained in the signature so the FFI surface
/// stays stable for when the shielded path comes back.
pub fn build_ledger_tx(
    network: &Network,
    tx_plan: &TransactionPlan,
    pubkey: PublicKey,
    _dfvk: DiversifiableFullViewingKey,
    _prover: &LocalTxProver,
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

    // Scope guard: transparent-only path. Reject any shielded or Orchard
    // entries up front so we don't half-drive the device.
    for sp in tx_plan.spends.iter() {
        match sp.source {
            Source::Transparent { .. } => {}
            Source::Sapling { .. } => anyhow::bail!(
                "Sapling spends are not yet supported by the v4 Ledger driver"
            ),
            Source::Orchard { .. } => anyhow::bail!("Orchard is unsupported"),
        }
    }
    for o in tx_plan.outputs.iter() {
        match o.destination {
            Destination::Transparent(_) => {}
            Destination::Sapling(_) => anyhow::bail!(
                "Sapling outputs are not yet supported by the v4 Ledger driver"
            ),
            Destination::Orchard(_) => anyhow::bail!("Orchard is unsupported"),
        }
    }

    // INIT_TX: device clears per-tx state and seeds its rseed/alpha PRNGs.
    // The returned mseed is only consumed by the shielded-spend path, which
    // is out of scope here.
    let _mseed = ledger_init_tx()?;

    const SEQUENCE: u32 = 0xFFFF_FFFFu32;
    let mut fee: i64 = 0;

    println!("============================================================================================");

    // Stage T_IN (the default after INIT_TX): stream each transparent input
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
            println!("{} : {}", encode_transparent_address(
                &network.b58_pubkey_address_prefix(),
                &network.b58_script_address_prefix(),
                &ta,
            ), amount_dec);
            transparent_builder.add_output(raw_address, output.amount)?;
        }
    }

    // T_OUT -> S_IN -> S_OUT -> FEE. The device's change_stage enforces a
    // strict +1 step, so even with zero shielded ops we still walk through
    // S_IN and S_OUT to reach FEE. The hash_shielded_spends / hash_shielded
    // _outputs values produced along the way are the BLAKE2b empty-input
    // hashes, matching librustzcash's behaviour when those bundles are None.
    //
    // NOTE: tx.c::change_stage today has no `case S_IN:` arm, so calling
    // CHANGE_STAGE(3) returns SW_INVALID_PARAM. A one-line device-side patch
    // (`case S_IN: break;` before `default`) is required before this path
    // can be exercised against real hardware.
    ledger_change_stage(STAGE_S_IN)?;
    ledger_change_stage(STAGE_S_OUT)?;
    ledger_change_stage(STAGE_FEE)?;

    // FEE stage: feed the remaining sighash fields and trigger the on-device
    // fee confirmation prompt. valueBalance is 0 because there are no
    // shielded value flows.
    ledger_set_s_net(0)?;
    ledger_add_header(0, tx_plan.expiry_height)?;
    let fee_dec = Decimal::from_i128_with_scale(fee as i128, 8);
    println!("Fee: {}", fee_dec);
    println!("============================================================================================");
    ledger_confirm_fee()?;

    // Hand the host-side builder the inputs/outputs we mirrored above and
    // grab the resulting unauthorized bundle (prevout + sequence per input,
    // populated vout). The build() side of TransparentBuilder uses
    // sequence = u32::MAX, which matches SEQUENCE above and what we fed the
    // device, so the sighash the device computed will match.
    let (_transparent_builder, transparent_bundle) = transparent_builder.prepare();
    let unauth_bundle = transparent_bundle
        .ok_or_else(|| anyhow!("transparent bundle is empty"))?;

    // SIGN_TRANSPARENT per input: the device assembles its own S.13 addendum
    // from the prevout/value/sequence captured at ADD_T_IN time and returns
    // a 64-byte compact ECDSA signature. Convert to DER + SIGHASH_ALL byte
    // and build the standard P2PKH script_sig.
    let mut authorized_vins: Vec<TxIn<transparent::Authorized>> =
        Vec::with_capacity(unauth_bundle.vin.len());
    for (idx, txin) in unauth_bundle.vin.iter().enumerate() {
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
        vout: unauth_bundle.vout,
        authorization: transparent::Authorized,
    };

    // END_TX: tell the device the signing workflow is complete so it can
    // reset back to IDLE.
    ledger_end_tx()?;

    let tx = TransactionData::<Authorized> {
        version: TxVersion::Sapling,
        consensus_branch_id: BranchId::YCanopy,
        lock_time: 0,
        expiry_height: BlockHeight::from_u32(tx_plan.expiry_height),
        transparent_bundle: Some(authorized_transparent_bundle),
        sprout_bundle: None,
        sapling_bundle: None,
        orchard_bundle: None,
    };

    let tx = tx.freeze().unwrap();
    let mut raw_tx = vec![];
    tx.write_v4(&mut raw_tx)?;

    Ok(raw_tx)
}
