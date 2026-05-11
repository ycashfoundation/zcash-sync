use crate::ledger::builder::transparent_bundle::TransparentBuilder;
use crate::ledger::transport::*;
use crate::{Destination, Source, TransactionPlan};
use anyhow::{anyhow, Result};
use ff::PrimeField;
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

/// A single-shot RngCore that returns exactly the 64 bytes it was
/// constructed with, in order. We use this to drive librustzcash's
/// `jubjub::Fr::random` inside `SaplingBuilder::add_spend_with_pgk` so
/// the same 64 bytes that wide-reduce to the bundle's per-spend alpha
/// can be sent to the device's `SIGN_SAPLING` (which wide-reduces them
/// to the same Fr). Panics on over-read to surface host/device alpha
/// drift loudly instead of silently breaking signatures.
struct OneShotRng {
    bytes: [u8; 64],
    pos: usize,
}

impl OneShotRng {
    fn new(bytes: [u8; 64]) -> Self {
        Self { bytes, pos: 0 }
    }
}

impl RngCore for OneShotRng {
    fn next_u32(&mut self) -> u32 {
        let mut buf = [0u8; 4];
        self.fill_bytes(&mut buf);
        u32::from_le_bytes(buf)
    }
    fn next_u64(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        self.fill_bytes(&mut buf);
        u64::from_le_bytes(buf)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let end = self
            .pos
            .checked_add(dest.len())
            .expect("OneShotRng overflow");
        if end > self.bytes.len() {
            panic!(
                "OneShotRng overrun: tried to read {} starting at {}, capacity {}",
                dest.len(),
                self.pos,
                self.bytes.len()
            );
        }
        dest.copy_from_slice(&self.bytes[self.pos..end]);
        self.pos = end;
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

/// Drive the device's v4/ZIP-243 state machine end-to-end for a Ycash
/// transaction with transparent inputs/outputs and/or sapling spends and
/// outputs. Returns the serialized signed v4 transaction. Orchard remains
/// unsupported.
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

    // Pre-flight: accept transparent or sapling on either side; reject
    // Orchard. Sapling spend support assumes the Ledger has the spending
    // key for the notes — i.e. the notes were received to the wallet's
    // own Sapling fvk, the only Sapling addresses this driver knows about.
    for sp in tx_plan.spends.iter() {
        match sp.source {
            Source::Transparent { .. } | Source::Sapling { .. } => {}
            Source::Orchard { .. } => anyhow::bail!("Orchard is unsupported"),
        }
    }
    let has_sapling_spends = tx_plan
        .spends
        .iter()
        .any(|s| matches!(s.source, Source::Sapling { .. }));
    let has_sapling_outputs = tx_plan
        .outputs
        .iter()
        .any(|o| matches!(o.destination, Destination::Sapling(_)));
    let has_sapling = has_sapling_spends || has_sapling_outputs;
    for o in tx_plan.outputs.iter() {
        match o.destination {
            Destination::Transparent(_) | Destination::Sapling(_) => {}
            Destination::Orchard(_) => anyhow::bail!("Orchard is unsupported"),
        }
    }

    let mut rng = OsRng;

    // INIT_TX: device clears per-tx state.
    let _mseed = ledger_init_tx()?;

    // Build the host-side sapling bundle up front so we can stream its
    // SpendDescriptions / OutputDescriptions to the device during the
    // S_OUT stage and bind the binding signature + per-spend auth sigs
    // after the device returns its computed sighash.
    //
    // spend_alpha_by_add_order holds the 64-byte alpha entropy we fed to
    // OneShotRng for each Source::Sapling add. After prepare(), the
    // bundle's `shielded_spends` is shuffled; tx_metadata.spend_index(n)
    // maps the n-th add-order spend to its bundle index, so we can fetch
    // the right alpha for each device-side SIGN_SAPLING call.
    //
    // output_records mirrors what H3 already does: for each shielded
    // output, retain rseed/address/amount in add order; bundle order is
    // recovered via tx_metadata.output_index.
    let mut spend_alpha_by_add_order: Vec<[u8; 64]> = Vec::new();
    let mut output_records: Vec<([u8; 32], [u8; 43], u64)> = Vec::new();
    let mut sapling_proven: Option<sapling_bundle::SaplingBuilder<sapling_bundle::Proven>> = None;
    let mut unauth_sapling_bundle = None;

    if has_sapling {
        let proofgen_key = ledger_get_proofgen_key()?;
        let mut sb = sapling_bundle::SaplingBuilder::new(
            network,
            prover,
            dfvk.clone(),
            proofgen_key,
            tx_plan.anchor_height,
        );

        // Spends first. Each gets a fresh 64-byte alpha entropy buffer
        // routed through OneShotRng -> jubjub::Fr::random; the same bytes
        // go to the device's SIGN_SAPLING so its wide-reduction yields the
        // same alpha and the spend_auth_sig matches the rk that librustzcash
        // baked into the bundle.
        for sp in tx_plan.spends.iter() {
            if let Source::Sapling { diversifier, rseed, ref witness, .. } = sp.source {
                let mut alpha = [0u8; 64];
                rng.fill_bytes(&mut alpha);
                let mut one_shot = OneShotRng::new(alpha);
                sb.add_spend(diversifier, rseed, witness, sp.amount, &mut one_shot)?;
                spend_alpha_by_add_order.push(alpha);
            }
        }

        // Outputs next.
        for o in tx_plan.outputs.iter() {
            if let Destination::Sapling(address) = o.destination {
                let mut rseed = [0u8; 32];
                rng.fill_bytes(&mut rseed);
                sb.add_output(rseed, address, &o.memo, o.amount)?;
                output_records.push((rseed, address, o.amount));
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

    // T_OUT -> S_IN: pass-through; spend bytes are fed during S_OUT.
    ledger_change_stage(STAGE_S_IN)?;

    // S_IN -> S_OUT. The device opens parallel BLAKE2b states for
    // ZcashSSpendsHash (aux_hasher) and ZcashSOutputHash (main hasher);
    // ADD_S_IN feeds the former, ADD_S_OUT_NC the latter. Stream spends
    // first (bundle order — librustzcash hashes shielded_spends in that
    // order), then outputs (add order; tx_metadata.output_index maps to
    // the bundle's shielded_outputs slot so the device's cached cmu/epk/
    // enc bytes from ADD_S_OUT match the cmu/epk/enc bytes we stream
    // through ADD_S_OUT_NC).
    ledger_change_stage(STAGE_S_OUT)?;
    if let Some(ref bundle) = unauth_sapling_bundle {
        // Spends.
        for spend in bundle.shielded_spends.iter() {
            let mut sd_bytes: Vec<u8> = Vec::with_capacity(320);
            sd_bytes.extend_from_slice(&spend.cv.to_bytes());
            sd_bytes.extend_from_slice(spend.anchor.to_repr().as_ref());
            sd_bytes.extend_from_slice(spend.nullifier.as_ref());
            spend
                .rk
                .write(&mut sd_bytes)
                .map_err(|e| anyhow!("rk.write: {}", e))?;
            sd_bytes.extend_from_slice(&spend.zkproof);
            if sd_bytes.len() != 320 {
                anyhow::bail!(
                    "SpendDescription body length {} (expected 320)",
                    sd_bytes.len()
                );
            }
            let mut offset = 0usize;
            while offset < sd_bytes.len() {
                let end = std::cmp::min(offset + 250, sd_bytes.len());
                let is_last = end == sd_bytes.len();
                ledger_add_s_in(&sd_bytes[offset..end], is_last)?;
                offset = end;
            }
        }

        // Outputs.
        for (orig_pos, (rseed, address, amount)) in output_records.iter().enumerate() {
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
    ledger_set_s_net(value_balance)?;
    ledger_add_header(0, tx_plan.expiry_height)?;
    let fee_dec = Decimal::from_i128_with_scale(fee as i128, 8);
    println!("Fee (host display): {}", fee_dec);
    println!("============================================================================================");
    ledger_confirm_fee()?;

    // Fetch device-computed v4/ZIP-243 sighash and produce per-spend
    // RedJubjub signatures via SIGN_SAPLING. Each SIGN_SAPLING call carries
    // the 64-byte alpha entropy for one spend; the device wide-reduces it
    // and uses it to re-randomize ask. We iterate in bundle order and use
    // tx_metadata.spend_index to look up the matching alpha from the
    // add-order list.
    let sighash_opt = if has_sapling {
        Some(ledger_get_s_sighash()?)
    } else {
        None
    };

    let spend_sigs: Vec<zcash_primitives::sapling::redjubjub::Signature> =
        if let (Some(ref bundle), Some(_)) =
            (unauth_sapling_bundle.as_ref(), sighash_opt.as_ref())
        {
            let n = bundle.shielded_spends.len();
            let mut alpha_by_bundle_idx: Vec<[u8; 64]> = vec![[0u8; 64]; n];
            for (add_order, alpha) in spend_alpha_by_add_order.iter().enumerate() {
                let bundle_idx = bundle
                    .authorization
                    .tx_metadata
                    .spend_index(add_order)
                    .ok_or_else(|| {
                        anyhow!("sapling tx_metadata missing spend {}", add_order)
                    })?;
                alpha_by_bundle_idx[bundle_idx] = *alpha;
            }
            let mut sigs = Vec::with_capacity(n);
            for alpha in alpha_by_bundle_idx.iter() {
                let sig_bytes = ledger_sign_sapling(Some(alpha))?;
                if sig_bytes.len() != 64 {
                    anyhow::bail!(
                        "SIGN_SAPLING returned {} bytes, expected 64",
                        sig_bytes.len()
                    );
                }
                let sig =
                    zcash_primitives::sapling::redjubjub::Signature::read(&sig_bytes[..])
                        .map_err(|e| anyhow!("redjubjub::Signature::read: {}", e))?;
                sigs.push(sig);
            }
            sigs
        } else {
            Vec::new()
        };

    // Assemble the authorized sapling bundle with host-computed binding sig
    // (via librustzcash's bsk over the device-computed sighash) and the
    // device-signed spend_auth_sigs above.
    let authorized_sapling_bundle = if let (Some(unauth), Some(mut proven), Some(sighash)) =
        (unauth_sapling_bundle, sapling_proven, sighash_opt)
    {
        let authorized = proven.assemble_authorized(unauth, &sighash, &spend_sigs)?;
        Some(authorized)
    } else {
        None
    };

    // Transparent bundle: build prevout/vout from the host-side mirror,
    // then per-input SIGN_TRANSPARENT for ECDSA sigs. For pure-shielded
    // transactions the bundle is None and the loop and final field are
    // empty/None — the TransactionData accepts that.
    let (_transparent_builder, transparent_bundle) = transparent_builder.prepare();
    let authorized_transparent_bundle = if let Some(unauth_t) = transparent_bundle {
        let mut authorized_vins: Vec<TxIn<transparent::Authorized>> =
            Vec::with_capacity(unauth_t.vin.len());
        for (idx, txin) in unauth_t.vin.iter().enumerate() {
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
        Some(transparent::Bundle::<transparent::Authorized> {
            vin: authorized_vins,
            vout: unauth_t.vout,
            authorization: transparent::Authorized,
        })
    } else {
        None
    };

    ledger_end_tx()?;

    let tx = TransactionData::<Authorized> {
        version: TxVersion::Sapling,
        consensus_branch_id: BranchId::YCanopy,
        lock_time: 0,
        expiry_height: BlockHeight::from_u32(tx_plan.expiry_height),
        transparent_bundle: authorized_transparent_bundle,
        sprout_bundle: None,
        sapling_bundle: authorized_sapling_bundle,
        orchard_bundle: None,
    };

    let tx = tx.freeze().unwrap();
    let mut raw_tx = vec![];
    tx.write_v4(&mut raw_tx)?;

    Ok(raw_tx)
}
