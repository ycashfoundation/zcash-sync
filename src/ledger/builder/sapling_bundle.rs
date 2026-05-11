use crate::ledger::transport::*;
use anyhow::{anyhow, Result};
use group::GroupEncoding;
use jubjub::{Fq, Fr};
use rand::RngCore;
use zcash_primitives::memo::MemoBytes;
use zcash_primitives::sapling::ProofGenerationKey;
use zcash_primitives::zip32::{DiversifiableFullViewingKey, ExtendedSpendingKey};

use zcash_primitives::{
    merkle_tree::IncrementalWitness,
    sapling::{
        prover::TxProver,
        redjubjub::Signature,
        value::{NoteValue, ValueCommitment},
        Diversifier, Node, Note, Nullifier, PaymentAddress, Rseed,
    },
    transaction::components::{sapling::Bundle, SpendDescription, GROTH_PROOF_SIZE},
};

use ::zcash_primitives::transaction::components::sapling;
use zcash_primitives::consensus::{BlockHeight, Network};

use zcash_primitives::transaction::components::sapling::builder::Unauthorized as SaplingUnauthorized;
use zcash_primitives::transaction::components::sapling::Authorized;
use zcash_proofs::{prover::LocalTxProver, sapling::SaplingProvingContext};

struct SpendDescriptionUnAuthorized {
    cv: ValueCommitment,
    anchor: Fq,
    pub nullifier: Nullifier,
    rk: zcash_primitives::sapling::redjubjub::PublicKey,
    alpha: Fr,
    zkproof: [u8; GROTH_PROOF_SIZE],
}

pub struct Unauth {
    builder: sapling::builder::SaplingBuilder<Network>,
}

pub struct Proven {
    ctx: SaplingProvingContext,
}

pub struct SaplingBuilder<'a, A> {
    prover: &'a LocalTxProver,
    dfvk: DiversifiableFullViewingKey,
    proofgen_key: ProofGenerationKey,
    esk: ExtendedSpendingKey,
    pub auth: A,
    // signatures: Vec<Signature>,
}

impl<'a> SaplingBuilder<'a, Unauth> {
    pub fn new(
        network: &Network,
        prover: &'a LocalTxProver,
        dfvk: DiversifiableFullViewingKey,
        proofgen_key: ProofGenerationKey,
        height: u32,
    ) -> Self {
        let builder = sapling::builder::SaplingBuilder::<_>::new(
            network.clone(),
            BlockHeight::from_u32(height),
        );
        // a dummy ExtendedSpendingKey
        let esk = ExtendedSpendingKey::read([0; 169].as_slice()).unwrap();
        SaplingBuilder {
            prover,
            dfvk,
            proofgen_key,
            esk,
            auth: Unauth { builder },
        }
    }

    pub fn add_spend<R: RngCore>(
        &mut self,
        diversifier: [u8; 11],
        rseed: [u8; 32],
        witness: &[u8],
        amount: u64,
        rng: R,
    ) -> Result<()> {
        let diversifier = Diversifier(diversifier);
        let z_address = self
            .dfvk
            .fvk
            .vk
            .to_payment_address(diversifier)
            .ok_or(anyhow!("Invalid diversifier"))?;
        let rseed = Rseed::BeforeZip212(Fr::from_bytes(&rseed).unwrap());
        let note = Note::from_parts(z_address, NoteValue::from_raw(amount), rseed);
        let witness = IncrementalWitness::<Node>::read(&witness[..])?;
        let merkle_path = witness.path().ok_or(anyhow!("Invalid merkle path"))?;
        self.auth
            .builder
            .add_spend_with_pgk(
                rng,
                self.esk.clone(),
                self.proofgen_key.clone(),
                diversifier,
                note,
                merkle_path,
            )
            .unwrap();
        Ok(())
    }

    /// Add a shielded output to the host-side bundle using a caller-supplied
    /// rseed (ZIP-212 AfterZip212 style — matches the device's
    /// `prf_expand(rseed, [4])` rcm derivation in `crypto/sapling.c::get_cmu`).
    /// The same rseed must be sent to the device in `ledger_add_s_out`, or
    /// the cmu the device computes will not match what librustzcash embeds
    /// in the bundle's OutputDescription.
    pub fn add_output(
        &mut self,
        rseed: [u8; 32],
        raw_address: [u8; 43],
        memo: &MemoBytes,
        amount: u64,
    ) -> Result<()> {
        let ovk = self.esk.expsk.ovk.clone();
        let recipient = PaymentAddress::from_bytes(&raw_address).unwrap();
        let value = NoteValue::from_raw(amount);
        self.auth
            .builder
            .add_output_with_rseed(
                Some(ovk),
                recipient,
                value,
                memo.clone(),
                Rseed::AfterZip212(rseed),
            )
            .unwrap();

        Ok(())
    }

    pub fn prepare<R: RngCore>(
        self,
        height: u32,
        rng: R,
    ) -> (
        SaplingBuilder<'a, Proven>,
        Option<Bundle<SaplingUnauthorized>>,
    ) {
        let mut ctx = SaplingProvingContext::new();
        let bundle = self
            .auth
            .builder
            .build(
                self.prover,
                &mut ctx,
                rng,
                BlockHeight::from_u32(height),
                None,
            )
            .unwrap();
        let builder = SaplingBuilder::<Proven> {
            prover: self.prover,
            dfvk: self.dfvk,
            proofgen_key: self.proofgen_key,
            esk: self.esk,
            auth: Proven { ctx },
        };
        (builder, bundle)
    }
}

impl<'a> SaplingBuilder<'a, Proven> {
    /// Assemble an authorized sapling bundle using:
    ///   - the device-computed ZIP-243 v4 sighash for the binding signature
    ///     (computed host-side via the prover so we can use librustzcash's
    ///     stored rcv values), and
    ///   - per-spend RedJubjub spend_auth_sig values produced by the Ledger
    ///     (the host cannot sign these because the ask is on the device).
    ///
    /// `spend_sigs` must align with `bundle.shielded_spends` in bundle
    /// (post-shuffle) order. For outputs-only transactions pass an empty
    /// slice; the spend-auth loop is a no-op and the binding sig is the
    /// only thing produced. Replaces the prior `apply_signatures` wrapper
    /// that delegated to librustzcash (which would have signed
    /// spend_auth_sigs with the dummy ESK stored in this wrapper).
    pub fn assemble_authorized(
        &mut self,
        bundle: Bundle<SaplingUnauthorized>,
        sighash: &[u8; 32],
        spend_sigs: &[Signature],
    ) -> Result<Bundle<Authorized>> {
        if spend_sigs.len() != bundle.shielded_spends.len() {
            anyhow::bail!(
                "spend_sigs count {} does not match shielded_spends count {}",
                spend_sigs.len(),
                bundle.shielded_spends.len()
            );
        }
        let binding_sig = self
            .prover
            .binding_sig(&mut self.auth.ctx, bundle.value_balance, sighash)
            .map_err(|_| anyhow!("sapling binding_sig failed"))?;
        let authorized_spends: Vec<SpendDescription<Authorized>> = bundle
            .shielded_spends
            .iter()
            .zip(spend_sigs.iter())
            .map(|(spend, sig)| spend.apply_signature(*sig))
            .collect();
        Ok(Bundle {
            shielded_spends: authorized_spends,
            shielded_outputs: bundle.shielded_outputs,
            value_balance: bundle.value_balance,
            authorization: Authorized { binding_sig },
        })
    }
}
