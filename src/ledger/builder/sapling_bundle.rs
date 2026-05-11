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
use zcash_primitives::transaction::sighash::SignableInput;
use zcash_primitives::transaction::sighash_v4::v4_signature_hash;
use zcash_primitives::transaction::{TransactionData, Unauthorized};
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
    /// Host-side stub: the v4/ZIP-243 driver computes the shielded sig_hash
    /// on the device from data streamed via ADD_S_OUT / ADD_S_OUT_NC. The
    /// host no longer calls v4_signature_hash for the Sapling spend path.
    /// Left as a stub so the crate compiles; the new flow lives in
    /// `build_ledger_tx` in the next commit.
    pub fn sign(
        &mut self,
        _tx_data: &TransactionData<Unauthorized>,
    ) -> Result<Option<Bundle<Authorized>>> {
        anyhow::bail!(
            "sapling_bundle::sign is retired; the v4 driver lives in build_ledger_tx (pending)"
        );
    }
}
