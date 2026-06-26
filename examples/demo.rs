use identity_binding_commitment::{
    OpeningProof, PublicParams, Transcript, commit, hash_identity, random_blinding,
    value_to_scalar, verify,
};

const OPENING_LABEL: &[u8] = b"demo-opening";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn main() {
    let pp = PublicParams::setup();
    println!("SETUP — three generators derived by hash-to-curve:");
    println!("  g = {}", hex(&pp.g.compress().to_bytes()));
    println!("  h = {}", hex(&pp.h.compress().to_bytes()));
    println!("  k = {}", hex(&pp.k.compress().to_bytes()));

    let id = hash_identity(b"user_42");
    let value = value_to_scalar(1_500);
    let blinding = random_blinding();

    let c = commit(&pp, id, value, blinding);
    println!("\nCOMMIT — id=user_42, value=1500, r=random:");
    println!("  c = {}  ({} bytes)", hex(&c.to_bytes()), c.to_bytes().len());

    println!("\nVERIFY:");
    println!("  correct opening          -> {}", verify(&pp, &c, id, value, blinding));
    println!(
        "  wrong value (9999)       -> {}",
        verify(&pp, &c, id, value_to_scalar(9_999), blinding)
    );

    let c2 = commit(&pp, id, value, random_blinding());
    println!("\nHIDING — same (id, value), fresh randomness, different commitment:");
    println!("  c  = {}", hex(&c.to_bytes()));
    println!("  c2 = {}", hex(&c2.to_bytes()));
    println!("  c == c2 ? {}", c == c2);

    // OPENING PROOF — prove knowledge of (id, value, blinding) behind c
    // without revealing any of them (zero-knowledge). The verifier only ever
    // sees the proof's t, z1, z2, z3 — never the secrets.
    let proof = OpeningProof::prove(
        &pp,
        &c,
        id,
        value,
        blinding,
        &mut Transcript::new(OPENING_LABEL),
    );
    println!("\nOPENING PROOF — zero-knowledge proof of knowledge of (id, value, r):");
    println!("  t  = {}", hex(&proof.t.compress().to_bytes()));
    println!(
        "  honest proof verifies          -> {}",
        proof.verify(&pp, &c, &mut Transcript::new(OPENING_LABEL))
    );

    // The same proof must NOT verify against a different commitment.
    println!(
        "  proof checked against c2       -> {}",
        proof.verify(&pp, &c2, &mut Transcript::new(OPENING_LABEL))
    );
}
