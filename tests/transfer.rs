use nexora::transfer::{PiecePacket, ResumeState, TransferManifest, DEFAULT_PIECE_SIZE};

#[test]
fn manifest_and_pieces_verify() {
    let bytes = vec![42u8; (DEFAULT_PIECE_SIZE as usize) + 17];
    let manifest = TransferManifest::from_bytes(&bytes, DEFAULT_PIECE_SIZE).unwrap();
    assert_eq!(manifest.piece_hashes.len(), 2);
    let first = PiecePacket {
        artifact_hash: manifest.artifact_hash.clone(),
        index: 0,
        data: bytes[..DEFAULT_PIECE_SIZE as usize].to_vec(),
    };
    manifest.verify_piece(&first).unwrap();
    manifest.verify_complete(&bytes).unwrap();
}

#[test]
fn altered_piece_is_rejected() {
    let bytes = b"trusted artifact";
    let manifest = TransferManifest::from_bytes(bytes, 8).unwrap();
    let packet = PiecePacket {
        artifact_hash: manifest.artifact_hash.clone(),
        index: 0,
        data: b"tampered".to_vec(),
    };
    assert!(manifest.verify_piece(&packet).is_err());
}

#[test]
fn resume_state_tracks_only_matching_artifact() {
    let manifest = TransferManifest::from_bytes(b"abcdefghijk", 4).unwrap();
    let mut state = ResumeState::new(&manifest).unwrap();
    state.mark_complete(1, &manifest).unwrap();
    assert_eq!(state.remaining(), 2);
    let other = TransferManifest::from_bytes(b"different", 4).unwrap();
    assert!(state.validate_for(&other).is_err());
}

#[test]
fn rejects_oversized_piece_configuration() {
    assert!(TransferManifest::from_bytes(b"abc", 4 * 1024 * 1024 + 1).is_err());
}

#[test]
fn empty_artifact_has_valid_zero_piece_manifest() {
    let manifest = TransferManifest::from_bytes(&[], DEFAULT_PIECE_SIZE).unwrap();
    assert!(manifest.piece_hashes.is_empty());
    manifest.verify_complete(&[]).unwrap();
}

#[test]
fn rejects_piece_from_another_artifact_and_out_of_range_index() {
    let manifest = TransferManifest::from_bytes(b"abcdef", 3).unwrap();
    let foreign = PiecePacket {
        artifact_hash: "0".repeat(64),
        index: 0,
        data: b"abc".to_vec(),
    };
    assert!(manifest.verify_piece(&foreign).is_err());

    let out_of_range = PiecePacket {
        artifact_hash: manifest.artifact_hash.clone(),
        index: 99,
        data: b"abc".to_vec(),
    };
    assert!(manifest.verify_piece(&out_of_range).is_err());
}
