use ed25519_dalek::SigningKey;
use nexora::{
    exchange::{ExchangeLimits,ExchangeService},
    identity,
    noise_transport::generate_static_keypair,
    session::serve_exchange_session,
    tcp_transport::NoiseTcpSession,
    transfer::DEFAULT_PIECE_SIZE,
    trust::{PeerTrustStore,TrustState},
    client::ExchangeClient,
};
use rand::rngs::OsRng;
use std::{fs,net::TcpListener,thread,time::Duration};

#[test]
fn authenticated_tcp_client_retrieves_and_verifies_chunked_piece() {
    let server_signing=SigningKey::generate(&mut OsRng);
    let client_signing=SigningKey::generate(&mut OsRng);
    let server_noise=generate_static_keypair().unwrap();
    let client_noise=generate_static_keypair().unwrap();

    let server_dir=tempfile::tempdir().unwrap();
    let client_dir=tempfile::tempdir().unwrap();
    let server_public=hex::encode(server_signing.verifying_key().as_bytes());
    let client_public=hex::encode(client_signing.verifying_key().as_bytes());

    let mut server_trust=PeerTrustStore::open(server_dir.path().join("trust.json")).unwrap();
    server_trust.set(&client_public,TrustState::Allowed,None).unwrap();
    let mut client_trust=PeerTrustStore::open(client_dir.path().join("trust.json")).unwrap();
    client_trust.set(&server_public,TrustState::Allowed,None).unwrap();

    let artifact=vec![0x5au8;100_000];
    let artifact_hash=blake3::hash(&artifact).to_hex().to_string();
    fs::write(server_dir.path().join(&artifact_hash),&artifact).unwrap();

    let listener=TcpListener::bind("127.0.0.1:0").unwrap();
    let address=listener.local_addr().unwrap();
    let server_private=server_noise.private.clone();
    let server_noise_public=server_noise.public.clone();
    let server=thread::spawn(move||{
        let (stream,_)=listener.accept().unwrap();
        let session=NoiseTcpSession::accept(stream,&server_private,Duration::from_secs(5)).unwrap();
        let mut exchange=ExchangeService::new(
            server_dir.path(),
            ExchangeLimits{piece_size:DEFAULT_PIECE_SIZE,..ExchangeLimits::default()}
        ).unwrap();
        let result=serve_exchange_session(
            session,&server_signing,&server_noise_public,&server_trust,&mut exchange
        );
        assert!(result.is_err(),"client disconnect should end the server session");
    });

    let mut client=ExchangeClient::connect(
        address,&client_noise.private,&client_noise.public,&client_signing,&client_trust,
        Duration::from_secs(5)
    ).unwrap();
    client.ping().unwrap();
    let manifest=client.get_manifest(&artifact_hash).unwrap();
    let packet=client.get_piece(&manifest,0).unwrap();
    assert_eq!(packet.data,artifact);
    drop(client);
    server.join().unwrap();
}
