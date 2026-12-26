use clap::{Parser,Subcommand};
use ed25519_dalek::SigningKey;
use nexora::{
    client::ExchangeClient,
    config::Config,
    download::download_resumable,
    exchange::{ExchangeLimits,ExchangeReply,ExchangeService},
    auth::AuthenticatedPeer,
    identity,manifest,store,
    noise_identity::NoiseIdentity,
    session::serve_exchange_session_with,
    wire::{ErrorCode,WireMessage},
    tcp_listener::{SessionHandler,TcpNodeListener},
    transfer::{ResumeState,TransferManifest,DEFAULT_PIECE_SIZE},
    trust::{PeerTrustStore,TrustState},
};
use std::{
    fs,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc,Mutex},
    thread,
    time::Duration,
};

#[derive(Parser)]
#[command(name="nexora",version,about="NEXORA decentralized AI and agent network")]
struct Cli {
    #[arg(long,global=true,default_value="nexora.toml")]
    config:PathBuf,
    #[command(subcommand)]
    cmd:Command,
}
#[derive(Subcommand)]
enum Command {
    Init{#[arg(long)]force:bool},
    Config{#[command(subcommand)]cmd:ConfigCmd},
    Identity{#[command(subcommand)]cmd:IdentityCmd},
    Trust{#[command(subcommand)]cmd:TrustCmd},
    Store{#[command(subcommand)]cmd:StoreCmd},
    Manifest{#[command(subcommand)]cmd:ManifestCmd},
    Transfer{#[command(subcommand)]cmd:TransferCmd},
    Node{#[command(subcommand)]cmd:NodeCmd},
    Version,
}
#[derive(Subcommand)]
enum ConfigCmd{Show,Validate,Generate}
#[derive(Subcommand)]
enum IdentityCmd{Create,Show}
#[derive(Subcommand)]
enum TrustCmd{
    Allow{public_key:String},
    Block{public_key:String},
    Revoke{public_key:String},
    List,
}
#[derive(Subcommand)]
enum StoreCmd{Add{file:PathBuf},Verify{file:PathBuf,hash:String}}
#[derive(Subcommand)]
enum ManifestCmd{
    Create{
        file:PathBuf,
        #[arg(long)]name:String,
        #[arg(long,default_value="1.0.0")]version:String,
        #[arg(long)]format:String,
        #[arg(long,default_value="SEE_LICENSE")]license:String,
        #[arg(long,default_value="artifact.manifest.json")]output:PathBuf,
    },
    Verify{manifest:PathBuf,file:PathBuf},
}
#[derive(Subcommand)]
enum TransferCmd{
    Create{
        file:PathBuf,
        #[arg(long,default_value_t=DEFAULT_PIECE_SIZE)]piece_size:u32,
        #[arg(long,default_value="transfer.manifest.json")]output:PathBuf,
    },
    Verify{manifest:PathBuf,file:PathBuf},
    ResumeInit{manifest:PathBuf,#[arg(long,default_value="transfer.resume.json")]output:PathBuf},
    ResumeStatus{manifest:PathBuf,state:PathBuf},
}
#[derive(Subcommand)]
enum NodeCmd{
    Status,
    Listen{#[arg(long,default_value="0.0.0.0:9443")]bind:String},
    Connect{
        peer:String,
        #[arg(long)]hash:Option<String>,
        #[arg(long,default_value="download.bin")]output:PathBuf,
    },
}

fn main()->anyhow::Result<()> {
    tracing_subscriber::fmt().with_env_filter("info").init();
    let args=Cli::parse();
    match args.cmd {
        Command::Init{force}=>{
            if args.config.exists()&&!force { anyhow::bail!("Config exists; pass --force to replace"); }
            Config::default().save(&args.config)?;
            println!("Created {}",args.config.display());
        }
        Command::Config{cmd}=>match cmd {
            ConfigCmd::Show=>println!("{}",toml::to_string_pretty(&Config::load(&args.config)?)?),
            ConfigCmd::Validate=>{Config::load(&args.config)?.validate()?;println!("Configuration valid");}
            ConfigCmd::Generate=>{Config::default().save(&args.config)?;println!("Generated {}",args.config.display());}
        },
        Command::Identity{cmd}=>{
            let config=Config::load(&args.config)?;
            let path=PathBuf::from(config.security.identity_file);
            match cmd {
                IdentityCmd::Create=>println!("{}",serde_json::to_string_pretty(&identity::create(&path)?)?),
                IdentityCmd::Show=>{
                    let key=identity::load(&path)?;
                    println!("{}",serde_json::to_string_pretty(&identity::public(&key.verifying_key()))?);
                }
            }
        }
        Command::Trust{cmd}=>{
            let config=Config::load(&args.config)?;
            let mut trust=PeerTrustStore::open(PathBuf::from(config.security.trust_file))?;
            match cmd {
                TrustCmd::Allow{public_key}=>{trust.set(&public_key,TrustState::Allowed,Some("approved by local operator".into()))?;println!("Peer allowed");}
                TrustCmd::Block{public_key}=>{trust.set(&public_key,TrustState::Blocked,Some("blocked by local operator".into()))?;println!("Peer blocked");}
                TrustCmd::Revoke{public_key}=>{trust.revoke(&public_key,Some("revoked by local operator".into()))?;println!("Peer revoked");}
                TrustCmd::List=>println!("{}",serde_json::to_string_pretty(&trust.records().collect::<Vec<_>>())?),
            }
        }
        Command::Store{cmd}=>match cmd {
            StoreCmd::Add{file}=>{
                let config=Config::load(&args.config)?;
                println!("{}",serde_json::to_string_pretty(&store::add(&file,&PathBuf::from(config.storage.directory))?)?);
            }
            StoreCmd::Verify{file,hash}=>{store::verify(&file,&hash)?;println!("Verified");}
        },
        Command::Manifest{cmd}=>match cmd {
            ManifestCmd::Create{file,name,version,format,license,output}=>{
                let config=Config::load(&args.config)?;
                let signed=manifest::create(&file,&name,&version,&format,&license,&PathBuf::from(config.security.identity_file))?;
                manifest::write(&signed,&output)?;
                println!("Signed manifest: {}",output.display());
            }
            ManifestCmd::Verify{manifest,file}=>{manifest::verify(&manifest,&file)?;println!("Signature and content verified");}
        },
        Command::Transfer{cmd}=>match cmd {
            TransferCmd::Create{file,piece_size,output}=>{
                let bytes=fs::read(&file)?;
                let manifest=TransferManifest::from_bytes(&bytes,piece_size)?;
                fs::write(&output,serde_json::to_vec_pretty(&manifest)?)?;
                println!("Transfer manifest created: {} ({} pieces)",output.display(),manifest.piece_hashes.len());
            }
            TransferCmd::Verify{manifest,file}=>{
                let manifest:TransferManifest=serde_json::from_slice(&fs::read(manifest)?)?;
                manifest.verify_complete(&fs::read(file)?)?;
                println!("Artifact and all pieces verified");
            }
            TransferCmd::ResumeInit{manifest,output}=>{
                let manifest:TransferManifest=serde_json::from_slice(&fs::read(manifest)?)?;
                let state=ResumeState::new(&manifest)?;
                state.save(&output)?;
                println!("Resume state created: {} ({} pieces pending)",output.display(),state.remaining());
            }
            TransferCmd::ResumeStatus{manifest,state}=>{
                let manifest:TransferManifest=serde_json::from_slice(&fs::read(manifest)?)?;
                let state=ResumeState::load(&state,&manifest)?;
                println!("Completed: {}\nRemaining: {}",state.piece_count-state.remaining(),state.remaining());
            }
        },
        Command::Node{cmd}=>match cmd {
            NodeCmd::Status=>{
                let config=Config::load(&args.config)?;
                println!("Node: {}\nNetwork enabled: {}\nTransport: Noise XX over TCP\nAgent execution: disabled",
                    config.node.name,config.network.enabled);
            }
            NodeCmd::Listen{bind}=>{
                let config=Config::load(&args.config)?;
                config.validate()?;
                if !config.network.enabled { anyhow::bail!("Network is disabled in configuration; set network.enabled=true before listening"); }
                let address:SocketAddr=bind.parse()?;
                let signing=Arc::new(identity::load(&PathBuf::from(&config.security.identity_file))?);
                let noise=NoiseIdentity::load_or_create(&PathBuf::from(&config.security.noise_identity_file))?;
                let noise_private=noise.private_key().to_vec();
                let noise_public=Arc::new(noise.public_key().to_vec());
                let trust=Arc::new(PeerTrustStore::open(PathBuf::from(&config.security.trust_file))?);
                let exchange=Arc::new(Mutex::new(ExchangeService::new(
                    PathBuf::from(&config.storage.directory),ExchangeLimits::default()
                )?));
                let handler:Arc<SessionHandler>=Arc::new(move|session|{
                    let exchange=Arc::clone(&exchange);
                    let signing=Arc::clone(&signing);
                    let noise_public=Arc::clone(&noise_public);
                    let trust=Arc::clone(&trust);
                    let request_handler=move|peer:&AuthenticatedPeer,request:WireMessage| {
                        let id=wire_request_id(&request).to_owned();
                        match exchange.lock() {
                            Ok(mut service)=>service.handle_trusted(&trust,peer.peer_id(),peer.ed25519_public_key_hex(),request),
                            Err(_)=>ExchangeReply::Control(WireMessage::Error {
                                request_id:id,code:ErrorCode::Internal,message:"Exchange service unavailable".into()
                            }),
                        }
                    };
                    if let Err(error)=serve_exchange_session_with(session,&signing,&noise_public,&trust,request_handler) {
                        tracing::debug!("Peer session ended: {error}");
                    }
                });
                let listener=TcpNodeListener::bind(address,noise_private,config.node.max_connections as usize,
                    Duration::from_secs(10),handler)?;
                println!("NEXORA listening on {}",listener.local_addr());
                loop { thread::sleep(Duration::from_secs(3600)); }
            }
            NodeCmd::Connect{peer,hash,output}=>{
                let config=Config::load(&args.config)?;
                config.validate()?;
                if !config.network.enabled { anyhow::bail!("Network is disabled in configuration; set network.enabled=true before connecting"); }
                let address:SocketAddr=peer.parse()?;
                let signing=identity::load(&PathBuf::from(&config.security.identity_file))?;
                let noise=NoiseIdentity::load_or_create(&PathBuf::from(&config.security.noise_identity_file))?;
                let trust=PeerTrustStore::open(PathBuf::from(&config.security.trust_file))?;
                let mut client=ExchangeClient::connect(address,noise.private_key(),noise.public_key(),
                    &signing,&trust,Duration::from_secs(10))?;
                client.ping()?;
                println!("Authenticated peer: {}",client.peer().peer_id());
                if let Some(hash)=hash {
                    let manifest=client.get_manifest(&hash)?;
                    let resume=output.with_extension("resume.json");
                    let mut peers=vec![client];
                    download_resumable(&manifest,&mut peers,&output,&resume)?;
                    println!("Downloaded and verified {} bytes to {}",manifest.total_size,output.display());
                } else {
                    println!("Peer connection verified; no artifact hash supplied");
                }
            }
        },
        Command::Version=>println!("NEXORA {}",env!("CARGO_PKG_VERSION")),
    }
    Ok(())
}

fn wire_request_id(message:&WireMessage)->&str {
    match message {
        WireMessage::Ping{request_id}|WireMessage::Pong{request_id}
        |WireMessage::GetManifest{request_id,..}|WireMessage::Manifest{request_id,..}
        |WireMessage::GetPiece{request_id,..}|WireMessage::PieceHeader{request_id,..}
        |WireMessage::Error{request_id,..}=>request_id,
    }
}
